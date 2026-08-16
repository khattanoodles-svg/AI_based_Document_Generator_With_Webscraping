"""
Offline end-to-end test. The sandbox has no network access, so this
monkeypatches security.safe_get (the ONLY function crawler.py uses to make
HTTP requests) to serve a tiny synthetic "docs site" (3 pages, cross-linked,
with headings/paragraphs/lists/code blocks), and runs the real crawler ->
database -> summarizer -> pdf_builder pipeline against it -- including the
new security/lifecycle features: job tokens, cancellation, and partial-PDF
building.

security.py's own DNS/SSRF logic is exercised separately (see
test_security_unit() below) against real stdlib behaviour -- no mocking
needed there since ipaddress/urlparse work fully offline.
"""
import os
import sys

import database as db
import crawler as crawler_mod
import security
import pdf_builder

FAKE_SITE = {
    "https://fakedocs.example/index.html": """
    <html><head><title>Async Programming — Overview</title></head>
    <body>
      <nav><a href="/ignored">nav link should be stripped</a></nav>
      <main>
        <h1>Async Programming — Overview</h1>
        <p>Asynchronous programming allows a program to start a potentially long-running task
        and still be able to respond to other events while that task runs, rather than having
        to wait until that task has finished. Once the task has finished, the program is
        presented with the result.</p>
        <p>Many modern languages implement async primitives such as coroutines, futures, and
        event loops. This overview links to two deeper pages: task scheduling and error handling.</p>
        <h2>Why it matters</h2>
        <p>Async code can dramatically improve throughput for I/O-bound workloads such as network
        requests, file access, and database queries, because the program is not blocked while
        waiting on slow operations.</p>
        <pre><code class="language-python">
import asyncio

async def fetch_data():
    await asyncio.sleep(1)
    return {"status": "done"}

async def main():
    result = await fetch_data()
    print(result)

asyncio.run(main())
        </code></pre>
        <ul>
          <li>Non-blocking I/O</li>
          <li>Cooperative multitasking</li>
          <li>Single-threaded concurrency model</li>
        </ul>
        <p><a href="/scheduling.html">Read about task scheduling</a></p>
        <p><a href="/errors.html">Read about error handling</a></p>
      </main>
      <footer>copyright footer boilerplate should be stripped</footer>
    </body></html>
    """,
    "https://fakedocs.example/scheduling.html": """
    <html><head><title>Task Scheduling</title></head>
    <body><main>
        <h1>Task Scheduling</h1>
        <p>An event loop schedules and runs asynchronous tasks. Tasks are wrapped coroutines
        that are scheduled to run on the event loop as soon as possible.</p>
        <h2>Creating tasks</h2>
        <p>Use create_task to schedule a coroutine to run concurrently with other tasks, rather
        than awaiting it immediately and blocking further scheduling.</p>
        <pre><code class="language-python">
import asyncio

async def worker(n):
    await asyncio.sleep(n)
    return n * 2

async def main():
    tasks = [asyncio.create_task(worker(i)) for i in range(3)]
    results = await asyncio.gather(*tasks)
    print(results)
        </code></pre>
        <p>Scheduling many small tasks concurrently is usually far more efficient than running
        them one after another in sequence.</p>
    </main></body></html>
    """,
    "https://fakedocs.example/errors.html": """
    <html><head><title>Error Handling in Async Code</title></head>
    <body><main>
        <h1>Error Handling in Async Code</h1>
        <p>Exceptions raised inside a coroutine propagate to the caller when the coroutine is
        awaited, just like in synchronous code, but only once the awaiting point is reached.</p>
        <pre><code class="language-python">
import asyncio

async def risky():
    raise ValueError("something went wrong")

async def main():
    try:
        await risky()
    except ValueError as e:
        print("caught:", e)
        </code></pre>
        <h2>Timeouts</h2>
        <p>Use asyncio.wait_for to bound how long you are willing to wait for a coroutine to
        finish before giving up and raising a TimeoutError.</p>
    </main></body></html>
    """,
}


class FakeResponse:
    def __init__(self, text, status_code=200, content_type="text/html; charset=utf-8"):
        self.text = text
        self.status_code = status_code
        self.headers = {"Content-Type": content_type}
        self.url = None


def fake_safe_get(url, max_redirects=5):
    clean = url.split("#")[0]
    if clean in FAKE_SITE:
        return FakeResponse(FAKE_SITE[clean])
    return FakeResponse("", status_code=404)


def reset_db():
    if os.path.exists("scrape_data.db"):
        os.remove("scrape_data.db")
    for ext in ("-wal", "-shm"):
        p = "scrape_data.db" + ext
        if os.path.exists(p):
            os.remove(p)
    db.init_db()


def test_full_crawl_and_pdf():
    print("\n--- test_full_crawl_and_pdf ---")
    security.safe_get = fake_safe_get  # monkeypatch: crawler + RobotsCache both go through this

    job_id, token = db.create_job("Async Programming", "https://fakedocs.example/index.html",
                                   max_depth=2, max_pages=10, same_domain=True)
    assert token and len(token) > 20, "expected a real unguessable token"
    assert db.verify_token(job_id, token) is True
    assert db.verify_token(job_id, "wrong-token") is False
    print("Job tokens: OK")

    events = []
    c = crawler_mod.DFSCrawler(
        job_id=job_id, seed_url="https://fakedocs.example/index.html",
        max_depth=2, max_pages=10, same_domain_only=True, delay=0,
        progress_cb=lambda **kw: events.append(kw),
    )
    n = c.crawl()
    print(f"Crawled {n} pages, aborted_reason={c.aborted_reason}")
    assert n == 3, f"expected 3 pages, got {n}"
    assert c.aborted_reason is None

    pages = db.get_pages_for_job(job_id)
    for p in pages:
        tb = db.get_text_blocks(p["id"])
        cb = db.get_code_blocks(p["id"])
        print(f"  [{p['depth']}] {p['title']!r} -> {len(tb)} text blocks, {len(cb)} code blocks")
        assert len(tb) > 0

    stats = db.job_stats(job_id)
    print("Stats:", stats)
    assert stats["code_blocks"] == 3

    all_text = []
    for p in pages:
        all_text.extend(b["text"] for b in db.get_text_blocks(p["id"]))
    joined = " ".join(all_text).lower()
    assert "copyright footer boilerplate" not in joined
    assert "nav link should be stripped" not in joined
    print("Boilerplate stripping: OK")

    import summarizer
    paras = [b["text"] for p in pages for b in db.get_text_blocks(p["id"]) if b["block_type"] == "paragraph"]
    summary = summarizer.textrank_summarize(paras, max_sentences=4)
    assert 0 < len(summary) <= 4
    print(f"TextRank summary: {len(summary)} sentences -- OK")

    keywords = summarizer.extract_keywords(all_text, top_k=10)
    assert len(keywords) > 0
    print("Keyword extraction: OK")

    pdf_path = pdf_builder.build_pdf(job_id, output_dir="output", partial=False)
    size = os.path.getsize(pdf_path)
    print(f"PDF built at {pdf_path} ({size} bytes)")
    assert size > 3000

    # explicit deletion: DB rows + file both go away
    assert os.path.exists(pdf_path)
    deleted = db.delete_job(job_id)
    assert deleted is True
    os.remove(pdf_path)
    assert db.get_job(job_id) is None
    assert db.get_pages_for_job(job_id) == []
    print("Explicit deletion (DB rows + file): OK")


def test_cancellation_mid_crawl():
    print("\n--- test_cancellation_mid_crawl ---")
    security.safe_get = fake_safe_get

    job_id, token = db.create_job("Async Programming (cancel test)",
                                   "https://fakedocs.example/index.html",
                                   max_depth=2, max_pages=10, same_domain=True)

    pages_seen = {"count": 0}

    def should_stop():
        # simulate the user clicking "Cancel" right after the first page lands
        return pages_seen["count"] >= 1

    def progress_cb(**kw):
        pages_seen["count"] = kw.get("pages_scraped", pages_seen["count"])

    c = crawler_mod.DFSCrawler(
        job_id=job_id, seed_url="https://fakedocs.example/index.html",
        max_depth=2, max_pages=10, same_domain_only=True, delay=0,
        progress_cb=progress_cb, should_stop=should_stop,
    )
    n = c.crawl()
    print(f"Cancelled crawl stopped after {n} page(s), aborted_reason={c.aborted_reason}")
    assert c.aborted_reason == "cancelled"
    assert 1 <= n < 3, "expected the crawl to stop early, not finish all 3 pages"

    # partial data must still be valid / committed
    pages = db.get_pages_for_job(job_id)
    assert len(pages) == n
    for p in pages:
        assert len(db.get_text_blocks(p["id"])) > 0
    print("Partial data committed and readable: OK")

    # a partial PDF should still build successfully from what we have
    pdf_path = pdf_builder.build_pdf(job_id, output_dir="output", partial=True)
    assert os.path.getsize(pdf_path) > 1000
    print(f"Partial PDF built at {pdf_path}: OK")

    db.delete_job(job_id)
    os.remove(pdf_path)


def test_retention_cleanup_query():
    print("\n--- test_retention_cleanup_query ---")
    job_id, token = db.create_job("Old job", "https://fakedocs.example/index.html",
                                   max_depth=1, max_pages=5, same_domain=True)
    db.update_job_status(job_id, "done")
    # backdate updated_at to simulate a job finished long ago
    conn = db.get_conn()
    conn.execute("UPDATE jobs SET updated_at = ? WHERE id = ?", (0, job_id))
    conn.commit()

    expired = db.get_jobs_for_cleanup(older_than_seconds=3600)
    assert any(j["id"] == job_id for j in expired), "backdated done job should be eligible for cleanup"
    print("Retention query correctly finds stale finished jobs: OK")

    still_active = db.get_jobs_for_cleanup(older_than_seconds=10**12)
    assert not any(j["id"] == job_id for j in still_active), \
        "an absurdly long retention window should find nothing eligible yet... wait, this should be empty only if window > age"
    db.delete_job(job_id)


def test_security_unit():
    print("\n--- test_security_unit (real stdlib, no mocking) ---")
    import security as sec

    # scheme / credential / port checks (no network needed)
    for bad_url, why in [
        ("ftp://example.com/", "bad scheme"),
        ("http://user:pass@example.com/", "embedded credentials"),
        ("http://example.com:9999/", "disallowed port"),
    ]:
        try:
            sec.validate_url(bad_url)
            raise AssertionError(f"expected BlockedURLError for {why}: {bad_url}")
        except sec.BlockedURLError:
            pass
    print("Static validation (scheme/credentials/port) rejects bad input: OK")

    # loopback / private / link-local IP literals must be blocked even
    # without any DNS lookup weirdness -- these are real IP literals.
    for blocked_url in [
        "http://127.0.0.1/",
        "http://localhost/",
        "http://169.254.169.254/latest/meta-data/",   # cloud metadata
        "http://10.0.0.5/",
        "http://192.168.1.1/",
        "http://[::1]/",
    ]:
        try:
            parsed = sec.validate_url(blocked_url)
            sec._resolve_public_ips(parsed.hostname)
            raise AssertionError(f"expected {blocked_url} to be blocked as non-public")
        except sec.BlockedURLError:
            pass
    print("SSRF IP-literal blocking (loopback/private/link-local/metadata): OK")

    # a legitimate public hostname pattern should pass *static* validation
    # (we don't assert DNS resolution succeeds here since this sandbox has
    # no network access -- that's exercised by the live app, not this test)
    parsed = sec.validate_url("https://docs.python.org/3/library/asyncio.html")
    assert parsed.hostname == "docs.python.org"
    print("Static validation accepts a well-formed public URL: OK")


def main():
    reset_db()
    test_full_crawl_and_pdf()
    reset_db()
    test_cancellation_mid_crawl()
    reset_db()
    test_retention_cleanup_query()
    test_security_unit()
    print("\nALL OFFLINE TESTS PASSED")


if __name__ == "__main__":
    main()

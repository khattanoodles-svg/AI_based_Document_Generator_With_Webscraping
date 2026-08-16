# EduScraper — Topic-to-PDF Compiler

A small Flask app that:

1. Takes a **topic** and a **seed URL** (a docs page, language reference, tutorial index, etc).
2. Runs a **recursive, depth-first (DFS) web crawler** over that site, extracting headings,
   paragraphs, list items and code blocks **in original document order**.
3. Stores everything in **SQLite** (`scrape_data.db`) — pages, text blocks, code blocks, links —
   for full traceability.
4. Analyses the text with **non-LLM, classical NLP**: hand-rolled TF-IDF + TextRank
   (graph/PageRank over sentence-similarity, via `networkx`) to extract a "Key Points" summary
   per page, plus TF-IDF keyword extraction and Jaccard-similarity de-duplication.
5. Renders a single, neatly styled **PDF** with ReportLab: cover page, clickable table of
   contents, per-page sections (summary box + full original text + Pygments-syntax-highlighted
   code), and an appendix with a keyword index and sitemap.

No generative AI is used anywhere in the pipeline — summarization is purely extractive
(TextRank selects and orders existing sentences; it never rewrites or drops the source text,
which is always reproduced in full further down the page).

## Setup

```bash
pip install -r requirements.txt
python app.py
# open http://127.0.0.1:5000
```

Run the offline test suite (no network required — it mocks HTTP with a synthetic docs site):

```bash
python test_offline.py
```

## Project layout

```
app.py           Flask routes, job lifecycle (start/status/abort/delete/download),
                 CSRF + rate limiting + security headers, retention cleanup,
                 orphan watchdog, graceful shutdown
security.py      SSRF-safe outbound fetching: DNS/IP validation, redirect
                 re-validation, response-size cap, DNS-rebinding mitigation
crawler.py       DFSCrawler — explicit-stack depth-first crawl, boilerplate
                 stripping, structured extraction, language detection,
                 cooperative cancellation, wall-clock budget
database.py      SQLite schema + CRUD (jobs / pages / text_blocks / code_blocks /
                 links), per-job access tokens, cascading delete, retention queries
summarizer.py    Pure-Python TF-IDF, TextRank sentence ranking, keyword extraction,
                 near-duplicate paragraph removal
pdf_builder.py   ReportLab document assembly: styles, TOC/bookmarks, syntax-highlighted
                 code boxes, summary boxes, partial-result notice
templates/       index.html (job form), status.html (live progress, cancel/delete)
static/style.css UI styling
test_offline.py  Full offline test suite: crawl→DB→summarize→PDF pipeline,
                 cancellation mid-crawl, token auth, SSRF blocking, retention query
```

## How the DFS crawl works

`DFSCrawler.crawl()` uses an **explicit stack** of `(url, parent_url, depth)` frames rather than
recursive function calls, so depth can be increased without hitting Python's recursion limit,
total pages is capped cleanly, and it's true LIFO depth-first traversal — from each page it fully
explores the first discovered link's entire subtree before backtracking to that page's next
sibling link.

Per page it also strips obvious boilerplate, restricts to the seed domain by default, skips
non-HTML assets, de-duplicates by content hash, and detects code-block language from
`class="language-xxx"` / `data-lang` hints, falling back to Pygments' `guess_lexer` heuristic.

## Why the PDF isn't "lossy"

The **"Key Points"** box on each page is a TextRank extractive summary — useful for skimming —
but it always sits *above* the complete original text and code for that page, rendered verbatim
afterward. Nothing scraped is ever dropped; summarization only adds a navigational aid.

---

## Security model

This section documents every mitigation currently in place, organized by the same
before/during/after/interrupted lifecycle a crawl goes through.

### Before a crawl starts (input handling)

| Risk | Mitigation |
|---|---|
| SSRF via a malicious seed URL | `security.precheck_url()` runs synchronously at submission time: rejects non-`http(s)` schemes, embedded credentials (`user:pass@host`), non-standard ports, and resolves the hostname to confirm **every** returned IP is public (blocks loopback, RFC1918 private ranges, link-local — including the `169.254.169.254` cloud metadata address — multicast, unspecified, and other reserved ranges, for both IPv4 and IPv6). |
| CSRF | The job form embeds a per-session token (`secrets.token_urlsafe(32)`); `/start` rejects any POST whose token doesn't match the session via a constant-time comparison. |
| Malformed/oversized input | `topic` and `seed_url` are length-capped server-side; `max_depth`/`max_pages` are clamped (1–5, 1–200) regardless of what the client sends; `MAX_CONTENT_LENGTH` rejects oversized POST bodies outright. |
| Abuse / spam submissions | Per-IP rate limiting (5 job starts / 10 minutes by default) via `_rate_limited()`. |
| Path traversal in output filenames | The PDF filename is derived from the topic with `re.sub(r"[^A-Za-z0-9_-]+", "_", ...)` before touching the filesystem. |

### During a crawl

| Risk | Mitigation |
|---|---|
| SSRF via a redirect chain | `security.safe_get()` disables `requests`' automatic redirect following and manually walks each hop, re-running the **full** validation (scheme, port, DNS, public-IP check) on every intermediate URL — a page can't bounce the crawler to an internal target via a 302. |
| DNS-rebinding TOCTOU | The hostname is resolved once, validated, and the resolved IP is pinned for that exact request via a lock-protected, scoped monkeypatch of `socket.getaddrinfo` — the connection cannot be silently re-resolved to a different (unvalidated) address between the check and the connect. *(Documented residual risk: this is application-level pinning, not a full custom transport adapter; a production deployment fronting untrusted crawl targets should also route egress through an allowlisting proxy.)* |
| robots.txt itself as an SSRF vector | robots.txt is fetched through the *same* `security.safe_get()` — not a separate, unvalidated code path. |
| Response-size / slow-body resource exhaustion | Streamed download with a hard 5 MB cap per response, plus separate connect (5s) and read (12s) timeouts. |
| Unbounded crawl duration | `max_duration_seconds` (default 900s) bounds total crawl time regardless of `max_pages`. |
| Unbounded server load from many simultaneous jobs | A `ThreadPoolExecutor` caps concurrent crawls (3 workers + 5 queued by default); further submissions get a 429 until capacity frees up. |
| IDOR (guessing another job's ID) | Every job gets an unguessable `secrets.token_urlsafe(24)` access token at creation; `/status`, `/api/status`, `/abort`, `/delete`, and `/download` all require the correct token (constant-time compared) or return a generic 404 — never confirming whether a bare `job_id` exists. |
| XSS / markup injection in the generated PDF | All scraped text is passed through `html.escape()` before being embedded in ReportLab XML markup, so a page containing literal `<font>`/`&lt;script&gt;` text can't break out of the markup. |
| SQL injection | Every query is parameterized (`?` placeholders); no string-built SQL anywhere. |

### Aborting mid-crawl

- A **Cancel** button on the status page calls `POST /abort/<job_id>/<token>`, which sets a
  per-job `threading.Event`.
- The crawler checks that event (`should_stop()`) at the top of every DFS loop iteration and
  before the wall-clock-timeout check — so cancellation is observed within one page-fetch cycle,
  not just at some arbitrary future point.
- **Data integrity on abort:** every page/text-block/code-block insert is its own committed
  SQLite transaction. Cancelling never leaves a half-written row — you get exactly the pages that
  were fully processed before the stop was observed, nothing corrupted.
- **The PDF is still built** from whatever was gathered, clearly marked "PARTIAL RESULT" on the
  cover page — cancelling doesn't throw away useful partial work.

### Proper deletion

- `POST /delete/<job_id>/<token>` (available once a job reaches a terminal state) performs a
  cascading SQLite delete of every row belonging to that job (`text_blocks`, `code_blocks`,
  `page_links`, `pages`, then the `jobs` row itself) **and** removes the on-disk PDF file.
- An automatic **retention thread** runs every 15 minutes and deletes any finished job (done,
  error, or cancelled) older than `RETENTION_HOURS` (default 24h) the same way, so nothing
  accumulates indefinitely even if a user never comes back to click Delete.
- **Honest caveat:** deletion here is a normal filesystem `os.remove()` / SQL `DELETE`, not a
  cryptographic-erasure or multi-pass-overwrite secure delete. On modern SSDs with wear-leveling,
  no application-level overwrite can reliably guarantee the underlying flash cells are
  unrecoverable — that guarantee has to come from full-disk encryption (so deleting the key makes
  old blocks unreadable) or the storage layer itself. Given this app only stores publicly
  crawlable documentation text, not secrets, this is a reasonable trade-off; it would not be
  sufficient for genuinely sensitive data.

### Proper shutdown of the process

- `SIGINT`/`SIGTERM` are caught by `_graceful_shutdown()`, which: sets a global shutdown flag
  (so `/start` stops accepting new jobs immediately), signals **every** active job's cancel
  event, then calls `executor.shutdown(wait=True, cancel_futures=True)` — blocking until every
  in-flight crawl thread observes its cancellation and exits cleanly (bounded by the per-request
  timeout, so this doesn't hang indefinitely), before finally closing the calling thread's SQLite
  handle and exiting.
- Each background job thread also closes its own thread-local SQLite connection in a `finally`
  block the moment it finishes (success, error, or cancellation) — connections and WAL locks
  aren't left dangling for the garbage collector.
- **Orphan detection:** if the process is killed *ungracefully* (`SIGKILL`, container OOM, host
  crash) mid-crawl, the row is left in a non-terminal DB state with no thread actually running it.
  On the **next** startup, `_run_startup_watchdog_sweep()` immediately marks any pre-existing
  active job as failed (it can't possibly still be running — this process just started). A
  periodic watchdog thread does the same ongoing check every 2 minutes for the (rarer) case of a
  job silently hanging within a still-alive process. SQLite's WAL journal itself recovers
  automatically on next open regardless — an unclean shutdown does not corrupt the database.

### What's deliberately out of scope / residual risk

Being direct about the limits, rather than overstating what's covered:

- **No user accounts / login system.** Access control is entirely the unguessable per-job token.
  That's adequate for a personal/small-team tool, not for a multi-tenant public service with
  actual user identity requirements.
- **`app.run()` uses Flask's built-in dev server** (`debug=False`, `use_reloader=False` — the
  dangerous debugger is explicitly off). For real deployment, put this behind a production WSGI
  server (gunicorn/waitress) and a reverse proxy, and let that layer handle TLS, `X-Forwarded-For`
  trust (this app does **not** trust that header for rate limiting, since it's spoofable unless a
  proxy is configured to set it correctly), and OS-level signal forwarding.
- **DNS-rebinding mitigation is per-request, not a full custom transport adapter** (see the note
  above) — solid for this app's threat model, but a hardened production crawler fronting fully
  untrusted targets should also enforce an egress allowlist at the network layer.
- **No secure/audited logging pipeline** — logs go to stdout via the standard `logging` module;
  URLs blocked by the SSRF filter, cancellations, and deletions are all logged, but there's no
  tamper-evident audit trail.

## Extending it

- Swap SQLite for Postgres by changing `database.py`'s connection logic only.
- Add a URL allow/deny regex in `crawler.py` for more targeted crawls (e.g. restrict to a `/docs/`
  path prefix).
- The PDF's visual style lives entirely in `pdf_builder.build_stylesheet()` and `TOKEN_COLORS`.

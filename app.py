"""
app.py
------
Flask front-end tying the crawler -> SQLite -> summarizer -> PDF pipeline
together, with the security/lifecycle controls described in the project
README:

  * SSRF-safe fetching        -> enforced inside crawler.py / security.py
  * Bounded concurrency        -> ThreadPoolExecutor caps simultaneous jobs
  * Per-IP rate limiting       -> throttles job submissions
  * CSRF protection            -> session-bound token on the job form
  * Security response headers  -> CSP / X-Frame-Options / etc.
  * Unguessable per-job tokens -> no IDOR on status/download/cancel/delete
  * Cooperative cancellation   -> /abort lets a user stop an in-flight crawl
  * Explicit deletion          -> /delete removes DB rows + the PDF file
  * Automatic retention        -> background thread purges old finished jobs
  * Orphan watchdog            -> detects jobs left stuck by a prior crash
  * Graceful shutdown          -> SIGINT/SIGTERM cancel active jobs, wait
                                   for them to unwind, close DB handles,
                                   then exit -- instead of being killed mid-write

Run:
    pip install -r requirements.txt
    python app.py
    open http://127.0.0.1:5000
"""

import logging
import os
import secrets
import signal
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from functools import wraps

from flask import (
    Flask, render_template, request, redirect, url_for, jsonify,
    send_file, abort, session, make_response,
)

import database as db
import security
from crawler import DFSCrawler
import pdf_builder

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("app")

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY", secrets.token_hex(32)),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    MAX_CONTENT_LENGTH=64 * 1024,   # the job form is tiny; reject oversized POST bodies outright
)

# --------------------------------------------------------- lifecycle config ----

MAX_CONCURRENT_JOBS = 3          # ThreadPoolExecutor worker cap
MAX_QUEUED_JOBS = 5              # additional jobs allowed to wait before we start rejecting
RATE_LIMIT_WINDOW_SECONDS = 600  # 10 minutes
RATE_LIMIT_MAX_STARTS = 5        # per IP, per window
RETENTION_HOURS = 24             # auto-delete finished job data after this long
CLEANUP_INTERVAL_SECONDS = 900   # how often the retention sweep runs
WATCHDOG_INTERVAL_SECONDS = 120  # how often we check for orphaned/stuck jobs
STUCK_JOB_THRESHOLD_SECONDS = 30 * 60  # a job with no progress in 30 min is presumed dead
MAX_CRAWL_DURATION_SECONDS = 900  # wall-clock budget passed to DFSCrawler

executor = ThreadPoolExecutor(max_workers=MAX_CONCURRENT_JOBS, thread_name_prefix="crawl-job")
shutdown_event = threading.Event()

# job_id -> {"future": Future, "cancel_event": threading.Event}
_jobs = {}
_jobs_lock = threading.Lock()

# in-memory live progress (per job_id), supplementing the DB status column
_progress = {}
_progress_lock = threading.Lock()

# per-IP submission timestamps, for rate limiting
_rate_limit = {}
_rate_limit_lock = threading.Lock()


def _set_progress(job_id, **kwargs):
    with _progress_lock:
        _progress.setdefault(job_id, {}).update(kwargs)


# ------------------------------------------------------------- security ----

@app.after_request
def _security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:"
    )
    resp.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    return resp


def _get_csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def _check_csrf():
    form_token = request.form.get("csrf_token", "")
    session_token = session.get("csrf_token", "")
    return bool(session_token) and secrets.compare_digest(form_token, session_token)


def _client_ip():
    # Only trust X-Forwarded-For if you've configured a trusted reverse
    # proxy in front of this app (see README) -- otherwise it's spoofable
    # and using it for rate limiting would be worse than useless.
    return request.remote_addr or "unknown"


def _rate_limited(ip):
    now = time.time()
    with _rate_limit_lock:
        timestamps = [t for t in _rate_limit.get(ip, []) if now - t < RATE_LIMIT_WINDOW_SECONDS]
        _rate_limit[ip] = timestamps
        if len(timestamps) >= RATE_LIMIT_MAX_STARTS:
            return True
        timestamps.append(now)
        return False


def _require_token(view):
    """Route decorator: validates the job token in the URL against the
    stored per-job access_token before allowing status/download/abort/
    delete. Constant-time compare via db.verify_token."""
    @wraps(view)
    def wrapped(job_id, token, *args, **kwargs):
        if not db.verify_token(job_id, token):
            abort(404)  # 404, not 403 -- don't confirm whether the job_id exists
        return view(job_id, token, *args, **kwargs)
    return wrapped


# ------------------------------------------------------------------ views ----

@app.route("/")
def index():
    return render_template("index.html", csrf_token=_get_csrf_token())


@app.route("/start", methods=["POST"])
def start():
    if not _check_csrf():
        abort(400, "Invalid or missing CSRF token. Please reload the form and try again.")

    ip = _client_ip()
    if _rate_limited(ip):
        return render_template(
            "index.html", csrf_token=_get_csrf_token(),
            error=f"Rate limit reached ({RATE_LIMIT_MAX_STARTS} crawls per "
                  f"{RATE_LIMIT_WINDOW_SECONDS // 60} min). Please wait and try again."
        ), 429

    topic = request.form.get("topic", "").strip()[:150]
    seed_url = request.form.get("seed_url", "").strip()[:2000]
    same_domain = request.form.get("same_domain") == "on"

    try:
        max_depth = max(1, min(int(request.form.get("max_depth", 2)), 5))
        max_pages = max(1, min(int(request.form.get("max_pages", 25)), 200))
    except ValueError:
        return render_template("index.html", csrf_token=_get_csrf_token(),
                                error="Depth and page count must be numbers."), 400

    if not topic or not seed_url:
        return render_template("index.html", csrf_token=_get_csrf_token(),
                                error="Topic and seed URL are required."), 400
    if not seed_url.startswith(("http://", "https://")):
        seed_url = "https://" + seed_url

    # Immediate SSRF/scheme/port/DNS validation, so an obviously-blocked
    # target (private IP, loopback, bad scheme, cloud metadata address...)
    # is rejected right now with a clear reason instead of silently
    # producing an empty crawl a few seconds later.
    try:
        security.precheck_url(seed_url)
    except security.BlockedURLError as e:
        return render_template("index.html", csrf_token=_get_csrf_token(),
                                error=f"That URL can't be crawled: {e}"), 400

    with _jobs_lock:
        active = sum(1 for j in _jobs.values() if not j["future"].done())
    if active >= MAX_CONCURRENT_JOBS + MAX_QUEUED_JOBS:
        return render_template(
            "index.html", csrf_token=_get_csrf_token(),
            error="Server is busy processing other crawls right now. Please try again shortly."
        ), 429

    if shutdown_event.is_set():
        return render_template("index.html", csrf_token=_get_csrf_token(),
                                error="Server is shutting down; not accepting new jobs."), 503

    job_id, token = db.create_job(topic, seed_url, max_depth, max_pages, same_domain, owner_ip=ip)
    _set_progress(job_id, pages_scraped=0, current_url=seed_url, stage="queued")

    cancel_event = threading.Event()
    future = executor.submit(_run_job, job_id, seed_url, max_depth, max_pages, same_domain, cancel_event)
    with _jobs_lock:
        _jobs[job_id] = {"future": future, "cancel_event": cancel_event}

    return redirect(url_for("status_page", job_id=job_id, token=token))


def _run_job(job_id, seed_url, max_depth, max_pages, same_domain, cancel_event):
    try:
        db.update_job_status(job_id, "crawling")
        _set_progress(job_id, stage="crawling")

        def progress_cb(**kw):
            _set_progress(job_id, stage="crawling", **kw)

        def should_stop():
            return cancel_event.is_set() or shutdown_event.is_set()

        crawler = DFSCrawler(
            job_id=job_id, seed_url=seed_url, max_depth=max_depth, max_pages=max_pages,
            same_domain_only=same_domain, delay=0.5, progress_cb=progress_cb,
            should_stop=should_stop, max_duration_seconds=MAX_CRAWL_DURATION_SECONDS,
        )
        n = crawler.crawl()
        logger.info("Job %s: crawled %s pages (aborted_reason=%s)", job_id, n, crawler.aborted_reason)

        if n == 0:
            if crawler.aborted_reason == "cancelled":
                db.update_job_status(job_id, "cancelled", "Cancelled before any page was scraped.")
                _set_progress(job_id, stage="cancelled")
            else:
                db.update_job_status(job_id, "error", "No pages could be crawled from the seed URL "
                                                        "(check the URL, robots.txt, or connectivity).")
                _set_progress(job_id, stage="error")
            return

        # Whatever was gathered -- whether the crawl finished normally, hit
        # max_pages, timed out, or was cancelled part-way -- still gets
        # compiled into a PDF. Partial results are still useful results;
        # they are never silently discarded.
        db.update_job_status(job_id, "analysing")
        _set_progress(job_id, stage="analysing")

        db.update_job_status(job_id, "building_pdf")
        _set_progress(job_id, stage="building_pdf")
        pdf_path = pdf_builder.build_pdf(job_id, partial=(crawler.aborted_reason is not None))

        final_status = "cancelled" if crawler.aborted_reason == "cancelled" else "done"
        db.update_job_status(job_id, final_status)
        _set_progress(job_id, stage=final_status, pdf_path=pdf_path)

    except Exception as e:
        logger.exception("Job %s failed", job_id)
        db.update_job_status(job_id, "error", str(e))
        _set_progress(job_id, stage="error", error=str(e))
    finally:
        # Release this thread's SQLite handle immediately rather than
        # waiting on garbage collection -- keeps WAL locks from lingering
        # after a job finishes, and matters more once jobs are cancelled
        # in a burst during shutdown.
        db.close_thread_conn()


@app.route("/status/<int:job_id>/<token>")
@_require_token
def status_page(job_id, token):
    job = db.get_job(job_id)
    return render_template("status.html", job=job, token=token)


@app.route("/api/status/<int:job_id>/<token>")
@_require_token
def api_status(job_id, token):
    job = db.get_job(job_id)
    with _progress_lock:
        live = dict(_progress.get(job_id, {}))
    stats = db.job_stats(job_id)
    return jsonify({"job": job, "live": live, "stats": stats})


@app.route("/abort/<int:job_id>/<token>", methods=["POST"])
@_require_token
def abort_job(job_id, token):
    with _jobs_lock:
        entry = _jobs.get(job_id)
    if entry is None or entry["future"].done():
        return jsonify({"ok": False, "message": "Job is not currently running."}), 409
    entry["cancel_event"].set()
    _set_progress(job_id, stage="cancelling")
    return jsonify({"ok": True, "message": "Cancellation requested; the crawl will stop shortly."})


@app.route("/delete/<int:job_id>/<token>", methods=["POST"])
@_require_token
def delete_job_route(job_id, token):
    with _jobs_lock:
        entry = _jobs.get(job_id)
    if entry is not None and not entry["future"].done():
        return jsonify({"ok": False, "message": "Cancel the running crawl before deleting it."}), 409

    job = db.get_job(job_id)
    pdf_path = job.get("pdf_path") if job else None

    deleted = db.delete_job(job_id)
    if pdf_path and os.path.exists(pdf_path):
        try:
            os.remove(pdf_path)
        except OSError:
            logger.warning("Could not remove PDF file %s during deletion", pdf_path)

    with _progress_lock:
        _progress.pop(job_id, None)
    with _jobs_lock:
        _jobs.pop(job_id, None)

    return jsonify({"ok": deleted})


@app.route("/download/<int:job_id>/<token>")
@_require_token
def download(job_id, token):
    job = db.get_job(job_id)
    if not job or not job.get("pdf_path") or not os.path.exists(job["pdf_path"]):
        abort(404)
    filename = f"{job['topic'].replace(' ', '_')}_reference.pdf"
    return send_file(job["pdf_path"], as_attachment=True, download_name=filename)


@app.errorhandler(404)
def _not_found(e):
    return make_response(("Not found.", 404))


@app.errorhandler(429)
def _too_many(e):
    return make_response(("Too many requests.", 429))


# --------------------------------------------------------------- background threads ----

def _retention_cleanup_loop():
    """Periodically deletes finished (done/error/cancelled) jobs older than
    RETENTION_HOURS -- both the SQLite rows and the on-disk PDF -- so
    scraped content doesn't accumulate indefinitely. Uses event.wait()
    instead of time.sleep() so it wakes immediately on shutdown."""
    while not shutdown_event.wait(CLEANUP_INTERVAL_SECONDS):
        try:
            expired = db.get_jobs_for_cleanup(RETENTION_HOURS * 3600)
            for job in expired:
                pdf_path = job.get("pdf_path")
                db.delete_job(job["id"])
                if pdf_path and os.path.exists(pdf_path):
                    try:
                        os.remove(pdf_path)
                    except OSError:
                        pass
                with _progress_lock:
                    _progress.pop(job["id"], None)
                logger.info("Retention cleanup: purged job %s (%s)", job["id"], job["topic"])
        except Exception:
            logger.exception("Retention cleanup pass failed")
        finally:
            db.close_thread_conn()


def _watchdog_loop():
    """Detects jobs stuck in a non-terminal state with no progress for too
    long -- e.g. the process was killed mid-crawl on a previous run and
    left an orphaned row -- and marks them as failed so they don't sit
    showing 'Crawling...' forever with nothing actually running."""
    while not shutdown_event.wait(WATCHDOG_INTERVAL_SECONDS):
        try:
            for job in db.get_stuck_jobs(STUCK_JOB_THRESHOLD_SECONDS):
                with _jobs_lock:
                    still_tracked = job["id"] in _jobs and not _jobs[job["id"]]["future"].done()
                if still_tracked:
                    continue  # genuinely still running in this process, not orphaned
                db.update_job_status(job["id"], "error",
                                      "Job appears to have been orphaned (server restarted or "
                                      "crashed mid-crawl) and was marked failed by the watchdog.")
                logger.warning("Watchdog: marked orphaned job %s as failed", job["id"])
        except Exception:
            logger.exception("Watchdog pass failed")
        finally:
            db.close_thread_conn()


def _run_startup_watchdog_sweep():
    """One-time sweep at process start: any job still 'crawling' etc. from
    before this process existed is definitely orphaned (this process just
    started, so it can't be running it)."""
    try:
        for job in db.get_active_jobs():
            db.update_job_status(job["id"], "error",
                                  "Server restarted while this job was in progress; marked failed.")
            logger.warning("Startup sweep: marked pre-existing active job %s as failed", job["id"])
    finally:
        db.close_thread_conn()


# ---------------------------------------------------------- graceful shutdown ----

def _graceful_shutdown(signum, frame):
    if shutdown_event.is_set():
        return  # already shutting down (e.g. double Ctrl-C) -- avoid re-entrancy
    logger.info("Shutdown signal received (%s). Cancelling active jobs...", signum)
    shutdown_event.set()

    with _jobs_lock:
        active_events = [j["cancel_event"] for j in _jobs.values() if not j["future"].done()]
    for ev in active_events:
        ev.set()

    if active_events:
        logger.info("Waiting for %d active job(s) to stop...", len(active_events))
    executor.shutdown(wait=True, cancel_futures=True)  # cancel_futures drops anything still queued

    db.close_thread_conn()
    logger.info("Shutdown complete.")
    sys.exit(0)


signal.signal(signal.SIGINT, _graceful_shutdown)
signal.signal(signal.SIGTERM, _graceful_shutdown)


if __name__ == "__main__":
    db.init_db()
    os.makedirs("output", exist_ok=True)
    _run_startup_watchdog_sweep()

    threading.Thread(target=_retention_cleanup_loop, daemon=True, name="retention-cleanup").start()
    threading.Thread(target=_watchdog_loop, daemon=True, name="orphan-watchdog").start()

    host = os.environ.get("HOST", "127.0.0.1")  # only change this behind a reverse proxy -- see README
    port = int(os.environ.get("PORT", 5000))
    logger.info("Starting on %s:%s (debug mode OFF)", host, port)
    app.run(debug=False, use_reloader=False, host=host, port=port, threaded=True)

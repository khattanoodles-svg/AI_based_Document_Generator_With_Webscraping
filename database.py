"""
database.py
------------
SQLite persistence layer for the recursive web-scraping app.

Schema
======
jobs         -- one row per scrape job (topic, seed url, crawl params, status)
pages        -- one row per crawled page (url, depth, parent, title, hash)
text_blocks  -- ordered structural text content of a page (heading/paragraph/list item)
code_blocks  -- ordered code snippets found on a page, with detected language
page_links   -- outbound links discovered on a page (for the DFS frontier + traceability)

All writes go through a single connection per thread (SQLite is fine with
short-lived connections created per call here since crawl volume is modest).
"""

import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager

DB_PATH = "scrape_data.db"

_local = threading.local()

SCHEMA = """
CREATE TABLE IF NOT EXISTS jobs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    topic         TEXT NOT NULL,
    seed_url      TEXT NOT NULL,
    max_depth     INTEGER NOT NULL,
    max_pages     INTEGER NOT NULL,
    same_domain   INTEGER NOT NULL DEFAULT 1,
    status        TEXT NOT NULL DEFAULT 'pending',   -- pending/crawling/analysing/building_pdf/done/error/cancelled
    error_message TEXT,
    pages_scraped INTEGER NOT NULL DEFAULT 0,
    pdf_path      TEXT,
    -- unauthenticated per-job bearer token: required to view status, cancel,
    -- download, or delete this job. Generated once at creation, never
    -- guessable, never logged. This is the app's only access control
    -- (there is no login system) -- see security.py / README for rationale.
    access_token  TEXT NOT NULL,
    owner_ip      TEXT,
    created_at    REAL NOT NULL,
    updated_at    REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS pages (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id        INTEGER NOT NULL,
    url           TEXT NOT NULL,
    parent_url    TEXT,
    depth         INTEGER NOT NULL,
    title         TEXT,
    content_hash  TEXT,
    status_code   INTEGER,
    fetched_at    REAL,
    UNIQUE(job_id, url),
    FOREIGN KEY(job_id) REFERENCES jobs(id)
);

CREATE TABLE IF NOT EXISTS text_blocks (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    page_id    INTEGER NOT NULL,
    order_idx  INTEGER NOT NULL,
    block_type TEXT NOT NULL,   -- heading | paragraph | list_item
    level      INTEGER,         -- heading level 1-6, else NULL
    text       TEXT NOT NULL,
    FOREIGN KEY(page_id) REFERENCES pages(id)
);

CREATE TABLE IF NOT EXISTS code_blocks (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    page_id    INTEGER NOT NULL,
    order_idx  INTEGER NOT NULL,
    language   TEXT,
    code       TEXT NOT NULL,
    FOREIGN KEY(page_id) REFERENCES pages(id)
);

CREATE TABLE IF NOT EXISTS page_links (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    page_id    INTEGER NOT NULL,
    url        TEXT NOT NULL,
    followed   INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY(page_id) REFERENCES pages(id)
);

CREATE INDEX IF NOT EXISTS idx_pages_job ON pages(job_id);
CREATE INDEX IF NOT EXISTS idx_text_page ON text_blocks(page_id);
CREATE INDEX IF NOT EXISTS idx_code_page ON code_blocks(page_id);
CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status);
"""


def _migrate(conn):
    """Best-effort additive migration for DBs created before access_token/
    owner_ip existed, so upgrading in place doesn't require deleting data."""
    cols = {row["name"] for row in conn.execute("PRAGMA table_info(jobs)").fetchall()}
    if "access_token" not in cols:
        conn.execute("ALTER TABLE jobs ADD COLUMN access_token TEXT NOT NULL DEFAULT ''")
        for row in conn.execute("SELECT id FROM jobs WHERE access_token = ''").fetchall():
            conn.execute("UPDATE jobs SET access_token=? WHERE id=?",
                         (secrets.token_urlsafe(24), row["id"]))
    if "owner_ip" not in cols:
        conn.execute("ALTER TABLE jobs ADD COLUMN owner_ip TEXT")
    conn.commit()


def get_conn():
    """Thread-local SQLite connection (each background job thread gets its own)."""
    if not hasattr(_local, "conn"):
        _local.conn = sqlite3.connect(DB_PATH, timeout=30)
        _local.conn.row_factory = sqlite3.Row
        _local.conn.execute("PRAGMA journal_mode=WAL;")
    return _local.conn


def init_db():
    conn = get_conn()
    conn.executescript(SCHEMA)
    conn.commit()
    _migrate(conn)


def close_thread_conn():
    """Explicitly close this thread's SQLite connection. Called at the end
    of each background job thread (and from the shutdown handler) so file
    handles/WAL locks are released promptly instead of waiting on GC."""
    if hasattr(_local, "conn"):
        try:
            _local.conn.close()
        except Exception:
            pass
        del _local.conn


@contextmanager
def tx():
    conn = get_conn()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise


# ---------------------------------------------------------------- jobs ----

def create_job(topic, seed_url, max_depth, max_pages, same_domain=True, owner_ip=None):
    now = time.time()
    token = secrets.token_urlsafe(24)
    with tx() as conn:
        cur = conn.execute(
            "INSERT INTO jobs (topic, seed_url, max_depth, max_pages, same_domain, "
            "status, access_token, owner_ip, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?)",
            (topic, seed_url, max_depth, max_pages, int(same_domain), token, owner_ip, now, now),
        )
        return cur.lastrowid, token


def update_job_status(job_id, status, error_message=None):
    with tx() as conn:
        conn.execute(
            "UPDATE jobs SET status=?, error_message=?, updated_at=? WHERE id=?",
            (status, error_message, time.time(), job_id),
        )


def increment_pages_scraped(job_id):
    with tx() as conn:
        conn.execute(
            "UPDATE jobs SET pages_scraped = pages_scraped + 1, updated_at=? WHERE id=?",
            (time.time(), job_id),
        )


def set_job_pdf(job_id, pdf_path):
    with tx() as conn:
        conn.execute(
            "UPDATE jobs SET pdf_path=?, updated_at=? WHERE id=?",
            (pdf_path, time.time(), job_id),
        )


def get_job(job_id):
    conn = get_conn()
    row = conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
    return dict(row) if row else None


def verify_token(job_id, token):
    """Constant-time-ish token check (secrets.compare_digest) to avoid
    trivial timing side-channels on the access token comparison."""
    job = get_job(job_id)
    if job is None or not token:
        return False
    return secrets.compare_digest(job["access_token"], token)


def get_stuck_jobs(older_than_seconds):
    """Jobs still in a non-terminal state whose last update is older than
    the given threshold -- used by the watchdog to detect orphaned jobs
    (e.g. the process died mid-crawl) and mark them as failed."""
    conn = get_conn()
    cutoff = time.time() - older_than_seconds
    rows = conn.execute(
        "SELECT * FROM jobs WHERE status IN ('pending','crawling','analysing','building_pdf') "
        "AND updated_at < ?",
        (cutoff,),
    ).fetchall()
    return [dict(r) for r in rows]


def get_active_jobs():
    conn = get_conn()
    rows = conn.execute(
        "SELECT * FROM jobs WHERE status IN ('pending','crawling','analysing','building_pdf')"
    ).fetchall()
    return [dict(r) for r in rows]


def get_jobs_for_cleanup(older_than_seconds):
    """Terminal-state jobs (done/error/cancelled) whose last update is older
    than the retention window -- used by the automatic cleanup thread to
    delete stale scrape data + PDFs so nothing lingers indefinitely."""
    conn = get_conn()
    cutoff = time.time() - older_than_seconds
    rows = conn.execute(
        "SELECT * FROM jobs WHERE status IN ('done','error','cancelled') AND updated_at < ?",
        (cutoff,),
    ).fetchall()
    return [dict(r) for r in rows]


def delete_job(job_id):
    """Cascading delete of everything belonging to a job: text/code blocks,
    links, pages, and the job row itself. The caller is responsible for
    removing the on-disk PDF file (this module never touches the
    filesystem). Returns True if a job was found and deleted."""
    with tx() as conn:
        page_ids = [r["id"] for r in conn.execute(
            "SELECT id FROM pages WHERE job_id=?", (job_id,)).fetchall()]
        if page_ids:
            placeholders = ",".join("?" * len(page_ids))
            conn.execute(f"DELETE FROM text_blocks WHERE page_id IN ({placeholders})", page_ids)
            conn.execute(f"DELETE FROM code_blocks WHERE page_id IN ({placeholders})", page_ids)
            conn.execute(f"DELETE FROM page_links WHERE page_id IN ({placeholders})", page_ids)
        conn.execute("DELETE FROM pages WHERE job_id=?", (job_id,))
        cur = conn.execute("DELETE FROM jobs WHERE id=?", (job_id,))
        return cur.rowcount > 0


# --------------------------------------------------------------- pages ----

def page_exists(job_id, url):
    conn = get_conn()
    row = conn.execute(
        "SELECT id FROM pages WHERE job_id=? AND url=?", (job_id, url)
    ).fetchone()
    return row is not None


def insert_page(job_id, url, parent_url, depth, title, content_hash, status_code):
    with tx() as conn:
        cur = conn.execute(
            "INSERT OR IGNORE INTO pages (job_id, url, parent_url, depth, title, "
            "content_hash, status_code, fetched_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (job_id, url, parent_url, depth, title, content_hash, status_code, time.time()),
        )
        return cur.lastrowid


def insert_text_block(page_id, order_idx, block_type, level, text):
    with tx() as conn:
        conn.execute(
            "INSERT INTO text_blocks (page_id, order_idx, block_type, level, text) "
            "VALUES (?, ?, ?, ?, ?)",
            (page_id, order_idx, block_type, level, text),
        )


def insert_code_block(page_id, order_idx, language, code):
    with tx() as conn:
        conn.execute(
            "INSERT INTO code_blocks (page_id, order_idx, language, code) VALUES (?, ?, ?, ?)",
            (page_id, order_idx, language, code),
        )


def insert_link(page_id, url, followed):
    with tx() as conn:
        conn.execute(
            "INSERT INTO page_links (page_id, url, followed) VALUES (?, ?, ?)",
            (page_id, url, int(followed)),
        )


def content_hash_exists(job_id, content_hash):
    """Used to skip near-duplicate pages (e.g. mirrored/print versions)."""
    conn = get_conn()
    row = conn.execute(
        "SELECT id FROM pages WHERE job_id=? AND content_hash=?",
        (job_id, content_hash),
    ).fetchone()
    return row is not None


def get_pages_for_job(job_id):
    conn = get_conn()
    rows = conn.execute(
        "SELECT * FROM pages WHERE job_id=? ORDER BY depth ASC, id ASC", (job_id,)
    ).fetchall()
    return [dict(r) for r in rows]


def get_text_blocks(page_id):
    conn = get_conn()
    rows = conn.execute(
        "SELECT * FROM text_blocks WHERE page_id=? ORDER BY order_idx ASC", (page_id,)
    ).fetchall()
    return [dict(r) for r in rows]


def get_code_blocks(page_id):
    conn = get_conn()
    rows = conn.execute(
        "SELECT * FROM code_blocks WHERE page_id=? ORDER BY order_idx ASC", (page_id,)
    ).fetchall()
    return [dict(r) for r in rows]


def job_stats(job_id):
    conn = get_conn()
    n_pages = conn.execute("SELECT COUNT(*) c FROM pages WHERE job_id=?", (job_id,)).fetchone()["c"]
    n_code = conn.execute(
        "SELECT COUNT(*) c FROM code_blocks cb JOIN pages p ON cb.page_id=p.id WHERE p.job_id=?",
        (job_id,),
    ).fetchone()["c"]
    n_text = conn.execute(
        "SELECT COUNT(*) c FROM text_blocks tb JOIN pages p ON tb.page_id=p.id WHERE p.job_id=?",
        (job_id,),
    ).fetchone()["c"]
    return {"pages": n_pages, "code_blocks": n_code, "text_blocks": n_text}

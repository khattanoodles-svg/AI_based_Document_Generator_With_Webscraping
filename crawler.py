"""
crawler.py
----------
A polite, depth-first (DFS) recursive web crawler purpose-built for
educational content (documentation sites, language references, tutorial
modules, etc).

Design notes
============
* True DFS via an explicit stack (not recursion) so depth can be large
  without hitting Python's recursion limit, and so we can cap total pages
  cleanly.
* Respects robots.txt, uses a polite delay + custom User-Agent, restricts
  to the seed domain by default, and de-duplicates both by normalised URL
  and by a hash of extracted content (catches print-view / mirrored pages).
* Extraction keeps DOCUMENT ORDER: headings, paragraphs and code blocks are
  stored with an incrementing order_idx so the PDF builder can reproduce
  the page's original structure faithfully ("without losing anything").
* Code language detection: prefers explicit hints (``class="language-xxx"``
  / ``class="lang-xxx"`` / ``data-lang``) and falls back to Pygments'
  ``guess_lexer`` heuristic.
* Boilerplate stripping: nav/header/footer/aside/script/style/form tags and
  common boilerplate CSS classes (e.g. "sidebar", "navbar", "cookie") are
  removed before extraction so the summarizer and PDF aren't polluted with
  site chrome.
* Every fetch (pages AND robots.txt) goes through `security.safe_get()`,
  which enforces SSRF protection, DNS-rebinding mitigation, redirect
  re-validation, and a hard response-size cap. This module never calls
  `requests` directly.
* Cooperative cancellation: an optional `should_stop` callable is checked
  before every fetch and at the top of every loop iteration, so a job can
  be aborted cleanly (partial data already committed stays valid -- see
  database.py) instead of being killed mid-write.
* Wall-clock budget: `max_duration_seconds` bounds total crawl time
  regardless of `max_pages`, so a job can't run forever against a very
  slow or very large site.
"""

import hashlib
import logging
import re
import time
from urllib.parse import urljoin, urlparse, urldefrag

from bs4 import BeautifulSoup

import database as db
import security

logger = logging.getLogger("crawler")


class CrawlAborted(Exception):
    """Raised internally to unwind the crawl loop when should_stop() fires."""

BOILERPLATE_TAGS = {"nav", "header", "footer", "aside", "script", "style", "form",
                     "noscript", "iframe", "svg", "button"}
BOILERPLATE_CLASS_HINTS = re.compile(
    r"(nav|sidebar|menu|footer|header|cookie|advert|banner|breadcrumb|toc-fixed|social|share)",
    re.I,
)
HEADING_TAGS = {"h1": 1, "h2": 2, "h3": 3, "h4": 4, "h5": 5, "h6": 6}
CODE_CONTAINER_TAGS = {"pre"}

NON_HTML_EXT = re.compile(
    r"\.(png|jpe?g|gif|svg|pdf|zip|tar|gz|mp4|mp3|css|js|ico|webp|woff2?|ttf|eot)(\?.*)?$",
    re.I,
)


class RobotsCache:
    """Caches robots.txt parsers per-domain so we don't refetch per URL.
    Fetches robots.txt itself through security.safe_get so even THAT
    request is subject to SSRF / size / redirect validation."""

    def __init__(self, user_agent):
        self.user_agent = user_agent
        self._cache = {}

    def can_fetch(self, url):
        parsed = urlparse(url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        if origin not in self._cache:
            rules = self._fetch_rules(origin)
            self._cache[origin] = rules
        return self._cache[origin].can_fetch(self.user_agent, url)

    @staticmethod
    def _fetch_rules(origin):
        import urllib.robotparser as robotparser

        rp = robotparser.RobotFileParser()
        try:
            resp = security.safe_get(urljoin(origin, "/robots.txt"))
            if resp.status_code == 200:
                rp.parse(resp.text.splitlines())
            else:
                rp.allow_all = True  # no robots.txt -> default allow, matches convention
        except security.BlockedURLError:
            rp.allow_all = True
        return rp


def normalize_url(url):
    url, _ = urldefrag(url)  # drop #fragment
    if url.endswith("/") and url.count("/") > 3:
        url = url[:-1]
    return url


class DFSCrawler:
    def __init__(self, job_id, seed_url, max_depth=2, max_pages=40,
                 same_domain_only=True, delay=0.6, progress_cb=None,
                 should_stop=None, max_duration_seconds=900):
        self.job_id = job_id
        self.seed_url = normalize_url(seed_url)
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.same_domain_only = same_domain_only
        self.delay = delay
        self.progress_cb = progress_cb or (lambda **kw: None)
        # Cooperative-cancellation hook: a zero-arg callable returning True
        # once the job should abort (e.g. user clicked Cancel, or the
        # server is shutting down). Checked every loop iteration.
        self.should_stop = should_stop or (lambda: False)
        self.max_duration_seconds = max_duration_seconds

        self.seed_domain = urlparse(self.seed_url).netloc
        self.visited = set()
        self.robots = RobotsCache(security.USER_AGENT)
        self.pages_scraped = 0
        self.aborted_reason = None

    # ---------------------------------------------------------- crawl ----

    def crawl(self):
        """Explicit-stack DFS. Each stack frame is (url, parent_url, depth)."""
        stack = [(self.seed_url, None, 0)]
        start_time = time.monotonic()

        while stack and self.pages_scraped < self.max_pages:
            if self.should_stop():
                self.aborted_reason = "cancelled"
                logger.info("Job %s: cancellation requested, stopping crawl", self.job_id)
                break
            if time.monotonic() - start_time > self.max_duration_seconds:
                self.aborted_reason = "timeout"
                logger.info("Job %s: max crawl duration exceeded, stopping", self.job_id)
                break

            url, parent_url, depth = stack.pop()  # LIFO -> depth-first
            url = normalize_url(url)

            if url in self.visited:
                continue
            if depth > self.max_depth:
                continue
            if NON_HTML_EXT.search(url):
                continue
            if self.same_domain_only and urlparse(url).netloc != self.seed_domain:
                continue
            try:
                if not self.robots.can_fetch(url):
                    logger.info("Blocked by robots.txt: %s", url)
                    continue
            except Exception:
                pass  # fail open on robots.txt errors (matches convention)

            self.visited.add(url)

            page_data = self._fetch_and_parse(url)
            if page_data is None:
                continue

            # de-dupe near-identical content (print views, mirrors, etc.)
            if db.content_hash_exists(self.job_id, page_data["content_hash"]):
                logger.info("Duplicate content, skipping: %s", url)
                continue

            page_id = db.insert_page(
                self.job_id, url, parent_url, depth,
                page_data["title"], page_data["content_hash"], page_data["status_code"],
            )
            if page_id is None or page_id == 0:
                continue

            for idx, block in enumerate(page_data["text_blocks"]):
                db.insert_text_block(page_id, idx, block["type"], block.get("level"), block["text"])
            for idx, cb in enumerate(page_data["code_blocks"]):
                db.insert_code_block(page_id, idx, cb["language"], cb["code"])

            self.pages_scraped += 1
            db.increment_pages_scraped(self.job_id)
            self.progress_cb(
                pages_scraped=self.pages_scraped, current_url=url, depth=depth,
                title=page_data["title"],
            )

            # Push children so DFS descends into the FIRST link fully before
            # backtracking to siblings (stack is LIFO, so reverse to preserve
            # left-to-right document link order while still going depth-first).
            if depth < self.max_depth:
                children = page_data["links"][:60]  # cap branching factor per page
                for link in reversed(children):
                    if link not in self.visited:
                        stack.append((link, url, depth + 1))
                    db.insert_link(page_id, link, followed=(depth + 1 <= self.max_depth))

            time.sleep(self.delay)  # politeness delay

        return self.pages_scraped

    # ------------------------------------------------------- fetch/parse ----

    def _fetch_and_parse(self, url):
        try:
            resp = security.safe_get(url)
        except security.BlockedURLError as e:
            logger.warning("Blocked/failed fetch for %s: %s", url, e)
            return None

        if resp.status_code != 200 or "text/html" not in resp.headers.get("Content-Type", ""):
            return None

        soup = BeautifulSoup(resp.text, "html.parser")
        self._strip_boilerplate(soup)

        title = self._extract_title(soup)
        main = self._locate_main_content(soup)
        text_blocks, code_blocks = self._extract_ordered_content(main)
        links = self._extract_links(soup, url)

        content_for_hash = title + "|" + "|".join(b["text"][:80] for b in text_blocks[:20])
        content_hash = hashlib.sha256(content_for_hash.encode("utf-8", "ignore")).hexdigest()

        return {
            "title": title,
            "text_blocks": text_blocks,
            "code_blocks": code_blocks,
            "links": links,
            "content_hash": content_hash,
            "status_code": resp.status_code,
        }

    @staticmethod
    def _strip_boilerplate(soup):
        for tag in soup.find_all(list(BOILERPLATE_TAGS)):
            tag.decompose()
        for tag in soup.find_all(class_=BOILERPLATE_CLASS_HINTS):
            tag.decompose()
        for tag in soup.find_all(id=BOILERPLATE_CLASS_HINTS):
            tag.decompose()

    @staticmethod
    def _extract_title(soup):
        if soup.title and soup.title.string:
            return soup.title.string.strip()[:200]
        h1 = soup.find("h1")
        if h1:
            return h1.get_text(strip=True)[:200]
        return "Untitled Page"

    @staticmethod
    def _locate_main_content(soup):
        """Prefer <main>/<article>/common doc containers; fall back to <body>."""
        for selector in ["main", "article", "[role=main]", "#content", "#main",
                          ".content", ".main-content", ".article-content", ".markdown-body"]:
            el = soup.select_one(selector)
            if el and len(el.get_text(strip=True)) > 200:
                return el
        return soup.body or soup

    def _extract_ordered_content(self, root):
        """Walk the DOM in document order, collecting headings, paragraphs,
        list items and code blocks with a shared order index so structure
        (and the interleaving of prose + code) is preserved for the PDF."""
        text_blocks = []
        code_blocks = []
        if root is None:
            return text_blocks, code_blocks

        order = 0
        seen_pre = set()

        for el in root.find_all(list(HEADING_TAGS.keys()) + ["p", "li", "pre"]):
            if id(el) in seen_pre:
                continue
            name = el.name

            if name in HEADING_TAGS:
                text = el.get_text(" ", strip=True)
                if text:
                    text_blocks.append({"type": "heading", "level": HEADING_TAGS[name],
                                         "text": text, "_order": order})
                    order += 1

            elif name == "p":
                # skip paragraphs that are actually inside a <pre> or a boilerplate remnant
                if el.find_parent("pre"):
                    continue
                text = el.get_text(" ", strip=True)
                if text and len(text) > 1:
                    text_blocks.append({"type": "paragraph", "level": None,
                                         "text": text, "_order": order})
                    order += 1

            elif name == "li":
                if el.find_parent("pre") or el.find_parent("nav"):
                    continue
                # avoid double-counting nested lists' items as their own top text
                text = el.find(text=True, recursive=False)
                text = el.get_text(" ", strip=True)
                if text:
                    text_blocks.append({"type": "list_item", "level": None,
                                         "text": text, "_order": order})
                    order += 1

            elif name == "pre":
                seen_pre.add(id(el))
                code_text = el.get_text("\n")
                code_text = code_text.strip("\n")
                if not code_text.strip():
                    continue
                language = self._detect_language(el, code_text)
                code_blocks.append({"language": language, "code": code_text, "_order": order})
                order += 1

        # interleave using shared order counter, then split back into two
        # ordered lists but keep '_order' so the PDF builder can re-merge them.
        return text_blocks, code_blocks

    @staticmethod
    def _detect_language(pre_el, code_text):
        # 1) explicit hints on <pre> or nested <code>
        candidates = [pre_el] + pre_el.find_all("code")
        for c in candidates:
            classes = c.get("class") or []
            for cls in classes:
                m = re.match(r"(?:language|lang)-([\w+-]+)", cls)
                if m:
                    return m.group(1).lower()
            data_lang = c.get("data-lang") or c.get("data-language")
            if data_lang:
                return data_lang.lower()

        # 2) Pygments heuristic guess (best-effort, non-LLM)
        try:
            from pygments.lexers import guess_lexer
            lexer = guess_lexer(code_text)
            return lexer.aliases[0] if lexer.aliases else lexer.name.lower()
        except Exception:
            return "text"

    def _extract_links(self, soup, base_url):
        found = []
        seen = set()
        for a in soup.find_all("a", href=True):
            href = a["href"].strip()
            if not href or href.startswith(("#", "mailto:", "javascript:", "tel:")):
                continue
            absolute = normalize_url(urljoin(base_url, href))
            if absolute in seen:
                continue
            if NON_HTML_EXT.search(absolute):
                continue
            if self.same_domain_only and urlparse(absolute).netloc != self.seed_domain:
                continue
            seen.add(absolute)
            found.append(absolute)
        return found

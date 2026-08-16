"""
security.py
------------
Centralized outbound-request safety for the crawler. Everything the
crawler fetches goes through `safe_get()` in this module -- nothing calls
`requests` directly anywhere else in the codebase.

Threats specifically addressed here:

1. SSRF (Server-Side Request Forgery)
   The seed URL and every discovered link is attacker-influenced input that
   this server will fetch on the user's behalf. Without checks, someone
   could point the crawler at 127.0.0.1, an internal-only hostname, or a
   cloud metadata endpoint (169.254.169.254) to pivot the server into
   attacking its own network.
   Mitigation: resolve the hostname ourselves, reject the request unless
   EVERY resolved address is a public, non-reserved IP (blocks loopback,
   link-local, private RFC1918, multicast, unspecified, and other reserved
   ranges for both IPv4 and IPv6).

2. DNS-rebinding TOCTOU
   A naive "resolve, check, then let requests re-resolve and connect" has a
   gap: the attacker's DNS could answer differently between the check and
   the actual connection. Mitigation: we resolve ONCE, validate that
   result, and pin the connection to that exact validated IP for the
   request (via a scoped, lock-protected monkeypatch of
   `socket.getaddrinfo` for the duration of the call) -- the connection
   cannot be re-resolved to something else mid-request.
   Residual risk: this pins per-request, not per-connection-lifetime below
   the socket layer, and relies on serializing outbound fetches process-
   wide (see `_dns_pin_lock`) rather than a full custom transport adapter.
   For a production deployment fronting untrusted crawl targets, route
   traffic through an allowlisting egress proxy instead of relying on
   application-level pinning alone.

3. Open redirects used to bypass the above
   `requests`' automatic redirect following would re-resolve and re-check
   nothing. Mitigation: redirects are followed manually, one hop at a
   time, with the SAME validation applied to every hop.

4. Resource exhaustion via response size / slow bodies
   Mitigation: streamed download with a hard byte cap; separate connect
   and read timeouts.

5. Credential-in-URL / scheme confusion
   Mitigation: reject non-http(s) schemes and URLs containing embedded
   userinfo (`http://user:pass@host/...`), which browsers/servers have
   historically mishandled in security-relevant ways.
"""

import ipaddress
import socket
import threading
from contextlib import contextmanager
from urllib.parse import urlparse

import requests

MAX_RESPONSE_BYTES = 5 * 1024 * 1024      # 5 MB cap per page
CONNECT_TIMEOUT = 5                        # seconds
READ_TIMEOUT = 12                          # seconds
MAX_REDIRECTS = 5
ALLOWED_SCHEMES = {"http", "https"}
ALLOWED_PORTS = {80, 443, 8080, 8443, None}  # None = default port for scheme

USER_AGENT = (
    "EduScraperBot/1.0 (+educational-research; contact: research@example.local) "
    "python-requests"
)

_dns_pin_lock = threading.Lock()


class BlockedURLError(Exception):
    """Raised whenever a URL fails safety validation -- caller should skip it."""


def _is_public_ip(ip_str):
    ip = ipaddress.ip_address(ip_str)
    if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
            or ip.is_unspecified or ip.is_reserved):
        return False
    # Explicitly block the common cloud metadata address even if a future
    # Python/ipaddress release doesn't flag it as reserved.
    if ip_str in ("169.254.169.254", "::ffff:169.254.169.254"):
        return False
    return True


def _resolve_public_ips(hostname):
    """Resolve hostname -> list of (family, ip_str). Raises BlockedURLError
    if resolution fails or ANY resolved address is non-public (fail closed:
    a hostname that resolves to a mix of public and private IPs is blocked
    entirely, since an attacker could rely on round-robin DNS to sometimes
    land on the private one)."""
    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror as e:
        raise BlockedURLError(f"DNS resolution failed for {hostname!r}: {e}")

    resolved = []
    for family, _, _, _, sockaddr in infos:
        ip_str = sockaddr[0]
        if not _is_public_ip(ip_str):
            raise BlockedURLError(
                f"{hostname!r} resolves to a non-public address ({ip_str}); blocked"
            )
        resolved.append((family, ip_str))

    if not resolved:
        raise BlockedURLError(f"No addresses resolved for {hostname!r}")
    return resolved


def validate_url(url):
    """Static checks that don't require a network round trip. Raises
    BlockedURLError on anything suspicious."""
    parsed = urlparse(url)

    if parsed.scheme not in ALLOWED_SCHEMES:
        raise BlockedURLError(f"Disallowed scheme: {parsed.scheme!r}")
    if parsed.username or parsed.password:
        raise BlockedURLError("URLs with embedded credentials are not allowed")
    if not parsed.hostname:
        raise BlockedURLError("URL has no hostname")
    if parsed.port not in ALLOWED_PORTS:
        raise BlockedURLError(f"Disallowed port: {parsed.port}")
    return parsed


@contextmanager
def _pinned_dns(hostname, ip_str):
    """Force socket.getaddrinfo to resolve `hostname` to the single
    pre-validated `ip_str` for the lifetime of this context, process-wide.
    Serialized via a lock so concurrent crawl threads (different jobs)
    never race on the monkeypatch."""
    real_getaddrinfo = socket.getaddrinfo

    def pinned(host, *args, **kwargs):
        if host == hostname:
            host = ip_str
        return real_getaddrinfo(host, *args, **kwargs)

    with _dns_pin_lock:
        socket.getaddrinfo = pinned
        try:
            yield
        finally:
            socket.getaddrinfo = real_getaddrinfo


def precheck_url(url):
    """Synchronous, immediate validation used at job-submission time (before
    a background thread is even started) so an obviously-blocked seed URL
    (private IP, bad scheme, unresolvable host, disallowed port) is
    rejected with a clear message right away instead of silently producing
    a 0-page crawl a few seconds later. Raises BlockedURLError; returns
    nothing on success."""
    parsed = validate_url(url)
    _resolve_public_ips(parsed.hostname)


def safe_get(url, max_redirects=MAX_REDIRECTS):
    """Validated, size-capped, DNS-pinned GET. Returns a small object with
    .status_code, .text, .headers -- never the raw streaming response.
    Raises BlockedURLError if the URL (or any redirect hop) fails
    validation, or if the body exceeds MAX_RESPONSE_BYTES."""
    current_url = url
    for _ in range(max_redirects + 1):
        parsed = validate_url(current_url)
        resolved = _resolve_public_ips(parsed.hostname)
        pin_ip = resolved[0][1]

        headers = {"User-Agent": USER_AGENT}
        with _pinned_dns(parsed.hostname, pin_ip):
            try:
                resp = requests.get(
                    current_url, headers=headers, stream=True, allow_redirects=False,
                    timeout=(CONNECT_TIMEOUT, READ_TIMEOUT),
                )
            except requests.RequestException as e:
                raise BlockedURLError(f"Request failed: {e}")

            if resp.is_redirect or resp.status_code in (301, 302, 303, 307, 308):
                location = resp.headers.get("Location")
                resp.close()
                if not location:
                    raise BlockedURLError("Redirect with no Location header")
                current_url = requests.compat.urljoin(current_url, location)
                continue  # re-validate + re-pin the NEW host on next loop iteration

            content = b""
            try:
                for chunk in resp.iter_content(chunk_size=65536):
                    content += chunk
                    if len(content) > MAX_RESPONSE_BYTES:
                        resp.close()
                        raise BlockedURLError(
                            f"Response exceeded {MAX_RESPONSE_BYTES} byte cap; aborted"
                        )
            finally:
                resp.close()

            class _SafeResponse:
                pass

            out = _SafeResponse()
            out.status_code = resp.status_code
            out.headers = resp.headers
            out.url = current_url
            out.text = content.decode(resp.encoding or "utf-8", errors="replace")
            return out

    raise BlockedURLError("Too many redirects")

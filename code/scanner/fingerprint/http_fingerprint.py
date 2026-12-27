from html.parser import HTMLParser
from typing import Optional

import httpx

from scanner.config.settings import HTTP_TIMEOUT, HTTP_USER_AGENT, HTTP_VERIFY_TLS

MAX_HTML_CHARS = 500_000
MAX_REDIRECTS = 5

# Headers that carry no fingerprinting value or contain session data.
IGNORED_HEADERS = {
    "set-cookie", "date", "content-length", "connection", "keep-alive",
    "transfer-encoding", "content-encoding",
}


class PageParser(HTMLParser):

    def __init__(self):
        super().__init__()
        self.title = None
        self.inside_title = False
        self.meta = []
        self.scripts = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)

        if tag == "title":
            self.inside_title = True

        if tag == "meta":
            self.meta.append(attrs)

        if tag == "script" and attrs.get("src"):
            self.scripts.append(attrs["src"])

    def handle_data(self, data):
        if self.inside_title:
            self.title = (self.title or "") + data

    def handle_endtag(self, tag):
        if tag == "title":
            self.inside_title = False


def _client() -> httpx.Client:
    return httpx.Client(
        timeout=HTTP_TIMEOUT,
        follow_redirects=True,
        max_redirects=MAX_REDIRECTS,
        verify=HTTP_VERIFY_TLS,
        headers={"User-Agent": HTTP_USER_AGENT},
    )


def fingerprint_http(url: str) -> dict:
    """GET one URL and collect passive fingerprinting data.

    Redirects are followed automatically (up to MAX_REDIRECTS).
    ``final_url`` records where we actually landed; ``url`` keeps the original.

    Public fields: url, final_url, status_code, headers, title, cookies,
                   technologies, error.
    Working fields used by the detector (stripped before returning to callers):
    meta (name -> content), scripts (src values), html (first 500k chars).
    """
    result = {
        "url": url,
        "final_url": url,
        "status_code": None,
        "headers": {},
        "title": None,
        "technologies": [],
        "cookies": [],
        "error": None,
        "meta": {},
        "scripts": [],
        "html": None,
    }

    try:
        with _client() as client:
            response = client.get(url)

        # Record the URL we actually landed on after any redirects.
        result["final_url"] = str(response.url)
        result["status_code"] = response.status_code

        result["headers"] = {
            name.lower(): value
            for name, value in response.headers.items()
            if name.lower() not in IGNORED_HEADERS
        }

        # Collect cookie names, not their values.
        result["cookies"] = [cookie.name for cookie in response.cookies.jar]

        content_type = response.headers.get("content-type", "")
        if "text/html" in content_type.lower():
            html = response.text[:MAX_HTML_CHARS]
            parser = PageParser()
            parser.feed(html)

            result["html"] = html
            result["title"] = parser.title.strip() if parser.title else None
            result["scripts"] = parser.scripts
            result["meta"] = {
                meta["name"].lower(): meta["content"]
                for meta in parser.meta
                if meta.get("name") and meta.get("content")
            }

        return result

    except httpx.HTTPError as exc:
        result["error"] = str(exc) or type(exc).__name__
        return result


def fetch_text(url: str, max_bytes: int) -> Optional[str]:
    """GET a URL and return at most max_bytes of its body as text (None on failure/non-200)."""
    try:
        with _client() as client, client.stream("GET", url) as response:
            if response.status_code != 200:
                return None
            chunks, size = [], 0
            for chunk in response.iter_bytes():
                chunks.append(chunk)
                size += len(chunk)
                if size >= max_bytes:
                    break
            return b"".join(chunks)[:max_bytes].decode(response.encoding or "utf-8", "replace")
    except httpx.HTTPError:
        return None

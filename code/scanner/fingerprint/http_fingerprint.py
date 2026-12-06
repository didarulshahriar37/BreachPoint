
import httpx
import re
from html.parser import HTMLParser


class PageParser(HTMLParser):

    def __init__(self):
        super().__init__()
        self.title = None
        self.inside_title = False
        self.meta = []

    def handle_starttag(self, tag, attrs):

        attrs = dict(attrs)

        if tag == "title":
            self.inside_title = True

        if tag == "meta":
            self.meta.append(attrs)

    def handle_data(self, data):

        if self.inside_title:
            self.title = (self.title or "") + data

    def handle_endtag(self, tag):

        if tag == "title":
            self.inside_title = False


def fingerprint_http(url: str):

    result = {
        "url": url,
        "status_code": None,
        "headers": {},
        "title": None,
        "technologies": [],
        "cookies": [],
        "error": None
    }

    try:

        with httpx.Client(
            timeout=8,
            follow_redirects=False,
            verify=True
        ) as client:

            response = client.get(
                url,
                headers={
                    "User-Agent": "BreachPoint/0.1"
                }
            )

        result["status_code"] = response.status_code

        headers = response.headers

        # Collect selected response headers
        for name in [
            "server",
            "x-powered-by",
            "content-type",
            "x-generator"
        ]:

            if name in headers:
                result["headers"][name] = headers[name]

        # Collect cookie names, not their values
        result["cookies"] = [
            cookie.name
            for cookie in response.cookies.jar
        ]

        # Parse HTML response
        content_type = headers.get("content-type", "")

        if "text/html" in content_type.lower():

            # Limit HTML inspection size
            html = response.text[:500_000]

            parser = PageParser()
            parser.feed(html)

            result["title"] = parser.title

            # Inspect meta generator
            for meta in parser.meta:

                if meta.get("name", "").lower() == "generator":
                    result["technologies"].append({
                        "name": meta.get("content"),
                        "source": "meta_generator"
                    })

        return result

    except httpx.HTTPError as exc:

        result["error"] = str(exc)
        return result

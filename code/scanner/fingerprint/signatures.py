"""Technology signatures.

Each technology may define:

  category  str            web-application | cms | web-server | web-framework |
                           js-framework | language | runtime
  headers   {name: spec}   response header (lower-case name) -> pattern
  cookies   {name: spec}   cookie name (case-insensitive) -> pattern on the name, or None
  meta      {name: spec}   <meta name=...> -> pattern on its content
  title     spec           pattern on <title>
  html      [spec]         patterns on the raw HTML
  scripts   [spec]         patterns on same-origin JS files referenced by the page.
                           Only fetched when the technology was already detected
                           but has no version yet.
  probes    [probe]        extra GET requests used only to find a version for an
                           already-detected technology:
                           {"path": "/x", "json": "a.b"}  -> value at that JSON key
                           {"path": "/x", "regex": "..."} -> group 1 of the regex
  implies   [name]         technologies that must also be present

A spec is either a regex string (weight 100) or a (regex, weight) tuple; None means
"presence is enough". Regex group 1, when it matches, is the version. Matching is
case-insensitive. A technology's confidence is the sum of its evidence weights,
capped at 100.
"""

VERSION = r"([\d]+(?:\.[\d]+)*)"

TECHNOLOGY_SIGNATURES = {

    # --- Web applications -------------------------------------------------
    "OWASP Juice Shop": {
        "category": "web-application",
        "title": (r"OWASP Juice Shop", 60),
        "headers": {"x-recruiting": (r"/#/jobs", 60)},
        "probes": [{"path": "/rest/admin/application-version", "json": "version"}],
        "implies": ["Angular", "Express"],
    },

    # --- CMS ---------------------------------------------------------------
    "WordPress": {
        "category": "cms",
        "meta": {"generator": rf"WordPress ?{VERSION}?"},
        "html": [(r"/wp-(?:content|includes)/", 80)],
        "implies": ["PHP"],
    },
    "Drupal": {
        "category": "cms",
        "meta": {"generator": rf"Drupal ?{VERSION}?"},
        "headers": {"x-generator": rf"Drupal ?{VERSION}?"},
        "implies": ["PHP"],
    },
    "Joomla": {
        "category": "cms",
        "meta": {"generator": rf"Joomla!? ?{VERSION}?"},
        "implies": ["PHP"],
    },

    # --- Web servers ---------------------------------------------------------
    "Apache HTTP Server": {
        "category": "web-server",
        "headers": {"server": rf"Apache(?!-)(?:/{VERSION})?"},
    },
    "nginx": {
        "category": "web-server",
        "headers": {"server": rf"nginx(?:/{VERSION})?"},
    },
    "Microsoft IIS": {
        "category": "web-server",
        "headers": {"server": rf"Microsoft-IIS(?:/{VERSION})?"},
    },

    # --- Server-side frameworks ---------------------------------------------
    "Express": {
        "category": "web-framework",
        "headers": {"x-powered-by": r"^Express$"},
        "cookies": {"connect.sid": None},
        "implies": ["Node.js"],
    },
    "Laravel": {
        "category": "web-framework",
        "cookies": {"laravel_session": None},
        "implies": ["PHP"],
    },
    "ASP.NET": {
        "category": "web-framework",
        "headers": {
            "x-aspnet-version": VERSION,
            "x-powered-by": r"ASP\.NET",
        },
        "cookies": {"asp.net_sessionid": None},
    },

    # --- Front-end frameworks -------------------------------------------------
    "Angular": {
        "category": "js-framework",
        "html": [
            (r"<app-root", 50),
            rf'ng-version="{VERSION}"',
        ],
        "scripts": [rf"""["'`]ng-version["'`]\s*,\s*["'`]{VERSION}["'`]"""],
    },

    # --- Languages / runtimes -------------------------------------------------
    "PHP": {
        "category": "language",
        "headers": {"x-powered-by": rf"PHP(?:/{VERSION})?"},
        "cookies": {"phpsessid": None},
    },
    "Java Application": {
        "category": "language",
        "cookies": {"jsessionid": None},
    },
    "Node.js": {
        "category": "runtime",
    },
}

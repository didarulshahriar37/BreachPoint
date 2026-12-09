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

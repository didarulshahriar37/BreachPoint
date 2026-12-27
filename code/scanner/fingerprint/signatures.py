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
    "Nextcloud": {
        "category": "cms",
        "meta": {"generator": r"Nextcloud"},
        "html": [(r'data-contactsinteraction-enabled', 50)],
        "headers": {"x-nextcloud-request-id": (None, 80)},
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
    "Caddy": {
        "category": "web-server",
        "headers": {"server": rf"Caddy(?:/{VERSION})?"},
    },
    "Traefik": {
        "category": "web-server",
        "headers": {"x-powered-by": (r"Traefik", 60)},
    },
    "Apache Tomcat": {
        "category": "web-server",
        "headers": {"server": rf"Apache-Coyote(?:/{VERSION})?"},
        "cookies": {"jsessionid": None},
        "html": [(r"Apache Tomcat", 70)],
        "implies": ["Java Application"],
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
    "Django": {
        "category": "web-framework",
        "cookies": {"csrftoken": None, "sessionid": None},
        "headers": {"x-frame-options": (r"^SAMEORIGIN$", 20)},
        "html": [(r'csrfmiddlewaretoken', 60)],
        "implies": ["Python"],
    },
    "Flask": {
        "category": "web-framework",
        "headers": {"server": rf"Werkzeug(?:/{VERSION})?"},
        "cookies": {"session": None},
        "implies": ["Python"],
    },
    "Ruby on Rails": {
        "category": "web-framework",
        # x-runtime is a float representing the response time in seconds (Rails-specific)
        "headers": {"x-runtime": (r"^\d+\.\d+$", 70)},
        "cookies": {"_session_id": None},
        "implies": ["Ruby"],
    },
    "Spring Boot": {
        "category": "web-framework",
        "headers": {"x-application-context": (None, 70)},
        "probes": [{"path": "/actuator/health", "json": "status"}],
        "implies": ["Java Application"],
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
    "React": {
        "category": "js-framework",
        "html": [
            (r'<div id="root"', 40),
            (r'__REACT_DEVTOOLS_GLOBAL_HOOK__', 60),
        ],
        "scripts": [rf'react(?:\.development|\.production\.min)?\.js'],
    },
    "Vue.js": {
        "category": "js-framework",
        "html": [
            (r'__vue_app__', 70),
            (r'<div id="app"', 20),
        ],
        "scripts": [rf'vue(?:\.runtime)?(?:\.esm)?(?:\.min)?\.js'],
    },

    # --- Languages / runtimes -------------------------------------------------
    "PHP": {
        "category": "language",
        "headers": {"x-powered-by": rf"PHP(?:/{VERSION})?"},
        "cookies": {"phpsessid": None},
    },
    "Python": {
        "category": "language",
    },
    "Ruby": {
        "category": "language",
    },
    "Java Application": {
        "category": "language",
        "cookies": {"jsessionid": None},
    },
    "Node.js": {
        "category": "runtime",
    },
}

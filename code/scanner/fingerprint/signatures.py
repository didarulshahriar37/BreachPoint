
TECHNOLOGY_SIGNATURES = {

    "Express": {
        "headers": {
            "x-powered-by": ["express"]
        },
        "cookies": ["connect.sid"]
    },

    "Laravel": {
        "headers": {},
        "cookies": ["laravel_session"]
    },

    "PHP": {
        "headers": {
            "x-powered-by": ["php"]
        },
        "cookies": ["phpsessid"]
    },

    "Java Application": {
        "headers": {},
        "cookies": ["jsessionid"]
    }
}

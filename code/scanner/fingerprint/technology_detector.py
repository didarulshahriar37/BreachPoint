
from scanner.fingerprint.signatures import TECHNOLOGY_SIGNATURES


def detect_technologies(fingerprint: dict):

    detected = []

    headers = {
        key.lower(): value.lower()
        for key, value in fingerprint.get(
            "headers", {}
        ).items()
    }

    cookies = {
        cookie.lower()
        for cookie in fingerprint.get("cookies", [])
    }

    for technology, signature in TECHNOLOGY_SIGNATURES.items():

        evidence = []

        # Header matching
        for header, indicators in signature["headers"].items():

            value = headers.get(header, "")

            for indicator in indicators:

                if indicator in value:
                    evidence.append({
                        "type": "header",
                        "name": header,
                        "matched": indicator
                    })

        # Cookie matching
        for cookie in signature["cookies"]:

            if cookie.lower() in cookies:
                evidence.append({
                    "type": "cookie",
                    "name": cookie
                })

        if evidence:

            detected.append({
                "name": technology,
                "evidence": evidence
            })

    return detected

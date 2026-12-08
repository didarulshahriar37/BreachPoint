import json
import re
from typing import Optional

from scanner.fingerprint.signatures import TECHNOLOGY_SIGNATURES

DEFAULT_WEIGHT = 100
IMPLIED_CONFIDENCE = 50


def _unpack(spec):
    if isinstance(spec, tuple):
        return spec
    return spec, DEFAULT_WEIGHT


def match_spec(spec, value: Optional[str]):
    """Match one signature spec against a value.

    Returns (version, weight, matched_text), or None when it does not match.
    """
    if value is None:
        return None
    pattern, weight = _unpack(spec)
    if pattern is None:
        return None, weight, value[:100]

    match = re.search(pattern, value, re.IGNORECASE)
    if not match:
        return None
    version = match.group(1) if match.re.groups and match.group(1) else None
    return version, weight, match.group(0)[:100]


def _new_technology(name: str, signature: dict) -> dict:
    return {
        "name": name,
        "category": signature.get("category"),
        "version": None,
        "confidence": 0,
        "evidence": [],
    }


def add_evidence(technology: dict, evidence: dict, version: Optional[str], weight: int) -> None:
    technology["evidence"].append(evidence)
    technology["confidence"] = min(100, technology["confidence"] + weight)
    if version and not technology["version"]:
        technology["version"] = version


def detect_technologies(fingerprint: dict) -> list[dict]:
    """Passive detection: headers, cookies, <meta>, <title> and HTML of one response."""
    headers = {k.lower(): v for k, v in fingerprint.get("headers", {}).items()}
    cookies = {c.lower() for c in fingerprint.get("cookies", [])}
    meta = {k.lower(): v for k, v in fingerprint.get("meta", {}).items()}
    title = fingerprint.get("title")
    html = fingerprint.get("html")

    detected = []
    for name, signature in TECHNOLOGY_SIGNATURES.items():
        technology = _new_technology(name, signature)

        for header, spec in signature.get("headers", {}).items():
            hit = match_spec(spec, headers.get(header))
            if hit:
                version, weight, text = hit
                add_evidence(technology, {"type": "header", "name": header, "matched": text}, version, weight)

        for cookie, spec in signature.get("cookies", {}).items():
            if cookie.lower() in cookies:
                hit = match_spec(spec, cookie)
                if hit:
                    version, weight, _ = hit
                    add_evidence(technology, {"type": "cookie", "name": cookie}, version, weight)

        for meta_name, spec in signature.get("meta", {}).items():
            hit = match_spec(spec, meta.get(meta_name))
            if hit:
                version, weight, text = hit
                add_evidence(technology, {"type": "meta", "name": meta_name, "matched": text}, version, weight)

        if "title" in signature:
            hit = match_spec(signature["title"], title)
            if hit:
                version, weight, text = hit
                add_evidence(technology, {"type": "title", "matched": text}, version, weight)

        for spec in signature.get("html", []):
            hit = match_spec(spec, html)
            if hit:
                version, weight, text = hit
                add_evidence(technology, {"type": "html", "matched": text}, version, weight)

        if technology["evidence"]:
            detected.append(technology)

    # Keep a <meta name="generator"> that no signature recognised.
    generator = meta.get("generator")
    if generator and not any(
        e["type"] == "meta" for t in detected for e in t["evidence"]
    ):
        detected.append({
            "name": generator,
            "category": None,
            "version": None,
            "confidence": IMPLIED_CONFIDENCE,
            "evidence": [{"type": "meta", "name": "generator", "matched": generator[:100]}],
        })

    return detected


def version_from_script(technology: dict, script_url: str, text: str) -> bool:
    """Try the technology's script patterns on one JS file. Returns True if a version was found."""
    signature = TECHNOLOGY_SIGNATURES.get(technology["name"], {})
    for spec in signature.get("scripts", []):
        hit = match_spec(spec, text)
        if hit and hit[0]:
            version, weight, matched = hit
            add_evidence(technology, {"type": "script", "url": script_url, "matched": matched}, version, weight)
            return True
    return False


def version_from_probe(technology: dict, probe: dict, text: str) -> bool:
    """Extract a version from a probe response. Returns True if a version was found."""
    version = None
    matched = None

    if "json" in probe:
        try:
            value = json.loads(text)
            for key in probe["json"].split("."):
                value = value[key]
        except (ValueError, KeyError, TypeError):
            return False
        if isinstance(value, (str, int, float)):
            version = str(value)
            matched = f'{probe["json"]}={version}'
    elif "regex" in probe:
        match = re.search(probe["regex"], text, re.IGNORECASE)
        if match and match.re.groups and match.group(1):
            version, matched = match.group(1), match.group(0)[:100]

    if not version:
        return False
    add_evidence(
        technology,
        {"type": "probe", "path": probe["path"], "matched": matched},
        version,
        DEFAULT_WEIGHT,
    )
    return True


def apply_implies(technologies: list[dict]) -> list[dict]:
    """Add technologies implied by detected ones (e.g. Express -> Node.js), transitively."""
    by_name = {t["name"]: t for t in technologies}
    queue = list(technologies)
    while queue:
        parent = queue.pop(0)
        for implied in TECHNOLOGY_SIGNATURES.get(parent["name"], {}).get("implies", []):
            evidence = {"type": "implied", "by": parent["name"]}
            if implied in by_name:
                existing = by_name[implied]
                if evidence not in existing["evidence"]:
                    existing["evidence"].append(evidence)
                continue
            technology = _new_technology(implied, TECHNOLOGY_SIGNATURES.get(implied, {}))
            technology["confidence"] = min(IMPLIED_CONFIDENCE, parent["confidence"])
            technology["evidence"].append(evidence)
            by_name[implied] = technology
            technologies.append(technology)
            queue.append(technology)
    return technologies

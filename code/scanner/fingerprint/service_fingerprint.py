import logging
from typing import Optional
from urllib.parse import urljoin, urlparse

from scanner.config.settings import HTTPS_PORTS, WEB_PORTS
from scanner.fingerprint.http_fingerprint import fetch_text, fingerprint_http
from scanner.fingerprint.signatures import TECHNOLOGY_SIGNATURES
from scanner.fingerprint.technology_detector import (
    apply_implies,
    detect_technologies,
    version_from_probe,
    version_from_script,
)

logger = logging.getLogger(__name__)

MAX_SCRIPTS = 5
MAX_SCRIPT_BYTES = 5_000_000
MAX_PROBE_BYTES = 64_000

# Order used to pick the "product" of a service from its technologies.
PRODUCT_CATEGORY_PRIORITY = [
    "web-application", "cms", "web-server", "web-framework", "js-framework", "language", "runtime",
]


def is_web_candidate(service_name: Optional[str], port: int) -> bool:
    name = (service_name or "").lower()
    return "http" in name or name in {"ssl", "https"} or port in WEB_PORTS


def _candidate_urls(host: str, port: int, service_name: Optional[str]) -> list[str]:
    url_host = f"[{host}]" if ":" in host else host
    name = (service_name or "").lower()
    https_first = port in HTTPS_PORTS or "https" in name or "ssl" in name
    schemes = ["https", "http"] if https_first else ["http", "https"]
    return [f"{scheme}://{url_host}:{port}/" for scheme in schemes]


def _same_origin_scripts(page_url: str, scripts: list[str]) -> list[str]:
    origin = urlparse(page_url).netloc
    urls = []
    for src in scripts:
        url = urljoin(page_url, src)
        if urlparse(url).netloc == origin and url not in urls:
            urls.append(url)
    # Application bundles ("main.*.js") usually carry framework versions; try them first.
    return sorted(urls, key=lambda u: "main" not in urlparse(u).path.rsplit("/", 1)[-1])


def _enrich_versions(technologies: list[dict], fingerprint: dict) -> None:
    """Find versions for detected technologies that don't have one yet.

    Only technologies that were already detected trigger extra requests:
    their `scripts` patterns read the page's same-origin JS files, and their
    `probes` request known version endpoints on the same host and port.
    """
    page_url = fingerprint["url"]
    missing = [t for t in technologies if not t["version"]]

    script_targets = [
        t for t in missing if TECHNOLOGY_SIGNATURES.get(t["name"], {}).get("scripts")
    ]
    if script_targets:
        for script_url in _same_origin_scripts(page_url, fingerprint.get("scripts", []))[:MAX_SCRIPTS]:
            pending = [t for t in script_targets if not t["version"]]
            if not pending:
                break
            logger.info("Reading script %s for versions...", script_url)
            text = fetch_text(script_url, MAX_SCRIPT_BYTES)
            if text:
                for technology in pending:
                    version_from_script(technology, script_url, text)

    for technology in missing:
        for probe in TECHNOLOGY_SIGNATURES.get(technology["name"], {}).get("probes", []):
            if technology["version"]:
                break
            probe_url = urljoin(page_url, probe["path"])
            logger.info("Probing %s for %s version...", probe_url, technology["name"])
            text = fetch_text(probe_url, MAX_PROBE_BYTES)
            if text:
                version_from_probe(technology, probe, text)


def identify_technologies(fingerprint: dict) -> list[dict]:
    technologies = detect_technologies(fingerprint)
    _enrich_versions(technologies, fingerprint)
    return apply_implies(technologies)


def primary_technology(technologies: list[dict]) -> Optional[dict]:
    """The technology that best describes the service (directly observed, not implied)."""
    observed = [
        t for t in technologies
        if t["confidence"] >= 50 and any(e["type"] != "implied" for e in t["evidence"])
    ]

    def rank(t):
        category = t.get("category")
        priority = (
            PRODUCT_CATEGORY_PRIORITY.index(category)
            if category in PRODUCT_CATEGORY_PRIORITY
            else len(PRODUCT_CATEGORY_PRIORITY)
        )
        return (priority, t["version"] is None, -t["confidence"])

    return min(observed, key=rank) if observed else None


def fingerprint_service(
    host: str,
    port: int,
    service_name: Optional[str] = None,
    preferred_url: Optional[str] = None,
) -> dict:
    """Fingerprint one open port over HTTP(S).

    Tries the user's URL if it points at this port, otherwise http/https in the
    most likely order. Returns the first successful fingerprint (with detected
    technologies), or the first failed attempt (with its error) if none succeeded.
    """
    urls = [preferred_url] if preferred_url else _candidate_urls(host, port, service_name)

    first_failure = None
    for url in urls:
        result = fingerprint_http(url)
        if result["error"] is None:
            result["technologies"] = identify_technologies(result)
            return _public(result)
        first_failure = first_failure or result

    return _public(first_failure)


def _public(result: dict) -> dict:
    """Drop working fields that are not part of the output model."""
    for key in ("html", "meta", "scripts"):
        result.pop(key, None)
    return result

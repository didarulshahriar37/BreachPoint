"""NVD API v2 client.

Fetches structured CVE data from the National Vulnerability Database.
Returns a normalised dict that every downstream node can rely on.

Rate limits (without an API key): 5 requests per 30 seconds.
Set BREACHPOINT_NVD_API_KEY in .env to raise this to 50 req / 30s.

NVD API docs: https://nvd.nist.gov/developers/vulnerabilities
"""

import logging
import os
import time
from typing import Any, Optional

import httpx

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
ENV_NVD_API_KEY = "BREACHPOINT_NVD_API_KEY"

# Conservative timeout — NVD can be slow under load
REQUEST_TIMEOUT = 20

# How long to wait and retry after a 403/429 rate-limit response (seconds)
RATE_LIMIT_WAIT = 35
MAX_RETRIES = 3


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

class NVDError(RuntimeError):
    """Raised when the NVD API returns an error or the CVE is not found."""


def get_cve(cve_id: str) -> dict[str, Any]:
    """Fetch and normalise a CVE record from the NVD API v2.

    Parameters
    ----------
    cve_id:
        Standard CVE identifier, e.g. ``"CVE-2021-44228"``.

    Returns
    -------
    A normalised dict with these keys (all always present, may be None / []):

    ``id``              str   — the CVE ID
    ``description``     str   — English description from NVD
    ``published``       str   — ISO-8601 publish date
    ``last_modified``   str   — ISO-8601 last-modified date
    ``vuln_status``     str   — e.g. "Analyzed", "Modified"
    ``cvss_v3_score``   float | None — CVSS v3 base score (0.0–10.0)
    ``cvss_v3_severity``str | None — "CRITICAL" / "HIGH" / "MEDIUM" / "LOW" / "NONE"
    ``cvss_v3_vector``  str | None — CVSS vector string
    ``cvss_v2_score``   float | None — CVSS v2 base score (fallback)
    ``cwe_ids``         list[str]   — e.g. ["CWE-20", "CWE-917"]
    ``affected_cpes``   list[str]   — CPE 2.3 strings from configurations
    ``references``      list[dict]  — [{url, tags}]
    ``raw``             dict        — the full raw ``cve`` object from NVD

    Raises
    ------
    NVDError
        If the CVE is not found, the API returns an error, or the network
        fails after MAX_RETRIES attempts.
    """
    cve_id = cve_id.strip().upper()
    logger.info("[nvd_client] fetching %s", cve_id)

    headers = {"Accept": "application/json"}
    api_key = os.environ.get(ENV_NVD_API_KEY, "").strip()
    if api_key:
        headers["apiKey"] = api_key

    last_exc: Optional[Exception] = None
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            response = httpx.get(
                NVD_BASE_URL,
                params={"cveId": cve_id},
                headers=headers,
                timeout=REQUEST_TIMEOUT,
                follow_redirects=True,
            )
        except httpx.HTTPError as exc:
            last_exc = exc
            logger.warning(
                "[nvd_client] attempt %d/%d network error: %s",
                attempt, MAX_RETRIES, exc,
            )
            if attempt < MAX_RETRIES:
                time.sleep(2 ** attempt)   # 2s, 4s back-off
            continue

        # Rate limited — wait and retry
        if response.status_code in (403, 429):
            logger.warning(
                "[nvd_client] rate limited (HTTP %d). Waiting %ds before retry %d/%d",
                response.status_code, RATE_LIMIT_WAIT, attempt, MAX_RETRIES,
            )
            if attempt < MAX_RETRIES:
                time.sleep(RATE_LIMIT_WAIT)
            continue

        if response.status_code != 200:
            raise NVDError(
                f"NVD API returned HTTP {response.status_code} for {cve_id}"
            )

        try:
            data = response.json()
        except Exception as exc:
            raise NVDError(f"NVD API returned non-JSON response: {exc}") from exc

        total = data.get("totalResults", 0)
        if total == 0 or not data.get("vulnerabilities"):
            raise NVDError(f"CVE {cve_id} not found in NVD")

        raw_cve = data["vulnerabilities"][0]["cve"]
        normalised = _normalise(raw_cve)
        logger.info(
            "[nvd_client] %s fetched  cvss=%.1f  severity=%s",
            cve_id,
            normalised["cvss_v3_score"] or 0.0,
            normalised["cvss_v3_severity"] or "N/A",
        )
        return normalised

    raise NVDError(
        f"NVD API request failed after {MAX_RETRIES} attempts for {cve_id}: {last_exc}"
    )


# ---------------------------------------------------------------------------
# Normalisation helpers
# ---------------------------------------------------------------------------

def _normalise(raw: dict[str, Any]) -> dict[str, Any]:
    return {
        "id":               raw.get("id", ""),
        "description":      _english_description(raw),
        "published":        raw.get("published", ""),
        "last_modified":    raw.get("lastModified", ""),
        "vuln_status":      raw.get("vulnStatus", ""),
        "cvss_v3_score":    _cvss_v3_score(raw),
        "cvss_v3_severity": _cvss_v3_severity(raw),
        "cvss_v3_vector":   _cvss_v3_vector(raw),
        "cvss_v2_score":    _cvss_v2_score(raw),
        "cwe_ids":          _cwe_ids(raw),
        "affected_cpes":    _affected_cpes(raw),
        "references":       _references(raw),
        "raw":              raw,
    }


def _english_description(raw: dict[str, Any]) -> str:
    for entry in raw.get("descriptions") or []:
        if entry.get("lang") == "en":
            return entry.get("value", "")
    return ""


def _cvss_v3_score(raw: dict[str, Any]) -> Optional[float]:
    """Return the primary CVSS v3.1 score, falling back to v3.0."""
    for key in ("cvssMetricV31", "cvssMetricV30"):
        metrics = (raw.get("metrics") or {}).get(key) or []
        # Prefer the NVD "Primary" source
        for m in sorted(metrics, key=lambda x: x.get("type", "") != "Primary"):
            score = (m.get("cvssData") or {}).get("baseScore")
            if score is not None:
                return float(score)
    return None


def _cvss_v3_severity(raw: dict[str, Any]) -> Optional[str]:
    for key in ("cvssMetricV31", "cvssMetricV30"):
        metrics = (raw.get("metrics") or {}).get(key) or []
        for m in sorted(metrics, key=lambda x: x.get("type", "") != "Primary"):
            severity = (m.get("cvssData") or {}).get("baseSeverity")
            if severity:
                return severity.upper()
    return None


def _cvss_v3_vector(raw: dict[str, Any]) -> Optional[str]:
    for key in ("cvssMetricV31", "cvssMetricV30"):
        metrics = (raw.get("metrics") or {}).get(key) or []
        for m in sorted(metrics, key=lambda x: x.get("type", "") != "Primary"):
            vector = (m.get("cvssData") or {}).get("vectorString")
            if vector:
                return vector
    return None


def _cvss_v2_score(raw: dict[str, Any]) -> Optional[float]:
    metrics = (raw.get("metrics") or {}).get("cvssMetricV2") or []
    for m in metrics:
        score = (m.get("cvssData") or {}).get("baseScore")
        if score is not None:
            return float(score)
    return None


def _cwe_ids(raw: dict[str, Any]) -> list[str]:
    ids: list[str] = []
    seen: set[str] = set()
    for weakness in raw.get("weaknesses") or []:
        for desc in weakness.get("description") or []:
            value = desc.get("value", "")
            if value.startswith("CWE-") and value not in seen:
                seen.add(value)
                ids.append(value)
    return ids


def _affected_cpes(raw: dict[str, Any]) -> list[str]:
    """Extract all vulnerable CPE 2.3 strings from the configurations block."""
    cpes: list[str] = []
    seen: set[str] = set()
    for config in raw.get("configurations") or []:
        for node in config.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                if match.get("vulnerable"):
                    cpe = match.get("criteria", "")
                    if cpe and cpe not in seen:
                        seen.add(cpe)
                        cpes.append(cpe)
    return cpes


def _references(raw: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        {"url": r.get("url", ""), "tags": r.get("tags") or []}
        for r in (raw.get("references") or [])
    ]

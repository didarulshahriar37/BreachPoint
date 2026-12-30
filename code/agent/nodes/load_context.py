"""load_context — Part 2.

First node in the agent graph.  Receives the raw dict returned by
run_nmap_assessment() and shapes it into the compact target_info summary
that every downstream node reads.

No DB access — the scan_result is passed in directly from scan_runner.py
because both phases run sequentially in the same background thread.

target_info schema
------------------
{
    "target":   str,          # original target value ("127.0.0.1", "http://...")
    "hosts": [
        {
            "ip":       str,
            "hostname": str | None,
            "state":    str,          # "up" | "down" | "error" | "unknown"
            "services": [
                {
                    "port":         int,
                    "protocol":     str,
                    "state":        str,   # "open" | "closed" | "filtered"
                    "service":      str | None,   # nmap service name
                    "product":      str | None,   # best-guess product name
                    "version":      str | None,
                    "cpe":          list[str],    # e.g. ["cpe:/a:apache:http_server:2.4.51"]
                    "technologies": list[str],    # technology names from HTTP fingerprint
                }
            ]
        }
    ],
    # Flat list of all open services across all hosts — convenient for LLMs.
    "services": [
        {
            "host":         str,       # IP of the host
            "port":         int,
            "product":      str | None,
            "version":      str | None,
            "cpe":          list[str],
            "technologies": list[str],
        }
    ],
    # One-line plain-English description — used as the LLM context header.
    "summary": str,
}
"""

import logging
from typing import Any

from agent.state import AgentState

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Public node function
# ---------------------------------------------------------------------------

def load_context_node(state: AgentState) -> dict[str, Any]:
    """Extract and structure fingerprint data from the raw scan_result.

    Returns only the keys this node owns: ``target_info``.
    Sets ``error`` if the scan_result is missing or the scan failed entirely.
    """
    scan_result: dict[str, Any] = state.get("scan_result") or {}

    if not scan_result:
        logger.error("[load_context] scan_result is empty — cannot proceed")
        return {
            "target_info": _empty_target_info("unknown"),
            "error": "scan_result is empty; cannot assess target",
        }

    scan_status = scan_result.get("status", "")
    if scan_status == "failed":
        errors = scan_result.get("errors") or []
        reason = "; ".join(errors) if errors else "scan failed with no details"
        logger.error("[load_context] scan failed: %s", reason)
        return {
            "target_info": _empty_target_info(scan_result.get("target", "unknown")),
            "error": f"Scanner reported failure: {reason}",
        }

    target_info = _build_target_info(scan_result)
    logger.info(
        "[load_context] target=%s  open_services=%d  summary=%r",
        target_info["target"],
        len(target_info["services"]),
        target_info["summary"],
    )
    return {"target_info": target_info}


# ---------------------------------------------------------------------------
# Data extraction helpers
# ---------------------------------------------------------------------------

def _build_target_info(scan_result: dict[str, Any]) -> dict[str, Any]:
    target = scan_result.get("target", "unknown")
    raw_hosts = scan_result.get("hosts") or []

    structured_hosts = []
    flat_services: list[dict[str, Any]] = []

    for raw_host in raw_hosts:
        host_ip = raw_host.get("ip", "unknown")
        host_state = raw_host.get("state", "unknown")

        structured_services = []
        for raw_svc in raw_host.get("services") or []:
            if raw_svc.get("state") != "open":
                continue

            tech_names = _extract_tech_names(raw_svc)
            svc = {
                "port":         raw_svc.get("port"),
                "protocol":     raw_svc.get("protocol", "tcp"),
                "state":        raw_svc.get("state", "open"),
                "service":      raw_svc.get("service"),
                "product":      raw_svc.get("product"),
                "version":      raw_svc.get("version"),
                "cpe":          raw_svc.get("cpe") or [],
                "technologies": tech_names,
            }
            structured_services.append(svc)

            flat_services.append({
                "host":         host_ip,
                "port":         svc["port"],
                "product":      svc["product"],
                "version":      svc["version"],
                "cpe":          svc["cpe"],
                "technologies": tech_names,
            })

        structured_hosts.append({
            "ip":       host_ip,
            "hostname": raw_host.get("hostname"),
            "state":    host_state,
            "services": structured_services,
        })

    summary = _build_summary(target, flat_services)

    return {
        "target":   target,
        "hosts":    structured_hosts,
        "services": flat_services,
        "summary":  summary,
    }


def _extract_tech_names(raw_svc: dict[str, Any]) -> list[str]:
    """Collect unique technology names from the HTTP fingerprint on this service."""
    names: list[str] = []
    seen: set[str] = set()

    # HTTP fingerprint technologies (from signatures.py detection)
    http = raw_svc.get("http") or {}
    for tech in http.get("technologies") or []:
        name = tech.get("name") if isinstance(tech, dict) else str(tech)
        if name and name not in seen:
            seen.add(name)
            names.append(name)

    # nmap-identified product as a fallback when no HTTP fingerprint ran
    product = raw_svc.get("product")
    if product and product not in seen:
        seen.add(product)
        names.append(product)

    return names


def _build_summary(target: str, flat_services: list[dict[str, Any]]) -> str:
    """Build a single human-readable line the LLM receives as target context."""
    if not flat_services:
        return f"Target {target}: no open services detected"

    parts: list[str] = []
    for svc in flat_services:
        port = svc.get("port")
        product = svc.get("product")
        version = svc.get("version")
        techs = svc.get("technologies") or []

        # Build a compact description: "OWASP Juice Shop 17.1.1 (Angular, Express) on port 3000"
        name_part = product or (techs[0] if techs else "unknown service")
        version_part = f" {version}" if version else ""
        tech_extra = [t for t in techs if t != product]
        tech_part = f" ({', '.join(tech_extra[:3])})" if tech_extra else ""
        parts.append(f"{name_part}{version_part}{tech_part} on port {port}")

    return f"Target {target}: " + "; ".join(parts)


def _empty_target_info(target: str) -> dict[str, Any]:
    return {
        "target":   target,
        "hosts":    [],
        "services": [],
        "summary":  f"Target {target}: no data available",
    }

"""research_cve — Part 3.

1. Fetches the CVE record from NVD (via agent.tools.nvd_client).
2. Sends the structured CVE data to the LLM and asks it to extract
   the affected conditions in plain English — which software, which
   version ranges, and what configurations are required for the
   vulnerability to be exploitable.
3. Stores the LLM's answer as ``affected_conditions`` so match_target
   can compare it against the detected target.
"""

import logging
from typing import Any

from langchain_core.messages import HumanMessage, SystemMessage

from agent.llm import get_llm
from agent.state import AgentState
from agent.tools.nvd_client import NVDError, get_cve

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Prompt
# ---------------------------------------------------------------------------

_SYSTEM_PROMPT = """\
You are a vulnerability analyst helping to assess whether a specific CVE
affects a given target system.

Your task right now is to read a CVE record and extract the AFFECTED CONDITIONS
in plain English. Be precise and concise.

Output ONLY a paragraph (3-6 sentences) describing:
1. Which software product(s) and component(s) are affected.
2. Which version range is vulnerable (include exact version numbers).
3. Any required configuration, feature flag, or deployment condition
   that must be present for the vulnerability to be exploitable.
4. What is NOT affected (patched versions, forks, unrelated products).

Do not include remediation steps, CVSS scores, or CVE identifiers.
Write as if briefing a security engineer who will compare this against
a target they scanned.
"""


def _build_user_message(cve_details: dict[str, Any]) -> str:
    cwe_str = ", ".join(cve_details.get("cwe_ids") or []) or "none listed"
    cpes = cve_details.get("affected_cpes") or []
    cpe_sample = "\n".join(f"  - {c}" for c in cpes[:10])
    if len(cpes) > 10:
        cpe_sample += f"\n  ... and {len(cpes) - 10} more"

    return f"""CVE ID: {cve_details.get('id', 'unknown')}
Status: {cve_details.get('vuln_status', 'unknown')}
Published: {cve_details.get('published', 'unknown')}

Description:
{cve_details.get('description', 'No description available.')}

CVSS v3 Score: {cve_details.get('cvss_v3_score', 'N/A')} ({cve_details.get('cvss_v3_severity', 'N/A')})
CWE IDs: {cwe_str}

Affected CPEs (sample):
{cpe_sample or '  none listed'}

Extract the affected conditions as instructed."""


# ---------------------------------------------------------------------------
# Node function
# ---------------------------------------------------------------------------

def research_cve_node(state: AgentState) -> dict[str, Any]:
    """Fetch CVE from NVD and extract affected conditions via LLM.

    Outputs: ``cve_details``, ``affected_conditions``, ``cvss_score``.
    Sets ``error`` on NVD failure (graph will skip to classify_finding).
    """
    cve_id: str = state.get("cve_id", "").strip()
    if not cve_id:
        return {
            "cve_details": {},
            "affected_conditions": "",
            "cvss_score": None,
            "error": "No CVE ID provided in state",
        }

    # ------------------------------------------------------------------
    # Step 1 — Fetch from NVD
    # ------------------------------------------------------------------
    try:
        cve_details = get_cve(cve_id)
    except NVDError as exc:
        logger.error("[research_cve] NVD lookup failed for %s: %s", cve_id, exc)
        return {
            "cve_details": {},
            "affected_conditions": "",
            "cvss_score": None,
            "error": f"NVD lookup failed: {exc}",
        }

    # ------------------------------------------------------------------
    # Step 2 — Ask LLM to extract affected conditions
    # ------------------------------------------------------------------
    try:
        llm = get_llm()
        messages = [
            SystemMessage(content=_SYSTEM_PROMPT),
            HumanMessage(content=_build_user_message(cve_details)),
        ]
        response = llm.invoke(messages)
        affected_conditions: str = (
            response.content.strip()
            if hasattr(response, "content")
            else str(response).strip()
        )
    except Exception as exc:
        # LLM failure is non-fatal — we still have cve_details from NVD.
        # Downstream nodes can work with a degraded affected_conditions.
        logger.warning("[research_cve] LLM call failed: %s", exc)
        affected_conditions = cve_details.get("description", "")

    logger.info(
        "[research_cve] %s researched  cvss=%.1f  conditions_len=%d",
        cve_id,
        cve_details.get("cvss_v3_score") or 0.0,
        len(affected_conditions),
    )

    return {
        "cve_details": cve_details,
        "affected_conditions": affected_conditions,
        "cvss_score": cve_details.get("cvss_v3_score"),
        "evidence": {
            **(state.get("evidence") or {}),
            "cve_id": cve_id,
            "cvss_v3_score": cve_details.get("cvss_v3_score"),
            "cvss_v3_severity": cve_details.get("cvss_v3_severity"),
            "cvss_v3_vector": cve_details.get("cvss_v3_vector"),
            "cwe_ids": cve_details.get("cwe_ids"),
        },
    }

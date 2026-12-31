import logging
from typing import Any

from langchain_core.messages import HumanMessage, SystemMessage

from agent.llm import get_llm
from agent.state import AgentState

logger = logging.getLogger(__name__)

_SYSTEM_PROMPT = """\
You are a security engineer writing remediation guidance for a vulnerability finding.

Given a CVE description, its severity, and the finding verdict, write 3–5 concrete,
actionable remediation steps.

Format your response as a numbered list. Each step must be specific — name the exact
action, the package to upgrade, the configuration to change, or the workaround to apply.
Do not include generic advice like "keep software updated" unless paired with specifics.
Keep the total response under 300 words.
"""


def _build_prompt(state: AgentState) -> str:
    cve_details = state.get("cve_details") or {}
    return f"""CVE: {state.get("cve_id", "unknown")}
Severity: {cve_details.get("cvss_v3_severity", "N/A")} (CVSS {cve_details.get("cvss_v3_score", "N/A")})
Finding verdict: {state.get("finding_status", "inconclusive")}

CVE description:
{cve_details.get("description") or state.get("affected_conditions") or "No description available."}

Write the remediation steps."""


def generate_remediation_node(state: AgentState) -> dict[str, Any]:
    """Ask the LLM for remediation steps, then patch the Finding row."""
    remediation = _call_llm(state)

    _update_finding(state, remediation)

    _emit_completion_event(state)

    logger.info(
        "[generate_remediation] scan_id=%s  finding_id=%s  chars=%d",
        state.get("scan_id"), state.get("finding_id"), len(remediation),
    )
    return {"remediation": remediation}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _call_llm(state: AgentState) -> str:
    # Skip LLM for not_affected — there is nothing to remediate on this target.
    if state.get("finding_status") == "not_affected":
        cve_id = state.get("cve_id", "this CVE")
        return f"The target is not affected by {cve_id}. No remediation is required."

    try:
        llm = get_llm()
        messages = [
            SystemMessage(content=_SYSTEM_PROMPT),
            HumanMessage(content=_build_prompt(state)),
        ]
        response = llm.invoke(messages)
        return (
            response.content.strip()
            if hasattr(response, "content")
            else str(response).strip()
        )
    except Exception as exc:
        logger.warning("[generate_remediation] LLM call failed: %s", exc)
        # Non-fatal fallback
        cve_id = state.get("cve_id", "this CVE")
        return (
            f"Automated remediation generation failed ({exc}). "
            f"Please consult the NVD entry for {cve_id} and your vendor's advisory."
        )


def _update_finding(state: AgentState, remediation: str) -> None:
    """Patch Finding.remediation in the DB row created by classify_finding."""
    finding_id = state.get("finding_id")
    if not finding_id:
        return

    try:
        from app.core.config import settings as _settings  # noqa: F401
        from app.database import engine
        from app.models.finding import Finding
        from sqlmodel import Session

        with Session(engine) as session:
            finding = session.get(Finding, finding_id)
            if finding:
                finding.remediation = remediation
                session.add(finding)
                session.commit()
    except Exception as exc:
        logger.error("[generate_remediation] DB update failed: %s", exc)


def _emit_completion_event(state: AgentState) -> None:
    """Write a scan_event so the SSE feed shows the agent is done."""
    scan_id = state.get("scan_id")
    finding_status = state.get("finding_status", "inconclusive")
    if not scan_id:
        return

    try:
        from app.core.config import settings as _settings  # noqa: F401
        from app.database import engine
        from app.models.scan_event import ScanEvent
        from sqlmodel import Session

        event = ScanEvent(
            scan_id=scan_id,
            event_type="agent_finding",
            message=f"Assessment complete — finding: {finding_status}",
        )
        with Session(engine) as session:
            session.add(event)
            session.commit()
    except Exception as exc:
        logger.error("[generate_remediation] event write failed: %s", exc)

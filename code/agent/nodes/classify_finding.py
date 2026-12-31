import logging
from typing import Any

from agent.state import AgentState, FINDING_STATUSES

logger = logging.getLogger(__name__)


def classify_finding_node(state: AgentState) -> dict[str, Any]:
    """Determine the final verdict and write a Finding row to the DB."""
    status = state.get("finding_status") or _derive_status(state)

    # Ensure the value is always a valid member of FINDING_STATUSES
    if status not in FINDING_STATUSES:
        logger.warning("[classify_finding] unknown status %r — using inconclusive", status)
        status = "inconclusive"

    finding_id = _write_finding(state, status)

    logger.info(
        "[classify_finding] scan_id=%s  status=%s  finding_id=%s",
        state.get("scan_id"), status, finding_id,
    )

    return {
        "finding_status": status,
        "evidence": state.get("evidence") or {},
        "finding_id": finding_id,
    }


def _derive_status(state: AgentState) -> str:
    """Infer the finding status from whatever the graph produced."""
    if state.get("error"):
        return "inconclusive"
    if state.get("verification_result") is not None:
        return "confirmed"
    if state.get("target_matches") is False:
        return "not_affected"
    if state.get("target_matches") is True:
        return "potentially_vulnerable"
    return "inconclusive"


def _write_finding(state: AgentState, status: str) -> int | None:
    """Persist the Finding row. Returns the new row ID, or None on failure."""
    scan_id = state.get("scan_id")
    if not scan_id:
        logger.warning("[classify_finding] no scan_id — skipping DB write")
        return None

    try:
        # Import here so the agent package can be used without backend deps
        from app.core.config import settings as _settings  # noqa: F401 — adds code/ to sys.path
        from app.database import engine
        from app.models.finding import Finding
        from sqlmodel import Session

        finding = Finding(
            scan_id=scan_id,
            status=status,
            cvss_score=state.get("cvss_score"),
            evidence_json=state.get("evidence") or {},
            remediation=None,  # filled in by generate_remediation
        )
        with Session(engine) as session:
            session.add(finding)
            session.commit()
            session.refresh(finding)
            return finding.id
    except Exception as exc:
        logger.error("[classify_finding] DB write failed: %s", exc)
        return None

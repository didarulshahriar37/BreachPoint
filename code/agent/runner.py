import logging
from typing import Any

from agent.graph import build_graph
from agent.state import AgentState

logger = logging.getLogger(__name__)


def run_agent_assessment(
    scan_id: int,
    cve_id: str,
    scan_result: dict[str, Any],
) -> AgentState:

    logger.info(
        "Starting agent assessment — scan_id=%s cve_id=%s",
        scan_id,
        cve_id,
    )

    initial_state: AgentState = {
        "scan_id": scan_id,
        "cve_id": cve_id,
        "scan_result": scan_result,
        "messages": [],
        "evidence": {},
    }

    graph = build_graph()

    try:
        final_state: AgentState = graph.invoke(initial_state)
    except Exception as exc:
        logger.exception(
            "Agent graph raised an unhandled exception for scan_id=%s", scan_id
        )
        # Return a minimal state so the caller can still record a failure.
        final_state = {
            **initial_state,
            "finding_status": "inconclusive",
            "error": f"{type(exc).__name__}: {exc}",
        }

    logger.info(
        "Agent assessment complete — scan_id=%s finding_status=%s",
        scan_id,
        final_state.get("finding_status"),
    )
    return final_state

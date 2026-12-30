"""classify_finding — Part 5.

Determines the final verdict and writes a Finding row to the database.
Every path through the graph ends at this node (before generate_remediation).
"""

import logging
from typing import Any

from agent.state import AgentState

logger = logging.getLogger(__name__)


def classify_finding_node(state: AgentState) -> dict[str, Any]:
    """STUB — implemented in Part 5.

    Routing decisions made earlier in the graph already set
    finding_status on the state in the cases of not_affected /
    potentially_vulnerable. This node reads that value (or derives one)
    and writes the Finding row.
    """
    logger.debug("[classify_finding] stub reached")

    # Derive a status if one was not explicitly set by routing.
    status = state.get("finding_status") or _derive_status(state)

    return {
        "finding_status": status,
        "evidence": state.get("evidence") or {},
        "finding_id": None,  # will be the DB row ID in Part 5
    }


def _derive_status(state: AgentState) -> str:
    """Fall-through logic when no prior node set finding_status."""
    if state.get("error"):
        return "inconclusive"
    if state.get("verification_result") is not None:
        return "confirmed"
    if state.get("target_matches") is False:
        return "not_affected"
    if state.get("target_matches") is True:
        return "potentially_vulnerable"
    return "inconclusive"

"""request_approval — Part 4.

Human-in-the-loop gate. Pauses the graph and waits for a user to
approve or reject PoC execution via POST /scans/{id}/approve|reject.
"""

import logging
from typing import Any

from agent.state import AgentState

logger = logging.getLogger(__name__)


def request_approval_node(state: AgentState) -> dict[str, Any]:
    """STUB — implemented in Part 4.

    In the real implementation this will use LangGraph's interrupt()
    to pause the graph until the user responds.
    For now it immediately sets approval_status to "rejected" so the
    stub graph reaches classify_finding cleanly.
    """
    logger.debug("[request_approval] stub reached — auto-rejecting for scaffold")
    return {"approval_status": "rejected"}


def route_after_approval(state: AgentState) -> str:
    """Conditional edge: approved → execute, rejected → classify."""
    if state.get("approval_status") == "approved":
        return "execute_verification"
    return "classify_finding"

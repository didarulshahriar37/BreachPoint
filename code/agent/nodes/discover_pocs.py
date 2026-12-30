"""discover_pocs — Part 4.

Searches GitHub and ExploitDB for PoC implementations of the CVE.
"""

import logging
from typing import Any

from agent.state import AgentState

logger = logging.getLogger(__name__)


def discover_pocs_node(state: AgentState) -> dict[str, Any]:
    """STUB — implemented in Part 4."""
    logger.debug("[discover_pocs] stub reached")
    return {"poc_candidates": []}


def route_after_discover(state: AgentState) -> str:
    """Conditional edge: if no PoCs found, skip to classification."""
    if not state.get("poc_candidates"):
        return "classify_finding"
    return "analyze_poc"

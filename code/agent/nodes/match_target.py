"""match_target — Part 3.

Asks the LLM whether the detected target software matches the CVE's
affected conditions and routes the graph accordingly.
"""

import logging
from typing import Any

from agent.state import AgentState

logger = logging.getLogger(__name__)


def match_target_node(state: AgentState) -> dict[str, Any]:
    """STUB — implemented in Part 3."""
    logger.debug("[match_target] stub reached")
    # Default to None (uncertain) so the graph continues to PoC discovery.
    return {
        "target_matches": None,
        "match_reasoning": "stub — not yet implemented",
    }


def route_after_match(state: AgentState) -> str:
    """Conditional edge: decides the next node after match_target."""
    if state.get("target_matches") is False:
        return "classify_finding"
    return "discover_pocs"

"""analyze_poc — Part 4.

Fetches the top PoC candidate's source code and uses the LLM to decide
whether it is compatible with the detected target environment.
"""

import logging
from typing import Any

from agent.state import AgentState

logger = logging.getLogger(__name__)


def analyze_poc_node(state: AgentState) -> dict[str, Any]:
    """STUB — implemented in Part 4."""
    logger.debug("[analyze_poc] stub reached")
    return {
        "selected_poc": None,
        "poc_analysis": {
            "compatible": False,
            "requirements": "stub",
            "reasoning": "stub — not yet implemented",
        },
    }


def route_after_analyze(state: AgentState) -> str:
    """Conditional edge: if PoC is incompatible, skip to classification."""
    analysis = state.get("poc_analysis", {})
    if not analysis.get("compatible", False):
        return "classify_finding"
    return "plan_verification"

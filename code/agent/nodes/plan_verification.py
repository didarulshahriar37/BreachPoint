"""plan_verification — Part 4.

Asks the LLM to write a concrete verification plan: what to run,
what parameters to use, what a positive result looks like.
"""

import logging
from typing import Any

from agent.state import AgentState

logger = logging.getLogger(__name__)


def plan_verification_node(state: AgentState) -> dict[str, Any]:
    """STUB — implemented in Part 4."""
    logger.debug("[plan_verification] stub reached")
    return {"verification_plan": "stub — not yet implemented"}

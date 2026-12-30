"""execute_verification — Module 5 (stub).

Runs the approved PoC inside a sandboxed Docker container and collects
evidence. Not implemented until Module 5.
"""

import logging
from typing import Any

from agent.state import AgentState

logger = logging.getLogger(__name__)


def execute_verification_node(state: AgentState) -> dict[str, Any]:
    """STUB — implemented in Module 5.

    For now returns None so classify_finding treats it as
    'potentially_vulnerable' (conditions matched, execution not done).
    """
    logger.debug("[execute_verification] stub reached — Module 5 not yet built")
    return {"verification_result": None}

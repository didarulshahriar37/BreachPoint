"""generate_remediation — Part 5.

Asks the LLM to write 3–5 concrete remediation steps based on the CVE
and the finding status, then updates the Finding row in the database.
"""

import logging
from typing import Any

from agent.state import AgentState

logger = logging.getLogger(__name__)


def generate_remediation_node(state: AgentState) -> dict[str, Any]:
    """STUB — implemented in Part 5."""
    logger.debug("[generate_remediation] stub reached")
    return {"remediation": "stub — not yet implemented"}

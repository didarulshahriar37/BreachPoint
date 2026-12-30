"""research_cve — Part 3.

Looks up the CVE from NVD and uses the LLM to extract affected conditions
in plain English.
"""

import logging
from typing import Any

from agent.state import AgentState

logger = logging.getLogger(__name__)


def research_cve_node(state: AgentState) -> dict[str, Any]:
    """STUB — implemented in Part 3."""
    logger.debug("[research_cve] stub reached for %s", state.get("cve_id"))
    return {
        "cve_details": {},
        "affected_conditions": "stub — not yet implemented",
        "cvss_score": None,
    }

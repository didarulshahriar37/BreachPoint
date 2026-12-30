"""load_context — Part 2.

Shapes the raw scan_result dict into the compact target_info summary
the rest of the agent uses. No DB access — the scan_result is passed
in directly from scan_runner.py.
"""

import logging
from typing import Any

from agent.state import AgentState

logger = logging.getLogger(__name__)


def load_context_node(state: AgentState) -> dict[str, Any]:
    """STUB — implemented in Part 2."""
    logger.debug("[load_context] stub reached")
    return {
        "target_info": {
            "hosts": [],
            "services": [],
            "summary": "stub — not yet implemented",
        }
    }

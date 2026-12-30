"""match_target — Part 3.

Asks the LLM to compare the detected target environment (from load_context)
against the CVE's affected conditions (from research_cve) and decide
whether the target is likely vulnerable.

The LLM must answer with one of three structured verdicts:
  YES       — target matches affected conditions
  NO        — target does not match
  UNCERTAIN — not enough information to decide

The routing function ``route_after_match`` uses the verdict to decide
whether the graph continues to PoC discovery or skips to classification.
"""

import logging
import re
from typing import Any

from langchain_core.messages import HumanMessage, SystemMessage

from agent.llm import get_llm
from agent.state import AgentState

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Prompts
# ---------------------------------------------------------------------------

_SYSTEM_PROMPT = """\
You are a vulnerability analyst deciding whether a scanned target system
is affected by a specific CVE.

You will be given:
1. The CVE's affected conditions — a plain-English description of which
   software, versions, and configurations are vulnerable.
2. A description of what was detected on the target — product names,
   version numbers, and technology stack.

Respond with EXACTLY one of these three verdicts on the FIRST line:
  VERDICT: YES
  VERDICT: NO
  VERDICT: UNCERTAIN

Then on a new line, write 2-4 sentences explaining your reasoning.

Rules:
- Answer YES only when the detected product and version clearly fall within
  the affected range described in the CVE conditions.
- Answer NO when the detected version is clearly outside the affected range,
  the product is a different component, or a known-unaffected variant is detected.
- Answer UNCERTAIN when the product matches but the version cannot be confirmed,
  the detection is ambiguous, or critical configuration information is missing.
- If NO product version was detected and the product name matches, answer UNCERTAIN.
- Do not guess — when in doubt, answer UNCERTAIN.
"""


def _build_user_message(affected_conditions: str, target_summary: str) -> str:
    return f"""AFFECTED CONDITIONS FOR THIS CVE:
{affected_conditions}

DETECTED TARGET:
{target_summary}

Is the target affected by this CVE?"""


# ---------------------------------------------------------------------------
# Verdict parsing
# ---------------------------------------------------------------------------

_VERDICT_PATTERN = re.compile(
    r"VERDICT\s*:\s*(YES|NO|UNCERTAIN)", re.IGNORECASE
)


def _parse_verdict(llm_output: str) -> tuple[bool | None, str]:
    """Return (target_matches, reasoning) parsed from the LLM response.

    target_matches:
      True  — YES
      False — NO
      None  — UNCERTAIN or parse failure
    """
    text = llm_output.strip()
    match = _VERDICT_PATTERN.search(text)

    if not match:
        logger.warning(
            "[match_target] LLM did not follow the VERDICT format. "
            "Raw output: %r", text[:200]
        )
        return None, text

    verdict = match.group(1).upper()
    # Reasoning is everything after the VERDICT line
    reasoning = text[match.end():].strip()

    if verdict == "YES":
        return True, reasoning
    if verdict == "NO":
        return False, reasoning
    return None, reasoning   # UNCERTAIN


# ---------------------------------------------------------------------------
# Node function
# ---------------------------------------------------------------------------

def match_target_node(state: AgentState) -> dict[str, Any]:
    """Compare CVE conditions against target fingerprint via LLM.

    Outputs: ``target_matches``, ``match_reasoning``.
    On LLM failure, defaults to UNCERTAIN (None) so the graph continues.
    """
    affected_conditions: str = state.get("affected_conditions", "").strip()
    target_info: dict[str, Any] = state.get("target_info") or {}
    target_summary: str = target_info.get("summary", "No target information available.")

    if not affected_conditions:
        logger.warning(
            "[match_target] affected_conditions is empty — defaulting to UNCERTAIN"
        )
        return {
            "target_matches": None,
            "match_reasoning": "CVE affected conditions were not available; cannot determine match.",
        }

    try:
        llm = get_llm()
        messages = [
            SystemMessage(content=_SYSTEM_PROMPT),
            HumanMessage(content=_build_user_message(affected_conditions, target_summary)),
        ]
        response = llm.invoke(messages)
        raw_output: str = (
            response.content.strip()
            if hasattr(response, "content")
            else str(response).strip()
        )
    except Exception as exc:
        logger.warning("[match_target] LLM call failed: %s", exc)
        return {
            "target_matches": None,
            "match_reasoning": f"LLM unavailable; defaulting to UNCERTAIN. Error: {exc}",
        }

    target_matches, reasoning = _parse_verdict(raw_output)

    verdict_label = {True: "YES", False: "NO", None: "UNCERTAIN"}[target_matches]
    logger.info(
        "[match_target] verdict=%s  cve=%s  target=%s",
        verdict_label,
        state.get("cve_id", "?"),
        target_summary[:80],
    )

    return {
        "target_matches": target_matches,
        "match_reasoning": reasoning,
        "evidence": {
            **(state.get("evidence") or {}),
            "target_match_verdict": verdict_label,
            "target_match_reasoning": reasoning,
            "target_summary": target_summary,
        },
    }


# ---------------------------------------------------------------------------
# Routing function (used by graph.py)
# ---------------------------------------------------------------------------

def route_after_match(state: AgentState) -> str:
    """Conditional edge: routes after match_target runs.

    False  → classify_finding  (not affected — no need to look for PoCs)
    True   → discover_pocs
    None   → discover_pocs     (uncertain — still worth looking for PoCs)
    """
    if state.get("target_matches") is False:
        return "classify_finding"
    return "discover_pocs"

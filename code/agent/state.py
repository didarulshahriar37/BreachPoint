"""AgentState — the shared memory that flows through every node in the graph.

Design rules:
- Every field is Optional / has a default so nodes can be added incrementally
  without breaking existing graphs.
- Nodes only write the keys they own; LangGraph merges the rest automatically.
- Use plain Python types (dict, list, str, bool) — no Pydantic models here so
  LangGraph's MemorySaver can serialise the state to JSON without extra config.
"""

from typing import Any, Optional
from typing_extensions import TypedDict


# ---------------------------------------------------------------------------
# Finding status values — the final verdict the agent produces
# ---------------------------------------------------------------------------
# "confirmed"             — PoC executed and confirmed vulnerability
# "potentially_vulnerable"— conditions match but could not fully verify
# "not_affected"          — target does not match the CVE's affected conditions
# "inconclusive"          — insufficient information to decide
FINDING_STATUSES = frozenset(
    {"confirmed", "potentially_vulnerable", "not_affected", "inconclusive"}
)

# Approval status for the human-in-the-loop gate before PoC execution
APPROVAL_STATUSES = frozenset({"pending", "approved", "rejected"})


class AgentState(TypedDict, total=False):
    # ------------------------------------------------------------------
    # Inputs — set by runner.py before the graph starts
    # ------------------------------------------------------------------

    # Database ID of the Scan row being assessed
    scan_id: int

    # The CVE identifier the user wants assessed (e.g. "CVE-2021-44228")
    cve_id: str

    # Raw output of run_nmap_assessment() — the full scan_result dict
    # Passed in directly from scan_runner so we don't re-read the DB.
    scan_result: dict[str, Any]

    # ------------------------------------------------------------------
    # load_context node output
    # ------------------------------------------------------------------

    # Structured summary of what the scanner found on the target.
    # Shape: {"hosts": [...], "summary": "...", "services": [...]}
    # See agent/nodes/load_context.py for the exact format.
    target_info: dict[str, Any]

    # ------------------------------------------------------------------
    # research_cve node output
    # ------------------------------------------------------------------

    # Raw CVE record from NVD (description, cvss, affected CPEs, refs, ...)
    cve_details: dict[str, Any]

    # LLM-extracted plain-English summary of which software versions /
    # configurations are required for the vulnerability to exist.
    affected_conditions: str

    # CVSS v3 base score pulled from NVD (0.0–10.0)
    cvss_score: Optional[float]

    # ------------------------------------------------------------------
    # match_target node output
    # ------------------------------------------------------------------

    # True  → target matches affected conditions → continue to PoC search
    # False → target is not affected             → route to classify_finding
    # None  → LLM was uncertain                  → continue to PoC search
    target_matches: Optional[bool]

    # LLM's plain-English reasoning for the match decision
    match_reasoning: str

    # ------------------------------------------------------------------
    # discover_pocs node output
    # ------------------------------------------------------------------

    # List of PoC candidates found on GitHub / ExploitDB.
    # Each entry: {url, title, language, source, description}
    poc_candidates: list[dict[str, Any]]

    # ------------------------------------------------------------------
    # analyze_poc node output
    # ------------------------------------------------------------------

    # The PoC the agent selected for verification (one entry from poc_candidates)
    selected_poc: Optional[dict[str, Any]]

    # LLM's analysis of the selected PoC.
    # Shape: {compatible: bool, requirements: str, reasoning: str}
    poc_analysis: dict[str, Any]

    # ------------------------------------------------------------------
    # plan_verification node output
    # ------------------------------------------------------------------

    # Plain-English verification plan written by the LLM.
    # Describes what to run, what parameters to use, what a positive
    # result looks like.
    verification_plan: str

    # ------------------------------------------------------------------
    # request_approval node output  (human-in-the-loop gate)
    # ------------------------------------------------------------------

    # "pending"  → graph is paused, waiting for human input
    # "approved" → human approved, proceed to execute_verification
    # "rejected" → human rejected, route to classify_finding
    approval_status: str

    # ------------------------------------------------------------------
    # execute_verification node output  (Module 5 — stub for now)
    # ------------------------------------------------------------------

    # Raw output from the sandboxed PoC execution.
    # None until Module 5 is built.
    verification_result: Optional[dict[str, Any]]

    # ------------------------------------------------------------------
    # classify_finding node output
    # ------------------------------------------------------------------

    # One of FINDING_STATUSES — the final verdict
    finding_status: str

    # Evidence collected throughout the assessment, stored as-is in
    # Finding.evidence_json in the database.
    # Nodes accumulate into this dict rather than replacing it.
    evidence: dict[str, Any]

    # Database ID of the Finding row that was created
    finding_id: Optional[int]

    # ------------------------------------------------------------------
    # generate_remediation node output
    # ------------------------------------------------------------------

    # LLM-written remediation steps (plain text, 3–5 bullet points)
    remediation: str

    # ------------------------------------------------------------------
    # Control / error handling
    # ------------------------------------------------------------------

    # Set by any node that hits a fatal error; causes graph to skip to END
    error: Optional[str]

    # LangChain message history — used to give the LLM context across nodes
    # Each entry is a serialisable dict {"role": "...", "content": "..."}
    messages: list[dict[str, str]]

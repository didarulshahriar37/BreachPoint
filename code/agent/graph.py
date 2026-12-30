"""LangGraph graph definition for the BreachPoint AI agent.

Graph topology
--------------

    load_context
         │
    research_cve
         │
    match_target ──(not affected)──────────────────────┐
         │                                             │
    discover_pocs ──(no pocs)──────────────────────────┤
         │                                             │
    analyze_poc ──(incompatible)───────────────────────┤
         │                                             │
    plan_verification                                  │
         │                                             │
    request_approval ──(rejected)──────────────────────┤
         │ (approved)                                  │
    execute_verification                               │
         │                                             ▼
         └───────────────────────────────► classify_finding
                                                       │
                                           generate_remediation
                                                       │
                                                      END

Every node that hits an error skips directly to classify_finding via
the error_occurred conditional (see _route_on_error).
"""

import logging

from langgraph.graph import END, StateGraph

from agent.nodes.analyze_poc import analyze_poc_node, route_after_analyze
from agent.nodes.classify_finding import classify_finding_node
from agent.nodes.discover_pocs import discover_pocs_node, route_after_discover
from agent.nodes.execute_verification import execute_verification_node
from agent.nodes.generate_remediation import generate_remediation_node
from agent.nodes.load_context import load_context_node
from agent.nodes.match_target import match_target_node, route_after_match
from agent.nodes.plan_verification import plan_verification_node
from agent.nodes.request_approval import request_approval_node, route_after_approval
from agent.nodes.research_cve import research_cve_node
from agent.state import AgentState

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Error guard
# ---------------------------------------------------------------------------

def _route_on_error(node_name: str):
    """Return a routing function that short-circuits to classify_finding
    when state["error"] is set, otherwise continues to next_node."""
    def _route(state: AgentState) -> str:
        if state.get("error"):
            logger.warning(
                "Error detected after node %r — routing to classify_finding. "
                "error=%s",
                node_name,
                state["error"],
            )
            return "classify_finding"
        return node_name  # continue normally
    return _route


# ---------------------------------------------------------------------------
# Graph builder
# ---------------------------------------------------------------------------

def build_graph() -> StateGraph:
    """Construct and compile the agent graph.

    Returns the compiled graph ready to invoke via graph.invoke(state).
    """
    builder = StateGraph(AgentState)

    # ------------------------------------------------------------------
    # Register all nodes
    # ------------------------------------------------------------------
    builder.add_node("load_context", load_context_node)
    builder.add_node("research_cve", research_cve_node)
    builder.add_node("match_target", match_target_node)
    builder.add_node("discover_pocs", discover_pocs_node)
    builder.add_node("analyze_poc", analyze_poc_node)
    builder.add_node("plan_verification", plan_verification_node)
    builder.add_node("request_approval", request_approval_node)
    builder.add_node("execute_verification", execute_verification_node)
    builder.add_node("classify_finding", classify_finding_node)
    builder.add_node("generate_remediation", generate_remediation_node)

    # ------------------------------------------------------------------
    # Entry point
    # ------------------------------------------------------------------
    builder.set_entry_point("load_context")

    # ------------------------------------------------------------------
    # Edges: load_context → research_cve
    # (with error guard: if load_context sets error, skip ahead)
    # ------------------------------------------------------------------
    builder.add_conditional_edges(
        "load_context",
        _route_on_error("research_cve"),
        {
            "research_cve": "research_cve",
            "classify_finding": "classify_finding",
        },
    )

    # research_cve → match_target  (with error guard)
    builder.add_conditional_edges(
        "research_cve",
        _route_on_error("match_target"),
        {
            "match_target": "match_target",
            "classify_finding": "classify_finding",
        },
    )

    # match_target → discover_pocs  OR  classify_finding
    builder.add_conditional_edges(
        "match_target",
        route_after_match,
        {
            "discover_pocs": "discover_pocs",
            "classify_finding": "classify_finding",
        },
    )

    # discover_pocs → analyze_poc  OR  classify_finding
    builder.add_conditional_edges(
        "discover_pocs",
        route_after_discover,
        {
            "analyze_poc": "analyze_poc",
            "classify_finding": "classify_finding",
        },
    )

    # analyze_poc → plan_verification  OR  classify_finding
    builder.add_conditional_edges(
        "analyze_poc",
        route_after_analyze,
        {
            "plan_verification": "plan_verification",
            "classify_finding": "classify_finding",
        },
    )

    # plan_verification → request_approval  (with error guard)
    builder.add_conditional_edges(
        "plan_verification",
        _route_on_error("request_approval"),
        {
            "request_approval": "request_approval",
            "classify_finding": "classify_finding",
        },
    )

    # request_approval → execute_verification  OR  classify_finding
    builder.add_conditional_edges(
        "request_approval",
        route_after_approval,
        {
            "execute_verification": "execute_verification",
            "classify_finding": "classify_finding",
        },
    )

    # execute_verification → classify_finding  (always)
    builder.add_edge("execute_verification", "classify_finding")

    # classify_finding → generate_remediation  (always)
    builder.add_edge("classify_finding", "generate_remediation")

    # generate_remediation → END
    builder.add_edge("generate_remediation", END)

    return builder.compile()

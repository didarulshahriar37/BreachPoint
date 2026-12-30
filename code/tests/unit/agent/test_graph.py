"""Tests for agent.graph — graph compilation and stub node wiring.

LangGraph and langchain are real imports here — no mocking.
These tests verify the graph compiles correctly and all stub nodes
execute without raising, producing the expected state keys.
"""

import pytest

from agent.graph import build_graph
from agent.state import AgentState


# ---------------------------------------------------------------------------
# Graph compilation
# ---------------------------------------------------------------------------

class TestBuildGraph:
    def test_compiles_without_error(self):
        graph = build_graph()
        assert graph is not None

    def test_compiled_graph_has_invoke(self):
        graph = build_graph()
        assert callable(graph.invoke)


# ---------------------------------------------------------------------------
# Full stub run — minimal initial state
# ---------------------------------------------------------------------------

MINIMAL_INPUT: AgentState = {
    "scan_id": 99,
    "cve_id": "CVE-2021-44228",
    "scan_result": {
        "scan_id": "abc-123",
        "target": "127.0.0.1",
        "target_type": "ip",
        "status": "completed",
        "hosts": [
            {
                "ip": "127.0.0.1",
                "hostname": None,
                "state": "up",
                "services": [
                    {
                        "port": 3000,
                        "protocol": "tcp",
                        "state": "open",
                        "service": "http",
                        "product": "OWASP Juice Shop",
                        "version": "17.1.1",
                        "cpe": [],
                    }
                ],
            }
        ],
        "errors": [],
    },
    "messages": [],
    "evidence": {},
}


class TestStubRun:
    def setup_method(self):
        self.graph = build_graph()

    def test_graph_runs_to_completion(self):
        final = self.graph.invoke(MINIMAL_INPUT)
        assert final is not None

    def test_scan_id_preserved(self):
        final = self.graph.invoke(MINIMAL_INPUT)
        assert final["scan_id"] == 99

    def test_cve_id_preserved(self):
        final = self.graph.invoke(MINIMAL_INPUT)
        assert final["cve_id"] == "CVE-2021-44228"

    def test_finding_status_set(self):
        final = self.graph.invoke(MINIMAL_INPUT)
        from agent.state import FINDING_STATUSES
        assert final.get("finding_status") in FINDING_STATUSES

    def test_target_info_set(self):
        final = self.graph.invoke(MINIMAL_INPUT)
        assert "target_info" in final

    def test_cve_details_set(self):
        final = self.graph.invoke(MINIMAL_INPUT)
        assert "cve_details" in final

    def test_remediation_set(self):
        final = self.graph.invoke(MINIMAL_INPUT)
        # Stub returns a non-empty string
        assert isinstance(final.get("remediation"), str)
        assert len(final["remediation"]) > 0


# ---------------------------------------------------------------------------
# Error short-circuit — _route_on_error routing function
# ---------------------------------------------------------------------------

class TestErrorShortCircuit:
    def test_route_on_error_returns_classify_when_error_set(self):
        """_route_on_error should return 'classify_finding' when state has error."""
        from agent.graph import _route_on_error

        route_fn = _route_on_error("research_cve")
        state_with_error: AgentState = {**MINIMAL_INPUT, "error": "something went wrong"}
        assert route_fn(state_with_error) == "classify_finding"

    def test_route_on_error_continues_when_no_error(self):
        """_route_on_error should return the next node name when no error."""
        from agent.graph import _route_on_error

        route_fn = _route_on_error("research_cve")
        assert route_fn(MINIMAL_INPUT) == "research_cve"

    def test_classify_finding_returns_inconclusive_when_error_in_state(self):
        """classify_finding's _derive_status returns inconclusive when error is set."""
        from agent.nodes.classify_finding import _derive_status

        state: AgentState = {**MINIMAL_INPUT, "error": "simulated failure"}
        assert _derive_status(state) == "inconclusive"


# ---------------------------------------------------------------------------
# Routing: match_target route function
# ---------------------------------------------------------------------------

class TestNotAffectedRouting:
    def test_route_after_match_returns_classify_when_false(self):
        """route_after_match should go to classify_finding when target_matches is False."""
        from agent.nodes.match_target import route_after_match

        state: AgentState = {**MINIMAL_INPUT, "target_matches": False}
        assert route_after_match(state) == "classify_finding"

    def test_route_after_match_continues_when_true(self):
        from agent.nodes.match_target import route_after_match

        state: AgentState = {**MINIMAL_INPUT, "target_matches": True}
        assert route_after_match(state) == "discover_pocs"

    def test_route_after_match_continues_when_none(self):
        """Uncertain match (None) should proceed to PoC discovery."""
        from agent.nodes.match_target import route_after_match

        state: AgentState = {**MINIMAL_INPUT, "target_matches": None}
        assert route_after_match(state) == "discover_pocs"

    def test_classify_finding_derives_not_affected(self):
        """_derive_status returns not_affected when target_matches is False."""
        from agent.nodes.classify_finding import _derive_status

        state: AgentState = {**MINIMAL_INPUT, "target_matches": False}
        assert _derive_status(state) == "not_affected"

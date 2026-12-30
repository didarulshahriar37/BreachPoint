"""Tests for agent.state — AgentState structure and constants."""

from agent.state import APPROVAL_STATUSES, FINDING_STATUSES, AgentState


class TestFindingStatuses:
    def test_all_expected_statuses_present(self):
        assert "confirmed" in FINDING_STATUSES
        assert "potentially_vulnerable" in FINDING_STATUSES
        assert "not_affected" in FINDING_STATUSES
        assert "inconclusive" in FINDING_STATUSES

    def test_is_frozenset(self):
        assert isinstance(FINDING_STATUSES, frozenset)


class TestApprovalStatuses:
    def test_all_expected_statuses_present(self):
        assert "pending" in APPROVAL_STATUSES
        assert "approved" in APPROVAL_STATUSES
        assert "rejected" in APPROVAL_STATUSES


class TestAgentState:
    def test_empty_state_is_valid(self):
        # AgentState is total=False so every field is optional.
        state: AgentState = {}
        assert state == {}

    def test_input_fields_accepted(self):
        state: AgentState = {
            "scan_id": 1,
            "cve_id": "CVE-2021-44228",
            "scan_result": {"hosts": []},
            "messages": [],
            "evidence": {},
        }
        assert state["scan_id"] == 1
        assert state["cve_id"] == "CVE-2021-44228"

    def test_all_declared_keys_assignable(self):
        # Smoke-test that the TypedDict accepts all declared keys without
        # raising a type error at runtime.
        state: AgentState = {
            "scan_id": 42,
            "cve_id": "CVE-2024-1234",
            "scan_result": {},
            "target_info": {"hosts": [], "services": [], "summary": "test"},
            "cve_details": {"description": "test vuln"},
            "affected_conditions": "affects nginx < 1.25",
            "cvss_score": 9.8,
            "target_matches": True,
            "match_reasoning": "version is in range",
            "poc_candidates": [{"url": "https://github.com/x/y", "title": "PoC"}],
            "selected_poc": {"url": "https://github.com/x/y"},
            "poc_analysis": {"compatible": True, "requirements": "python3", "reasoning": "ok"},
            "verification_plan": "run exploit.py --target http://...",
            "approval_status": "pending",
            "verification_result": None,
            "finding_status": "potentially_vulnerable",
            "evidence": {"version_match": True},
            "finding_id": 7,
            "remediation": "Upgrade to nginx 1.25+",
            "error": None,
            "messages": [{"role": "user", "content": "hello"}],
        }
        assert state["finding_status"] == "potentially_vulnerable"
        assert state["cvss_score"] == 9.8

    def test_state_can_be_updated_via_dict_merge(self):
        # Simulate what LangGraph does: merge node output into existing state.
        state: AgentState = {"scan_id": 1, "cve_id": "CVE-2021-44228"}
        node_output = {"target_matches": False, "match_reasoning": "not in range"}
        merged = {**state, **node_output}
        assert merged["scan_id"] == 1
        assert merged["target_matches"] is False
        assert merged["match_reasoning"] == "not in range"

"""Tests for agent.nodes.match_target.

LLM calls are mocked — no real API calls.
"""

from unittest.mock import MagicMock, patch

import pytest

from agent.nodes.match_target import (
    _parse_verdict,
    match_target_node,
    route_after_match,
)
from agent.state import AgentState


# ---------------------------------------------------------------------------
# Shared fixtures
# ---------------------------------------------------------------------------

BASE_STATE: AgentState = {
    "scan_id": 1,
    "cve_id": "CVE-2021-44228",
    "scan_result": {},
    "target_info": {
        "summary": "Target 172.20.0.2: Apache HTTP Server 2.4.49 on port 80"
    },
    "affected_conditions": (
        "Affects Apache HTTP Server versions 2.4.49 and 2.4.50 only. "
        "Requires mod_cgi enabled or CGI scripts to be served. "
        "Version 2.4.51 and later are not affected."
    ),
    "messages": [],
    "evidence": {},
}


def _mock_llm(content: str):
    mock = MagicMock()
    response = MagicMock()
    response.content = content
    mock.invoke.return_value = response
    return mock


# ---------------------------------------------------------------------------
# _parse_verdict
# ---------------------------------------------------------------------------

class TestParseVerdict:
    def test_yes_verdict(self):
        matches, reasoning = _parse_verdict("VERDICT: YES\nVersion 2.4.49 is in the affected range.")
        assert matches is True
        assert "2.4.49" in reasoning

    def test_no_verdict(self):
        matches, reasoning = _parse_verdict("VERDICT: NO\nVersion 2.4.51 is patched.")
        assert matches is False
        assert "patched" in reasoning

    def test_uncertain_verdict(self):
        matches, reasoning = _parse_verdict("VERDICT: UNCERTAIN\nVersion could not be confirmed.")
        assert matches is None

    def test_case_insensitive(self):
        matches, _ = _parse_verdict("verdict: yes\nSome reasoning.")
        assert matches is True

    def test_verdict_with_extra_whitespace(self):
        matches, _ = _parse_verdict("VERDICT :  YES\nReasoning.")
        assert matches is True

    def test_no_verdict_line_returns_none(self):
        matches, raw = _parse_verdict("I think the target is affected based on the version.")
        assert matches is None
        assert len(raw) > 0

    def test_reasoning_stripped(self):
        _, reasoning = _parse_verdict("VERDICT: NO\n\n  Patched version.  ")
        assert reasoning == "Patched version."

    def test_empty_string(self):
        matches, _ = _parse_verdict("")
        assert matches is None


# ---------------------------------------------------------------------------
# match_target_node — YES verdict
# ---------------------------------------------------------------------------

class TestMatchTargetYes:
    def test_target_matches_true_on_yes(self):
        with patch("agent.nodes.match_target.get_llm",
                   return_value=_mock_llm("VERDICT: YES\nVersion 2.4.49 is vulnerable.")):
            result = match_target_node(BASE_STATE)
        assert result["target_matches"] is True

    def test_reasoning_populated(self):
        with patch("agent.nodes.match_target.get_llm",
                   return_value=_mock_llm("VERDICT: YES\nVersion 2.4.49 is vulnerable.")):
            result = match_target_node(BASE_STATE)
        assert len(result["match_reasoning"]) > 0

    def test_evidence_records_verdict(self):
        with patch("agent.nodes.match_target.get_llm",
                   return_value=_mock_llm("VERDICT: YES\nVersion matches.")):
            result = match_target_node(BASE_STATE)
        assert result["evidence"]["target_match_verdict"] == "YES"

    def test_evidence_preserves_prior(self):
        state = {**BASE_STATE, "evidence": {"cve_id": "CVE-2021-44228"}}
        with patch("agent.nodes.match_target.get_llm",
                   return_value=_mock_llm("VERDICT: YES\nMatches.")):
            result = match_target_node(state)
        assert result["evidence"]["cve_id"] == "CVE-2021-44228"


# ---------------------------------------------------------------------------
# match_target_node — NO verdict
# ---------------------------------------------------------------------------

class TestMatchTargetNo:
    def test_target_matches_false_on_no(self):
        with patch("agent.nodes.match_target.get_llm",
                   return_value=_mock_llm("VERDICT: NO\nVersion 2.4.51 is patched.")):
            result = match_target_node(BASE_STATE)
        assert result["target_matches"] is False

    def test_evidence_records_no_verdict(self):
        with patch("agent.nodes.match_target.get_llm",
                   return_value=_mock_llm("VERDICT: NO\nNot affected.")):
            result = match_target_node(BASE_STATE)
        assert result["evidence"]["target_match_verdict"] == "NO"


# ---------------------------------------------------------------------------
# match_target_node — UNCERTAIN verdict
# ---------------------------------------------------------------------------

class TestMatchTargetUncertain:
    def test_target_matches_none_on_uncertain(self):
        with patch("agent.nodes.match_target.get_llm",
                   return_value=_mock_llm("VERDICT: UNCERTAIN\nVersion not confirmed.")):
            result = match_target_node(BASE_STATE)
        assert result["target_matches"] is None

    def test_evidence_records_uncertain_verdict(self):
        with patch("agent.nodes.match_target.get_llm",
                   return_value=_mock_llm("VERDICT: UNCERTAIN\nCannot confirm.")):
            result = match_target_node(BASE_STATE)
        assert result["evidence"]["target_match_verdict"] == "UNCERTAIN"


# ---------------------------------------------------------------------------
# match_target_node — missing/empty inputs
# ---------------------------------------------------------------------------

class TestMatchTargetEmptyInputs:
    def test_empty_conditions_returns_uncertain_no_llm_call(self):
        state = {**BASE_STATE, "affected_conditions": ""}
        result = match_target_node(state)
        assert result["target_matches"] is None
        assert "not available" in result["match_reasoning"].lower()

    def test_missing_conditions_returns_uncertain(self):
        state: AgentState = {
            "scan_id": 1,
            "cve_id": "CVE-2021-44228",
            "scan_result": {},
            "target_info": {"summary": "some target"},
            "messages": [],
            "evidence": {},
        }
        result = match_target_node(state)
        assert result["target_matches"] is None


# ---------------------------------------------------------------------------
# match_target_node — LLM failure
# ---------------------------------------------------------------------------

class TestMatchTargetLLMFailure:
    def test_llm_error_returns_uncertain(self):
        failing_llm = MagicMock()
        failing_llm.invoke.side_effect = RuntimeError("connection refused")
        with patch("agent.nodes.match_target.get_llm", return_value=failing_llm):
            result = match_target_node(BASE_STATE)
        assert result["target_matches"] is None

    def test_llm_error_message_in_reasoning(self):
        failing_llm = MagicMock()
        failing_llm.invoke.side_effect = RuntimeError("connection refused")
        with patch("agent.nodes.match_target.get_llm", return_value=failing_llm):
            result = match_target_node(BASE_STATE)
        assert "UNCERTAIN" in result["match_reasoning"] or "unavailable" in result["match_reasoning"].lower()

    def test_malformed_llm_output_returns_uncertain(self):
        with patch("agent.nodes.match_target.get_llm",
                   return_value=_mock_llm("I cannot determine this.")):
            result = match_target_node(BASE_STATE)
        assert result["target_matches"] is None


# ---------------------------------------------------------------------------
# route_after_match
# ---------------------------------------------------------------------------

class TestRouteAfterMatch:
    def test_false_routes_to_classify(self):
        state: AgentState = {**BASE_STATE, "target_matches": False}
        assert route_after_match(state) == "classify_finding"

    def test_true_routes_to_discover_pocs(self):
        state: AgentState = {**BASE_STATE, "target_matches": True}
        assert route_after_match(state) == "discover_pocs"

    def test_none_routes_to_discover_pocs(self):
        state: AgentState = {**BASE_STATE, "target_matches": None}
        assert route_after_match(state) == "discover_pocs"

    def test_missing_key_routes_to_discover_pocs(self):
        # target_matches not set at all — should still continue
        state: AgentState = {**BASE_STATE}
        state.pop("target_matches", None)
        assert route_after_match(state) == "discover_pocs"

"""Tests for agent.nodes.generate_remediation."""

from unittest.mock import MagicMock, patch

import pytest

from agent.nodes.generate_remediation import (
    _build_prompt,
    _call_llm,
    generate_remediation_node,
)
from agent.state import AgentState


BASE: AgentState = {
    "scan_id": 1,
    "cve_id": "CVE-2021-44228",
    "finding_id": 7,
    "finding_status": "potentially_vulnerable",
    "cvss_score": 10.0,
    "cve_details": {
        "id": "CVE-2021-44228",
        "description": "Apache Log4j2 2.0-beta9 through 2.15.0 JNDI RCE.",
        "cvss_v3_score": 10.0,
        "cvss_v3_severity": "CRITICAL",
    },
    "messages": [],
    "evidence": {},
}


def _mock_llm(content: str):
    mock = MagicMock()
    response = MagicMock()
    response.content = content
    mock.invoke.return_value = response
    return mock


def _noop_db():
    """Patch both DB helpers so no real DB calls happen."""
    return patch.multiple(
        "agent.nodes.generate_remediation",
        _update_finding=MagicMock(),
        _emit_completion_event=MagicMock(),
    )


# ---------------------------------------------------------------------------
# _build_prompt
# ---------------------------------------------------------------------------

class TestBuildPrompt:
    def test_contains_cve_id(self):
        assert "CVE-2021-44228" in _build_prompt(BASE)

    def test_contains_severity(self):
        assert "CRITICAL" in _build_prompt(BASE)

    def test_contains_description(self):
        assert "Log4j2" in _build_prompt(BASE)

    def test_contains_finding_status(self):
        assert "potentially_vulnerable" in _build_prompt(BASE)

    def test_falls_back_to_affected_conditions_when_no_description(self):
        state = {
            **BASE,
            "cve_details": {},
            "affected_conditions": "Affects Log4j 2.x before 2.15.0",
        }
        prompt = _build_prompt(state)
        assert "2.15.0" in prompt


# ---------------------------------------------------------------------------
# _call_llm
# ---------------------------------------------------------------------------

class TestCallLLM:
    def test_not_affected_skips_llm(self):
        state = {**BASE, "finding_status": "not_affected"}
        result = _call_llm(state)
        assert "not affected" in result.lower()
        assert "No remediation" in result

    def test_returns_llm_content(self):
        with patch("agent.nodes.generate_remediation.get_llm",
                   return_value=_mock_llm("1. Upgrade to Log4j 2.17.1.")):
            result = _call_llm(BASE)
        assert "Upgrade" in result

    def test_llm_failure_returns_fallback(self):
        failing_llm = MagicMock()
        failing_llm.invoke.side_effect = RuntimeError("network error")
        with patch("agent.nodes.generate_remediation.get_llm", return_value=failing_llm):
            result = _call_llm(BASE)
        assert "CVE-2021-44228" in result
        assert len(result) > 0


# ---------------------------------------------------------------------------
# generate_remediation_node
# ---------------------------------------------------------------------------

class TestGenerateRemediationNode:
    def test_returns_remediation_key(self):
        with patch("agent.nodes.generate_remediation.get_llm",
                   return_value=_mock_llm("1. Upgrade Log4j.")):
            with _noop_db():
                result = generate_remediation_node(BASE)
        assert "remediation" in result

    def test_remediation_non_empty(self):
        with patch("agent.nodes.generate_remediation.get_llm",
                   return_value=_mock_llm("1. Upgrade Log4j to 2.17.1.")):
            with _noop_db():
                result = generate_remediation_node(BASE)
        assert len(result["remediation"]) > 0

    def test_calls_update_finding(self):
        mock_update = MagicMock()
        with patch("agent.nodes.generate_remediation.get_llm",
                   return_value=_mock_llm("1. Patch now.")):
            with patch("agent.nodes.generate_remediation._update_finding", mock_update):
                with patch("agent.nodes.generate_remediation._emit_completion_event", MagicMock()):
                    generate_remediation_node(BASE)
        mock_update.assert_called_once()
        _, remediation_arg = mock_update.call_args[0]
        assert "Patch" in remediation_arg

    def test_calls_emit_completion_event(self):
        mock_emit = MagicMock()
        with patch("agent.nodes.generate_remediation.get_llm",
                   return_value=_mock_llm("1. Patch.")):
            with patch("agent.nodes.generate_remediation._update_finding", MagicMock()):
                with patch("agent.nodes.generate_remediation._emit_completion_event", mock_emit):
                    generate_remediation_node(BASE)
        mock_emit.assert_called_once()

    def test_not_affected_no_llm_call(self):
        state = {**BASE, "finding_status": "not_affected"}
        mock_get_llm = MagicMock()
        with patch("agent.nodes.generate_remediation.get_llm", mock_get_llm):
            with _noop_db():
                result = generate_remediation_node(state)
        mock_get_llm.assert_not_called()
        assert "not affected" in result["remediation"].lower()

    def test_llm_failure_still_returns_remediation(self):
        failing_llm = MagicMock()
        failing_llm.invoke.side_effect = RuntimeError("timeout")
        with patch("agent.nodes.generate_remediation.get_llm", return_value=failing_llm):
            with _noop_db():
                result = generate_remediation_node(BASE)
        assert len(result["remediation"]) > 0


# ---------------------------------------------------------------------------
# _update_finding — DB interactions
# ---------------------------------------------------------------------------

class TestUpdateFinding:
    def test_no_finding_id_is_noop(self):
        from agent.nodes.generate_remediation import _update_finding
        # Should not raise even with no DB
        _update_finding({}, "some remediation")

    def test_db_exception_does_not_raise(self):
        from agent.nodes.generate_remediation import _update_finding

        mock_session = MagicMock()
        mock_session.__enter__ = MagicMock(return_value=mock_session)
        mock_session.__exit__ = MagicMock(return_value=False)
        mock_session.get.side_effect = Exception("DB down")

        with patch.dict("sys.modules", {
            "app.core.config": MagicMock(settings=MagicMock()),
            "app.database": MagicMock(engine=MagicMock()),
            "app.models.finding": MagicMock(Finding=MagicMock()),
            "sqlmodel": MagicMock(Session=MagicMock(return_value=mock_session)),
        }):
            # Must not raise
            _update_finding({"finding_id": 7}, "remediation text")


# ---------------------------------------------------------------------------
# _emit_completion_event — DB interactions
# ---------------------------------------------------------------------------

class TestEmitCompletionEvent:
    def test_no_scan_id_is_noop(self):
        from agent.nodes.generate_remediation import _emit_completion_event
        _emit_completion_event({})

    def test_db_exception_does_not_raise(self):
        from agent.nodes.generate_remediation import _emit_completion_event

        mock_session = MagicMock()
        mock_session.__enter__ = MagicMock(return_value=mock_session)
        mock_session.__exit__ = MagicMock(return_value=False)
        mock_session.add.side_effect = Exception("DB down")

        with patch.dict("sys.modules", {
            "app.core.config": MagicMock(settings=MagicMock()),
            "app.database": MagicMock(engine=MagicMock()),
            "app.models.scan_event": MagicMock(ScanEvent=MagicMock()),
            "sqlmodel": MagicMock(Session=MagicMock(return_value=mock_session)),
        }):
            _emit_completion_event({"scan_id": 1, "finding_status": "confirmed"})

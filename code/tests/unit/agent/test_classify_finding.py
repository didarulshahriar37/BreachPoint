"""Tests for agent.nodes.classify_finding."""

from unittest.mock import MagicMock, patch

import pytest

from agent.nodes.classify_finding import _derive_status, classify_finding_node
from agent.state import AgentState, FINDING_STATUSES


BASE: AgentState = {
    "scan_id": 42,
    "cve_id": "CVE-2021-44228",
    "scan_result": {},
    "messages": [],
    "evidence": {"cvss_v3_score": 10.0},
    "cvss_score": 10.0,
}


# ---------------------------------------------------------------------------
# _derive_status
# ---------------------------------------------------------------------------

class TestDeriveStatus:
    def test_error_gives_inconclusive(self):
        assert _derive_status({**BASE, "error": "something went wrong"}) == "inconclusive"

    def test_verification_result_gives_confirmed(self):
        assert _derive_status({**BASE, "verification_result": {"success": True}}) == "confirmed"

    def test_target_matches_false_gives_not_affected(self):
        assert _derive_status({**BASE, "target_matches": False}) == "not_affected"

    def test_target_matches_true_gives_potentially_vulnerable(self):
        assert _derive_status({**BASE, "target_matches": True}) == "potentially_vulnerable"

    def test_target_matches_none_gives_inconclusive(self):
        assert _derive_status({**BASE, "target_matches": None}) == "inconclusive"

    def test_no_signals_gives_inconclusive(self):
        assert _derive_status({}) == "inconclusive"

    def test_error_takes_priority_over_verification(self):
        # error beats everything
        s = {**BASE, "error": "fail", "verification_result": {"success": True}}
        assert _derive_status(s) == "inconclusive"


# ---------------------------------------------------------------------------
# classify_finding_node — DB write mocked out
# ---------------------------------------------------------------------------

def _mock_db_write(finding_id: int = 7):
    """Patch _write_finding to return a fake ID without touching the DB."""
    return patch(
        "agent.nodes.classify_finding._write_finding",
        return_value=finding_id,
    )


class TestClassifyFindingNode:
    def test_returns_finding_status(self):
        with _mock_db_write():
            result = classify_finding_node({**BASE, "target_matches": True})
        assert result["finding_status"] == "potentially_vulnerable"

    def test_returns_finding_id_from_db(self):
        with _mock_db_write(finding_id=99):
            result = classify_finding_node(BASE)
        assert result["finding_id"] == 99

    def test_preserves_evidence(self):
        state = {**BASE, "target_matches": False, "evidence": {"cve_id": "CVE-2021-44228"}}
        with _mock_db_write():
            result = classify_finding_node(state)
        assert result["evidence"]["cve_id"] == "CVE-2021-44228"

    def test_explicit_finding_status_honoured(self):
        # If routing already set finding_status, that takes precedence
        state = {**BASE, "finding_status": "not_affected"}
        with _mock_db_write():
            result = classify_finding_node(state)
        assert result["finding_status"] == "not_affected"

    def test_all_valid_statuses_accepted(self):
        for status in FINDING_STATUSES:
            state = {**BASE, "finding_status": status}
            with _mock_db_write():
                result = classify_finding_node(state)
            assert result["finding_status"] == status

    def test_invalid_status_replaced_with_inconclusive(self):
        state = {**BASE, "finding_status": "bogus_status"}
        with _mock_db_write():
            result = classify_finding_node(state)
        assert result["finding_status"] == "inconclusive"

    def test_db_failure_returns_none_finding_id(self):
        with patch("agent.nodes.classify_finding._write_finding", return_value=None):
            result = classify_finding_node(BASE)
        assert result["finding_id"] is None
        # Node still returns a valid finding_status despite DB failure
        assert result["finding_status"] in FINDING_STATUSES


# ---------------------------------------------------------------------------
# _write_finding — isolated DB tests (fully mocked)
# ---------------------------------------------------------------------------

class TestWriteFinding:
    def test_no_scan_id_returns_none(self):
        from agent.nodes.classify_finding import _write_finding
        result = _write_finding({}, "potentially_vulnerable")
        assert result is None

    def test_db_exception_returns_none(self):
        from agent.nodes.classify_finding import _write_finding

        mock_session_cls = MagicMock()
        mock_session_cls.return_value.__enter__.return_value.add.side_effect = Exception("DB down")

        with patch.dict("sys.modules", {
            "app.core.config": MagicMock(settings=MagicMock()),
            "app.database": MagicMock(engine=MagicMock()),
            "app.models.finding": MagicMock(Finding=MagicMock()),
            "sqlmodel": MagicMock(Session=mock_session_cls),
        }):
            result = _write_finding({"scan_id": 1}, "inconclusive")
        assert result is None

    def test_successful_write_returns_id(self):
        from agent.nodes.classify_finding import _write_finding

        mock_finding = MagicMock()
        mock_finding.id = 55
        MockFinding = MagicMock(return_value=mock_finding)

        mock_session = MagicMock()
        mock_session.__enter__ = MagicMock(return_value=mock_session)
        mock_session.__exit__ = MagicMock(return_value=False)
        mock_session.refresh.side_effect = lambda obj: None

        with patch.dict("sys.modules", {
            "app.core.config": MagicMock(settings=MagicMock()),
            "app.database": MagicMock(engine=MagicMock()),
            "app.models.finding": MagicMock(Finding=MockFinding),
            "sqlmodel": MagicMock(Session=MagicMock(return_value=mock_session)),
        }):
            result = _write_finding({"scan_id": 1, "cvss_score": 9.8, "evidence": {}}, "confirmed")
        assert result == 55

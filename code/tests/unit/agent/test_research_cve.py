"""Tests for agent.nodes.research_cve.

NVD HTTP calls are mocked via pytest-httpx.
LLM calls are mocked via unittest.mock.
"""

import os
from unittest.mock import MagicMock, patch

import pytest
from pytest_httpx import HTTPXMock

from agent.nodes.research_cve import research_cve_node, _build_user_message
from agent.state import AgentState


# ---------------------------------------------------------------------------
# Shared fixtures
# ---------------------------------------------------------------------------

MINIMAL_STATE: AgentState = {
    "scan_id": 1,
    "cve_id": "CVE-2021-44228",
    "scan_result": {},
    "target_info": {"summary": "Target 127.0.0.1: OWASP Juice Shop 17.1.1 on port 3000"},
    "messages": [],
    "evidence": {},
}

NVD_RESPONSE = {
    "resultsPerPage": 1,
    "totalResults": 1,
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2021-44228",
                "published": "2021-12-10T10:15:09.143",
                "lastModified": "2024-08-11T00:00:00.000",
                "vulnStatus": "Analyzed",
                "descriptions": [
                    {"lang": "en", "value": "Apache Log4j2 2.0-beta9 through 2.15.0 JNDI RCE."}
                ],
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "type": "Primary",
                            "cvssData": {
                                "baseScore": 10.0,
                                "baseSeverity": "CRITICAL",
                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                            },
                        }
                    ]
                },
                "weaknesses": [
                    {"description": [{"lang": "en", "value": "CWE-917"}]}
                ],
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {"vulnerable": True, "criteria": "cpe:2.3:a:apache:log4j:*"}
                                ]
                            }
                        ]
                    }
                ],
                "references": [],
            }
        }
    ],
}


def _mock_llm(content: str = "Affects Apache Log4j2 versions 2.0-beta9 through 2.14.1."):
    """Return a mock LLM whose invoke() returns a message with given content."""
    mock = MagicMock()
    response = MagicMock()
    response.content = content
    mock.invoke.return_value = response
    return mock


# ---------------------------------------------------------------------------
# Happy path
# ---------------------------------------------------------------------------

class TestResearchCVEHappyPath:
    def test_returns_cve_details(self, httpx_mock: HTTPXMock):
        httpx_mock.add_response(json=NVD_RESPONSE)
        with patch("agent.nodes.research_cve.get_llm", return_value=_mock_llm()):
            result = research_cve_node(MINIMAL_STATE)
        assert result["cve_details"]["id"] == "CVE-2021-44228"

    def test_returns_affected_conditions_from_llm(self, httpx_mock: HTTPXMock):
        httpx_mock.add_response(json=NVD_RESPONSE)
        with patch("agent.nodes.research_cve.get_llm",
                   return_value=_mock_llm("Affects Log4j2 2.0-beta9 to 2.14.1.")):
            result = research_cve_node(MINIMAL_STATE)
        assert "Log4j2" in result["affected_conditions"]

    def test_returns_cvss_score(self, httpx_mock: HTTPXMock):
        httpx_mock.add_response(json=NVD_RESPONSE)
        with patch("agent.nodes.research_cve.get_llm", return_value=_mock_llm()):
            result = research_cve_node(MINIMAL_STATE)
        assert result["cvss_score"] == 10.0

    def test_no_error_on_success(self, httpx_mock: HTTPXMock):
        httpx_mock.add_response(json=NVD_RESPONSE)
        with patch("agent.nodes.research_cve.get_llm", return_value=_mock_llm()):
            result = research_cve_node(MINIMAL_STATE)
        assert result.get("error") is None

    def test_evidence_accumulates_cvss(self, httpx_mock: HTTPXMock):
        httpx_mock.add_response(json=NVD_RESPONSE)
        with patch("agent.nodes.research_cve.get_llm", return_value=_mock_llm()):
            result = research_cve_node(MINIMAL_STATE)
        assert result["evidence"]["cvss_v3_score"] == 10.0
        assert result["evidence"]["cvss_v3_severity"] == "CRITICAL"

    def test_evidence_preserves_prior_evidence(self, httpx_mock: HTTPXMock):
        state = {**MINIMAL_STATE, "evidence": {"prior_key": "prior_value"}}
        httpx_mock.add_response(json=NVD_RESPONSE)
        with patch("agent.nodes.research_cve.get_llm", return_value=_mock_llm()):
            result = research_cve_node(state)
        assert result["evidence"]["prior_key"] == "prior_value"

    def test_cwe_ids_in_evidence(self, httpx_mock: HTTPXMock):
        httpx_mock.add_response(json=NVD_RESPONSE)
        with patch("agent.nodes.research_cve.get_llm", return_value=_mock_llm()):
            result = research_cve_node(MINIMAL_STATE)
        assert "CWE-917" in result["evidence"]["cwe_ids"]


# ---------------------------------------------------------------------------
# NVD failure — sets error, graph will route to classify_finding
# ---------------------------------------------------------------------------

class TestResearchCVENVDFailure:
    def test_nvd_404_sets_error(self, httpx_mock: HTTPXMock):
        httpx_mock.add_response(
            json={"resultsPerPage": 0, "totalResults": 0, "vulnerabilities": []}
        )
        result = research_cve_node(MINIMAL_STATE)
        assert result.get("error") is not None
        assert "NVD" in result["error"]

    def test_nvd_500_sets_error(self, httpx_mock: HTTPXMock):
        httpx_mock.add_response(status_code=500)
        result = research_cve_node(MINIMAL_STATE)
        assert result.get("error") is not None

    def test_empty_cve_id_sets_error(self):
        state = {**MINIMAL_STATE, "cve_id": ""}
        result = research_cve_node(state)
        assert result.get("error") is not None
        assert result["cve_details"] == {}

    def test_missing_cve_id_sets_error(self):
        state: AgentState = {
            "scan_id": 1,
            "scan_result": {},
            "messages": [],
            "evidence": {},
        }
        result = research_cve_node(state)
        assert result.get("error") is not None


# ---------------------------------------------------------------------------
# LLM failure — falls back to NVD description, no error set
# ---------------------------------------------------------------------------

class TestResearchCVELLMFailure:
    def test_llm_error_falls_back_to_description(self, httpx_mock: HTTPXMock):
        httpx_mock.add_response(json=NVD_RESPONSE)
        failing_llm = MagicMock()
        failing_llm.invoke.side_effect = RuntimeError("LLM unavailable")
        with patch("agent.nodes.research_cve.get_llm", return_value=failing_llm):
            result = research_cve_node(MINIMAL_STATE)
        # Falls back to NVD description — no error key set
        assert result.get("error") is None
        # affected_conditions is the raw NVD description
        assert "Log4j" in result["affected_conditions"]


# ---------------------------------------------------------------------------
# _build_user_message helper
# ---------------------------------------------------------------------------

class TestBuildUserMessage:
    def _make_cve_details(self):
        return {
            "id": "CVE-2021-44228",
            "vuln_status": "Analyzed",
            "published": "2021-12-10",
            "description": "Apache Log4j2 RCE vulnerability.",
            "cvss_v3_score": 10.0,
            "cvss_v3_severity": "CRITICAL",
            "cwe_ids": ["CWE-917"],
            "affected_cpes": ["cpe:2.3:a:apache:log4j:*"],
        }

    def test_contains_cve_id(self):
        msg = _build_user_message(self._make_cve_details())
        assert "CVE-2021-44228" in msg

    def test_contains_description(self):
        msg = _build_user_message(self._make_cve_details())
        assert "Log4j2 RCE" in msg

    def test_contains_cwe(self):
        msg = _build_user_message(self._make_cve_details())
        assert "CWE-917" in msg

    def test_contains_cpe_sample(self):
        msg = _build_user_message(self._make_cve_details())
        assert "cpe:2.3:a:apache:log4j" in msg

    def test_truncates_long_cpe_list(self):
        details = self._make_cve_details()
        details["affected_cpes"] = [f"cpe:2.3:a:vendor:product:{i}" for i in range(20)]
        msg = _build_user_message(details)
        assert "and 10 more" in msg

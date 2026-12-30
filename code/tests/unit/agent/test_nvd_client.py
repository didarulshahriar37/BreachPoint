"""Tests for agent.tools.nvd_client.

All HTTP calls are mocked via pytest-httpx — no real network calls.
"""

import json
import pytest
from pytest_httpx import HTTPXMock

from agent.tools.nvd_client import (
    NVDError,
    _cwe_ids,
    _affected_cpes,
    _cvss_v3_score,
    _cvss_v3_severity,
    _english_description,
    _references,
    get_cve,
)


# ---------------------------------------------------------------------------
# Realistic NVD fixture (Log4Shell shape, trimmed for tests)
# ---------------------------------------------------------------------------

LOG4SHELL_RAW = {
    "id": "CVE-2021-44228",
    "published": "2021-12-10T10:15:09.143",
    "lastModified": "2024-08-11T19:33:44.513",
    "vulnStatus": "Analyzed",
    "descriptions": [
        {"lang": "en", "value": "Apache Log4j2 2.0-beta9 through 2.15.0 JNDI RCE."},
        {"lang": "es", "value": "Descripción en español."},
    ],
    "metrics": {
        "cvssMetricV31": [
            {
                "source": "nvd@nist.gov",
                "type": "Primary",
                "cvssData": {
                    "version": "3.1",
                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                    "baseScore": 10.0,
                    "baseSeverity": "CRITICAL",
                },
            }
        ]
    },
    "weaknesses": [
        {
            "source": "nvd@nist.gov",
            "type": "Secondary",
            "description": [
                {"lang": "en", "value": "CWE-20"},
                {"lang": "en", "value": "CWE-917"},
            ],
        }
    ],
    "configurations": [
        {
            "nodes": [
                {
                    "cpeMatch": [
                        {
                            "vulnerable": True,
                            "criteria": "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*",
                        },
                        {
                            "vulnerable": False,  # hardware — must be excluded
                            "criteria": "cpe:2.3:h:some:hardware:*:*:*:*:*:*:*:*",
                        },
                    ]
                }
            ]
        }
    ],
    "references": [
        {"url": "https://logging.apache.org/log4j/2.x/security.html", "tags": ["Vendor Advisory"]},
        {"url": "https://github.com/apache/logging-log4j2", "tags": ["Product"]},
    ],
}

LOG4SHELL_RESPONSE = {
    "resultsPerPage": 1,
    "startIndex": 0,
    "totalResults": 1,
    "vulnerabilities": [{"cve": LOG4SHELL_RAW}],
}

NOT_FOUND_RESPONSE = {
    "resultsPerPage": 0,
    "startIndex": 0,
    "totalResults": 0,
    "vulnerabilities": [],
}


# ---------------------------------------------------------------------------
# get_cve — happy path
# ---------------------------------------------------------------------------

class TestGetCVEHappyPath:
    def test_returns_dict(self, httpx_mock: HTTPXMock):
        httpx_mock.add_response(json=LOG4SHELL_RESPONSE)
        result = get_cve("CVE-2021-44228")
        assert isinstance(result, dict)

    def test_id_field(self, httpx_mock: HTTPXMock):
        httpx_mock.add_response(json=LOG4SHELL_RESPONSE)
        result = get_cve("CVE-2021-44228")
        assert result["id"] == "CVE-2021-44228"

    def test_description_english_only(self, httpx_mock: HTTPXMock):
        httpx_mock.add_response(json=LOG4SHELL_RESPONSE)
        result = get_cve("CVE-2021-44228")
        assert "Log4j2" in result["description"]
        assert "español" not in result["description"]

    def test_cvss_v3_score(self, httpx_mock: HTTPXMock):
        httpx_mock.add_response(json=LOG4SHELL_RESPONSE)
        result = get_cve("CVE-2021-44228")
        assert result["cvss_v3_score"] == 10.0

    def test_cvss_v3_severity(self, httpx_mock: HTTPXMock):
        httpx_mock.add_response(json=LOG4SHELL_RESPONSE)
        result = get_cve("CVE-2021-44228")
        assert result["cvss_v3_severity"] == "CRITICAL"

    def test_cvss_v3_vector(self, httpx_mock: HTTPXMock):
        httpx_mock.add_response(json=LOG4SHELL_RESPONSE)
        result = get_cve("CVE-2021-44228")
        assert result["cvss_v3_vector"].startswith("CVSS:3.1")

    def test_cwe_ids_extracted(self, httpx_mock: HTTPXMock):
        httpx_mock.add_response(json=LOG4SHELL_RESPONSE)
        result = get_cve("CVE-2021-44228")
        assert "CWE-20" in result["cwe_ids"]
        assert "CWE-917" in result["cwe_ids"]

    def test_affected_cpes_only_vulnerable(self, httpx_mock: HTTPXMock):
        httpx_mock.add_response(json=LOG4SHELL_RESPONSE)
        result = get_cve("CVE-2021-44228")
        # Only vulnerable=True CPE should be included
        assert "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*" in result["affected_cpes"]
        assert "cpe:2.3:h:some:hardware:*:*:*:*:*:*:*:*" not in result["affected_cpes"]

    def test_references_returned(self, httpx_mock: HTTPXMock):
        httpx_mock.add_response(json=LOG4SHELL_RESPONSE)
        result = get_cve("CVE-2021-44228")
        assert len(result["references"]) == 2
        assert result["references"][0]["url"] == "https://logging.apache.org/log4j/2.x/security.html"

    def test_raw_field_present(self, httpx_mock: HTTPXMock):
        httpx_mock.add_response(json=LOG4SHELL_RESPONSE)
        result = get_cve("CVE-2021-44228")
        assert result["raw"] == LOG4SHELL_RAW

    def test_cve_id_uppercased(self, httpx_mock: HTTPXMock):
        httpx_mock.add_response(json=LOG4SHELL_RESPONSE)
        # lowercase input should be normalised
        result = get_cve("cve-2021-44228")
        assert result["id"] == "CVE-2021-44228"

    def test_published_date_present(self, httpx_mock: HTTPXMock):
        httpx_mock.add_response(json=LOG4SHELL_RESPONSE)
        result = get_cve("CVE-2021-44228")
        assert "2021-12-10" in result["published"]


# ---------------------------------------------------------------------------
# get_cve — CVE not found
# ---------------------------------------------------------------------------

class TestGetCVENotFound:
    def test_raises_nvd_error(self, httpx_mock: HTTPXMock):
        httpx_mock.add_response(json=NOT_FOUND_RESPONSE)
        with pytest.raises(NVDError, match="not found"):
            get_cve("CVE-9999-99999")


# ---------------------------------------------------------------------------
# get_cve — HTTP errors
# ---------------------------------------------------------------------------

class TestGetCVEHTTPErrors:
    def test_500_raises_nvd_error(self, httpx_mock: HTTPXMock):
        httpx_mock.add_response(status_code=500)
        with pytest.raises(NVDError, match="HTTP 500"):
            get_cve("CVE-2021-44228")

    def test_non_json_response_raises(self, httpx_mock: HTTPXMock):
        httpx_mock.add_response(content=b"<html>not json</html>", status_code=200)
        with pytest.raises(NVDError):
            get_cve("CVE-2021-44228")

    def test_rate_limit_then_success(self, httpx_mock: HTTPXMock):
        """429 on first attempt, 200 on second — should succeed."""
        import agent.tools.nvd_client as nvd_module
        # Patch sleep so test doesn't actually wait
        original_sleep = nvd_module.time.sleep
        nvd_module.time.sleep = lambda s: None
        try:
            httpx_mock.add_response(status_code=429)
            httpx_mock.add_response(json=LOG4SHELL_RESPONSE)
            result = get_cve("CVE-2021-44228")
            assert result["id"] == "CVE-2021-44228"
        finally:
            nvd_module.time.sleep = original_sleep


# ---------------------------------------------------------------------------
# Normalisation helpers — unit tested in isolation
# ---------------------------------------------------------------------------

class TestNormalisationHelpers:
    def test_english_description_prefers_en(self):
        raw = {
            "descriptions": [
                {"lang": "es", "value": "Spanish"},
                {"lang": "en", "value": "English"},
            ]
        }
        assert _english_description(raw) == "English"

    def test_english_description_empty_fallback(self):
        assert _english_description({}) == ""

    def test_cvss_v3_score_primary_preferred(self):
        raw = {
            "metrics": {
                "cvssMetricV31": [
                    {"source": "other", "type": "Secondary",
                     "cvssData": {"baseScore": 7.5}},
                    {"source": "nvd@nist.gov", "type": "Primary",
                     "cvssData": {"baseScore": 10.0}},
                ]
            }
        }
        assert _cvss_v3_score(raw) == 10.0

    def test_cvss_v3_score_none_when_missing(self):
        assert _cvss_v3_score({}) is None

    def test_cvss_v3_severity_uppercase(self):
        raw = {
            "metrics": {
                "cvssMetricV31": [
                    {"type": "Primary", "cvssData": {"baseSeverity": "critical"}}
                ]
            }
        }
        assert _cvss_v3_severity(raw) == "CRITICAL"

    def test_cwe_ids_deduplication(self):
        raw = {
            "weaknesses": [
                {"description": [{"lang": "en", "value": "CWE-20"}]},
                {"description": [{"lang": "en", "value": "CWE-20"},   # duplicate
                                  {"lang": "en", "value": "CWE-79"}]},
            ]
        }
        ids = _cwe_ids(raw)
        assert ids.count("CWE-20") == 1
        assert "CWE-79" in ids

    def test_cwe_ids_ignores_non_cwe(self):
        raw = {
            "weaknesses": [
                {"description": [{"lang": "en", "value": "NVD-CWE-Other"}]}
            ]
        }
        ids = _cwe_ids(raw)
        assert ids == []

    def test_affected_cpes_vulnerable_only(self):
        raw = {
            "configurations": [
                {
                    "nodes": [
                        {
                            "cpeMatch": [
                                {"vulnerable": True, "criteria": "cpe:2.3:a:good:product:1.0"},
                                {"vulnerable": False, "criteria": "cpe:2.3:h:hw:device:-"},
                            ]
                        }
                    ]
                }
            ]
        }
        cpes = _affected_cpes(raw)
        assert "cpe:2.3:a:good:product:1.0" in cpes
        assert "cpe:2.3:h:hw:device:-" not in cpes

    def test_references_structure(self):
        raw = {
            "references": [
                {"url": "https://example.com", "tags": ["Vendor Advisory"]},
                {"url": "https://other.com"},
            ]
        }
        refs = _references(raw)
        assert refs[0]["url"] == "https://example.com"
        assert refs[0]["tags"] == ["Vendor Advisory"]
        assert refs[1]["tags"] == []

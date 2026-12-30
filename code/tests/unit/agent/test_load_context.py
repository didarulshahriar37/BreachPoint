"""Tests for agent.nodes.load_context.

No network, no DB, no nmap — pure data-shaping logic.
"""

import pytest

from agent.nodes.load_context import (
    _build_summary,
    _extract_tech_names,
    load_context_node,
)
from agent.state import AgentState


# ---------------------------------------------------------------------------
# Shared fixtures
# ---------------------------------------------------------------------------

def _make_state(scan_result: dict) -> AgentState:
    return {
        "scan_id": 1,
        "cve_id": "CVE-2021-44228",
        "scan_result": scan_result,
        "messages": [],
        "evidence": {},
    }


JUICE_SHOP_RESULT = {
    "scan_id": "abc-123",
    "target": "172.20.0.2",
    "target_type": "ip",
    "status": "completed",
    "hosts": [
        {
            "ip": "172.20.0.2",
            "hostname": "juice-shop",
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
                    "product_source": "http_fingerprint",
                    "http": {
                        "url": "http://172.20.0.2:3000/",
                        "final_url": "http://172.20.0.2:3000/",
                        "status_code": 200,
                        "title": "OWASP Juice Shop",
                        "technologies": [
                            {"name": "OWASP Juice Shop", "category": "web-application",
                             "version": "17.1.1", "confidence": 100, "evidence": []},
                            {"name": "Angular", "category": "js-framework",
                             "version": "17.0.0", "confidence": 80, "evidence": []},
                            {"name": "Express", "category": "web-framework",
                             "version": None, "confidence": 70, "evidence": []},
                            {"name": "Node.js", "category": "runtime",
                             "version": None, "confidence": 50, "evidence": []},
                        ],
                    },
                }
            ],
        }
    ],
    "errors": [],
}

MULTI_SERVICE_RESULT = {
    "scan_id": "xyz-456",
    "target": "10.0.0.1",
    "target_type": "ip",
    "status": "completed",
    "hosts": [
        {
            "ip": "10.0.0.1",
            "hostname": None,
            "state": "up",
            "services": [
                {
                    "port": 80,
                    "protocol": "tcp",
                    "state": "open",
                    "service": "http",
                    "product": "Apache HTTP Server",
                    "version": "2.4.51",
                    "cpe": ["cpe:/a:apache:http_server:2.4.51"],
                    "http": None,
                },
                {
                    "port": 443,
                    "protocol": "tcp",
                    "state": "open",
                    "service": "https",
                    "product": "Apache HTTP Server",
                    "version": "2.4.51",
                    "cpe": ["cpe:/a:apache:http_server:2.4.51"],
                    "http": None,
                },
                {
                    "port": 22,
                    "protocol": "tcp",
                    "state": "closed",   # closed — should be excluded
                    "service": "ssh",
                    "product": "OpenSSH",
                    "version": "8.9",
                    "cpe": [],
                    "http": None,
                },
            ],
        }
    ],
    "errors": [],
}


# ---------------------------------------------------------------------------
# load_context_node — happy path
# ---------------------------------------------------------------------------

class TestLoadContextHappyPath:
    def test_returns_target_info_key(self):
        result = load_context_node(_make_state(JUICE_SHOP_RESULT))
        assert "target_info" in result

    def test_no_error_on_success(self):
        result = load_context_node(_make_state(JUICE_SHOP_RESULT))
        assert result.get("error") is None

    def test_target_value_preserved(self):
        result = load_context_node(_make_state(JUICE_SHOP_RESULT))
        assert result["target_info"]["target"] == "172.20.0.2"

    def test_hosts_list_populated(self):
        result = load_context_node(_make_state(JUICE_SHOP_RESULT))
        assert len(result["target_info"]["hosts"]) == 1

    def test_host_ip_extracted(self):
        result = load_context_node(_make_state(JUICE_SHOP_RESULT))
        assert result["target_info"]["hosts"][0]["ip"] == "172.20.0.2"

    def test_host_hostname_extracted(self):
        result = load_context_node(_make_state(JUICE_SHOP_RESULT))
        assert result["target_info"]["hosts"][0]["hostname"] == "juice-shop"

    def test_flat_services_list_populated(self):
        result = load_context_node(_make_state(JUICE_SHOP_RESULT))
        assert len(result["target_info"]["services"]) == 1

    def test_service_port_correct(self):
        result = load_context_node(_make_state(JUICE_SHOP_RESULT))
        svc = result["target_info"]["services"][0]
        assert svc["port"] == 3000

    def test_service_product_correct(self):
        result = load_context_node(_make_state(JUICE_SHOP_RESULT))
        svc = result["target_info"]["services"][0]
        assert svc["product"] == "OWASP Juice Shop"

    def test_service_version_correct(self):
        result = load_context_node(_make_state(JUICE_SHOP_RESULT))
        svc = result["target_info"]["services"][0]
        assert svc["version"] == "17.1.1"

    def test_technologies_extracted_from_http(self):
        result = load_context_node(_make_state(JUICE_SHOP_RESULT))
        svc = result["target_info"]["services"][0]
        assert "OWASP Juice Shop" in svc["technologies"]
        assert "Angular" in svc["technologies"]
        assert "Express" in svc["technologies"]

    def test_summary_contains_product(self):
        result = load_context_node(_make_state(JUICE_SHOP_RESULT))
        assert "OWASP Juice Shop" in result["target_info"]["summary"]

    def test_summary_contains_version(self):
        result = load_context_node(_make_state(JUICE_SHOP_RESULT))
        assert "17.1.1" in result["target_info"]["summary"]

    def test_summary_contains_port(self):
        result = load_context_node(_make_state(JUICE_SHOP_RESULT))
        assert "3000" in result["target_info"]["summary"]

    def test_summary_contains_target(self):
        result = load_context_node(_make_state(JUICE_SHOP_RESULT))
        assert "172.20.0.2" in result["target_info"]["summary"]


# ---------------------------------------------------------------------------
# load_context_node — multi-service and CPE
# ---------------------------------------------------------------------------

class TestLoadContextMultiService:
    def test_only_open_services_included(self):
        result = load_context_node(_make_state(MULTI_SERVICE_RESULT))
        # port 22 is closed — must be excluded
        ports = [s["port"] for s in result["target_info"]["services"]]
        assert 22 not in ports
        assert 80 in ports
        assert 443 in ports

    def test_cpe_list_preserved(self):
        result = load_context_node(_make_state(MULTI_SERVICE_RESULT))
        svc = next(s for s in result["target_info"]["services"] if s["port"] == 80)
        assert "cpe:/a:apache:http_server:2.4.51" in svc["cpe"]

    def test_service_host_field_set(self):
        result = load_context_node(_make_state(MULTI_SERVICE_RESULT))
        for svc in result["target_info"]["services"]:
            assert svc["host"] == "10.0.0.1"

    def test_flat_services_count_matches_open_ports(self):
        result = load_context_node(_make_state(MULTI_SERVICE_RESULT))
        assert len(result["target_info"]["services"]) == 2


# ---------------------------------------------------------------------------
# load_context_node — error cases
# ---------------------------------------------------------------------------

class TestLoadContextErrors:
    def test_empty_scan_result_sets_error(self):
        result = load_context_node(_make_state({}))
        assert result.get("error") is not None
        assert "empty" in result["error"].lower()

    def test_none_scan_result_sets_error(self):
        state: AgentState = {
            "scan_id": 1,
            "cve_id": "CVE-2021-44228",
            "scan_result": None,  # type: ignore
            "messages": [],
            "evidence": {},
        }
        result = load_context_node(state)
        assert result.get("error") is not None

    def test_failed_scan_sets_error(self):
        failed_result = {
            "target": "10.0.0.1",
            "status": "failed",
            "errors": ["nmap timed out"],
            "hosts": [],
        }
        result = load_context_node(_make_state(failed_result))
        assert result.get("error") is not None
        assert "nmap timed out" in result["error"]

    def test_failed_scan_target_info_still_returned(self):
        # Even on failure, target_info is returned so classify_finding
        # has something to work with
        failed_result = {"target": "10.0.0.1", "status": "failed", "errors": [], "hosts": []}
        result = load_context_node(_make_state(failed_result))
        assert "target_info" in result

    def test_no_hosts_gives_empty_services(self):
        result_no_hosts = {
            "target": "10.0.0.1",
            "status": "completed",
            "hosts": [],
            "errors": [],
        }
        result = load_context_node(_make_state(result_no_hosts))
        assert result["target_info"]["services"] == []
        assert result.get("error") is None

    def test_partial_scan_still_processes(self):
        partial = {
            "target": "10.0.0.1",
            "status": "partial",   # partial is not a failure
            "hosts": JUICE_SHOP_RESULT["hosts"],
            "errors": ["one host failed"],
        }
        result = load_context_node(_make_state(partial))
        assert result.get("error") is None
        assert len(result["target_info"]["services"]) > 0


# ---------------------------------------------------------------------------
# _extract_tech_names
# ---------------------------------------------------------------------------

class TestExtractTechNames:
    def test_extracts_from_http_technologies(self):
        raw_svc = {
            "product": None,
            "http": {
                "technologies": [
                    {"name": "nginx", "confidence": 90},
                    {"name": "PHP", "confidence": 70},
                ]
            },
        }
        names = _extract_tech_names(raw_svc)
        assert "nginx" in names
        assert "PHP" in names

    def test_product_added_as_fallback_when_no_http(self):
        raw_svc = {"product": "Apache HTTP Server", "http": None}
        names = _extract_tech_names(raw_svc)
        assert "Apache HTTP Server" in names

    def test_no_duplicates(self):
        # product also appears in http technologies — should appear only once
        raw_svc = {
            "product": "OWASP Juice Shop",
            "http": {
                "technologies": [
                    {"name": "OWASP Juice Shop", "confidence": 100},
                    {"name": "Angular", "confidence": 80},
                ]
            },
        }
        names = _extract_tech_names(raw_svc)
        assert names.count("OWASP Juice Shop") == 1

    def test_empty_service_gives_empty_list(self):
        assert _extract_tech_names({}) == []

    def test_order_prefers_http_technologies(self):
        # HTTP fingerprint techs should come before the nmap product fallback
        raw_svc = {
            "product": "FallbackProduct",
            "http": {
                "technologies": [
                    {"name": "RealProduct", "confidence": 90},
                ]
            },
        }
        names = _extract_tech_names(raw_svc)
        assert names[0] == "RealProduct"


# ---------------------------------------------------------------------------
# _build_summary
# ---------------------------------------------------------------------------

class TestBuildSummary:
    def test_no_services_gives_no_services_message(self):
        summary = _build_summary("10.0.0.1", [])
        assert "no open services" in summary

    def test_contains_target(self):
        summary = _build_summary("10.0.0.1", [{"port": 80, "product": "nginx",
                                                "version": "1.24", "technologies": []}])
        assert "10.0.0.1" in summary

    def test_contains_product(self):
        summary = _build_summary("10.0.0.1", [{"port": 80, "product": "nginx",
                                                "version": "1.24", "technologies": []}])
        assert "nginx" in summary

    def test_contains_version(self):
        summary = _build_summary("10.0.0.1", [{"port": 80, "product": "Apache",
                                                "version": "2.4.51", "technologies": []}])
        assert "2.4.51" in summary

    def test_contains_port(self):
        summary = _build_summary("10.0.0.1", [{"port": 8080, "product": "Tomcat",
                                                "version": None, "technologies": []}])
        assert "8080" in summary

    def test_multiple_services_joined(self):
        services = [
            {"port": 80, "product": "nginx", "version": None, "technologies": []},
            {"port": 443, "product": "nginx", "version": None, "technologies": []},
        ]
        summary = _build_summary("10.0.0.1", services)
        assert "80" in summary
        assert "443" in summary

    def test_uses_first_tech_when_no_product(self):
        summary = _build_summary(
            "10.0.0.1",
            [{"port": 3000, "product": None, "version": None,
              "technologies": ["Express", "Node.js"]}]
        )
        assert "Express" in summary

    def test_tech_extra_in_parentheses(self):
        summary = _build_summary(
            "10.0.0.1",
            [{"port": 3000, "product": "OWASP Juice Shop", "version": "17.1.1",
              "technologies": ["OWASP Juice Shop", "Angular", "Express"]}]
        )
        # Angular and Express should appear in parens as extra context
        assert "Angular" in summary
        assert "Express" in summary

"""Unit tests for scanner.utils.nmap_parser.

No network, no nmap binary — just parsing XML strings.
"""
import pytest

from scanner.utils.nmap_parser import parse_nmap_xml


# ---------------------------------------------------------------------------
# Fixtures — minimal valid nmap XML
# ---------------------------------------------------------------------------

SINGLE_HOST_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up" reason="echo-reply"/>
    <address addr="172.20.0.2" addrtype="ipv4"/>
    <hostnames>
      <hostname name="juice-shop" type="PTR"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="3000">
        <state state="open" reason="syn-ack"/>
        <service name="ppp" product="Node.js" version="18.0.0"
                 extrainfo="Express framework" method="probed" conf="10">
          <cpe>cpe:/a:nodejs:node.js:18.0.0</cpe>
        </service>
      </port>
    </ports>
  </host>
</nmaprun>"""

TWO_HOSTS_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="10.0.0.1" addrtype="ipv4"/>
    <hostnames/>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="nginx" version="1.24.0" method="probed" conf="10">
          <cpe>cpe:/a:nginx:nginx:1.24.0</cpe>
        </service>
      </port>
    </ports>
  </host>
  <host>
    <status state="down"/>
    <address addr="10.0.0.2" addrtype="ipv4"/>
    <hostnames/>
    <ports/>
  </host>
</nmaprun>"""

NO_SERVICES_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="127.0.0.1" addrtype="ipv4"/>
    <hostnames/>
    <ports/>
  </host>
</nmaprun>"""

MULTIPLE_CPES_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="10.0.0.1" addrtype="ipv4"/>
    <hostnames/>
    <ports>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https" product="Apache" version="2.4.51" method="probed" conf="10">
          <cpe>cpe:/a:apache:http_server:2.4.51</cpe>
          <cpe>cpe:/o:linux:linux_kernel</cpe>
        </service>
      </port>
    </ports>
  </host>
</nmaprun>"""

IPV6_HOST_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="::1" addrtype="ipv6"/>
    <hostnames/>
    <ports/>
  </host>
</nmaprun>"""

NO_ADDRESS_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <ports/>
  </host>
</nmaprun>"""


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class TestSingleHost:
    def test_returns_one_host(self):
        results = parse_nmap_xml(SINGLE_HOST_XML)
        assert len(results) == 1

    def test_ip_extracted(self):
        results = parse_nmap_xml(SINGLE_HOST_XML)
        assert results[0]["ip"] == "172.20.0.2"

    def test_state_extracted(self):
        results = parse_nmap_xml(SINGLE_HOST_XML)
        assert results[0]["state"] == "up"

    def test_hostname_extracted(self):
        results = parse_nmap_xml(SINGLE_HOST_XML)
        assert results[0]["hostname"] == "juice-shop"

    def test_service_fields(self):
        results = parse_nmap_xml(SINGLE_HOST_XML)
        svc = results[0]["services"][0]
        assert svc["port"] == 3000
        assert svc["protocol"] == "tcp"
        assert svc["state"] == "open"
        assert svc["service"] == "ppp"
        assert svc["product"] == "Node.js"
        assert svc["version"] == "18.0.0"
        assert svc["extra_info"] == "Express framework"
        assert svc["method"] == "probed"
        assert svc["confidence"] == "10"

    def test_cpe_extracted(self):
        results = parse_nmap_xml(SINGLE_HOST_XML)
        svc = results[0]["services"][0]
        assert "cpe:/a:nodejs:node.js:18.0.0" in svc["cpe"]


class TestMultipleHosts:
    def test_returns_two_hosts(self):
        results = parse_nmap_xml(TWO_HOSTS_XML)
        assert len(results) == 2

    def test_down_host_state(self):
        results = parse_nmap_xml(TWO_HOSTS_XML)
        down = next(h for h in results if h["ip"] == "10.0.0.2")
        assert down["state"] == "down"

    def test_nginx_cpe_on_first_host(self):
        results = parse_nmap_xml(TWO_HOSTS_XML)
        up = next(h for h in results if h["ip"] == "10.0.0.1")
        assert "cpe:/a:nginx:nginx:1.24.0" in up["services"][0]["cpe"]


class TestEdgeCases:
    def test_no_services_returns_empty_list(self):
        results = parse_nmap_xml(NO_SERVICES_XML)
        assert results[0]["services"] == []

    def test_multiple_cpes_all_captured(self):
        results = parse_nmap_xml(MULTIPLE_CPES_XML)
        cpes = results[0]["services"][0]["cpe"]
        assert len(cpes) == 2
        assert "cpe:/a:apache:http_server:2.4.51" in cpes
        assert "cpe:/o:linux:linux_kernel" in cpes

    def test_no_hostname_returns_none(self):
        results = parse_nmap_xml(TWO_HOSTS_XML)
        host = next(h for h in results if h["ip"] == "10.0.0.1")
        assert host["hostname"] is None

    def test_ipv6_address_parsed(self):
        results = parse_nmap_xml(IPV6_HOST_XML)
        assert len(results) == 1
        assert results[0]["ip"] == "::1"

    def test_host_without_address_skipped(self):
        results = parse_nmap_xml(NO_ADDRESS_XML)
        assert results == []

    def test_empty_nmaprun(self):
        results = parse_nmap_xml("<nmaprun></nmaprun>")
        assert results == []

import pytest

from scanner.config.settings import SCAN_TIMEOUT
from scanner.discovery import service_detection

class FakeHost:

    def __init__(self, data):
        self.data = data

    def all_protocols(self):
        return list(self.data.keys())

    def __getitem__(self, protocol):
        return self.data[protocol]

class FakeScanner:

    def __init__(self):
        self.scan_called = False
        self.scan_arguments = None

        self.data = {
            "192.168.1.10": {
                "tcp": {
                    80: {
                        "state": "open",
                        "name": "http",
                        "product": "Test HTTP Server",
                        "version": "1.0",
                        "extrainfo": "Test server",
                        "method": "probed",
                        "conf": "10"
                    },
                    443: {
                        "state": "open",
                        "name": "https",
                        "product": "",
                        "version": "",
                        "extrainfo": "",
                        "method": "table",
                        "conf": "3"
                    }
                }
            }
        }

    def scan(self, hosts, ports, arguments, timeout=0):
        self.scan_called = True
        self.scan_arguments = {
            "hosts": hosts,
            "ports": ports,
            "arguments": arguments,
            "timeout": timeout,
        }

    def all_hosts(self):
        return list(self.data.keys())

    def __getitem__(self, host):
        return FakeHost(self.data[host])


def test_detect_services_returns_open_services(monkeypatch):

    fake_scanner = FakeScanner()

    monkeypatch.setattr(
        service_detection.nmap,
        "PortScanner",
        lambda: fake_scanner
    )

    results = service_detection.detect_services(
        target="192.168.1.10",
        ports="80,443"
    )

    assert fake_scanner.scan_called is True
    assert len(results) == 2

    first_service = results[0]

    assert first_service["host"] == "192.168.1.10"
    assert first_service["port"] == 80
    assert first_service["protocol"] == "tcp"
    assert first_service["state"] == "open"
    assert first_service["service"] == "http"
    assert first_service["product"] == "Test HTTP Server"
    assert first_service["version"] == "1.0"


def test_detect_services_uses_expected_scan_options(monkeypatch):

    fake_scanner = FakeScanner()

    monkeypatch.setattr(
        service_detection.nmap,
        "PortScanner",
        lambda: fake_scanner
    )

    service_detection.detect_services(
        target="192.168.1.10",
        ports="80,443"
    )

    args = fake_scanner.scan_arguments["arguments"]

    assert "-sT" in args
    assert "-sV" in args
    assert "-Pn" in args
    assert "-n" in args
    assert "--version-light" in args
    assert fake_scanner.scan_arguments["timeout"] == SCAN_TIMEOUT


def test_detect_services_returns_empty_list_when_no_hosts(monkeypatch):

    fake_scanner = FakeScanner()
    fake_scanner.data = {}

    monkeypatch.setattr(
        service_detection.nmap,
        "PortScanner",
        lambda: fake_scanner
    )

    results = service_detection.detect_services(
        target="192.168.1.10",
        ports="80"
    )

    assert results == []
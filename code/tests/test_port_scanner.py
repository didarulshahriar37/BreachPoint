from scanner.config.settings import DEFAULT_PORTS, SCAN_TIMEOUT
from scanner.discovery import port_scanner


class FakeHostPorts:
    def __init__(self, data):
        self.data = data

    def all_protocols(self):
        return list(self.data.keys())

    def __getitem__(self, protocol):
        return self.data[protocol]


class FakePortScanner:
    def __init__(self, data=None):
        self.data = data or {}
        self.scan_kwargs = None

    def scan(self, **kwargs):
        self.scan_kwargs = kwargs

    def all_hosts(self):
        return list(self.data.keys())

    def __getitem__(self, host):
        return FakeHostPorts(self.data[host])


def test_scan_ports_uses_defaults_and_returns_results(monkeypatch):
    fake = FakePortScanner(
        {
            "127.0.0.1": {
                "tcp": {
                    80: {"state": "closed"},
                    3000: {"state": "open"},
                }
            }
        }
    )
    monkeypatch.setattr(port_scanner.nmap, "PortScanner", lambda: fake)

    results = port_scanner.scan_ports("127.0.0.1")

    assert fake.scan_kwargs["hosts"] == "127.0.0.1"
    assert fake.scan_kwargs["ports"] == DEFAULT_PORTS
    assert "-sT" in fake.scan_kwargs["arguments"]
    assert fake.scan_kwargs["timeout"] == SCAN_TIMEOUT
    assert results == [
        {"host": "127.0.0.1", "port": 80, "protocol": "tcp", "state": "closed"},
        {"host": "127.0.0.1", "port": 3000, "protocol": "tcp", "state": "open"},
    ]

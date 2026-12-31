from scanner.config.settings import SCAN_TIMEOUT
from scanner.discovery import host_discovery


class FakeHostInfo:
    def __init__(self, hostname, state):
        self._hostname = hostname
        self._state = state

    def hostname(self):
        return self._hostname

    def state(self):
        return self._state


class FakeHostScanner:
    def __init__(self, hosts_data=None):
        self.hosts_data = hosts_data or {}
        self.scan_kwargs = None

    def scan(self, **kwargs):
        self.scan_kwargs = kwargs

    def all_hosts(self):
        return list(self.hosts_data.keys())

    def __getitem__(self, host):
        info = self.hosts_data[host]
        return FakeHostInfo(info["hostname"], info["state"])


def test_discover_hosts_returns_discovered_hosts(monkeypatch):
    fake = FakeHostScanner(
        {
            "172.20.0.2": {"hostname": "juice-shop", "state": "up"},
            "172.20.0.3": {"hostname": "", "state": "down"},
        }
    )
    monkeypatch.setattr(host_discovery.nmap, "PortScanner", lambda: fake)

    results = host_discovery.discover_hosts("172.20.0.0/28")

    assert fake.scan_kwargs["hosts"] == "172.20.0.0/28"
    assert "-sn" in fake.scan_kwargs["arguments"]
    assert fake.scan_kwargs["timeout"] == SCAN_TIMEOUT
    assert results == [
        {"ip": "172.20.0.2", "hostname": "juice-shop", "state": "up"},
        {"ip": "172.20.0.3", "hostname": "", "state": "down"},
    ]


def test_discover_hosts_empty(monkeypatch):
    fake = FakeHostScanner({})
    monkeypatch.setattr(host_discovery.nmap, "PortScanner", lambda: fake)

    assert host_discovery.discover_hosts("192.168.1.0/28") == []

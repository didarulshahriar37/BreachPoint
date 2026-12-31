import json

from scanner import main as scanner_main
from scanner.config.settings import DEFAULT_PORTS


def test_run_nmap_assessment_url_uses_two_stage_scan(monkeypatch):
    calls = {}

    def fake_scan_ports(host, ports):
        calls["scan_ports"] = (host, ports)
        return [
            {"host": host, "port": 80, "protocol": "tcp", "state": "closed"},
            {"host": host, "port": 9000, "protocol": "tcp", "state": "open"},
        ]

    def fake_detect_services(host, ports):
        calls["detect_services"] = (host, ports)
        return [
            {
                "host": host,
                "port": 9000,
                "protocol": "tcp",
                "state": "open",
                "service": "http",
                "product": "nginx",
                "version": "1.24",
                "extra_info": None,
                "method": "probed",
                "confidence": 10,
            }
        ]

    monkeypatch.setattr(scanner_main, "scan_ports", fake_scan_ports)
    monkeypatch.setattr(scanner_main, "detect_services", fake_detect_services)

    result = scanner_main.run_nmap_assessment("http://127.0.0.1:9000/login")

    assert result["status"] == "completed"
    assert result["target"] == "127.0.0.1"
    assert result["target_type"] == "url"
    assert calls["scan_ports"] == ("127.0.0.1", f"{DEFAULT_PORTS},9000")
    assert calls["detect_services"] == ("127.0.0.1", "9000")
    assert result["hosts"][0]["state"] == "up"
    assert result["hosts"][0]["services"][0]["confidence"] == "10"


def test_run_nmap_assessment_skips_service_detection_when_no_open_ports(monkeypatch):
    monkeypatch.setattr(
        scanner_main,
        "scan_ports",
        lambda host, ports: [
            {"host": host, "port": 80, "protocol": "tcp", "state": "closed"}
        ],
    )

    def fail_if_called(*args, **kwargs):
        raise AssertionError("detect_services should not be called without open ports")

    monkeypatch.setattr(scanner_main, "detect_services", fail_if_called)

    result = scanner_main.run_nmap_assessment("127.0.0.1", ports="80")
    assert result["status"] == "completed"
    assert result["hosts"][0]["services"] == []


def test_run_nmap_assessment_network_filters_down_hosts(monkeypatch):
    monkeypatch.setattr(
        scanner_main,
        "discover_hosts",
        lambda target: [
            {"ip": "192.168.1.1", "hostname": "web", "state": "up"},
            {"ip": "192.168.1.2", "hostname": "", "state": "down"},
        ],
    )
    monkeypatch.setattr(
        scanner_main,
        "scan_ports",
        lambda host, ports: [
            {"host": host, "port": 80, "protocol": "tcp", "state": "open"}
        ],
    )
    monkeypatch.setattr(
        scanner_main,
        "detect_services",
        lambda host, ports: [
            {
                "host": host,
                "port": 80,
                "protocol": "tcp",
                "state": "open",
                "service": "http",
            }
        ],
    )

    result = scanner_main.run_nmap_assessment("192.168.1.0/29")
    assert result["status"] == "completed"
    assert len(result["hosts"]) == 1
    assert result["hosts"][0]["ip"] == "192.168.1.1"


def test_run_nmap_assessment_network_skip_host_discovery(monkeypatch):
    scanned_hosts = []

    def fake_scan_ports(host, ports):
        scanned_hosts.append(host)
        return []

    monkeypatch.setattr(scanner_main, "scan_ports", fake_scan_ports)

    result = scanner_main.run_nmap_assessment(
        "192.168.1.0/30",
        skip_host_discovery=True,
    )
    assert result["status"] == "completed"
    assert scanned_hosts == ["192.168.1.1", "192.168.1.2"]


def test_run_nmap_assessment_invalid_target_returns_failed():
    result = scanner_main.run_nmap_assessment("192.168.1.0/24")
    assert result["status"] == "failed"
    assert "Maximum allowed is" in result["errors"][0]


def test_cli_xml_file_and_output_json(tmp_path, capsys):
    xml_file = tmp_path / "scan.xml"
    xml_file.write_text(
        '<nmaprun><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/></host></nmaprun>',
        encoding="utf-8",
    )
    out_file = tmp_path / "result.json"

    exit_code = scanner_main.main(["--xml-file", str(xml_file), "--output", str(out_file)])
    captured = capsys.readouterr()

    assert exit_code == 0
    stdout_data = json.loads(captured.out)
    file_data = json.loads(out_file.read_text(encoding="utf-8"))
    assert stdout_data == file_data
    assert stdout_data["target_type"] == "xml"
    assert stdout_data["hosts"][0]["ip"] == "10.0.0.5"

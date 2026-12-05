import argparse
import ipaddress
import json
import logging
import sys
import uuid
from pathlib import Path
from typing import Optional
from scanner.config.settings import DEFAULT_PORTS
from scanner.discovery.host_discovery import discover_hosts
from scanner.discovery.port_scanner import scan_ports
from scanner.discovery.service_detection import detect_services
from scanner.discovery.target_validator import validate_target
from scanner.models.scan_result import (
    HostResult,
    ScanResult,
    ServiceResult,
)
from scanner.utils.nmap_parser import parse_nmap_xml

logger = logging.getLogger(__name__)

def _build_service_results(services: list[dict]) -> list[ServiceResult]:
    return [
        ServiceResult(
            port=service["port"],
            protocol=service["protocol"],
            state=service["state"],
            service=service.get("service"),
            product=service.get("product"),
            version=service.get("version"),
            extra_info=service.get("extra_info"),
            method=service.get("method"),
            confidence=(
                str(service["confidence"])
                if service.get("confidence") is not None
                else None
            ),
        )
        for service in services
    ]


def _resolve_effective_ports(ports: Optional[str], url_port: Optional[int]) -> str:
    if ports is not None:
        return ports

    if url_port is None:
        return DEFAULT_PORTS

    default_list = [p.strip() for p in DEFAULT_PORTS.split(",") if p.strip()]
    if str(url_port) not in default_list:
        default_list.append(str(url_port))
    return ",".join(default_list)


def run_nmap_assessment(
    target: str,
    ports: Optional[str] = None,
    skip_host_discovery: bool = False,
) -> dict:
    scan_id = str(uuid.uuid4())
    logger.info("Starting assessment for: %s", target)

    try:
        # 1. Target Validation
        validated = validate_target(target)
        effective_ports = _resolve_effective_ports(ports, validated.port)
        logger.info("Target: %s (type=%s, ports=%s)", validated.target, validated.target_type, effective_ports)

        # 2. Host Discovery
        if validated.target_type == "network":
            if skip_host_discovery:
                network = ipaddress.ip_network(validated.target, strict=False)
                hosts = [
                    {
                        "ip": str(ip),
                        "hostname": str(ip),
                        "state": "unknown",
                    }
                    for ip in network.hosts()
                ]
            else:
                logger.info("Starting host discovery...")
                hosts = discover_hosts(validated.target)
        else:
            hosts = [
                {
                    "ip": validated.target,
                    "hostname": validated.target,
                    "state": "unknown",
                }
            ]

        logger.info("Hosts to inspect: %d", len(hosts))

        # 3. Port Scan -> Service Detection
        host_results = []
        for host in hosts:
            if host["state"] == "down":
                continue

            logger.info("Scanning ports on %s...", host["ip"])
            scanned_ports = scan_ports(host["ip"], effective_ports)
            open_ports = [
                str(p["port"]) for p in scanned_ports if p.get("state") == "open"
            ]

            if open_ports:
                logger.info(
                    "Detecting services on %s (open ports: %s)...",
                    host["ip"],
                    ",".join(open_ports),
                )
                services = detect_services(host["ip"], ",".join(open_ports))
                host_state = "up" if host["state"] == "unknown" else host["state"]
            else:
                logger.info("No open ports found on %s; skipping service detection.", host["ip"])
                services = []
                host_state = host["state"]

            host_results.append(
                HostResult(
                    ip=host["ip"],
                    hostname=host.get("hostname"),
                    state=host_state,
                    services=_build_service_results(services),
                )
            )

        # 4. Build Final Scan Result
        result = ScanResult(
            scan_id=scan_id,
            target=validated.target,
            target_type=validated.target_type,
            status="completed",
            hosts=host_results,
        )
        return result.model_dump()

    except Exception as error:
        logger.error("Assessment failed: %s", error)
        result = ScanResult(
            scan_id=scan_id,
            target=target,
            target_type="unknown",
            status="failed",
            errors=[str(error)],
        )
        return result.model_dump()


def load_nmap_xml_report(xml_path: str, target_label: Optional[str] = None) -> dict:
    scan_id = str(uuid.uuid4())
    path = Path(xml_path)
    target = target_label or path.name

    try:
        xml_data = path.read_text(encoding="utf-8")
        parsed_hosts = parse_nmap_xml(xml_data)
        host_results = [
            HostResult(
                ip=host["ip"],
                hostname=host.get("hostname"),
                state=host["state"],
                services=_build_service_results(host.get("services", [])),
            )
            for host in parsed_hosts
        ]
        result = ScanResult(
            scan_id=scan_id,
            target=target,
            target_type="xml",
            status="completed",
            hosts=host_results,
        )
        return result.model_dump()
    except Exception as error:
        logger.error("Failed to parse XML report %s: %s", xml_path, error)
        result = ScanResult(
            scan_id=scan_id,
            target=target,
            target_type="xml",
            status="failed",
            errors=[str(error)],
        )
        return result.model_dump()

def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Breach Point Nmap target discovery CLI"
    )
    source_group = parser.add_mutually_exclusive_group(required=True)
    source_group.add_argument(
        "-t",
        "--target",
        help="Target IP, CIDR network (up to MAX_CIDR_HOSTS), hostname, or HTTP(S) URL",
    )
    source_group.add_argument(
        "--xml-file",
        help="Path to an existing Nmap XML output file to parse into ScanResult JSON",
    )
    parser.add_argument(
        "-p",
        "--ports",
        default=None,
        help=f"Comma-separated ports to scan (default: {DEFAULT_PORTS})",
    )
    parser.add_argument(
        "--skip-host-discovery",
        action="store_true",
        help="Skip Nmap -sn host discovery for CIDR targets",
    )
    parser.add_argument(
        "-o",
        "--output",
        help="Optional file path to write the JSON result",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable progress logs on stderr",
    )
    return parser

def main(argv: Optional[list[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(levelname)s: %(message)s",
        stream=sys.stderr,
    )

    if args.xml_file:
        result = load_nmap_xml_report(args.xml_file)
    else:
        result = run_nmap_assessment(
            target=args.target,
            ports=args.ports,
            skip_host_discovery=args.skip_host_discovery,
        )

    output_json = json.dumps(result, indent=4)

    if args.output:
        Path(args.output).write_text(output_json, encoding="utf-8")

    print(output_json)
    return 0 if result["status"] == "completed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
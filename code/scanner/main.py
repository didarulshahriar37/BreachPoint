import argparse
import ipaddress
import json
import logging
import sys
import uuid
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse
from scanner.config.settings import DEFAULT_PORTS, LOADED_ENV_FILE, LOG_LEVEL
from scanner.discovery.host_discovery import discover_hosts
from scanner.discovery.port_scanner import scan_ports
from scanner.discovery.scope import ScopeError, authorize_target
from scanner.discovery.service_detection import detect_services
from scanner.discovery.target_validator import ValidatedTarget, validate_target
from scanner.fingerprint.service_fingerprint import (
    fingerprint_service,
    is_web_candidate,
    primary_technology,
)
from scanner.models.scan_result import (
    HostResult,
    HttpFingerprint,
    ScanResult,
    ServiceResult,
)
from scanner.utils.nmap_parser import parse_nmap_xml
from scanner.utils.nmap_runner import NmapError

logger = logging.getLogger(__name__)

def _empty_to_none(value):
    return value if value not in ("", None) else None


def _build_service_results(services: list[dict]) -> list[ServiceResult]:
    return [
        ServiceResult(
            port=service["port"],
            protocol=service["protocol"],
            state=service["state"],
            service=_empty_to_none(service.get("service")),
            product=_empty_to_none(service.get("product")),
            version=_empty_to_none(service.get("version")),
            extra_info=_empty_to_none(service.get("extra_info")),
            method=_empty_to_none(service.get("method")),
            product_source="nmap" if _empty_to_none(service.get("product")) else None,
            confidence=(
                str(service["confidence"])
                if service.get("confidence") is not None
                else None
            ),
            cpe=service.get("cpe") or [],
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


def _failed_result(scan_id: str, target: str, target_type: str, error: str) -> dict:
    return ScanResult(
        scan_id=scan_id,
        target=target,
        target_type=target_type,
        status="failed",
        errors=[error],
    ).model_dump()


def _preferred_url(validated: ValidatedTarget, port: int) -> Optional[str]:
    """Return the user's URL if it points at this port, so its path/scheme are kept."""
    if validated.target_type != "url":
        return None
    parsed = urlparse(validated.original)
    url_port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    return validated.original if url_port == port else None


def _fingerprint_services(
    services: list[ServiceResult],
    host: dict,
    validated: ValidatedTarget,
) -> None:
    # Use the hostname in URLs when we have one, so virtual hosts answer correctly.
    url_host = host.get("hostname") or host["ip"]
    for service in services:
        if service.state != "open" or service.protocol != "tcp":
            continue
        if not is_web_candidate(service.service, service.port):
            continue
        logger.info("Fingerprinting HTTP on %s:%s...", url_host, service.port)
        fingerprint = fingerprint_service(
            url_host,
            service.port,
            service.service,
            _preferred_url(validated, service.port),
        )
        service.http = HttpFingerprint(**fingerprint)
        if service.http.status_code is not None:
            _apply_http_identification(service)


def _apply_http_identification(service: ServiceResult) -> None:
    
    scheme = urlparse(service.http.url).scheme
    if "http" not in (service.service or ""):
        service.nmap_guess = service.service
        service.service = scheme

    if not service.product:
        best = primary_technology(
            [t.model_dump() for t in service.http.technologies]
        )
        if best:
            service.product = best["name"]
            service.version = best["version"]
            service.product_source = "http_fingerprint"


def _assess_host(
    host: dict,
    effective_ports: str,
    validated: ValidatedTarget,
    fingerprint: bool,
) -> HostResult:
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
        services = _build_service_results(
            detect_services(host["ip"], ",".join(open_ports))
        )
        host_state = "up" if host["state"] == "unknown" else host["state"]
    else:
        logger.info("No open ports found on %s; skipping service detection.", host["ip"])
        services = []
        host_state = host["state"]

    if fingerprint and services:
        _fingerprint_services(services, host, validated)

    return HostResult(
        ip=host["ip"],
        hostname=host.get("hostname"),
        state=host_state,
        services=services,
    )


def run_nmap_assessment(
    target: str,
    ports: Optional[str] = None,
    skip_host_discovery: bool = False,
    fingerprint: bool = True,
) -> dict:
    scan_id = str(uuid.uuid4())
    logger.info("Starting assessment for: %s", target)

    # 1. Target validation
    try:
        validated = validate_target(target)
    except ValueError as error:
        return _failed_result(scan_id, target.strip(), "unknown", f"Invalid target: {error}")

    # 2. Scope check (resolves hostnames; every address must be authorized)
    try:
        addresses = authorize_target(validated)
    except ScopeError as error:
        return _failed_result(scan_id, validated.target, validated.target_type, str(error))

    effective_ports = _resolve_effective_ports(ports, validated.port)
    logger.info(
        "Target: %s (type=%s, ports=%s)",
        validated.target, validated.target_type, effective_ports,
    )

    try:
        # 3. Host list
        if validated.target_type == "network":
            if skip_host_discovery:
                network = ipaddress.ip_network(validated.target, strict=False)
                hosts = [
                    {"ip": str(ip), "hostname": None, "state": "unknown"}
                    for ip in network.hosts()
                ]
            else:
                logger.info("Starting host discovery...")
                try:
                    hosts = discover_hosts(validated.target)
                except NmapError as error:
                    return _failed_result(
                        scan_id, validated.target, validated.target_type,
                        f"Host discovery failed: {error}",
                    )
        else:
            hosts = [
                {
                    "ip": addresses[0],
                    "hostname": None if validated.target_type == "ip" else validated.target,
                    "state": "unknown",
                }
            ]

        logger.info("Hosts to inspect: %d", len(hosts))

        # 4. Port scan -> service detection -> HTTP fingerprinting, per host.
        # A failure on one host is recorded and the remaining hosts are still scanned.
        host_results = []
        errors = []
        for host in hosts:
            if host["state"] == "down":
                continue
            try:
                host_results.append(
                    _assess_host(host, effective_ports, validated, fingerprint)
                )
            except NmapError as error:
                logger.error("Scan of %s failed: %s", host["ip"], error)
                errors.append(f"{host['ip']}: {error}")
                host_results.append(
                    HostResult(ip=host["ip"], hostname=host.get("hostname"), state="error")
                )

        # 5. Final status
        # Drop hosts that were never reachable: state=unknown + no open services.
        # This avoids cluttering results when --skip-host-discovery enumerates an
        # entire CIDR and most addresses have nothing listening.
        host_results = [
            h for h in host_results
            if h.state != "unknown" or h.services
        ]

        if not errors:
            status = "completed"
        elif any(h.state != "error" for h in host_results):
            status = "partial"
        else:
            status = "failed"

        return ScanResult(
            scan_id=scan_id,
            target=validated.target,
            target_type=validated.target_type,
            status=status,
            hosts=host_results,
            errors=errors,
        ).model_dump()

    except Exception as error:
        # Unexpected bug: keep the traceback in the logs, keep the result clean.
        logger.exception("Assessment failed unexpectedly")
        return _failed_result(
            scan_id, validated.target, validated.target_type,
            f"Internal error: {type(error).__name__}: {error}",
        )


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
        description="Breach Point target discovery and fingerprinting CLI"
    )
    source_group = parser.add_mutually_exclusive_group(required=True)
    source_group.add_argument(
        "-t",
        "--target",
        help=(
            "Target IP, CIDR network (up to MAX_CIDR_HOSTS), hostname, or HTTP(S) URL. "
            "Must be inside the authorized scope (BREACHPOINT_ALLOWED_TARGETS)."
        ),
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
        "--no-fingerprint",
        action="store_true",
        help="Skip HTTP fingerprinting of open web ports",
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
        level=min(logging.INFO, getattr(logging, LOG_LEVEL)) if args.verbose else LOG_LEVEL,
        format="%(levelname)s: %(message)s",
        stream=sys.stderr,
    )
    if LOADED_ENV_FILE:
        logger.info("Loaded settings from %s", LOADED_ENV_FILE)

    if args.xml_file:
        result = load_nmap_xml_report(args.xml_file)
    else:
        result = run_nmap_assessment(
            target=args.target,
            ports=args.ports,
            skip_host_discovery=args.skip_host_discovery,
            fingerprint=not args.no_fingerprint,
        )

    output_json = json.dumps(result, indent=4)

    if args.output:
        Path(args.output).write_text(output_json, encoding="utf-8")

    print(output_json)
    return 0 if result["status"] == "completed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
from scanner.config.settings import SERVICE_DETECTION_ARGUMENTS
from scanner.utils.nmap_runner import run_nmap


def _extract_cpes(service: dict) -> list[str]:
    """Return all CPE strings from an nmap service dict (deduplicated, non-empty)."""
    seen = set()
    cpes = []
    # python-nmap stores CPEs under numeric keys "cpe0", "cpe1", ...
    # It also sometimes returns a single "cpe" key.
    for key, value in service.items():
        if key == "cpe" or key.startswith("cpe"):
            if isinstance(value, str) and value.strip():
                cpe = value.strip()
                if cpe not in seen:
                    seen.add(cpe)
                    cpes.append(cpe)
    return cpes


def detect_services(target: str, ports: str):
    scanner = run_nmap(target, SERVICE_DETECTION_ARGUMENTS, ports=ports)

    results = []
    for host in scanner.all_hosts():
        for protocol in scanner[host].all_protocols():
            for port in scanner[host][protocol].keys():
                service = scanner[host][protocol][port]
                results.append(
                    {
                        "host": host,
                        "port": port,
                        "protocol": protocol,
                        "state": service.get("state"),
                        "service": service.get("name"),
                        "product": service.get("product"),
                        "version": service.get("version"),
                        "extra_info": service.get("extrainfo"),
                        "method": service.get("method"),
                        "confidence": service.get("conf"),
                        "cpe": _extract_cpes(service),
                    }
                )

    return results

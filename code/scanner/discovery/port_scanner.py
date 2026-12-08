from scanner.config.settings import DEFAULT_PORTS, PORT_SCAN_ARGUMENTS
from scanner.utils.nmap_runner import run_nmap


def scan_ports(target: str, ports: str = DEFAULT_PORTS):
    scanner = run_nmap(target, PORT_SCAN_ARGUMENTS, ports=ports)

    results = []
    for host in scanner.all_hosts():
        for protocol in scanner[host].all_protocols():
            for port in scanner[host][protocol].keys():
                service = scanner[host][protocol][port]
                results.append({
                    "host": host,
                    "port": port,
                    "protocol": protocol,
                    "state": service["state"],
                })

    return results

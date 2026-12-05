import nmap
from scanner.config.settings import NMAP_ARGUMENTS, SCAN_TIMEOUT


def detect_services(target: str, ports: str):
    scanner = nmap.PortScanner()
    scanner.scan(
        hosts=target,
        ports=ports,
        arguments=NMAP_ARGUMENTS,
        timeout=SCAN_TIMEOUT,
    )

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
                        "confidence": service.get("conf")
                    }
                )
    
    return results
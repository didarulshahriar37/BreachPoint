import nmap

def scan_ports(target: str, ports: str = "3000, 8080, 9090"):
    scanner = nmap.PortScanner()
    
    # -sT => Scanning TCP connection
    # -Pn => Skips Host discovery and catches target online
    scanner.scan(hosts=target, ports=ports, arguments=(
        "-sT -Pn -n -T2 "
        "--max-retries 2 "
        "--host-timeout 60s"
    ))

    results = []
    for host in scanner.all_hosts():
        for protocol in scanner[host].all_protocols():
            port_list = scanner[host][protocol].keys()

            for port in port_list:
                service = scanner[host][protocol][port]

                results.append({
                    "host": host,
                    "port": port,
                    "protocol": protocol,
                    "state": service["state"]
                })

    return results
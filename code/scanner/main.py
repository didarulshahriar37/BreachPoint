from scanner.discovery.target_validator import validate_target
from scanner.discovery.host_discovery import discover_hosts
from scanner.discovery.port_scanner import scan_ports
from scanner.discovery.service_detection import detect_services

def run_nmap_assessment(target: str):

    # Target Validation
    validated = validate_target(target)
    print(f"Target: {validated.target}")
    print(f"Target Type: {validated.target_type}")

    # Host discovery
    print("\n Starting host discovery...")
    if validated.target_type == "network":
        hosts = discover_hosts(validated.target)
    else:
        hosts = [
            {
                "ip": validated.target,
                "hostname": validated.target,
                "state": "unknown"
            }
        ]
    print(f"Hosts Discovered: {len(hosts)}")

    # port and Service Discovery
    results = []
    for host in hosts:
        if host["state"] == "down":
            continue

        print(f"Scanning {host['ip']}")

        services = detect_services(host["ip"], "3000, 8080, 9090")

        results.append({
            "ip": host["ip"],
            "hostname": host["hostname"],
            "services": services
        })

    return {
        "target": validated.target,
        "status": "completed",
        "hosts": results
    }

if __name__ == "__main__":
    # import json
    # result = run_nmap_assessment("juice-shop")
    # print(json.dumps(result, indent=4))
    pass
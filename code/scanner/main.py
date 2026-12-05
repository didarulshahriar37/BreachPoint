from scanner.discovery.target_validator import validate_target
from scanner.discovery.host_discovery import discover_hosts
from scanner.discovery.port_scanner import scan_ports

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

    # 
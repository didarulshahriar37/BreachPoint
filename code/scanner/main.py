import uuid

from scanner.discovery.target_validator import validate_target
from scanner.discovery.host_discovery import discover_hosts
from scanner.discovery.service_detection import detect_services
from scanner.config.settings import DEFAULT_PORTS

from scanner.models.scan_result import (
    ScanResult,
    HostResult,
    ServiceResult
)

def run_nmap_assessment(target: str):
    scan_id = str(uuid.uuid4())

    print(f"\nStarting assessment for: {target}")

    try:

        # 1. Target Validation
        validated = validate_target(target)
        print(f"Target: {validated.target}")
        print(f"Target Type: {validated.target_type}")

        # 2. Host Discovery
        print("\nStarting host discovery...")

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

        # 3. Port and Service Discovery
        host_results = []
        for host in hosts:
            if host["state"] == "down":
                continue

            print(f"\nScanning {host['ip']}...")

            services = detect_services(
                host["ip"],
                DEFAULT_PORTS
            )

            service_results = []
            for service in services:
                service_results.append(
                    ServiceResult(
                        port=service["port"],
                        protocol=service["protocol"],
                        state=service["state"],
                        service=service.get("service"),
                        product=service.get("product"),
                        version=service.get("version"),
                        extra_info=service.get("extra_info"),
                        method=service.get("method"),
                        confidence=str(service["confidence"])
                        if service.get("confidence") is not None
                        else None
                    )
                )

            host_results.append(
                HostResult(
                    ip=host["ip"],
                    hostname=host.get("hostname"),
                    state=host["state"],
                    services=service_results
                )
            )

        # 4. Build Final Scan Result
        result = ScanResult(
            scan_id=scan_id,
            target=validated.target,
            target_type=validated.target_type,
            status="completed",
            hosts=host_results
        )

        return result.model_dump()

    except Exception as error:
        print(f"\nAssessment failed: {error}")

        result = ScanResult(
            scan_id=scan_id,
            target=target,
            target_type="unknown",
            status="failed",
            errors=[str(error)]
        )

        return result.model_dump()


if __name__ == "__main__":
    import json
    result = run_nmap_assessment("127.0.0.1")
    print(json.dumps(result, indent=4))
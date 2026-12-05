import nmap
from scanner.config.settings import SCAN_TIMEOUT

def discover_hosts(target: str):
    scanner = nmap.PortScanner()

    # -sn => Host discovery only
    # -n: Turns off DNS resolution
    # -T2: Conservative timing
    # --max-retries 1: Limits the retries
    scanner.scan(
        hosts=target,
        arguments="-sn -n -T2 --max-retries 1",
        timeout=SCAN_TIMEOUT,
    )

    discovered_hosts = []
    for host in scanner.all_hosts():
        host_info = {
            "ip": host,
            "hostname": scanner[host].hostname(),
            "state": scanner[host].state()
        }

        discovered_hosts.append(host_info)

    return discovered_hosts
from scanner.config.settings import HOST_DISCOVERY_ARGUMENTS
from scanner.utils.nmap_runner import run_nmap


def discover_hosts(target: str):
    scanner = run_nmap(target, HOST_DISCOVERY_ARGUMENTS)

    discovered_hosts = []
    for host in scanner.all_hosts():
        discovered_hosts.append({
            "ip": host,
            "hostname": scanner[host].hostname() or None,
            "state": scanner[host].state(),
        })

    return discovered_hosts

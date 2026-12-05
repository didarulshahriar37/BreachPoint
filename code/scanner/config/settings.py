DEFAULT_PORTS = "80,443,3000,8080,8765"
NMAP_ARGUMENTS = (
    "-sT -sV -Pn -n -T2 "
    "--version-light "
    "--max-retries 2 "
    "--host-timeout 60s"
)
SCAN_TIMEOUT = 120
MAX_CIDR_HOSTS = 16
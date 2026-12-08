DEFAULT_PORTS = "80,443,3000,8080,8765"

# Arguments shared by every nmap run.
# --unprivileged: use TCP connect() instead of raw sockets. The lab scanner runs as
#   root with all capabilities dropped; without this flag nmap assumes it may open
#   raw sockets and aborts ("dnet: Failed to open device eth0").
# -n: no DNS resolution (hostnames are resolved once, in Python, during the scope check)
# -T2: conservative timing
NMAP_BASE_ARGUMENTS = "--unprivileged -n -T2"

# -sn => host discovery only
HOST_DISCOVERY_ARGUMENTS = "-sn --max-retries 1"

# -sT => TCP connect scan, -Pn => treat the host as online
PORT_SCAN_ARGUMENTS = (
    "-sT -Pn "
    "--max-retries 2 "
    "--host-timeout 60s"
)

# -sV => service/version detection
SERVICE_DETECTION_ARGUMENTS = (
    "-sT -sV -Pn "
    "--version-light "
    "--max-retries 2 "
    "--host-timeout 60s"
)

SCAN_TIMEOUT = 120
MAX_CIDR_HOSTS = 16

# Scope control: targets must fall inside one of these networks.
# Default = loopback + Docker's default bridge ranges (the lab).
# Override with a comma-separated list of CIDRs in this environment variable, e.g.
#   BREACHPOINT_ALLOWED_TARGETS="127.0.0.0/8,172.16.0.0/12,192.168.56.0/24"
ALLOWED_TARGETS_ENV = "BREACHPOINT_ALLOWED_TARGETS"
DEFAULT_ALLOWED_NETWORKS = [
    "127.0.0.0/8",
    "::1/128",
    "172.16.0.0/12",
]

# Ports treated as likely HTTP even when nmap names the service something else
# (e.g. nmap calls port 3000 "ppp").
WEB_PORTS = {80, 443, 3000, 5000, 8000, 8080, 8443, 8765, 8888}
HTTPS_PORTS = {443, 8443}

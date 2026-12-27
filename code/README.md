# BreachPoint — Scanner

The discovery and fingerprinting engine for the BreachPoint vulnerability assessment platform.

---

## Prerequisites

| Tool | Version | Notes |
|------|---------|-------|
| Python | 3.12+ | `python --version` |
| nmap | 7.x+ | `nmap --version` — must be on `PATH` |
| Docker + Docker Compose | v2 | For running the lab environment |

---

## Setup (host machine)

```bash
# 1. Clone and enter the code directory
cd code/

# 2. Create a virtual environment
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

# 3. Install runtime dependencies
pip install -r requirements.txt

# 4. (Optional) Install dev/test dependencies
pip install -r requirements-dev.txt

# 5. Copy the example environment file and edit it
cp .env.example .env
```

The only setting you usually need to change in `.env` is `BREACHPOINT_ALLOWED_TARGETS`.
By default only loopback (`127.0.0.0/8`) and Docker's bridge range (`172.16.0.0/12`)
are allowed. Set it to your lab network CIDR:

```
BREACHPOINT_ALLOWED_TARGETS=127.0.0.0/8,172.16.0.0/12
```

---

## Running the lab

The lab provides a vulnerable target (OWASP Juice Shop) and a pre-configured scanner
container on an isolated Docker network.

```bash
# Start the lab (from the code/ directory)
docker compose -f lab/docker-compose.yml up -d

# Check that Juice Shop is up
curl -s http://localhost:3000 | head -5
```

---

## Running the scanner

### Against the lab (host machine)

```bash
# From the code/ directory, with the virtual environment active:
python -m scanner.main -t http://localhost:3000 -v
```

### Common flags

| Flag | Description |
|------|-------------|
| `-t <target>` | IP, CIDR, hostname, or `http(s)://` URL |
| `-p <ports>` | Comma-separated port list (default: `80,443,3000,8080,8765`) |
| `--skip-host-discovery` | Skip `nmap -sn` for CIDR targets; scan every address directly |
| `--no-fingerprint` | Disable HTTP fingerprinting (faster, less info) |
| `-o <file.json>` | Write JSON output to a file as well as stdout |
| `-v` | Verbose: show progress logs on stderr |

### Import an existing nmap XML report

```bash
python -m scanner.main --xml-file /path/to/scan.xml -o result.json
```

### Inside the Docker scanner container

```bash
docker compose -f lab/docker-compose.yml exec scanner \
    python -m scanner.main -t juice-shop -v
```

The scanner container mounts `../scanner` as `/app/scanner` (read-only), so any edits
you make on the host are reflected immediately — no rebuild needed.

---

## Output format

The scanner prints a JSON object to stdout and exits `0` on success, `1` on failure.

```json
{
  "scan_id": "570f9849-...",
  "target": "localhost",
  "target_type": "url",
  "status": "completed",
  "hosts": [
    {
      "ip": "127.0.0.1",
      "hostname": null,
      "state": "up",
      "services": [
        {
          "port": 3000,
          "protocol": "tcp",
          "state": "open",
          "service": "http",
          "product": "OWASP Juice Shop",
          "version": "17.1.1",
          "product_source": "http_fingerprint",
          "cpe": [],
          "http": {
            "url": "http://localhost:3000/",
            "final_url": "http://localhost:3000/",
            "status_code": 200,
            "title": "OWASP Juice Shop",
            "technologies": [ ... ]
          }
        }
      ]
    }
  ],
  "errors": []
}
```

---

## Running the tests

```bash
# From the code/ directory, with requirements-dev.txt installed:
pytest tests/unit/ -v
```

Tests are pure unit tests — no nmap, no Docker, no network access required.

---

## Environment variables

All settings are prefixed with `BREACHPOINT_`. See `.env.example` for the full list
with descriptions. The most important ones:

| Variable | Default | Description |
|----------|---------|-------------|
| `BREACHPOINT_ALLOWED_TARGETS` | `127.0.0.0/8,172.16.0.0/12` | Comma-separated CIDRs that may be scanned |
| `BREACHPOINT_DEFAULT_PORTS` | `80,443,3000,8080,8765` | Ports scanned when `-p` is not given |
| `BREACHPOINT_LOG_LEVEL` | `WARNING` | `DEBUG`, `INFO`, `WARNING`, or `ERROR` |
| `BREACHPOINT_HTTP_VERIFY_TLS` | `true` | Set to `false` for lab targets with self-signed certs |

---

## Project layout

```
code/
├── requirements.txt          # Runtime dependencies (httpx, python-nmap, pydantic, requests)
├── requirements-dev.txt      # Dev/test dependencies (pytest, pytest-httpx)
├── .env.example              # All BREACHPOINT_* variables documented
├── lab/
│   ├── docker-compose.yml    # juice-shop + scanner on network "breach-lab"
│   ├── scanner/Dockerfile    # python:3.12-slim + nmap, curl, httpx, pydantic
│   └── evidence/             # Verification artifacts collected during scans
├── scanner/                  # The Python package
│   ├── main.py               # CLI entry point and pipeline orchestration
│   ├── config/settings.py    # All configuration constants
│   ├── models/scan_result.py # Pydantic output models
│   ├── discovery/            # target_validator, scope, host_discovery, port_scanner, service_detection
│   ├── fingerprint/          # http_fingerprint, signatures, technology_detector, service_fingerprint
│   └── utils/                # nmap_runner, nmap_parser
└── tests/
    └── unit/                 # Pure unit tests (no network required)
```

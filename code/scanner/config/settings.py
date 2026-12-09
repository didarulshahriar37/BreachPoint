"""Scanner configuration.

Every tunable value can be overridden with a ``BREACHPOINT_*`` environment variable.
Values come from, in order of precedence:

1. the real process environment (``export ...``, ``docker compose exec -e ...``,
   or compose ``env_file``);
2. a ``.env`` file: ``$BREACHPOINT_ENV_FILE`` if set, else ``./.env`` in the working
   directory, else ``code/.env`` next to the ``scanner`` package;
3. the defaults below.

See ``code/.env.example`` for the full list with explanations.
"""

import os
import re
from pathlib import Path

ENV_PREFIX = "BREACHPOINT_"
ENV_FILE_ENV = "BREACHPOINT_ENV_FILE"

_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")


class ConfigError(ValueError):
    """Raised when an environment variable has an invalid value."""


def _parse_value(raw: str) -> str:
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":
        return raw[1:-1]
    # Unquoted: strip a trailing " # comment"
    return re.split(r"\s+#", raw, maxsplit=1)[0]


def _candidate_env_files() -> list[Path]:
    explicit = os.environ.get(ENV_FILE_ENV)
    if explicit:
        return [Path(explicit)]
    package_root = Path(__file__).resolve().parents[2]  # .../code
    return [Path.cwd() / ".env", package_root / ".env"]


def load_env_file() -> "Path | None":
    """Load the first .env file found into os.environ without overriding real
    environment variables. Only BREACHPOINT_* keys are loaded. Stdlib only."""
    for path in _candidate_env_files():
        if not path.is_file():
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            match = _LINE.match(line)
            if not match:
                continue
            key, raw = match.groups()
            if key.startswith(ENV_PREFIX):
                os.environ.setdefault(key, _parse_value(raw))
        return path
    return None


LOADED_ENV_FILE = load_env_file()


def _env_str(name: str, default: str) -> str:
    value = os.environ.get(name, "").strip()
    return value or default


def _env_int(name: str, default: int, minimum: int = 0, maximum: "int | None" = None) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{name} must be an integer, got {raw!r}") from None
    if value < minimum or (maximum is not None and value > maximum):
        upper = "" if maximum is None else f" and <= {maximum}"
        raise ConfigError(f"{name} must be >= {minimum}{upper}, got {value}")
    return value


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    if raw in {"1", "true", "yes", "on"}:
        return True
    if raw in {"0", "false", "no", "off"}:
        return False
    raise ConfigError(f"{name} must be true/false, got {raw!r}")


# --- Targets and ports -------------------------------------------------------------

DEFAULT_PORTS = _env_str("BREACHPOINT_DEFAULT_PORTS", "80,443,3000,8080,8765")

# Largest CIDR (number of addresses) accepted as a target.
MAX_CIDR_HOSTS = _env_int("BREACHPOINT_MAX_CIDR_HOSTS", 16, minimum=1)

# Scope control: targets must fall inside one of these networks.
# Default = loopback + Docker's default bridge ranges (the lab).
# Override with a comma-separated list of CIDRs, e.g.
#   BREACHPOINT_ALLOWED_TARGETS="127.0.0.0/8,172.16.0.0/12,192.168.56.0/24"
# (read at scan time by scanner.discovery.scope)
ALLOWED_TARGETS_ENV = "BREACHPOINT_ALLOWED_TARGETS"
DEFAULT_ALLOWED_NETWORKS = [
    "127.0.0.0/8",
    "::1/128",
    "172.16.0.0/12",
]

# --- nmap --------------------------------------------------------------------------

# nmap timing template 0 (paranoid) .. 5 (insane). 2 = polite.
NMAP_TIMING = _env_int("BREACHPOINT_NMAP_TIMING", 2, minimum=0, maximum=5)

# Per-host time limit passed to nmap (--host-timeout), e.g. "60s", "5m".
NMAP_HOST_TIMEOUT = _env_str("BREACHPOINT_NMAP_HOST_TIMEOUT", "60s")
if not re.fullmatch(r"\d+(ms|s|m|h)?", NMAP_HOST_TIMEOUT):
    raise ConfigError(
        f"BREACHPOINT_NMAP_HOST_TIMEOUT must look like 60s / 5m, got {NMAP_HOST_TIMEOUT!r}"
    )

# Python-side limit (seconds) for one whole nmap invocation.
SCAN_TIMEOUT = _env_int("BREACHPOINT_SCAN_TIMEOUT", 120, minimum=1)

# Arguments shared by every nmap run.
# --unprivileged: use TCP connect() instead of raw sockets. The lab scanner runs as
#   root with all capabilities dropped; without this flag nmap assumes it may open
#   raw sockets and aborts ("dnet: Failed to open device eth0").
# -n: no DNS resolution (hostnames are resolved once, in Python, during the scope check)
# -T<n>: timing template
NMAP_BASE_ARGUMENTS = f"--unprivileged -n -T{NMAP_TIMING}"

# -sn => host discovery only
HOST_DISCOVERY_ARGUMENTS = "-sn --max-retries 1"

# -sT => TCP connect scan, -Pn => treat the host as online
PORT_SCAN_ARGUMENTS = (
    "-sT -Pn "
    "--max-retries 2 "
    f"--host-timeout {NMAP_HOST_TIMEOUT}"
)

# -sV => service/version detection
SERVICE_DETECTION_ARGUMENTS = (
    "-sT -sV -Pn "
    "--version-light "
    "--max-retries 2 "
    f"--host-timeout {NMAP_HOST_TIMEOUT}"
)

# --- HTTP fingerprinting -----------------------------------------------------------

HTTP_TIMEOUT = _env_int("BREACHPOINT_HTTP_TIMEOUT", 8, minimum=1)
HTTP_USER_AGENT = _env_str("BREACHPOINT_HTTP_USER_AGENT", "BreachPoint/0.1")
# Set to false only for lab targets with self-signed certificates.
HTTP_VERIFY_TLS = _env_bool("BREACHPOINT_HTTP_VERIFY_TLS", True)

# Ports treated as likely HTTP even when nmap names the service something else
# (e.g. nmap calls port 3000 "ppp").
WEB_PORTS = {80, 443, 3000, 5000, 8000, 8080, 8443, 8765, 8888}
HTTPS_PORTS = {443, 8443}

# --- Logging -----------------------------------------------------------------------

# DEBUG, INFO, WARNING or ERROR. The -v flag raises it to at least INFO.
LOG_LEVEL = _env_str("BREACHPOINT_LOG_LEVEL", "WARNING").upper()
if LOG_LEVEL not in {"DEBUG", "INFO", "WARNING", "ERROR"}:
    raise ConfigError(f"BREACHPOINT_LOG_LEVEL must be DEBUG/INFO/WARNING/ERROR, got {LOG_LEVEL!r}")

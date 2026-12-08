import logging
import shutil
from typing import Optional

import nmap

from scanner.config.settings import NMAP_BASE_ARGUMENTS, SCAN_TIMEOUT

logger = logging.getLogger(__name__)


class NmapError(RuntimeError):
    """Raised when nmap could not run or reported a fatal error."""


def _clean(message: str) -> str:
    return " ".join(message.split())


def run_nmap(
    hosts: str,
    arguments: str,
    ports: Optional[str] = None,
    timeout: int = SCAN_TIMEOUT,
) -> nmap.PortScanner:
    """Run nmap and fail loudly instead of silently returning no hosts.

    python-nmap does not raise when nmap prints an error: it stores stderr in
    scaninfo()['error'] and returns an empty result, which looks exactly like
    "nothing is listening". This wrapper turns that into an NmapError.
    """
    if shutil.which("nmap") is None:
        raise NmapError("nmap is not installed or not on PATH")

    scanner = nmap.PortScanner()
    full_arguments = f"{NMAP_BASE_ARGUMENTS} {arguments}"
    logger.debug("nmap %s -p %s %s", full_arguments, ports, hosts)

    try:
        scanner.scan(hosts=hosts, ports=ports, arguments=full_arguments, timeout=timeout)
    except nmap.PortScannerTimeout:
        raise NmapError(f"nmap timed out after {timeout}s scanning {hosts}") from None
    except nmap.PortScannerError as exc:
        detail = exc.value if isinstance(getattr(exc, "value", None), str) else str(exc)
        raise NmapError(f"nmap failed: {_clean(detail)}") from None

    scaninfo = scanner.scaninfo()
    for warning in scaninfo.get("warning", []):
        logger.warning("nmap warning: %s", _clean(warning))

    # python-nmap appends the whole stderr once per non-warning line; deduplicate.
    errors = list(dict.fromkeys(_clean(e) for e in scaninfo.get("error", []) if e.strip()))
    if errors:
        message = "; ".join(errors)
        if not scanner.all_hosts():
            raise NmapError(f"nmap reported an error: {message}")
        # nmap produced results despite stderr output (e.g. one unreachable host).
        logger.warning("nmap stderr (results kept): %s", message)

    return scanner

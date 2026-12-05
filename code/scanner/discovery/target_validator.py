import ipaddress
import re
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse
from scanner.config.settings import MAX_CIDR_HOSTS

@dataclass
class ValidatedTarget:
    original: str
    target: str
    target_type: str
    port: Optional[int] = None


def _is_valid_hostname(hostname: str) -> bool:
    if re.fullmatch(r"[\d.]+", hostname):
        return False
    hostname_pattern = (
        r"^(?=.{1,253}$)"
        r"[a-zA-Z0-9]"
        r"(?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?$"
    )
    return bool(re.fullmatch(hostname_pattern, hostname))


def validate_target(target: str) -> ValidatedTarget:
    original = target.strip()

    if not original:
        raise ValueError("Target can't be empty")

    # Checking if the target is a URL
    if "://" in original:
        parsed = urlparse(original)
        if parsed.scheme.lower() not in {"http", "https"}:
            raise ValueError("URL scheme must be http or https")

        if not parsed.hostname:
            raise ValueError("Invalid URL: missing hostname")

        # Checking if the port in the URL is invalid or out of range
        extracted_port = parsed.port
        host = parsed.hostname

        try:
            ip = ipaddress.ip_address(host)
            return ValidatedTarget(
                original=original,
                target=str(ip),
                target_type="url",
                port=extracted_port,
            )
        except ValueError:
            if not _is_valid_hostname(host):
                raise ValueError("Invalid hostname in URL")
            return ValidatedTarget(
                original=original,
                target=host.lower(),
                target_type="url",
                port=extracted_port,
            )

    # Checking if the target is an IP address
    try:
        ip = ipaddress.ip_address(original)
        return ValidatedTarget(original=original, target=str(ip), target_type="ip")
    except ValueError:
        pass

    # Checking if the target is a network range
    try:
        network = ipaddress.ip_network(original, strict=False)
        if network.num_addresses > MAX_CIDR_HOSTS:
            raise ValueError(
                f"Network range too large ({network.num_addresses} addresses). "
                f"Maximum allowed is {MAX_CIDR_HOSTS}."
            )
        return ValidatedTarget(
            original=original,
            target=str(network),
            target_type="network",
        )
    except ValueError as err:
        if "Network range too large" in str(err):
            raise

    # Hostname validation
    if not _is_valid_hostname(original):
        raise ValueError("Invalid hostname or target")

    return ValidatedTarget(
        original=original,
        target=original.lower(),
        target_type="hostname",
    )

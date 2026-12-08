import ipaddress
import os
import socket

from scanner.config.settings import ALLOWED_TARGETS_ENV, DEFAULT_ALLOWED_NETWORKS
from scanner.discovery.target_validator import ValidatedTarget


class ScopeError(ValueError):
    """Raised when a target is outside the authorized scope or cannot be resolved."""


def load_allowed_networks() -> list:
    raw = os.environ.get(ALLOWED_TARGETS_ENV)
    entries = raw.split(",") if raw else DEFAULT_ALLOWED_NETWORKS

    networks = []
    for entry in entries:
        entry = entry.strip()
        if not entry:
            continue
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            raise ScopeError(f"Invalid network in {ALLOWED_TARGETS_ENV}: {entry!r}") from None

    if not networks:
        raise ScopeError(f"{ALLOWED_TARGETS_ENV} is set but contains no networks")
    return networks


def _address_in_scope(address, networks) -> bool:
    return any(address.version == net.version and address in net for net in networks)


def resolve_hostname(hostname: str) -> list[str]:
    """Resolve a hostname to its addresses, IPv4 first, without duplicates."""
    try:
        infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise ScopeError(f"Cannot resolve hostname '{hostname}'") from None

    addresses = list(dict.fromkeys(info[4][0] for info in infos))
    return sorted(addresses, key=lambda a: ipaddress.ip_address(a).version)


def authorize_target(validated: ValidatedTarget) -> list[str]:
    """Check that the target lies entirely inside the allowed networks.

    Returns the IP addresses to scan for ip/hostname/url targets, or an empty
    list for network targets (hosts are found later by discovery). Hostnames
    are resolved here, and every resolved address must be in scope, so the
    address that nmap scans is the address that was authorized.
    """
    networks = load_allowed_networks()
    allowed = ", ".join(str(n) for n in networks)
    hint = f"Allowed: {allowed}. Set {ALLOWED_TARGETS_ENV} to change the scope."

    if validated.target_type == "network":
        requested = ipaddress.ip_network(validated.target, strict=False)
        if not any(
            requested.version == net.version and requested.subnet_of(net)
            for net in networks
        ):
            raise ScopeError(f"Network {requested} is outside the authorized scope. {hint}")
        return []

    if validated.target_type == "ip":
        addresses = [validated.target]
    else:
        addresses = resolve_hostname(validated.target)

    out_of_scope = [
        a for a in addresses if not _address_in_scope(ipaddress.ip_address(a), networks)
    ]
    if out_of_scope:
        raise ScopeError(
            f"Target {validated.target} ({', '.join(out_of_scope)}) is outside the "
            f"authorized scope. {hint}"
        )
    return addresses

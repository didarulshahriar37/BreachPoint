import ipaddress
import re
from dataclasses import dataclass

@dataclass
class ValidatedTarget:
    original: set
    target: str
    target_type: str

def validate_target(target: str) -> ValidatedTarget:
    target = target.strip()

    if not target:
        raise ValueError("Target can't be empty")

    # Checking if the target is an IP address 
    try:
        ip = ipaddress.ip_address(target)
        
        return ValidatedTarget(original=target, target=str(ip), target_type="ip")
    except ValueError:
        pass

    # Checking if the target is a network range
    try:
        network = ipaddress.ip_network(target, strict=False)

        return ValidatedTarget(original=target, target=str(network), target_type="network")
    except ValueError:
        pass

    # Hostname validation
    hostname_patter = (
        r"^(?=.{1,253}$)"
        r"[a-zA-Z0-9]"
        r"(?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?$"               
        )

    if not re.fullmatch(hostname_patter, target):
        raise ValueError("Invalid hostname or target")

    return ValidatedTarget(original=target, target=target.lower(), target_type="hostname")
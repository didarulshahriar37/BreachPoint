import pytest

from scanner.config.settings import MAX_CIDR_HOSTS
from scanner.discovery.target_validator import validate_target


def test_validate_ipv4_target():
    result = validate_target("  127.0.0.1  ")
    assert result.original == "127.0.0.1"
    assert result.target == "127.0.0.1"
    assert result.target_type == "ip"
    assert result.port is None


def test_validate_ipv6_target():
    result = validate_target("::1")
    assert result.target == "::1"
    assert result.target_type == "ip"


def test_validate_cidr_within_limit():
    result = validate_target("192.168.1.0/28")
    assert result.target == "192.168.1.0/28"
    assert result.target_type == "network"


def test_validate_cidr_exceeds_max_hosts():
    with pytest.raises(ValueError, match=f"Maximum allowed is {MAX_CIDR_HOSTS}"):
        validate_target("192.168.1.0/24")


def test_validate_hostname_lowercased():
    result = validate_target("Juice-Shop.Local")
    assert result.target == "juice-shop.local"
    assert result.target_type == "hostname"
    assert result.port is None


def test_validate_url_with_hostname_and_port():
    result = validate_target("http://Juice-Shop:3000/rest/admin")
    assert result.original == "http://Juice-Shop:3000/rest/admin"
    assert result.target == "juice-shop"
    assert result.target_type == "url"
    assert result.port == 3000


def test_validate_url_with_ip_and_default_scheme():
    result = validate_target("https://192.168.1.10/login")
    assert result.target == "192.168.1.10"
    assert result.target_type == "url"
    assert result.port is None


@pytest.mark.parametrize(
    "bad_target",
    [
        "",
        "   ",
        "192.168.1.999",
        "ftp://example.com",
        "http:///no-host",
        "http://example.com:99999",
        "bad target!",
    ],
)
def test_validate_invalid_targets_raise_value_error(bad_target):
    with pytest.raises(ValueError):
        validate_target(bad_target)

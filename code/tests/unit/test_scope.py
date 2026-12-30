"""Unit tests for scanner.discovery.scope.

No network calls are made — socket.getaddrinfo is patched where needed.
"""
import os
from unittest.mock import patch

import pytest

from scanner.discovery.scope import ScopeError, authorize_target, load_allowed_networks
from scanner.discovery.target_validator import ValidatedTarget


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _ip(target: str) -> ValidatedTarget:
    return ValidatedTarget(original=target, target=target, target_type="ip")


def _hostname(hostname: str) -> ValidatedTarget:
    return ValidatedTarget(original=hostname, target=hostname, target_type="hostname")


def _network(cidr: str) -> ValidatedTarget:
    return ValidatedTarget(original=cidr, target=cidr, target_type="network")


def _mock_resolve(ip: str):
    """Return a socket.getaddrinfo-shaped result that resolves to a single IPv4 address."""
    return [(2, 1, 6, "", (ip, 0))]


# ---------------------------------------------------------------------------
# load_allowed_networks
# ---------------------------------------------------------------------------

class TestLoadAllowedNetworks:
    def test_defaults_loaded_when_env_unset(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("BREACHPOINT_ALLOWED_TARGETS", None)
            networks = load_allowed_networks()
        assert any(str(n) == "127.0.0.0/8" for n in networks)

    def test_custom_env_parsed(self):
        with patch.dict(os.environ, {"BREACHPOINT_ALLOWED_TARGETS": "10.0.0.0/8"}):
            networks = load_allowed_networks()
        assert len(networks) == 1
        assert str(networks[0]) == "10.0.0.0/8"

    def test_invalid_cidr_raises(self):
        with patch.dict(os.environ, {"BREACHPOINT_ALLOWED_TARGETS": "not-a-cidr"}):
            with pytest.raises(ScopeError):
                load_allowed_networks()


# ---------------------------------------------------------------------------
# authorize_target — IP targets
# ---------------------------------------------------------------------------

class TestAuthorizeIP:
    def test_loopback_allowed_by_default(self):
        result = authorize_target(_ip("127.0.0.1"))
        assert result == ["127.0.0.1"]

    def test_docker_range_allowed_by_default(self):
        result = authorize_target(_ip("172.20.0.5"))
        assert result == ["172.20.0.5"]

    def test_public_ip_blocked_by_default(self):
        with pytest.raises(ScopeError, match="outside the authorized scope"):
            authorize_target(_ip("8.8.8.8"))

    def test_custom_scope_allows_target(self):
        with patch.dict(os.environ, {"BREACHPOINT_ALLOWED_TARGETS": "10.0.0.0/8"}):
            result = authorize_target(_ip("10.1.2.3"))
        assert result == ["10.1.2.3"]


# ---------------------------------------------------------------------------
# authorize_target — network targets
# ---------------------------------------------------------------------------

class TestAuthorizeNetwork:
    def test_subnet_of_allowed_passes(self):
        # 127.0.0.0/8 is in DEFAULT_ALLOWED_NETWORKS
        result = authorize_target(_network("127.0.0.0/28"))
        assert result == []  # networks return empty list

    def test_network_outside_scope_blocked(self):
        with pytest.raises(ScopeError):
            authorize_target(_network("1.2.3.0/28"))


# ---------------------------------------------------------------------------
# authorize_target — hostname targets
# ---------------------------------------------------------------------------

class TestAuthorizeHostname:
    def test_hostname_resolving_to_allowed_ip_passes(self):
        with patch("socket.getaddrinfo", return_value=_mock_resolve("127.0.0.1")):
            result = authorize_target(_hostname("localhost"))
        assert "127.0.0.1" in result

    def test_hostname_resolving_to_blocked_ip_raises(self):
        with patch("socket.getaddrinfo", return_value=_mock_resolve("8.8.8.8")):
            with pytest.raises(ScopeError, match="outside the authorized scope"):
                authorize_target(_hostname("google.com"))

    def test_unresolvable_hostname_raises(self):
        import socket
        with patch("socket.getaddrinfo", side_effect=socket.gaierror("Name not found")):
            with pytest.raises(ScopeError, match="Cannot resolve"):
                authorize_target(_hostname("does-not-exist.invalid"))

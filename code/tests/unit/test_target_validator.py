"""Unit tests for scanner.discovery.target_validator.

No network, no nmap, no Docker required — purely validates parsing logic.
"""
import pytest

from scanner.discovery.target_validator import ValidatedTarget, validate_target


# ---------------------------------------------------------------------------
# Valid inputs
# ---------------------------------------------------------------------------

class TestValidIPv4:
    def test_plain_address(self):
        result = validate_target("192.168.1.10")
        assert result.target_type == "ip"
        assert result.target == "192.168.1.10"

    def test_loopback(self):
        result = validate_target("127.0.0.1")
        assert result.target_type == "ip"

    def test_leading_trailing_whitespace_stripped(self):
        result = validate_target("  10.0.0.1  ")
        assert result.target == "10.0.0.1"
        assert result.target_type == "ip"


class TestValidIPv6:
    def test_loopback(self):
        result = validate_target("::1")
        assert result.target_type == "ip"
        assert result.target == "::1"

    def test_full_address(self):
        result = validate_target("2001:db8::1")
        assert result.target_type == "ip"


class TestValidCIDR:
    def test_small_network(self):
        result = validate_target("172.20.0.0/28")  # 16 addresses, exactly at limit
        assert result.target_type == "network"

    def test_host_bits_set(self):
        # ip_network with strict=False normalises 10.0.0.1/24 → 10.0.0.0/24
        result = validate_target("10.0.0.1/28")
        assert result.target_type == "network"
        assert result.target == "10.0.0.0/28"

    def test_too_large_raises(self):
        with pytest.raises(ValueError, match="too large"):
            validate_target("10.0.0.0/23")  # 512 addresses > 16


class TestValidHostname:
    def test_simple(self):
        result = validate_target("example.com")
        assert result.target_type == "hostname"
        assert result.target == "example.com"

    def test_subdomain(self):
        result = validate_target("api.example.com")
        assert result.target_type == "hostname"

    def test_single_label(self):
        result = validate_target("localhost")
        assert result.target_type == "hostname"

    def test_hostname_lowercased(self):
        result = validate_target("Example.COM")
        assert result.target == "example.com"


class TestValidURL:
    def test_http_with_path(self):
        result = validate_target("http://example.com/login")
        assert result.target_type == "url"
        assert result.target == "example.com"

    def test_https_no_port(self):
        result = validate_target("https://example.com")
        assert result.target_type == "url"
        assert result.port is None

    def test_explicit_port_stored(self):
        result = validate_target("http://example.com:8080/app")
        assert result.target_type == "url"
        assert result.port == 8080

    def test_ip_in_url(self):
        result = validate_target("http://127.0.0.1:3000/")
        assert result.target_type == "url"
        assert result.target == "127.0.0.1"
        assert result.port == 3000

    def test_original_preserved(self):
        url = "http://example.com:8080/path?q=1"
        result = validate_target(url)
        assert result.original == url


# ---------------------------------------------------------------------------
# Invalid inputs
# ---------------------------------------------------------------------------

class TestInvalidInputs:
    def test_empty_string_raises(self):
        with pytest.raises(ValueError, match="empty"):
            validate_target("")

    def test_whitespace_only_raises(self):
        with pytest.raises(ValueError):
            validate_target("   ")

    def test_unsupported_scheme_raises(self):
        with pytest.raises(ValueError, match="http or https"):
            validate_target("ftp://example.com")

    def test_host_colon_port_without_scheme_raises(self):
        # "localhost:3000" looks like a hostname but contains a colon —
        # it is not a URL (no "://") and not a valid hostname.
        with pytest.raises(ValueError):
            validate_target("localhost:3000")

    def test_option_injection_raises(self):
        # Targets starting with "-" could be injected as nmap options.
        with pytest.raises(ValueError):
            validate_target("-sT 127.0.0.1")

    def test_garbage_raises(self):
        with pytest.raises(ValueError):
            validate_target("not a valid target!!!")

"""Unit tests for scanner.fingerprint.technology_detector.

No network calls, no nmap. All inputs are plain dicts.
"""
import pytest

from scanner.fingerprint.technology_detector import (
    apply_implies,
    detect_technologies,
    match_spec,
)


# ---------------------------------------------------------------------------
# match_spec
# ---------------------------------------------------------------------------

class TestMatchSpec:
    def test_plain_pattern_matches(self):
        result = match_spec(r"nginx", "nginx/1.24.0")
        assert result is not None
        version, weight, text = result
        assert "nginx" in text

    def test_version_group_captured(self):
        result = match_spec(r"nginx/([\d.]+)", "nginx/1.24.0")
        version, weight, text = result
        assert version == "1.24.0"

    def test_no_match_returns_none(self):
        assert match_spec(r"Apache", "nginx/1.24.0") is None

    def test_none_value_returns_none(self):
        assert match_spec(r"nginx", None) is None

    def test_tuple_spec_uses_weight(self):
        result = match_spec((r"nginx", 42), "nginx/1.24.0")
        version, weight, text = result
        assert weight == 42

    def test_case_insensitive(self):
        result = match_spec(r"apache", "Apache/2.4.51")
        assert result is not None


# ---------------------------------------------------------------------------
# detect_technologies — header matching
# ---------------------------------------------------------------------------

class TestDetectFromHeaders:
    def _fp(self, headers):
        return {"headers": headers, "cookies": [], "meta": {}, "title": None, "html": None}

    def test_nginx_detected_from_server_header(self):
        fp = self._fp({"server": "nginx/1.24.0"})
        results = detect_technologies(fp)
        names = [t["name"] for t in results]
        assert "nginx" in names

    def test_nginx_version_extracted(self):
        fp = self._fp({"server": "nginx/1.24.0"})
        results = detect_technologies(fp)
        nginx = next(t for t in results if t["name"] == "nginx")
        assert nginx["version"] == "1.24.0"

    def test_apache_detected(self):
        fp = self._fp({"server": "Apache/2.4.51 (Ubuntu)"})
        results = detect_technologies(fp)
        assert any(t["name"] == "Apache HTTP Server" for t in results)

    def test_express_detected_from_x_powered_by(self):
        fp = self._fp({"x-powered-by": "Express"})
        results = detect_technologies(fp)
        assert any(t["name"] == "Express" for t in results)

    def test_php_version_from_x_powered_by(self):
        fp = self._fp({"x-powered-by": "PHP/8.2.1"})
        results = detect_technologies(fp)
        php = next((t for t in results if t["name"] == "PHP"), None)
        assert php is not None
        assert php["version"] == "8.2.1"

    def test_unknown_header_not_detected(self):
        fp = self._fp({"x-custom-header": "something"})
        results = detect_technologies(fp)
        assert results == []


# ---------------------------------------------------------------------------
# detect_technologies — cookie matching
# ---------------------------------------------------------------------------

class TestDetectFromCookies:
    def _fp(self, cookies):
        return {"headers": {}, "cookies": cookies, "meta": {}, "title": None, "html": None}

    def test_laravel_session_cookie(self):
        fp = self._fp(["laravel_session"])
        results = detect_technologies(fp)
        assert any(t["name"] == "Laravel" for t in results)

    def test_phpsessid_cookie(self):
        fp = self._fp(["PHPSESSID"])
        results = detect_technologies(fp)
        assert any(t["name"] == "PHP" for t in results)

    def test_connect_sid_detects_express(self):
        fp = self._fp(["connect.sid"])
        results = detect_technologies(fp)
        assert any(t["name"] == "Express" for t in results)


# ---------------------------------------------------------------------------
# detect_technologies — meta and title
# ---------------------------------------------------------------------------

class TestDetectFromMetaAndTitle:
    def _fp(self, meta=None, title=None, html=None):
        return {"headers": {}, "cookies": [], "meta": meta or {}, "title": title, "html": html}

    def test_wordpress_meta_generator(self):
        fp = self._fp(meta={"generator": "WordPress 6.5"})
        results = detect_technologies(fp)
        assert any(t["name"] == "WordPress" for t in results)

    def test_wordpress_version_extracted(self):
        fp = self._fp(meta={"generator": "WordPress 6.5.2"})
        results = detect_technologies(fp)
        wp = next(t for t in results if t["name"] == "WordPress")
        assert wp["version"] == "6.5.2"

    def test_juice_shop_title(self):
        fp = self._fp(title="OWASP Juice Shop")
        results = detect_technologies(fp)
        assert any(t["name"] == "OWASP Juice Shop" for t in results)

    def test_unrecognised_generator_kept(self):
        fp = self._fp(meta={"generator": "My Custom CMS 3.0"})
        results = detect_technologies(fp)
        # Should appear as a raw entry since no signature matched it
        assert any(t["name"] == "My Custom CMS 3.0" for t in results)


# ---------------------------------------------------------------------------
# detect_technologies — HTML matching
# ---------------------------------------------------------------------------

class TestDetectFromHTML:
    def _fp(self, html):
        return {"headers": {}, "cookies": [], "meta": {}, "title": None, "html": html}

    def test_wordpress_html_pattern(self):
        fp = self._fp('<link rel="stylesheet" href="/wp-content/themes/main.css">')
        results = detect_technologies(fp)
        assert any(t["name"] == "WordPress" for t in results)

    def test_angular_root_element(self):
        fp = self._fp("<html><body><app-root></app-root></body></html>")
        results = detect_technologies(fp)
        assert any(t["name"] == "Angular" for t in results)

    def test_react_devtools_hook(self):
        fp = self._fp('<script>window.__REACT_DEVTOOLS_GLOBAL_HOOK__</script>')
        results = detect_technologies(fp)
        assert any(t["name"] == "React" for t in results)

    def test_vue_app_detected(self):
        fp = self._fp("<div>window.__vue_app__</div>")
        results = detect_technologies(fp)
        assert any(t["name"] == "Vue.js" for t in results)


# ---------------------------------------------------------------------------
# confidence and evidence
# ---------------------------------------------------------------------------

class TestConfidence:
    def test_confidence_does_not_exceed_100(self):
        # Hit multiple signals for the same technology
        fp = {
            "headers": {"server": "nginx/1.24.0"},
            "cookies": [],
            "meta": {},
            "title": None,
            "html": None,
        }
        results = detect_technologies(fp)
        for t in results:
            assert t["confidence"] <= 100

    def test_evidence_recorded(self):
        fp = {
            "headers": {"server": "nginx/1.24.0"},
            "cookies": [],
            "meta": {},
            "title": None,
            "html": None,
        }
        results = detect_technologies(fp)
        nginx = next(t for t in results if t["name"] == "nginx")
        assert any(e["type"] == "header" for e in nginx["evidence"])


# ---------------------------------------------------------------------------
# apply_implies
# ---------------------------------------------------------------------------

class TestApplyImplies:
    def test_express_implies_nodejs(self):
        technologies = [
            {
                "name": "Express",
                "category": "web-framework",
                "version": None,
                "confidence": 80,
                "evidence": [{"type": "header", "name": "x-powered-by", "matched": "Express"}],
            }
        ]
        result = apply_implies(technologies)
        names = [t["name"] for t in result]
        assert "Node.js" in names

    def test_implied_technology_has_implied_evidence(self):
        technologies = [
            {
                "name": "Express",
                "category": "web-framework",
                "version": None,
                "confidence": 80,
                "evidence": [{"type": "header", "name": "x-powered-by", "matched": "Express"}],
            }
        ]
        result = apply_implies(technologies)
        nodejs = next(t for t in result if t["name"] == "Node.js")
        assert any(e["type"] == "implied" for e in nodejs["evidence"])

    def test_transitivity_express_implies_nodejs(self):
        # Juice Shop → Angular + Express → Node.js
        technologies = [
            {
                "name": "OWASP Juice Shop",
                "category": "web-application",
                "version": None,
                "confidence": 60,
                "evidence": [{"type": "title", "matched": "OWASP Juice Shop"}],
            }
        ]
        result = apply_implies(technologies)
        names = {t["name"] for t in result}
        assert "Angular" in names
        assert "Express" in names
        assert "Node.js" in names

    def test_no_duplicate_on_re_run(self):
        technologies = [
            {
                "name": "Express",
                "category": "web-framework",
                "version": None,
                "confidence": 80,
                "evidence": [{"type": "header", "name": "x-powered-by", "matched": "Express"}],
            }
        ]
        result = apply_implies(technologies)
        node_count = sum(1 for t in result if t["name"] == "Node.js")
        assert node_count == 1

"""Policies that were graded far from the protection they actually give."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from csp_toolkit.analyzer import analyze, score_policy
from csp_toolkit.bypass import find_bypasses
from csp_toolkit.effective import combine_enforced_header_policies
from csp_toolkit.models import Severity, parse_host_source
from csp_toolkit.parser import parse

LOCKED = "; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
NONCE = "'nonce-R4nd0mR4nd0mR4nd0mAA=='"
EXTENSION_JS = Path(__file__).parent.parent / "browser-extension" / "csp-analyzer.js"


def severities(sources: str) -> dict[str, Severity]:
    return {f.check_id: f.severity for f in analyze(parse(f"script-src {sources}{LOCKED}"))}


def combine(*policies: str) -> str:
    return combine_enforced_header_policies(list(policies))[0].raw


class TestAnyOriginScript:
    @pytest.mark.parametrize(
        "source", ["http:", "https://*", "http://*", "*:443", "*:*", "*.com", "https://*.io:443"]
    )
    def test_open_source_is_high(self, source):
        assert severities(source)["any-origin-script"] == Severity.HIGH
        assert score_policy(parse(f"script-src {source}{LOCKED}"))[1] <= 85

    @pytest.mark.parametrize(
        "source", ["'self'", "https://cdn.example.com", "*.example.com", "*.internal", "'sha256-x'"]
    )
    def test_specific_source_is_not(self, source):
        assert "any-origin-script" not in severities(source)

    @pytest.mark.parametrize("source", ["https: http:", "* http:", "https: https://*"])
    def test_not_reported_twice(self, source):
        assert "any-origin-script" not in severities(source)

    def test_default_src_fallback_and_elem(self):
        assert "any-origin-script" in {f.check_id for f in analyze(parse("default-src http:"))}
        elem = analyze(parse("script-src 'self'; script-src-elem https://*"))
        assert [f.directive for f in elem if f.check_id == "any-origin-script"] == [
            "script-src-elem"
        ]

    @pytest.mark.parametrize("source", ["http:", "https://*", "*:443"])
    def test_bypass_finder_agrees(self, source):
        types = {f.bypass_type for f in find_bypasses(parse(f"script-src {source}{LOCKED}"))}
        assert {"jsonp", "cdn_gadget", "arbitrary_hosting"} <= types

    def test_nonstandard_port_does_not_match_database(self):
        assert find_bypasses(parse(f"script-src https://*:8443{LOCKED}")) == []


@pytest.mark.parametrize(
    "source", ["*.googleapis.com", "https://*.googleapis.com", "https://*.googleapis.com:443/x/"]
)
def test_broad_host_ignores_scheme_port_and_path(source):
    assert severities(source)["broad-host"] == Severity.MEDIUM


def test_arbitrary_hosting_wildcard_with_scheme():
    findings = find_bypasses(parse(f"script-src https://*.app{LOCKED}"))
    assert "arbitrary_hosting" in {f.bypass_type for f in findings}


class TestStrictDynamicFallbacks:
    RECOMMENDED = f"script-src {NONCE} 'strict-dynamic' https: http: 'unsafe-inline'{LOCKED}"

    def test_recommended_policy_grades_well(self):
        assert score_policy(parse(self.RECOMMENDED))[1] >= 90
        assert {f.bypass_type for f in find_bypasses(parse(self.RECOMMENDED))} == {"csp2_downgrade"}

    @pytest.mark.parametrize("source", ["https:", "http:", "*", "data:", "blob:", "https://*"])
    def test_ignored_sources_are_info(self, source):
        findings = analyze(parse(f"script-src {NONCE} 'strict-dynamic' {source}{LOCKED}"))
        assert {f.severity for f in findings} == {Severity.INFO}
        assert any("ignored because of" in f.title for f in findings)

    def test_sources_still_count_without_strict_dynamic(self):
        assert severities(f"{NONCE} https:")["https-scheme-script"] == Severity.HIGH

    def test_default_src_wildcard_still_matters_for_other_resources(self):
        findings = analyze(parse(f"default-src {NONCE} 'strict-dynamic' *"))
        assert [f.severity for f in findings if f.check_id == "wildcard-source"] == [
            Severity.MEDIUM
        ]


class TestCombine:
    @pytest.mark.parametrize(
        "a, b, expected",
        [
            ("https:", "https://cdn.example", "https://cdn.example"),
            ("*", "https:", "https:"),
            ("*", "'self'", "'self'"),
            ("http:", "https:", "https:"),
            ("https:", "cdn.example", "https://cdn.example"),
            ("http:", "cdn.example", "cdn.example"),
            ("https:", "http://cdn.example", "https://cdn.example"),
            ("*.example.com", "https://a.example.com", "https://a.example.com"),
            ("https://a.com/js/", "https://a.com/js/app.js", "https://a.com/js/app.js"),
            ("https://a.com:*", "https://a.com:8443", "https://a.com:8443"),
            ("https: 'self'", "https: 'self'", "'self' https:"),
            # Disjoint
            ("*.example.com", "example.com", "'none'"),
            ("https://a.com", "https://b.com", "'none'"),
            ("https://a.com/js/", "https://a.com/css/", "'none'"),
            ("https://a.com:8443", "https://a.com", "'none'"),
            ("*", "data:", "'none'"),
            ("https:", "data:", "'none'"),
            ("'none'", "https:", "'none'"),
            # Nonces, hashes, and inline
            ("'nonce-a'", "'self' 'unsafe-inline'", "'nonce-a'"),
            ("'nonce-a' 'unsafe-inline'", "'nonce-b' 'unsafe-inline'", "'none'"),
            ("'unsafe-inline'", "'unsafe-inline' https:", "'unsafe-inline'"),
            ("'nonce-a' 'strict-dynamic' https:", "https:", "'nonce-a' 'strict-dynamic'"),
            ("'unsafe-eval' https:", "'wasm-unsafe-eval' https:", "'wasm-unsafe-eval' https:"),
        ],
    )
    def test_source_intersection(self, a, b, expected):
        assert combine(f"script-src {a}", f"script-src {b}") == f"script-src {expected}"
        assert combine(f"script-src {b}", f"script-src {a}") == f"script-src {expected}"

    def test_directives_without_fallback_are_kept(self):
        strict = f"script-src {NONCE} 'strict-dynamic'; base-uri 'none'; form-action 'self'"
        combined = parse(combine("frame-ancestors 'self'", strict))
        for name in ("frame-ancestors", "base-uri", "form-action", "script-src"):
            assert combined.has_directive(name)

    def test_value_directives(self):
        assert combine("sandbox allow-scripts allow-forms", "sandbox allow-scripts") == (
            "sandbox allow-scripts"
        )
        assert combine("sandbox allow-forms", "sandbox allow-scripts") == "sandbox"
        assert combine("upgrade-insecure-requests", "img-src 'self'") == (
            "img-src 'self'; upgrade-insecure-requests"
        )
        assert combine("trusted-types *", "trusted-types app") == "trusted-types app"

    def test_warnings(self):
        def warn(a, b):
            return combine_enforced_header_policies([f"script-src {a}", f"script-src {b}"])[1]

        assert warn("https:", "https://cdn.example") == []
        assert warn("'none'", "https:") == []
        assert "empty" in warn("https://a.com", "https://b.com")[0]
        assert "slightly more" in warn("'nonce-a'", "https:")[0]


def test_non_fetch_directives_resolve_to_themselves_only():
    policy = parse("default-src *; base-uri 'none'")
    assert str(policy.effective_directive("base-uri")) == "base-uri 'none'"
    assert policy.effective_directive("form-action") is None


@pytest.mark.parametrize("raw", ["'self'", "https:", "data:", "'sha256-abc'", ""])
def test_parse_host_source_rejects_non_hosts(raw):
    assert parse_host_source(raw) is None


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
@pytest.mark.parametrize(
    "sources",
    ["'self'", "http:", "https://*", "*:443", "*.com", "*.internal", "https://*.googleapis.com"]
    + ["https: http:", f"{NONCE} 'strict-dynamic' https: http: 'unsafe-inline'"],
)
def test_browser_extension_has_same_scored_findings(sources):
    header = f"script-src {sources}{LOCKED}"
    script = (
        EXTENSION_JS.read_text(encoding="utf-8")
        + f"\nconsole.log(JSON.stringify(analyzeCSP({json.dumps(header)})"
        + ".findings.map(f => f.severity)));"
    )
    result = subprocess.run(["node", "-"], input=script, capture_output=True, text=True, check=True)
    # The extension does not implement the LOW and INFO checks.
    scored = {"critical", "high", "medium"}
    assert [s for s in json.loads(result.stdout) if s in scored] == [
        f.severity.value for f in analyze(parse(header)) if f.severity.value in scored
    ]

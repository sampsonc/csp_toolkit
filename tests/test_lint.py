"""Mistakes in how a policy is written, which browsers skip silently."""

import pytest

from csp_toolkit.analyzer import analyze, analyze_header, score_policy
from csp_toolkit.effective import combine_policies
from csp_toolkit.models import Severity
from csp_toolkit.parser import parse, parse_meta

LINT_IDS = {
    "unknown-directive",
    "missing-semicolon",
    "unquoted-keyword",
    "invalid-source",
    "none-with-other-sources",
    "duplicate-directive",
}
HASH = "'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='"


def lint(policy):
    """(check_id, directive, subject, severity) for each lint finding."""
    return [
        (f.check_id, f.directive, f.subject, f.severity.value)
        for f in analyze(parse(policy))
        if f.check_id in LINT_IDS
    ]


@pytest.mark.parametrize(
    "policy, expected",
    [
        ("scrpt-src 'self'", ("unknown-directive", "scrpt-src", None, "medium")),
        ("script-src: 'self'", ("unknown-directive", "script-src:", None, "medium")),
        ("script_src 'self'", ("unknown-directive", "script_src", None, "medium")),
        ("https://cdn.example", ("unknown-directive", "https://cdn.example", None, "medium")),
        ("made-up-thing x", ("unknown-directive", "made-up-thing", None, "info")),
        ("default-src 'self' img-src *", ("missing-semicolon", "default-src", "img-src", "medium")),
        (
            "upgrade-insecure-requests script-src 'self'",
            ("missing-semicolon", "upgrade-insecure-requests", "script-src", "medium"),
        ),
        ("script-src self", ("unquoted-keyword", "script-src", "self", "medium")),
        ("base-uri none", ("unquoted-keyword", "base-uri", "none", "medium")),
        ("script-src nonce-abc123", ("unquoted-keyword", "script-src", "nonce", "medium")),
        (
            "require-trusted-types-for script",
            ("unquoted-keyword", "require-trusted-types-for", "script", "medium"),
        ),
        ("script-src 'unsafe-inlin'", ("invalid-source", "script-src", "'unsafe-inlin'", "medium")),
        ("script-src 'self", ("invalid-source", "script-src", "'self", "medium")),
        (
            "script-src \u2018self\u2019",
            ("invalid-source", "script-src", "\u2018self\u2019", "medium"),
        ),
        ("script-src 'sha256-abc'", ("invalid-source", "script-src", "sha256", "medium")),
        ("script-src 'nonce-{{N}}'", ("invalid-source", "script-src", "nonce", "medium")),
        (
            "script-src 'none' https://a.example",
            ("none-with-other-sources", "script-src", None, "medium"),
        ),
        (
            "script-src 'self'; script-src 'none'",
            ("duplicate-directive", "script-src", None, "medium"),
        ),
        ("img-src 'self' *; img-src * 'self'", ("duplicate-directive", "img-src", None, "info")),
    ],
)
def test_reports_exactly_one_finding(policy, expected):
    assert lint(policy) == [expected]


@pytest.mark.parametrize(
    "policy",
    [
        "default-src 'self'; script-src 'nonce-abc123' 'strict-dynamic' https: 'unsafe-inline'",
        f"script-src {HASH} 'report-sample' 'wasm-unsafe-eval' 'trusted-types-eval'",
        "script-src 'none' 'report-sample'",
        "script-src 'url-sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='",
        "script-src self.example.com nonce-cdn.example.com localhost:3000 my-cdn",
        "sandbox allow-scripts allow-forms; trusted-types default script-src 'allow-duplicates'",
        "report-uri /csp; report-to csp-endpoint; upgrade-insecure-requests",
        "require-trusted-types-for 'script'; fenced-frame-src 'self'; script-src",
    ],
)
def test_valid_policies_are_clean(policy):
    assert lint(policy) == []


def test_suggests_the_intended_name():
    titles = [f.title for f in analyze(parse("scrpt-src 'self'; script-src 'strict-dynamc'"))]
    assert "Unknown directive 'scrpt-src', did you mean 'script-src'?" in titles
    invalid = next(f for f in analyze(parse("img-src 'slef'")) if f.check_id == "invalid-source")
    assert "'self'" in invalid.description


def test_comma_between_sources():
    findings = analyze_header("script-src 'self', https://cdn.example")
    assert any("comma" in f.description for f in findings if f.check_id == "unknown-directive")


def test_scoring_follows_enforcement():
    clean = score_policy(parse("default-src 'self'"))[1]
    assert score_policy(parse("default-src 'self'; default-src 'self'"))[1] == clean
    assert score_policy(parse("default-src 'self'; default-src 'none'"))[1] < clean


def test_differing_duplicate_wins_over_identical_one():
    policy = "img-src 'self'; img-src 'self'; img-src *; img-src 'none'"
    assert lint(policy) == [("duplicate-directive", "img-src", None, "medium")]


@pytest.mark.parametrize("template", ["nonce-{}", "'nonce-{}!'"])
def test_fingerprint_ignores_nonce_value(template):
    def fingerprints(value):
        policy = parse(f"script-src {template.format(value)}")
        return {f.fingerprint for f in analyze(policy) if f.check_id in LINT_IDS}

    assert fingerprints("aaaa") == fingerprints("bbbb") != set()


def test_duplicates_survive_meta_and_combining():
    meta = parse_meta("img-src 'self'; img-src *; frame-ancestors 'none'")
    assert [str(d) for d in meta.duplicate_directives] == ["img-src *"]
    assert meta.ignored_directives == ("frame-ancestors",)
    combined, _ = combine_policies([meta, parse("script-src 'self'")])
    assert combined.duplicate_directives == meta.duplicate_directives


def test_typo_does_not_hide_missing_protection():
    findings = {f.check_id: f.severity for f in analyze(parse("scrpt-src 'self'"))}
    assert findings["no-script-src"] == Severity.CRITICAL

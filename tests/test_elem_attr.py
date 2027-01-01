"""-elem and -attr directives replace script-src/style-src and must be evaluated.

Regression tests for the false negative reported by Wandi
(https://github.com/User311003): a strict script-src hid anything placed in
script-src-elem or script-src-attr.
"""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from csp_toolkit.analyzer import analyze, score_policy
from csp_toolkit.bypass import find_bypasses
from csp_toolkit.models import Severity
from csp_toolkit.parser import parse

STRICT = (
    "default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
    "form-action 'self'; require-trusted-types-for 'script'; navigate-to 'self'; "
)
EXTENSION_JS = Path(__file__).parent.parent / "browser-extension" / "csp-analyzer.js"


def found(directives):
    """(check_id, directive, severity) for each finding on an otherwise strict policy."""
    return {(f.check_id, f.directive, f.severity) for f in analyze(parse(STRICT + directives))}


def test_reported_policy_is_no_longer_perfect():
    directives = "script-src 'self'; script-src-elem 'unsafe-inline' data: https:"
    assert found(directives) == {
        ("unsafe-inline-script", "script-src-elem", Severity.CRITICAL),
        ("data-uri-script", "script-src-elem", Severity.CRITICAL),
        ("https-scheme-script", "script-src-elem", Severity.HIGH),
    }
    assert score_policy(parse(STRICT + directives)) == ("F", 25)


@pytest.mark.parametrize(
    "source, check_id, severity",
    [
        ("blob:", "blob-uri-script", Severity.HIGH),
        ("*", "wildcard-source", Severity.HIGH),
        ("*.googleapis.com", "broad-host", Severity.MEDIUM),
        ("'strict-dynamic'", "strict-dynamic-without-nonce", Severity.HIGH),
        ("'unsafe-hashes'", "unsafe-hashes", Severity.MEDIUM),
    ],
)
def test_script_src_elem_sources(source, check_id, severity):
    assert found(f"script-src 'self'; script-src-elem {source}") == {
        (check_id, "script-src-elem", severity)
    }


def test_script_src_attr_inline():
    assert found("script-src 'self'; script-src-attr 'unsafe-inline'") == {
        ("unsafe-inline-script", "script-src-attr", Severity.CRITICAL)
    }


@pytest.mark.parametrize("variant", ["style-src-elem", "style-src-attr"])
def test_style_variants_inline(variant):
    assert found(f"style-src 'self'; {variant} 'unsafe-inline'") == {
        ("unsafe-inline-style", variant, Severity.LOW)
    }


@pytest.mark.parametrize(
    "directives",
    [
        # CSP3 checks eval against script-src, never the variants.
        "script-src 'self'; script-src-elem 'unsafe-eval'; script-src-attr 'unsafe-eval'",
        # Event handlers are never fetched, so schemes and hosts do nothing.
        "script-src 'self'; script-src-attr data: blob: https: *.googleapis.com",
        # Browsers that honor -elem/-attr also honor the nonce.
        "script-src 'self'; script-src-elem 'nonce-abc' 'unsafe-inline'",
    ],
)
def test_sources_with_no_effect_are_not_flagged(directives):
    assert found(directives) == set()


def test_inherited_sources_are_reported_once():
    assert found("script-src 'unsafe-inline' data:") == {
        ("unsafe-inline-script", "script-src", Severity.CRITICAL),
        ("data-uri-script", "script-src", Severity.CRITICAL),
    }


def test_script_src_inline_fully_overridden_is_medium():
    policy = parse(
        STRICT + "script-src 'unsafe-inline'; script-src-elem 'self'; script-src-attr 'none'"
    )
    (finding,) = analyze(policy)
    assert (finding.directive, finding.severity) == ("script-src", Severity.MEDIUM)
    assert "overridden by script-src-elem and script-src-attr" in finding.title


def test_script_src_inline_partly_overridden_stays_critical():
    """Event handlers still inherit script-src when only -elem is set."""
    assert found("script-src 'unsafe-inline'; script-src-elem 'self'") == {
        ("unsafe-inline-script", "script-src", Severity.CRITICAL)
    }


class TestBypass:
    def test_elem_hosts_match_like_script_src(self):
        parent = find_bypasses(parse(STRICT + "script-src *.googleapis.com"))
        elem = find_bypasses(parse(STRICT + "script-src 'self'; script-src-elem *.googleapis.com"))
        assert parent
        assert [(f.title, f.severity) for f in elem] == [(f.title, f.severity) for f in parent]
        assert {f.directive for f in elem} == {"script-src-elem"}

    @pytest.mark.parametrize(
        "source, bypass_type",
        [("data:", "data_uri"), ("blob:", "blob_uri"), ("*.pages.dev", "arbitrary_hosting")],
    )
    def test_elem_other_bypasses(self, source, bypass_type):
        findings = find_bypasses(parse(STRICT + f"script-src 'self'; script-src-elem {source}"))
        assert {(f.bypass_type, f.directive) for f in findings} == {
            (bypass_type, "script-src-elem")
        }

    def test_host_in_both_is_reported_once_for_the_governing_directive(self):
        host = "*.googleapis.com"
        once = find_bypasses(parse(STRICT + f"script-src {host}"))
        both = find_bypasses(parse(STRICT + f"script-src {host}; script-src-elem {host}"))
        assert len(both) == len(once)
        assert {f.directive for f in both} == {"script-src-elem"}

    def test_overridden_script_src_host_is_medium(self):
        findings = find_bypasses(
            parse(STRICT + "script-src *.googleapis.com; script-src-elem 'self'")
        )
        assert findings
        assert {f.severity for f in findings} == {Severity.MEDIUM}


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
@pytest.mark.parametrize(
    "directives, expected",
    [
        (
            "script-src 'self'; script-src-elem 'unsafe-inline' data: https:",
            [
                ["critical", "script-src-elem"],
                ["critical", "script-src-elem"],
                ["high", "script-src-elem"],
            ],
        ),
        (
            "script-src 'self'; script-src-attr 'unsafe-inline'",
            [["critical", "script-src-attr"]],
        ),
        (
            "script-src 'unsafe-inline'; script-src-elem 'self'; script-src-attr 'none'",
            [["medium", "script-src"]],
        ),
        ("script-src 'self'; script-src-elem 'unsafe-eval'", []),
        ("script-src 'unsafe-inline'", [["critical", "script-src"]]),
    ],
)
def test_browser_extension_matches(directives, expected):
    script = (
        EXTENSION_JS.read_text(encoding="utf-8")
        + f"\nconst r = analyzeCSP({json.dumps(STRICT + directives)});"
        + "\nconsole.log(JSON.stringify(r.findings.map(f => [f.severity, f.directive])));"
    )
    result = subprocess.run(["node", "-"], input=script, capture_output=True, text=True, check=True)
    assert json.loads(result.stdout) == expected

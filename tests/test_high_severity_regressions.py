"""Regression tests for the seven high-severity bugs fixed after the 0.10.0 review."""

from __future__ import annotations

import base64
import hashlib
from unittest.mock import patch

from click.testing import CliRunner

from csp_toolkit.analyzer import analyze, analyze_header, score_policy
from csp_toolkit.bypass import find_bypasses_header
from csp_toolkit.cli import main
from csp_toolkit.discover import DiscoveredResources, InlineContent, generate_csp
from csp_toolkit.fetcher import fetch_csp
from csp_toolkit.models import Severity, SourceType
from csp_toolkit.parser import parse, parse_list

runner = CliRunner()

SHA256_ABC = base64.b64encode(hashlib.sha256(b"abc").digest()).decode()


class TestEmptyPolicyGradesClosed:
    def test_empty_policy_is_not_a_plus(self):
        grade, score = score_policy(parse(""))
        assert grade != "A+"
        assert score < 95
        findings = analyze(parse(""))
        assert any(f.severity == Severity.CRITICAL for f in findings)

    def test_empty_file_fails_min_grade_and_fail_on(self, tmp_path):
        policy = tmp_path / "empty.csp"
        policy.write_text("")
        result = runner.invoke(
            main,
            ["analyze", "-f", str(policy), "--fail-on", "critical", "--min-grade", "B"],
        )
        assert result.exit_code == 3
        assert "policy score: a+" not in result.output.lower()


class TestOpenHttpsBypassLookup:
    def test_https_scheme_reports_jsonp_and_cdn_gadgets(self):
        findings = find_bypasses_header("script-src https:; base-uri 'none'; form-action 'none'")
        assert any(f.bypass_type == "jsonp" for f in findings)
        assert any(f.bypass_type == "cdn_gadget" for f in findings)

    def test_wildcard_reports_jsonp_and_cdn_gadgets(self):
        findings = find_bypasses_header("script-src *; base-uri 'none'; form-action 'none'")
        assert any(f.bypass_type == "jsonp" for f in findings)
        assert any(f.bypass_type == "cdn_gadget" for f in findings)

    def test_self_only_still_has_no_cdn_gadgets(self):
        findings = find_bypasses_header("script-src 'self'; base-uri 'none'; form-action 'none'")
        assert not any(f.bypass_type in {"jsonp", "cdn_gadget"} for f in findings)


class TestAutoNonceStyleTags:
    def test_auto_nonce_reuses_one_nonce_for_scripts_and_styles(self):
        resources = DiscoveredResources(
            url="https://example.com/",
            has_inline_scripts=True,
            has_inline_styles=True,
        )
        resources.inline_scripts.append(
            InlineContent("script", "console.log(1)", "'sha256-x'", "https://example.com/")
        )
        resources.inline_styles.append(
            InlineContent("style", "body{}", "'sha256-y'", "https://example.com/")
        )
        builder = generate_csp(resources, auto_nonce=True)
        script_nonce = resources.inline_scripts[0].nonce
        style_nonce = resources.inline_styles[0].nonce
        assert script_nonce
        assert script_nonce == style_nonce
        csp = builder.build()
        assert csp.count(f"'nonce-{script_nonce}'") == 2

    def test_cli_prints_the_style_nonce_on_style_tags(self):
        resources = DiscoveredResources(
            url="https://example.com/",
            pages_crawled=1,
            has_inline_scripts=True,
            has_inline_styles=True,
        )
        resources.inline_scripts.append(
            InlineContent("script", "console.log(1)", "'sha256-x'", "https://example.com/")
        )
        resources.inline_styles.append(
            InlineContent("style", "body{}", "'sha256-y'", "https://example.com/")
        )

        def fake_discover(*_args, **_kwargs):
            return resources

        with patch("csp_toolkit.cli.discover_resources", side_effect=fake_discover):
            result = runner.invoke(main, ["auto", "https://example.com/", "--auto-nonce"])

        assert result.exit_code == 0
        style_nonce = resources.inline_styles[0].nonce
        script_nonce = resources.inline_scripts[0].nonce
        assert f'<style nonce="{style_nonce}">' in result.output
        assert f'<script nonce="{script_nonce}">' in result.output
        assert style_nonce in result.output
        # The style tag must not be told to use a nonce that style-src does not allow.
        assert f"style-src 'self' 'nonce-{style_nonce}'" in result.output.replace("\n", " ")


class TestObjectSrcNoneIsNotEnough:
    def test_none_plus_self_is_not_locked_down(self):
        findings = analyze_header(
            "default-src 'none'; script-src 'none'; object-src 'none' 'self'; "
            "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        )
        object_findings = [f for f in findings if "object-src" in f.title.lower()]
        assert object_findings
        assert object_findings[0].severity == Severity.MEDIUM
        grade, score = score_policy(
            parse(
                "default-src 'none'; script-src 'none'; object-src 'none' 'self'; "
                "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
            )
        )
        assert not (grade == "A+" and score == 100)

    def test_none_alone_remains_clean(self):
        findings = analyze_header("script-src 'self'; object-src 'none'")
        assert [f for f in findings if f.directive == "object-src"] == []


class TestCommaSeparatedPolicies:
    def test_parse_list_splits_combined_header(self):
        policies = parse_list("default-src 'none', script-src 'unsafe-inline'")
        assert len(policies) == 2
        assert policies[0].has_directive("default-src")
        assert policies[0].directives["default-src"].has_source("'none'")
        assert policies[1].has_directive("script-src")
        assert policies[1].directives["script-src"].has_source("'unsafe-inline'")

    def test_parse_does_not_treat_commas_as_source_tokens(self):
        policy = parse("default-src 'none', script-src 'unsafe-inline'")
        raw_sources = [s.raw for d in policy.directives.values() for s in d.sources]
        assert "'none'," not in raw_sources
        assert "script-src" not in raw_sources

    def test_analyze_header_sees_unsafe_inline_in_second_policy(self):
        findings = analyze_header("default-src 'none', script-src 'unsafe-inline'")
        assert any(
            f.severity == Severity.CRITICAL and "unsafe-inline" in f.title.lower() for f in findings
        )

    def test_fetch_splits_comma_combined_header(self, httpx_mock):
        httpx_mock.add_response(
            url="https://example.com",
            headers={"content-security-policy": "default-src 'none', script-src 'unsafe-inline'"},
        )
        result = fetch_csp("https://example.com")
        assert len(result.policies) == 2
        assert result.policies[0].has_directive("default-src")
        assert result.policies[1].has_directive("script-src")

    def test_cli_analyze_reports_both_policies(self):
        result = runner.invoke(
            main,
            ["analyze", "default-src 'none', script-src 'unsafe-inline'"],
        )
        assert result.exit_code == 0
        assert "policy #1" in result.output.lower()
        assert "policy #2" in result.output.lower()
        assert "unsafe-inline" in result.output.lower()


class TestInvalidHashesAreNotHashes:
    def test_short_hash_is_not_classified_as_hash(self):
        assert (
            parse("script-src 'sha256-abc'").directives["script-src"].sources[0].source_type
            == SourceType.HOST
        )

    def test_invalid_hash_does_not_downgrade_unsafe_inline(self):
        findings = analyze_header("script-src 'unsafe-inline' 'sha256-abc'")
        inline = [f for f in findings if "unsafe-inline" in f.title.lower()]
        assert inline
        assert inline[0].severity == Severity.CRITICAL

    def test_invalid_hash_does_not_satisfy_strict_dynamic(self):
        findings = analyze_header("script-src 'strict-dynamic' 'sha256-abc'")
        assert any("strict-dynamic" in f.title.lower() for f in findings)

    def test_valid_hash_still_counts(self):
        policy = parse(f"script-src 'sha256-{SHA256_ABC}'")
        assert policy.directives["script-src"].sources[0].source_type == SourceType.HASH
        findings = analyze_header(f"script-src 'strict-dynamic' 'sha256-{SHA256_ABC}'")
        assert not any(
            "strict-dynamic" in f.title.lower() and "without" in f.title.lower() for f in findings
        )


class TestScriptSrcElemOnlyIsNotUnrestricted:
    def test_script_src_elem_none_is_not_reported_as_unrestricted_loads(self):
        findings = analyze(
            parse(
                "script-src-elem 'none'; object-src 'none'; base-uri 'none'; "
                "form-action 'none'; frame-ancestors 'none'"
            )
        )
        assert not any("No script-src or default-src" in f.title for f in findings)
        assert not any(
            f.severity == Severity.CRITICAL and "unrestricted" in f.title.lower() for f in findings
        )

    def test_style_only_policy_still_flags_unrestricted_scripts(self):
        findings = analyze(parse("style-src 'self'; img-src 'self'"))
        assert any("No script-src or default-src" in f.title for f in findings)

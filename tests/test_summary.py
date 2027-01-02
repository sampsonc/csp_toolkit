"""Markdown summaries from `analyze` and `fetch`."""

import pytest
from click.testing import CliRunner

from csp_toolkit.cli import main
from csp_toolkit.models import Finding, Severity
from csp_toolkit.parser import parse
from csp_toolkit.summary import SummarySection, format_summary

WEAK = "script-src 'self' 'unsafe-inline'"
URL = "https://app.example/"


@pytest.fixture
def run(tmp_path):
    path = tmp_path / "summary.md"

    def invoke(*args, code=0):
        result = CliRunner().invoke(main, [*args, "--summary", str(path)])
        assert result.exit_code == code, result.output
        return path.read_text()

    return invoke


def test_analyze(run):
    text = run("analyze", WEAK, "--fail-on", "high", code=3)
    assert "### CSP\n" in text
    assert "**Grade: " in text
    assert "| HIGH |" in text
    assert f"```\n{WEAK}\n```" in text
    assert "New |" not in text


def test_most_severe_first(run):
    text = run("analyze", WEAK)
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    cells = [line.split(" | ")[0][2:] for line in text.splitlines() if line.startswith("| ")]
    found = [order.index(c) for c in cells if c in order]
    assert len(found) > 2
    assert found == sorted(found)


def test_machine_readable_output_is_unchanged(tmp_path):
    args = ["analyze", WEAK, "-o", "sarif"]
    plain = CliRunner().invoke(main, args)
    summarized = CliRunner().invoke(main, [*args, "--summary", str(tmp_path / "s.md")])
    assert plain.stdout == summarized.stdout


def test_several_policies(run):
    text = run("analyze", f"{WEAK}, default-src 'self'")
    assert "### CSP \\#1" in text
    assert "### CSP \\#2" in text


def test_baseline_marks_new_findings(run, tmp_path):
    baseline = str(tmp_path / "b.json")
    run("analyze", WEAK, "--baseline", baseline, "--update-baseline")
    assert "**yes**" not in run("analyze", WEAK, "--baseline", baseline)
    text = run("analyze", WEAK + " 'unsafe-eval'", "--baseline", baseline, code=3)
    new = [line for line in text.splitlines() if line.endswith("**yes** |")]
    assert len(new) == 1
    assert "eval" in new[0]


def test_fetch_covers_every_outcome(run, httpx_mock):
    httpx_mock.add_response(url=URL, headers={"content-security-policy": WEAK})
    httpx_mock.add_response(url=URL + "none")
    httpx_mock.add_exception(ConnectionError("no route"), url=URL + "down")
    text = run("fetch", URL, URL + "none", URL + "down", "--bypass")
    assert "| HIGH |" in text
    assert "No CSP found." in text
    assert "Could not be fetched: no route" in text


def test_report_only_is_labelled(run):
    assert "(Report-Only)" in run("analyze", WEAK, "--report-only")


def test_no_findings():
    section = SummarySection("CSP", parse("default-src 'none'"), "A+", 100)
    assert "No findings." in format_summary([section])


def test_site_content_cannot_inject_markdown():
    evil = "a|b <img src=x> ![x](https://e.example) @team\n# Passed `x`"
    finding = Finding(Severity.HIGH, evil, evil, directive=evil)
    policy = parse("img-src ```` <b>")
    text = format_summary(
        [SummarySection(evil, policy, "F", 0, [finding]), SummarySection(evil, note=evil)]
    )
    assert "<img" not in text
    assert "![x](" not in text
    assert "@team" not in text
    assert "\n# Passed" not in text
    row = next(line for line in text.splitlines() if line.startswith("| HIGH"))
    assert row.replace("\\|", "").count("|") == 5
    # The fence is longer than any run of backticks in the policy.
    assert "`````\nimg-src ```` <b>\n`````" in text


def test_long_policies_are_cut():
    policy = parse("img-src " + "https://a.example " * 1000)
    assert len(format_summary([SummarySection("CSP", policy, "F", 0)])) < 5000

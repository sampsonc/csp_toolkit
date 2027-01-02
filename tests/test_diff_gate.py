"""`diff --fail-on-weakened` and the weakening rule it shares with `monitor`."""

import json

import pytest
from click.testing import CliRunner

from csp_toolkit import parse, weakening_reasons
from csp_toolkit.cli import main

STRICT = "default-src 'self'; object-src 'none'; base-uri 'none'"
URL = "https://app.example/"


def run(*args):
    return CliRunner().invoke(main, ["diff", *args])


@pytest.mark.parametrize(
    ("old", "new", "reason"),
    [
        (STRICT, "default-src 'self'; object-src 'none'", "base-uri was removed"),
        (STRICT, "default-src 'self'; base-uri 'none'", "falls back to default-src"),
        (STRICT, STRICT + "; script-src *", "script-src now allows *"),
        (STRICT, STRICT + "; img-src *", "img-src now allows *"),
        ("img-src 'self'", "img-src 'self' *.cdn.example", "now allows *.cdn.example"),
        ("script-src 'self'", "script-src 'self' 'unsafe-inline'", "score fell"),
        ("default-src data:; img-src *", "default-src data:", "img-src was removed"),
        (
            "default-src 'self'; script-src 'self' 'nonce-a' 'strict-dynamic'",
            "default-src 'self'",
            "script-src was removed",
        ),
    ],
)
def test_weaker(old, new, reason):
    assert any(reason in r for r in weakening_reasons(parse(old), parse(new)))
    result = run(old, new, "--fail-on-weakened")
    assert result.exit_code == 3
    assert reason in result.stderr
    assert run(old, new).exit_code == 0


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (STRICT, STRICT),
        ("", STRICT),
        ("", ""),
        ("img-src 'self'", "img-src 'self' https://cdn.example"),
        ("script-src 'nonce-a'", "script-src 'nonce-b'"),
        (STRICT + "; report-uri /r", STRICT),
        # The directive's fallback is at least as strict.
        (STRICT + "; img-src 'self'", STRICT),
        (STRICT + "; img-src 'self' https://cdn.example", STRICT),
        ("default-src 'none'; img-src 'self'", "default-src 'none'"),
        ("img-src *", "img-src https:"),
        ("default-src 'self' https://a.example; img-src *", "default-src 'self' https://a.example"),
        ("script-src 'self'", "script-src 'self'; img-src *"),
    ],
)
def test_not_weaker(old, new):
    result = run(old, new, "--fail-on-weakened")
    assert result.exit_code == 0, result.stderr


def test_removing_the_policy_fails():
    result = run(STRICT, "", "--fail-on-weakened")
    assert result.exit_code == 3
    assert "the policy was removed" in result.stderr


def test_json_stays_valid_when_the_gate_fails():
    result = run(STRICT, STRICT + "; script-src *", "--fail-on-weakened", "-o", "json")
    assert result.exit_code == 3
    assert json.loads(result.stdout)["has_changes"]


class TestInputs:
    @pytest.fixture
    def files(self, tmp_path):
        old, new = tmp_path / "old", tmp_path / "new"
        old.write_text(STRICT + "\n")
        new.write_text("script-src *\n")
        return str(old), str(new)

    def test_files_need_no_arguments(self, files):
        old, new = files
        assert run("--old-file", old, "--new-file", new, "--fail-on-weakened").exit_code == 3
        assert run("--old-file", new, "--new-file", old, "--fail-on-weakened").exit_code == 0

    def test_one_file_and_one_argument(self, files):
        old, new = files
        assert run("--old-file", old, "script-src *", "--fail-on-weakened").exit_code == 3
        assert run("--new-file", new, STRICT, "--fail-on-weakened").exit_code == 3

    @pytest.mark.parametrize("args", [[], [STRICT], [STRICT, STRICT, STRICT]])
    def test_wrong_number_of_policies(self, args):
        assert run(*args).exit_code == 2

    def test_missing_file(self, files):
        assert run("--old-file", files[0], "--new-file", files[0] + "x").exit_code == 2


class TestLive:
    def serve(self, httpx_mock, *policies, report_only=False):
        name = "content-security-policy" + ("-report-only" if report_only else "")
        httpx_mock.add_response(url=URL, headers=[(name, p) for p in policies])

    def test_becoming_report_only_fails(self, httpx_mock):
        self.serve(httpx_mock, STRICT, report_only=True)
        result = run(STRICT, URL, "--fail-on-weakened")
        assert result.exit_code == 3
        assert "now Report-Only" in result.stderr

    def test_report_only_is_not_a_baseline(self, httpx_mock):
        self.serve(httpx_mock, STRICT, report_only=True)
        assert run(URL, "script-src *", "--fail-on-weakened").exit_code == 0

    def test_every_enforced_policy_counts(self, httpx_mock):
        self.serve(httpx_mock, "frame-ancestors 'self'", STRICT)
        assert run(STRICT, URL, "--fail-on-weakened").exit_code == 0

    def test_missing_csp_fails_with_valid_json(self, httpx_mock):
        self.serve(httpx_mock)
        result = run(STRICT, URL, "--fail-on-weakened", "-o", "json")
        assert result.exit_code == 3
        assert json.loads(result.stdout)["removed"]

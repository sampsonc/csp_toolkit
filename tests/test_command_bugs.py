"""Regression tests for monitor, scan, and subdomains giving wrong results."""

import csv
import io
import json

import pytest
from click.testing import CliRunner

from csp_toolkit import scanner, tracker
from csp_toolkit.cli import main
from csp_toolkit.effective import combine_policies, policy_in_force
from csp_toolkit.fetcher import FetchResult
from csp_toolkit.parser import parse, parse_meta

LOCKED = "; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
URL = "https://example.com"


@pytest.fixture
def site(monkeypatch, tmp_path):
    """Fake site: set ``site.policies``, or ``site.error`` to fail the request."""

    class Site:
        policies = []
        error = None
        store = tmp_path / "snapshots"

        def fetch(self, url, **kwargs):
            if self.error:
                raise self.error
            return FetchResult(url, url, 200, policies=list(self.policies))

        def serve(self, *headers, report_only=False):
            self.policies = [parse(h, report_only=report_only) for h in headers]

        def monitor(self):
            result = CliRunner().invoke(main, ["monitor", URL])
            assert result.exit_code == 0, result.output
            return result.output

    fake = Site()
    monkeypatch.setattr(scanner, "fetch_csp", fake.fetch)
    monkeypatch.setattr(tracker, "fetch_csp", fake.fetch)
    monkeypatch.setattr(tracker, "DEFAULT_STORE_DIR", fake.store)
    return fake


class TestMonitor:
    def test_unchanged_is_not_an_error(self, site):
        site.serve("script-src 'self'")
        assert "first snapshot" in site.monitor()
        output = site.monitor()
        assert "No change" in output
        assert "Error" not in output

    def test_unchanged_without_csp(self, site):
        site.monitor()
        assert "No change" in site.monitor()

    def test_failure_gives_reason_and_is_not_stored(self, site):
        site.serve("script-src 'self'")
        site.monitor()
        site.error = ConnectionError("connection [refused]")
        output = site.monitor()
        assert "Error checking" in output
        assert "connection [refused]" in output
        assert len(tracker.load_history(URL)) == 1

    def test_new_nonce_is_not_a_change(self, site):
        site.serve(f"script-src 'nonce-AAAAAAAAAAAAAAAA'{LOCKED}")
        site.monitor()
        site.serve(f"script-src 'nonce-BBBBBBBBBBBBBBBB'{LOCKED}")
        assert "No change" in site.monitor()
        assert "BBBB" in tracker.load_history(URL)[-1].csp_raw

    def test_removing_the_nonce_is_a_change(self, site):
        site.serve(f"script-src 'nonce-AAAAAAAAAAAAAAAA'{LOCKED}")
        site.monitor()
        site.serve(f"script-src 'unsafe-inline'{LOCKED}")
        assert "WEAKENED" in site.monitor()

    def test_mode_switch(self, site):
        site.serve("script-src 'self'")
        site.monitor()
        site.serve("script-src 'self'", report_only=True)
        output = site.monitor()
        assert "WEAKENED" in output and "not enforced" in output
        site.serve("script-src 'self'")
        assert "STRENGTHENED" in site.monitor()

    def test_csp_removed_and_added(self, site):
        site.serve("script-src 'self'")
        site.monitor()
        site.serve()
        assert "CSP REMOVED" in site.monitor()
        site.serve("script-src 'self'")
        assert "CSP ADDED" in site.monitor()

    def test_change_in_second_policy_is_seen(self, site):
        site.serve("frame-ancestors 'self'", "script-src 'self'")
        site.monitor()
        site.serve("frame-ancestors 'self'", "script-src 'self' 'unsafe-inline'")
        assert "WEAKENED" in site.monitor()


def _snapshot(url: str) -> tracker.Snapshot:
    return tracker.Snapshot(url, "2026-01-01T00:00:00+00:00", "script-src 'self'", "A", 90, False)


class TestHistoryFiles:
    COLLIDING = [f"{URL}/a_b", f"{URL}/a/b", "http://example.com/a/b"]

    def test_similar_urls_are_separate(self, tmp_path):
        for url in self.COLLIDING:
            tracker.save_snapshot(_snapshot(url), store_dir=tmp_path)
        for url in self.COLLIDING:
            assert [s.url for s in tracker.load_history(url, store_dir=tmp_path)] == [url]

    def test_mixed_legacy_file_is_separated_and_kept(self, tmp_path):
        legacy = tmp_path / "example.com_a_b.json"
        legacy.write_text(json.dumps([_snapshot(u).to_dict() for u in self.COLLIDING]))
        before = legacy.read_text()
        tracker.save_snapshot(_snapshot(self.COLLIDING[0]), store_dir=tmp_path)
        counts = [len(tracker.load_history(u, store_dir=tmp_path)) for u in self.COLLIDING]
        assert counts == [2, 1, 1]
        assert legacy.read_text() == before

    def test_long_url(self, tmp_path):
        url = f"{URL}/?q=" + "x" * 2000
        assert tracker.load_history(url, store_dir=tmp_path) == []
        tracker.save_snapshot(_snapshot(url), store_dir=tmp_path)
        assert len(tracker.load_history(url, store_dir=tmp_path)) == 1


class TestScan:
    def test_all_enforced_policies_count(self, site):
        site.serve("frame-ancestors 'self'", f"script-src 'nonce-x' 'strict-dynamic'{LOCKED}")
        result = scanner.scan_url(URL)
        assert result.score >= 95
        assert "script-src" in result.csp_raw

    def test_report_only_does_not_strengthen(self, site):
        site.policies = [
            parse(f"script-src 'self'{LOCKED}", report_only=True),
            parse("script-src 'unsafe-inline'"),
        ]
        result = scanner.scan_url(URL)
        assert result.policy_mode == "enforced"
        assert result.num_critical == 1

    def test_report_only_alone(self, site):
        site.serve("script-src 'self'", report_only=True)
        assert scanner.scan_url(URL).policy_mode == "report-only"

    @pytest.mark.parametrize("args", [["scan", URL], ["subdomains", "example.com", "-p", "www"]])
    def test_machine_output_is_clean(self, site, args):
        site.serve("script-src 'self'")
        runner = CliRunner()
        assert json.loads(runner.invoke(main, [*args, "-o", "json"]).stdout)
        rows = list(csv.DictReader(io.StringIO(runner.invoke(main, [*args, "-o", "csv"]).stdout)))
        assert rows[0]["grade"]

    def test_no_reachable_subdomains_is_valid_json(self, site):
        site.error = ConnectionError("down")
        result = CliRunner().invoke(main, ["subdomains", "example.com", "-p", "www", "-o", "json"])
        assert json.loads(result.stdout) == []


class TestPolicyInForce:
    def test_none(self):
        assert policy_in_force([]) is None

    def test_meta_ignored_directives_survive(self):
        meta = parse_meta("script-src 'self'; frame-ancestors 'none'")
        assert policy_in_force([meta]).ignored_directives == ("frame-ancestors",)
        stacked, _ = combine_policies([meta, parse("img-src 'self'")])
        assert stacked.ignored_directives == ("frame-ancestors",)
        assert stacked.delivery == "header"

    def test_header_covers_directive_ignored_in_meta(self):
        meta = parse_meta("script-src 'self'; frame-ancestors 'none'")
        stacked, _ = combine_policies([meta, parse("frame-ancestors 'self'")])
        assert stacked.ignored_directives == ()

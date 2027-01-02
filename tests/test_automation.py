"""Concurrent scanning, and monitor output and exit codes for automation."""

import json
import threading
import time

import pytest
from click.testing import CliRunner

from csp_toolkit import scanner, tracker
from csp_toolkit.cli import main
from csp_toolkit.fetcher import FetchResult
from csp_toolkit.parser import parse

LOCKED = "; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
URL = "https://example.com"


class TestConcurrentScan:
    @pytest.fixture
    def fetches(self, monkeypatch):
        """Record the most requests in flight, overall and per host."""
        lock = threading.Lock()
        seen = {"active": {}, "peak": 0, "host_peak": 0, "urls": []}

        def fetch(url, **kwargs):
            host = scanner._host_key(url)
            with lock:
                active = seen["active"]
                active[host] = active.get(host, 0) + 1
                seen["urls"].append(url)
                seen["peak"] = max(seen["peak"], sum(active.values()))
                seen["host_peak"] = max(seen["host_peak"], active[host])
            time.sleep(0.02)
            with lock:
                active[host] -= 1
            if "down" in url:
                raise ConnectionError("down")
            return FetchResult(url, url, 200, policies=[parse("script-src 'self'")])

        monkeypatch.setattr(scanner, "fetch_csp", fetch)
        return seen

    def test_hosts_run_in_parallel_within_the_limit(self, fetches):
        # Release three hosts together, so the test does not depend on timing.
        barrier = threading.Barrier(3, timeout=10)
        inner = scanner.fetch_csp

        def fetch(url, **kwargs):
            barrier.wait()
            return inner(url, **kwargs)

        scanner.fetch_csp = fetch
        scanner.scan_urls([f"https://h{i}.example" for i in range(6)], concurrency=3)
        assert fetches["peak"] <= 3

    def test_one_request_at_a_time_per_host(self, fetches):
        urls = [f"https://{h}.example/{i}" for i in range(4) for h in ("a", "B", "b")]
        results = scanner.scan_urls(urls, concurrency=10)
        assert fetches["host_peak"] == 1
        assert sorted(r.url for r in results) == sorted(urls)

    def test_same_results_as_sequential(self, fetches):
        urls = [f"https://{h}.example" for h in ("a", "down", "c")] + ["https://[bad"]
        assert scanner.scan_urls(urls, concurrency=4) == scanner.scan_urls(urls)
        assert sum(1 for r in scanner.scan_urls(urls, concurrency=4) if r.error) == 1

    def test_host_delay_applies_between_same_host_only(self, fetches, monkeypatch):
        sleeps = []
        real_sleep = time.sleep
        monkeypatch.setattr(
            scanner.time, "sleep", lambda s: sleeps.append(s) if s == 7 else real_sleep(s)
        )
        urls = [f"{URL}/1", f"{URL}/2", f"{URL}/3", "https://other.example"]
        scanner.scan_urls(urls, concurrency=2, host_delay=7)
        assert sleeps == [7, 7]

    def test_invalid_concurrency(self):
        with pytest.raises(ValueError, match="at least 1"):
            scanner.scan_urls([URL], concurrency=0)
        assert CliRunner().invoke(main, ["scan", URL, "-c", "0"]).exit_code == 2

    def test_cli(self, fetches):
        result = CliRunner().invoke(
            main, ["scan", URL, "-c", "2", "--host-delay", "0", "-o", "json"]
        )
        assert json.loads(result.stdout)[0]["url"] == URL

    def test_empty(self):
        assert scanner.scan_urls([], concurrency=3) == []


class TestMonitorAutomation:
    @pytest.fixture
    def check(self, monkeypatch, tmp_path):
        """Run monitor against a site serving the given policy; return (exit code, row)."""
        monkeypatch.setattr(tracker, "DEFAULT_STORE_DIR", tmp_path)

        def run(csp, *, report_only=False, args=("--fail-on-weakened",)):
            def fetch(url, **kwargs):
                if csp is None:
                    raise ConnectionError("down")
                policies = [parse(csp, report_only=report_only)] if csp else []
                return FetchResult(url, url, 200, policies=policies)

            monkeypatch.setattr(tracker, "fetch_csp", fetch)
            result = CliRunner().invoke(main, ["monitor", URL, "-o", "json", *args])
            return result.exit_code, json.loads(result.stdout)[0]

        return run

    @pytest.mark.parametrize(
        "old, new, status, code",
        [
            (f"script-src 'self'{LOCKED}", f"script-src 'self'{LOCKED}", "unchanged", 0),
            (f"script-src 'self'{LOCKED}", f"script-src 'self' *{LOCKED}", "weakened", 3),
            (f"script-src 'self'{LOCKED}", f"script-src https://*{LOCKED}", "weakened", 3),
            (f"script-src *{LOCKED}", f"script-src 'self'{LOCKED}", "strengthened", 0),
            (f"script-src 'self'{LOCKED}", f"script-src https://a.example{LOCKED}", "changed", 0),
            # Adding a directive can loosen a policy.
            (f"default-src 'self'{LOCKED}", f"default-src 'self'; script-src *{LOCKED}", "weakened", 3),
            (f"script-src 'self'{LOCKED}; report-uri /r", f"script-src 'self'{LOCKED}", "changed", 0),
            ("script-src 'self'", "", "removed", 3),
            ("", "script-src 'self'", "added", 0),
            ("", "", "unchanged", 0),
            ("script-src 'self'", None, "error", 1),
        ],
    )  # fmt: skip
    def test_status_and_exit_code(self, check, old, new, status, code):
        assert check(old)[1]["status"] == "first_snapshot"
        exit_code, row = check(new)
        assert (row["status"], exit_code) == (status, code)
        assert row["regression"] is (code == 3)

    def test_exit_zero_without_flag(self, check):
        check("script-src 'self'")
        assert check("script-src *", args=())[0] == 0
        assert check(None, args=())[0] == 0

    def test_fails_once(self, check):
        check("script-src 'self'")
        assert check("script-src *")[0] == 3
        assert check("script-src *")[0] == 0

    def test_report_only(self, check):
        check("script-src 'self'")
        assert check("script-src 'self'", report_only=True)[0] == 3
        # Nothing was enforced any more, so this is not a regression.
        exit_code, row = check("script-src *", report_only=True)
        assert (exit_code, row["status"]) == (0, "weakened")

    def test_json_describes_the_change(self, check):
        check("script-src 'self'")
        row = check("script-src 'self' *")[1]
        assert row["previous"]["csp"] == "script-src 'self'"
        assert row["previous"]["score"] > row["score"]
        assert row["changes"] == [
            {
                "directive": "script-src",
                "change": "modified",
                "old_sources": ["'self'"],
                "new_sources": ["'self'", "*"],
            }
        ]
        assert check(None)[1]["error"] == "down"

    def test_regression_outranks_error(self, check, monkeypatch):
        check("script-src 'self'")

        def fetch(url, **kwargs):
            if "down" in url:
                raise ConnectionError("down")
            return FetchResult(url, url, 200, policies=[parse("script-src *")])

        monkeypatch.setattr(tracker, "fetch_csp", fetch)
        args = ["monitor", "https://down.example", URL, "--fail-on-weakened"]
        assert CliRunner().invoke(main, args).exit_code == 3

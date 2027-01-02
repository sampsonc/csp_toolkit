"""The bypass database checker, and how its results reach findings."""

import importlib.util
import json
from pathlib import Path

import httpx
import pytest

from csp_toolkit import bypass
from csp_toolkit.parser import parse

_SPEC = importlib.util.spec_from_file_location(
    "check_bypass_db", Path(__file__).parent.parent / "tools" / "check_bypass_db.py"
)
db = importlib.util.module_from_spec(_SPEC)
# dataclass looks the module up by name.
import sys  # noqa: E402

sys.modules["check_bypass_db"] = db
_SPEC.loader.exec_module(db)

JSONP = db.Target("a.example/x?cb=CALLBACK", "a.example", "https://a.example/x?cb=cspProbe", True)
STATIC = db.Target("a.example#lib", "a.example", "https://a.example/lib.js", False)
JS = {"content-type": "text/javascript; charset=utf-8"}


def respond(handler):
    return httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=True)


@pytest.mark.parametrize(
    "target, status, headers, body, expected",
    [
        (JSONP, 200, JS, "/**/cspProbe({})", "live"),
        (JSONP, 200, {"content-type": "application/json"}, "cspProbe({})", "live"),
        (JSONP, 200, JS, "other({})", "unconfirmed"),
        (JSONP, 200, {"content-type": "text/html"}, "cspProbe", "unconfirmed"),
        (JSONP, 404, JS, "cspProbe({})", "unconfirmed"),
        (STATIC, 200, JS, "var a", "live"),
        (STATIC, 200, {"content-type": "text/plain"}, "var a", "unconfirmed"),
        (
            JSONP,
            200,
            {"content-type": "application/json", "x-content-type-options": "nosniff"},
            "cspProbe({})",
            "unconfirmed",
        ),
    ],
)
def test_classify(target, status, headers, body, expected):
    with respond(lambda request: httpx.Response(status, headers=headers, text=body)) as client:
        assert db.check(target, client)[0] == expected


def test_redirect_to_another_host_is_unconfirmed():
    def handler(request):
        if request.url.host == "a.example":
            return httpx.Response(302, headers={"location": "https://b.example/lib.js"})
        return httpx.Response(200, headers=JS, text="var a")

    with respond(handler) as client:
        assert db.check(STATIC, client) == ("unconfirmed", "redirects to b.example")


def test_no_answer_is_unreachable():
    def handler(request):
        raise httpx.ConnectError("no route")

    with respond(handler) as client:
        assert db.check(STATIC, client) == ("unreachable", "ConnectError")


def test_targets_are_concrete_and_unique():
    targets = db.build_targets()
    assert len({t.key for t in targets}) == len(targets) > 0
    assert not [t.url for t in targets if "*" in t.url or "CALLBACK" in t.url]


def test_merge_keeps_last_verified_date():
    previous = {"a": {"checked": "2026-12-01", "status": "live", "verified": "2026-12-01"}}
    results = {"a": ("unreachable", ""), "b": ("live", "")}
    assert db.merge(previous, results, "2027-01-01") == {
        "a": {"checked": "2027-01-01", "status": "unreachable", "verified": "2026-12-01"},
        "b": {"checked": "2027-01-01", "status": "live", "verified": "2027-01-01"},
    }
    kept = db.merge({**previous, "gone": {}}, {"b": ("live", "")}, "2027-01-01", {"a", "b"})
    assert kept["a"] == previous["a"] and set(kept) == {"a", "b"}
    assert "`a`: live → unreachable" in db.report(previous, results, "2027-01-01")


def test_every_entry_has_a_recorded_check():
    recorded = json.loads(db.VERIFICATION.read_text(encoding="utf-8"))
    assert set(recorded) == {t.key for t in db.build_targets()}


def test_findings_quote_the_check(monkeypatch):
    policy = parse("script-src noembed.com cdnjs.cloudflare.com")
    descriptions = [f.description for f in bypass.find_bypasses(policy)]
    relevant = [d for d in descriptions if "whitelisted source" in d]
    assert relevant and all("Database entry" in d for d in relevant)

    entry = {"checked": "2027-01-01", "status": "unreachable", "verified": "2026-12-01"}
    monkeypatch.setattr(bypass, "_load_verification", lambda: {"k": entry})
    assert bypass._verification_note("k") == (
        "Database entry not confirmed on 2027-01-01: the host did not respond. "
        "It last worked on 2026-12-01."
    )
    assert bypass._verification_note("other") == "Database entry never verified."

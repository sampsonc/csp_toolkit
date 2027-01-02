"""The browser extension must report the same checks, score, and grade as Python."""

import json
import random
import shutil
import subprocess
from pathlib import Path

import pytest

from csp_toolkit.analyzer import analyze, score_policy
from csp_toolkit.parser import parse

EXTENSION_JS = Path(__file__).parent.parent / "browser-extension" / "csp-analyzer.js"
HASH = "'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='"
SHA384 = "'sha384-" + "A" * 64 + "'"
LOCKED = "; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")

NAMES = [
    *("default-src", "script-src", "script-src", "script-src-elem", "script-src-attr"),
    *("style-src", "style-src-elem", "style-src-attr", "object-src", "child-src", "worker-src"),
    *("frame-src", "img-src", "base-uri", "form-action", "frame-ancestors", "sandbox"),
    *("require-trusted-types-for", "trusted-types", "report-uri", "upgrade-insecure-requests"),
    *("scrpt-src", "script_src", "img-source", "made-up", "constructor", "https://x.example"),
]
SOURCES = [
    *("'self'", "'none'", "'unsafe-inline'", "'unsafe-eval'", "'strict-dynamic'", "*", "data:"),
    *("blob:", "https:", "http:", "'nonce-abc123'", HASH, SHA384, "'sha256-abc'", "'unsafe-hashes'"),
    *("https://*", "*:443", "*.com", "*.internal", "https://*.googleapis.com:443", "*.pages.dev"),
    *("cdn.example.com", "10.0.0.1", "http://10.0.0.1:80/x", "self", "none", "nonce-abc", "'slef'"),
    *("\u2018self\u2019", "'nonce-{{N}}'", "script", "'script'", "img-src", "'report-sample'", "ws:"),
]  # fmt: skip

CASES = [
    "script-src 'self'" + LOCKED,
    "script-src https:" + LOCKED,
    "script-src *; script-src-elem 'self'" + LOCKED,
    f"script-src 'nonce-abc123' 'strict-dynamic' https: http: 'unsafe-inline'{LOCKED}",
    "script-src 'self'; child-src https://cdn.example" + LOCKED,
    "default-src 'self'; default-src 'self'; default-src *",
    "default-src 'nonce-abc123' 'strict-dynamic' *",
    "scripts-src 'self'; stlye-src 'self'; frame-ancestor 'none'; x-script-src-elem-y 'self'",
    "; ;SCRIPT-SRC 'SELF' 'Unsafe-Inline' ;",
]


def _random_policies(count: int) -> list[str]:
    rng = random.Random(20270101)
    return [
        "; ".join(
            " ".join([rng.choice(NAMES), *rng.sample(SOURCES, rng.randint(0, 4))])
            for _ in range(rng.randint(1, 6))
        )
        for _ in range(count)
    ]


def run_js(expression: str, data) -> list:
    script = (
        EXTENSION_JS.read_text(encoding="utf-8")
        + f"\nconst input = {json.dumps(data)};\nconsole.log(JSON.stringify({expression}));"
    )
    done = subprocess.run(["node", "-"], input=script, capture_output=True, text=True, check=True)
    return json.loads(done.stdout)


def test_same_checks_score_and_grade():
    policies = CASES + _random_policies(3000)
    results = run_js(
        "input.map(p => { const r = analyzeCSP(p); return [r.grade, r.score, "
        "r.findings.filter(f => f.scored !== false)"
        ".map(f => [f.check, f.severity, f.directive || ''])]; })",
        policies,
    )
    for text, (grade, score, findings) in zip(policies, results, strict=True):
        policy = parse(text)
        expected = sorted(
            [f.check_id, f.severity.value, f.directive or ""] for f in analyze(policy)
        )
        assert sorted(findings) == expected, text
        assert (grade, score) == score_policy(policy), text


def test_arbitrary_hosting_is_shown_but_not_scored():
    policy = (
        "script-src https://*.pages.dev https://me.pages.dev/x/ https://codepen.io/me/" + LOCKED
    )
    [[score, scored]] = run_js(
        "input.map(p => { const r = analyzeCSP(p); return [r.score, "
        "r.findings.filter(f => f.check === 'arbitrary-hosting').map(f => f.scored)]; })",
        [policy],
    )
    assert scored == [False]
    assert score == score_policy(parse(policy))[1]


def test_several_policies_use_the_strictest():
    strict = "script-src 'self'" + LOCKED
    results = run_js(
        "input.map(v => { const r = analyzeHeaders(v); return [r.grade, r.score]; })",
        [["frame-ancestors 'self'", strict], [f"script-src *, {strict}"], [], [" , "]],
    )
    expected = list(score_policy(parse(strict)))
    assert results == [expected, expected, ["-", 0], ["-", 0]]


def test_long_directive_name_is_fast():
    done = run_js("input.map(p => analyzeCSP(p).grade)", ["a" * 200_000 + " 'self'"])
    assert done == ["F"]

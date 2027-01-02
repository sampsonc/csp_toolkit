"""A policy that lets an attacker run any script scores at most a D."""

import pytest

from csp_toolkit.analyzer import score_policy
from csp_toolkit.parser import parse

LOCKED = "; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"


@pytest.mark.parametrize(
    "scripts",
    [
        "script-src https:",
        "script-src http:",
        "script-src *",
        "script-src https://*",
        "script-src *.com",
        "script-src data:",
        "script-src 'unsafe-inline'",
        "script-src 'self'; script-src-elem *",
        "script-src 'self'; script-src-attr 'unsafe-inline'",
        "default-src https:",
        "img-src 'self'",
    ],
)
def test_capped(scripts):
    grade, score = score_policy(parse(scripts + LOCKED))
    assert score <= 69
    assert grade in ("D", "F")


@pytest.mark.parametrize(
    "scripts",
    [
        "script-src 'self'",
        "script-src https://cdn.example.com",
        "script-src 'self' 'unsafe-eval'",
        "script-src 'self'; img-src *",
        # Browsers ignore these sources.
        "script-src 'nonce-abc123' 'strict-dynamic' https: http: *",
        "script-src 'nonce-abc123' 'unsafe-inline'",
        "script-src *; script-src-elem 'self'",
        "script-src https:; script-src-elem 'self'",
        "default-src *; script-src 'self'",
    ],
)
def test_not_capped(scripts):
    assert score_policy(parse(scripts + LOCKED))[1] > 69


def test_cap_does_not_raise_a_low_score():
    assert score_policy(parse("script-src *"))[1] < 69

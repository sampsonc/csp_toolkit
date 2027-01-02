"""Host sources with a path, which used to match nothing in the bypass database."""

import pytest

from csp_toolkit.bypass import _path_allows, find_bypasses
from csp_toolkit.parser import parse

CDNJS = "https://cdnjs.cloudflare.com"


def titles(source: str) -> set[str]:
    policy = parse(f"script-src {source}; base-uri 'none'; form-action 'none'")
    return {f.title for f in find_bypasses(policy)}


@pytest.mark.parametrize("path", ["/", "/ajax/", "/ajax/libs/"])
def test_open_path_matches_like_no_path(path):
    assert titles(CDNJS + path) == titles(CDNJS) != set()


def test_path_limits_which_gadgets_match():
    assert titles(f"{CDNJS}/ajax/libs/knockout/") == {
        "Script gadget: knockout on cdnjs.cloudflare.com"
    }
    assert titles(f"{CDNJS}/ajax/libs/jquery/") == set()
    assert titles(f"{CDNJS}/ajax/libs/jquery/3.6.0/jquery.min.js") == set()


@pytest.mark.parametrize(
    "path, vulnerable",
    [
        ("/ajax/libs/angular.js/1.5.8/angular.min.js", True),
        ("/ajax/libs/angular.js/1.5.8/", True),
        ("/ajax/libs/angular.js/1.8.3/angular.min.js", False),
        ("/ajax/libs/angular.js/1.8.3/", False),
        ("/ajax/libs/angular.js/1.5.8/angular-route.min.js", False),
    ],
)
def test_pinned_version(path, vulnerable):
    assert bool(titles(CDNJS + path)) is vulnerable


def test_patched_jquery_is_not_flagged():
    assert titles("https://code.jquery.com/jquery-3.6.0.min.js") == set()
    assert titles("https://code.jquery.com/jquery-1.12.4.min.js") != set()


def test_jsonp_ignores_the_query_string():
    assert titles("https://noembed.com/embed") == {"JSONP bypass via noembed.com"}
    assert titles("https://noembed.com/embed/") == set()
    assert titles("https://noembed.com/other") == set()


@pytest.mark.parametrize(
    "source, flagged",
    [
        ("https://codepen.io", True),
        ("https://codepen.io/", True),
        ("https://*.pages.dev/", True),
        ("https://codepen.io/me/", False),
        ("https://*.pages.dev/app/", False),
        # Anyone can publish under /gh/, but not under someone else's repository.
        ("https://cdn.statically.io/gh/", True),
        ("https://cdn.statically.io/gh/me/repo/", False),
    ],
)
def test_hosting_platforms(source, flagged):
    assert bool(titles(source)) is flagged


def test_entry_without_a_path():
    assert _path_allows("https://a.example", None)
    assert not _path_allows("https://a.example/x/", None)


@pytest.mark.parametrize("host", ["js.stripe.com", "www.google-analytics.com", "player.twitch.tv"])
def test_hosts_with_only_a_fixed_script_are_not_flagged(host):
    assert titles(f"https://{host}") == set()

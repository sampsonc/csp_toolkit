"""Custom request headers: where they are sent, and that credentials stay private."""

import json

import pytest
from click.testing import CliRunner

from csp_toolkit.cli import main
from csp_toolkit.fetcher import fetch_csp
from csp_toolkit.scanner import scan_urls

CSP = {"content-security-policy": "default-src 'self'"}
SITE = "https://app.example/"
SECRETS = {"Cookie": "session=s3cret", "Authorization": "Bearer s3cret", "X-Api-Key": "s3cret"}


def redirect(httpx_mock, *hops, set_cookie=None):
    """Serve a redirect chain and a CSP on the last hop."""
    for here, there in zip(hops, hops[1:]):
        headers = {"location": there}
        if set_cookie:
            headers["set-cookie"] = set_cookie
        httpx_mock.add_response(url=here, status_code=302, headers=headers)
    httpx_mock.add_response(url=hops[-1], headers=CSP)


def assert_secrets(request, sent):
    for name, value in SECRETS.items():
        assert request.headers.get(name) == (value if sent else None), name


class TestFetch:
    def test_headers_are_sent(self, httpx_mock):
        redirect(httpx_mock, SITE)
        result = fetch_csp(SITE, headers=SECRETS)
        assert_secrets(httpx_mock.get_requests()[0], sent=True)
        assert not result.headers_withheld

    @pytest.mark.parametrize(
        ("start", "end"),
        [
            (SITE, "https://app.example/login"),
            ("http://app.example/", SITE),
            (SITE, "https://app.example:443/x"),
        ],
    )
    def test_headers_survive_redirects_within_the_site(self, httpx_mock, start, end):
        redirect(httpx_mock, start, end)
        result = fetch_csp(start, headers=SECRETS)
        assert_secrets(httpx_mock.get_requests()[1], sent=True)
        assert not result.headers_withheld

    @pytest.mark.parametrize(
        "end",
        [
            "https://evil.example/",
            "https://sub.app.example/",
            "https://app.example:8443/",
            "http://app.example/",
        ],
    )
    def test_headers_are_not_sent_elsewhere(self, httpx_mock, end):
        redirect(httpx_mock, SITE, end)
        result = fetch_csp(SITE, headers=SECRETS)
        assert_secrets(httpx_mock.get_requests()[1], sent=False)
        assert result.headers_withheld

    def test_headers_return_when_the_redirect_comes_back(self, httpx_mock):
        redirect(httpx_mock, SITE, "https://sso.example/", "https://app.example/home")
        result = fetch_csp(SITE, headers=SECRETS)
        _, sso, home = httpx_mock.get_requests()
        assert_secrets(sso, sent=False)
        assert_secrets(home, sent=True)
        assert not result.headers_withheld

    def test_default_and_host_headers_are_restored_on_another_host(self, httpx_mock):
        redirect(httpx_mock, SITE, "https://other.example/")
        fetch_csp(SITE, headers={"User-Agent": "mine", "Host": "vhost.example"})
        first, second = httpx_mock.get_requests()
        assert first.headers["user-agent"] == "mine"
        assert first.headers["host"] == "vhost.example"
        assert second.headers["user-agent"].startswith("python-httpx")
        assert second.headers["host"] == "other.example"

    def test_cookies_set_by_the_server_are_merged(self, httpx_mock):
        redirect(httpx_mock, SITE, SITE + "home", set_cookie="session=new")
        fetch_csp(SITE, headers={"Cookie": "session=old; theme=dark"})
        assert httpx_mock.get_requests()[1].headers["cookie"] == "session=new; theme=dark"

    @pytest.mark.parametrize(
        "headers",
        [
            {"Cookie": "s3cret\r\nX-Injected: 1"},
            {"Cookie": "s3cret\u00e9"},
            {"Cookie": " s3cret"},
            {"Bad Name s3cret": "x"},
            {"": "s3cret"},
            {"Cookie": "s3cret", "cookie": "s3cret"},
        ],
    )
    def test_invalid_headers_are_refused_without_showing_the_value(self, headers):
        with pytest.raises(ValueError) as exc:
            fetch_csp(SITE, headers=headers)
        assert "s3cret" not in str(exc.value)
        with pytest.raises(ValueError):
            scan_urls([SITE], headers=headers)


@pytest.mark.parametrize("command", ["fetch", "scan"])
class TestCli:
    def run(self, command, *args):
        return CliRunner().invoke(main, [command, *args])

    def test_headers_are_sent_and_not_printed(self, httpx_mock, command):
        redirect(httpx_mock, SITE)
        result = self.run(
            command, SITE, "-H", "Cookie: session=s3cret", "--header", "X-Url: http://a:1"
        )
        assert result.exit_code == 0, result.output
        request = httpx_mock.get_requests()[0]
        assert request.headers["cookie"] == "session=s3cret"
        assert request.headers["x-url"] == "http://a:1"
        assert "s3cret" not in result.output

    def test_warns_when_a_redirect_left_the_site(self, httpx_mock, command):
        redirect(httpx_mock, SITE, "https://sso.example/")
        result = self.run(command, SITE, "-H", "Cookie: session=s3cret")
        assert result.exit_code == 0
        assert "https://sso.example/, which did not receive" in result.stderr
        assert "s3cret" not in result.output

    def test_credentials_are_refused_for_several_hosts(self, httpx_mock, command):
        result = self.run(command, SITE, "https://b.example/", "-H", "cookie: s3cret")
        assert result.exit_code == 2
        assert "several hosts" in result.output
        assert "s3cret" not in result.output
        assert not httpx_mock.get_requests()

    def test_credentials_are_allowed_for_one_host(self, httpx_mock, command):
        redirect(httpx_mock, SITE)
        redirect(httpx_mock, SITE + "b")
        assert self.run(command, SITE, SITE + "b", "-H", "Cookie: a=1").exit_code == 0
        assert all(r.headers["cookie"] == "a=1" for r in httpx_mock.get_requests())

    def test_other_headers_go_to_every_host(self, httpx_mock, command):
        redirect(httpx_mock, SITE)
        redirect(httpx_mock, "https://b.example/")
        result = self.run(command, SITE, "https://b.example/", "-H", "X-Bug-Bounty: me")
        assert result.exit_code == 0
        assert [r.headers["x-bug-bounty"] for r in httpx_mock.get_requests()] == ["me", "me"]

    @pytest.mark.parametrize(
        "args",
        [["-H", "s3cret"], ["-H", "Bad Name: s3cret"], ["-H", "A: s3cret", "-H", "a: s3cret"]],
    )
    def test_bad_headers_are_usage_errors(self, httpx_mock, command, args):
        result = self.run(command, SITE, *args)
        assert result.exit_code == 2
        assert "s3cret" not in result.output


def test_scan_json_stays_valid_with_the_warning(httpx_mock):
    redirect(httpx_mock, SITE, "https://sso.example/")
    result = CliRunner().invoke(main, ["scan", SITE, "-H", "Cookie: a=1", "-o", "json"])
    assert json.loads(result.stdout)[0]["final_url"] == "https://sso.example/"
    assert result.stderr

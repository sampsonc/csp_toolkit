"""HTTP fetcher for live CSP headers — fetches and parses CSP from URLs."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

import httpx
from bs4 import BeautifulSoup

from .models import Policy
from .parser import parse_list, parse_meta


@dataclass
class FetchResult:
    url: str
    final_url: str
    status_code: int
    csp_headers: list[str] = field(default_factory=list)
    csp_report_only_headers: list[str] = field(default_factory=list)
    csp_meta_tags: list[str] = field(default_factory=list)
    policies: list[Policy] = field(default_factory=list)
    security_headers: dict[str, str] = field(default_factory=dict)
    #: True when a redirect left the requested site, so the custom request headers
    #: were not sent to ``final_url``.
    headers_withheld: bool = False

    @property
    def csp_header(self) -> str | None:
        """First ``Content-Security-Policy`` header value (backwards compatibility)."""
        return self.csp_headers[0] if self.csp_headers else None

    @property
    def csp_report_only_header(self) -> str | None:
        """First ``Content-Security-Policy-Report-Only`` header value (backwards compatibility)."""
        return self.csp_report_only_headers[0] if self.csp_report_only_headers else None


_SECURITY_HEADER_NAMES = {
    "x-frame-options",
    "x-content-type-options",
    "x-xss-protection",
    "strict-transport-security",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-embedder-policy",
    "cross-origin-resource-policy",
}


_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_HEADER_VALUE = re.compile(r"[\t\x20-\x7e]*")


def validate_headers(headers: Mapping[str, str]) -> None:
    """Raise ``ValueError`` for a header that cannot be sent.

    The message never includes the value, which is often a credential.
    """
    seen = set()
    for name, value in headers.items():
        if not _HEADER_NAME.fullmatch(name):
            raise ValueError("invalid request header name")
        if name.lower() in seen:
            raise ValueError(f"request header {name} is given more than once")
        seen.add(name.lower())
        if not _HEADER_VALUE.fullmatch(value) or value != value.strip():
            raise ValueError(f"invalid value for request header {name}")


def _port(url: httpx.URL) -> int | None:
    return url.port or {"http": 80, "https": 443}.get(url.scheme)


def _may_send_headers(origin: httpx.URL, url: httpx.URL) -> bool:
    """Whether headers meant for *origin* may go to *url*: same origin, or its HTTPS upgrade."""
    if url.host != origin.host:
        return False
    if (url.scheme, _port(url)) == (origin.scheme, _port(origin)):
        return True
    return (origin.scheme, _port(origin), url.scheme, _port(url)) == ("http", 80, "https", 443)


def _header_hook(
    client: httpx.Client, origin: httpx.URL, headers: Mapping[str, str]
) -> Callable[[httpx.Request], None]:
    """Build a hook that sets *headers* on each request in a redirect chain.

    httpx alone forwards custom headers such as ``X-Api-Key`` to other hosts, and
    drops a supplied ``Cookie`` even when the redirect stays on the same site.
    """

    def apply(request: httpx.Request) -> None:
        trusted = _may_send_headers(origin, request.url)
        for name, value in headers.items():
            key = name.lower()
            if trusted:
                if key == "cookie":
                    value = _merge_cookies(value, request.headers.get("cookie", ""))
                request.headers[name] = value
            elif key in ("cookie", "host"):
                # httpx has already replaced these with values for the new host.
                continue
            elif key in client.headers:
                request.headers[name] = client.headers[name]
            else:
                request.headers.pop(name, None)

    return apply


def _merge_cookies(supplied: str, from_server: str) -> str:
    """Combine cookies, preferring values the server set during the redirects."""

    def pairs(header: str) -> dict[str, str]:
        parts = (part.strip() for part in header.split(";"))
        return {part.split("=", 1)[0]: part for part in parts if part}

    return "; ".join({**pairs(supplied), **pairs(from_server)}.values())


def fetch_csp(
    url: str,
    *,
    follow_redirects: bool = True,
    timeout: float = 10.0,
    verify_ssl: bool = True,
    headers: Mapping[str, str] | None = None,
) -> FetchResult:
    """Fetch CSP headers and meta tags from a URL.

    Multiple ``Content-Security-Policy`` (or Report-Only) header fields are each
    parsed as a separate policy, per the CSP specification.

    Args:
        url: The URL to fetch.
        follow_redirects: Whether to follow HTTP redirects.
        timeout: Request timeout in seconds.
        verify_ssl: Whether to verify SSL certificates.
        headers: Extra request headers, such as ``Cookie``. They are sent only to
            the origin of *url* and its HTTPS upgrade, not to other hosts it
            redirects to.

    Returns:
        FetchResult with parsed CSP policies and related security headers.
    """
    headers = headers or {}
    validate_headers(headers)
    origin = httpx.URL(url)

    with httpx.Client(
        follow_redirects=follow_redirects,
        timeout=timeout,
        verify=verify_ssl,
    ) as client:
        if headers:
            client.event_hooks = {"request": [_header_hook(client, origin, headers)]}
        response = client.get(url)

    result = FetchResult(
        url=url,
        final_url=str(response.url),
        status_code=response.status_code,
        headers_withheld=bool(headers) and not _may_send_headers(origin, response.url),
    )

    for raw in response.headers.get_list("content-security-policy"):
        raw = raw.strip()
        if not raw:
            continue
        for policy in parse_list(raw, report_only=False):
            result.csp_headers.append(policy.raw)
            result.policies.append(policy)

    for raw in response.headers.get_list("content-security-policy-report-only"):
        raw = raw.strip()
        if not raw:
            continue
        for policy in parse_list(raw, report_only=True):
            result.csp_report_only_headers.append(policy.raw)
            result.policies.append(policy)

    # Extract CSP from <meta> tags
    content_type = response.headers.get("content-type", "")
    if "html" in content_type.lower():
        soup = BeautifulSoup(response.text, "html.parser")
        for meta in soup.find_all("meta", attrs={"http-equiv": True}):
            if meta["http-equiv"].lower() == "content-security-policy":
                content = meta.get("content", "")
                if content:
                    result.csp_meta_tags.append(content)
                    result.policies.append(parse_meta(content))

    # Capture related security headers
    for header_name in _SECURITY_HEADER_NAMES:
        value = response.headers.get(header_name)
        if value:
            result.security_headers[header_name] = value

    return result

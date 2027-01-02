"""Combine multiple CSP policies (stacked headers) into the policy a browser enforces."""

from __future__ import annotations

from dataclasses import replace

from .models import Directive, HostParts, Policy, Source, SourceType, parse_host_source
from .parser import parse

#: The URL schemes each scheme-source matches. CSP upgrades: http: also matches
#: https:, and the WebSocket schemes match their HTTP counterparts.
_SCHEME_MATCHES: dict[str, frozenset[str]] = {
    "http": frozenset({"http", "https"}),
    "https": frozenset({"https"}),
    "ws": frozenset({"ws", "wss", "http", "https"}),
    "wss": frozenset({"wss", "https"}),
}

_DEFAULT_PORTS = (None, "80", "443")

#: Directives whose values are not URL source lists.
_VALUE_DIRECTIVES = frozenset({"sandbox", "trusted-types", "plugin-types"})
_UNION_DIRECTIVES = frozenset({"report-uri", "require-trusted-types-for"})


def _scheme_name(raw: str) -> str | None:
    """Scheme name when *raw* is a bare scheme-source such as ``https:``."""
    lower = raw.lower()
    if lower.endswith(":") and lower[:-1].replace("+", "").replace("-", "").isalnum():
        return lower[:-1]
    return None


def _is_url_source(source: Source) -> bool:
    return source.raw.lower() == "'self'" or not source.raw.startswith("'")


def _meet_schemes(a: str, b: str) -> str | None:
    if a == b:
        return a
    common = _SCHEME_MATCHES.get(a, frozenset()) & _SCHEME_MATCHES.get(b, frozenset())
    return next((name for name, matches in _SCHEME_MATCHES.items() if matches == common), None)


def _meet_hosts(a: str, b: str) -> str | None:
    for narrow, broad in ((a, b), (b, a)):
        if narrow == broad or broad == "*":
            return narrow
        if broad.startswith("*.") and narrow.endswith(broad[1:]):
            return narrow
    return None


def _meet_paths(a: str | None, b: str | None) -> tuple[bool, str | None]:
    for narrow, broad in ((a, b), (b, a)):
        if broad is None or narrow == broad:
            return True, narrow
        if narrow is not None and broad.endswith("/") and narrow.startswith(broad):
            return True, narrow
    return False, None


def _meet_host_sources(a: HostParts, b: HostParts) -> str | None:
    if a.scheme and b.scheme:
        scheme = _meet_schemes(a.scheme, b.scheme)
        if scheme is None:
            return None
    else:
        scheme = a.scheme or b.scheme

    host = _meet_hosts(a.host, b.host)
    paths_overlap, path = _meet_paths(a.path, b.path)
    if host is None or not paths_overlap:
        return None

    if a.port == b.port or b.port == "*":
        port = a.port
    elif a.port == "*":
        port = b.port
    elif a.port in _DEFAULT_PORTS and b.port in _DEFAULT_PORTS:
        port = "443" if "443" in (a.port, b.port) else "80"
    else:
        return None

    return (f"{scheme}://" if scheme else "") + host + (f":{port}" if port else "") + (path or "")


def _meet_urls(a: str, b: str) -> str | None:
    """The source matching only what both *a* and *b* match, or None if disjoint."""
    if a.lower() == b.lower():
        return a

    for one, other in ((a, b), (b, a)):
        other_scheme = _scheme_name(other)
        if one == "*":
            # A bare * covers network schemes only, not data: or blob:.
            if other_scheme is not None and other_scheme not in _SCHEME_MATCHES:
                return None
            return other
        if one.lower() == "'self'":
            if other_scheme is not None:
                return one if other_scheme in _SCHEME_MATCHES else None
            parts = parse_host_source(other)
            if parts is not None and parts.host == "*" and parts.port in (*_DEFAULT_PORTS, "*"):
                return one
            return None

    scheme_a, scheme_b = _scheme_name(a), _scheme_name(b)
    if scheme_a and scheme_b:
        met = _meet_schemes(scheme_a, scheme_b)
        return f"{met}:" if met else None
    if scheme_a or scheme_b:
        scheme, host_raw = (scheme_a, b) if scheme_a else (scheme_b, a)
        parts = parse_host_source(host_raw)
        if parts is None or scheme not in _SCHEME_MATCHES:
            return None
        if parts.scheme is None:
            return host_raw if scheme in ("http", "ws") else f"{scheme}://{host_raw}"
        met = _meet_schemes(scheme, parts.scheme)
        return f"{met}://{host_raw.split('://', 1)[1]}" if met else None

    parts_a, parts_b = parse_host_source(a), parse_host_source(b)
    if parts_a is None or parts_b is None:
        return None
    return _meet_host_sources(parts_a, parts_b)


def _intersect_urls(a: list[str], b: list[str]) -> list[str]:
    """Pairwise intersection of two URL source lists, without redundant entries."""
    lower_b = {s.lower() for s in b}
    out = [s for s in a if s.lower() in lower_b]
    for one in a:
        for other in b:
            met = _meet_urls(one, other)
            if met is None or any((_meet_urls(met, kept) or "") == met for kept in out):
                continue
            out.append(met)
    return out


def _intersect_sources(
    a: tuple[Source, ...], b: tuple[Source, ...]
) -> tuple[tuple[Source, ...], bool]:
    """Intersect two source lists.

    Returns the combined list and whether it is only an upper bound. "Has this
    nonce *and* comes from this host" cannot be written as one source list, so
    the nonce is kept and the host requirement is lost.
    """
    approximate = False
    sides = (a, b)
    lowered = [{s.raw.lower() for s in side} for side in sides]
    strict = ["'strict-dynamic'" in names for names in lowered]
    # 'strict-dynamic' makes the browser ignore that list's URL sources.
    urls = [
        [] if strict[i] else [s.raw for s in side if _is_url_source(s)]
        for i, side in enumerate(sides)
    ]
    nonces = [[s.raw for s in side if s.source_type == SourceType.NONCE] for side in sides]
    hashes = [[s.raw for s in side if s.source_type == SourceType.HASH] for side in sides]
    trusted = [nonces[i] + hashes[i] for i in (0, 1)]
    inline = ["'unsafe-inline'" in lowered[i] and not trusted[i] and not strict[i] for i in (0, 1)]

    out: list[str] = []
    for i, j in ((0, 1), (1, 0)):
        for token in trusted[i]:
            if token in trusted[j] or inline[j]:
                out.append(token)
            elif urls[j] or (token in hashes[i] and nonces[j]):
                out.append(token)
                approximate = True
    has_trusted = bool(out)

    if all("'unsafe-inline'" in names for names in lowered) and (all(inline) or has_trusted):
        out.append("'unsafe-inline'")

    if all(strict) and (has_trusted or not any(trusted)):
        out.append("'strict-dynamic'")
    elif any(strict) and has_trusted:
        out.append("'strict-dynamic'")
        approximate = True

    evals = ["'unsafe-eval'" in names for names in lowered]
    if any(evals) and any("'wasm-unsafe-eval'" in names for names in lowered) and not all(evals):
        if all(evals[i] or "'wasm-unsafe-eval'" in lowered[i] for i in (0, 1)):
            out.append("'wasm-unsafe-eval'")

    # Remaining quoted tokens carry no matching rules of their own.
    handled = {"'none'", "'self'", "'unsafe-inline'", "'strict-dynamic'"}
    for source in a:
        raw = source.raw.lower()
        if raw.startswith("'") and raw in lowered[1] and raw not in handled:
            if source.source_type not in (SourceType.NONCE, SourceType.HASH):
                out.append(source.raw)

    out.extend(_intersect_urls(urls[0], urls[1]))
    unique = sorted(dict.fromkeys(out))
    return tuple(Source.from_string(s) for s in unique), approximate


def _combine_values(name: str, lists: list[tuple[Source, ...]]) -> tuple[Source, ...]:
    """Combine a directive whose values are flags or names rather than URL sources."""
    if name in _UNION_DIRECTIVES:
        return tuple(dict.fromkeys(s for sources in lists for s in sources))
    if name not in _VALUE_DIRECTIVES:
        return lists[0]  # report-to takes one value; the rest take none

    acc = list(lists[0])
    for sources in lists[1:]:
        if name == "trusted-types" and any(s.raw == "*" for s in acc):
            acc = list(sources)
        elif name != "trusted-types" or not any(s.raw == "*" for s in sources):
            acc = [s for s in acc if s in sources]
    # A bare ``sandbox`` is already the strictest form.
    if not acc and name == "trusted-types":
        return (Source.from_string("'none'"),)
    return tuple(acc)


_NON_SOURCE_DIRECTIVES = (
    _VALUE_DIRECTIVES
    | _UNION_DIRECTIVES
    | {"report-to", "upgrade-insecure-requests", "block-all-mixed-content"}
)


def combine_policies(policies: list[Policy]) -> tuple[Policy, list[str]]:
    """Return a single policy approximating what a browser enforces for a stack.

    When multiple ``Content-Security-Policy`` values are sent, a load must be
    allowed by every one of them. Source lists are intersected by what they
    match, so ``https:`` and ``https://cdn.example`` combine to
    ``https://cdn.example``. Directives resolve through their fallback chains
    first. Where the exact intersection cannot be written as one policy, the
    result errs toward allowing more, and a warning says so.
    """
    warnings: list[str] = []
    if not policies:
        return Policy(raw=""), warnings
    if len(policies) == 1:
        return replace(policies[0], directives=dict(policies[0].directives)), warnings

    names: set[str] = set()
    for p in policies:
        names.update(p.directives.keys())

    out: dict[str, Directive] = {}
    for name in sorted(names):
        governing = [d for p in policies if (d := p.effective_directive(name)) is not None]
        lists = [d.sources for d in governing]
        if name in _NON_SOURCE_DIRECTIVES:
            out[name] = Directive(name=name, sources=_combine_values(name, lists))
            continue

        acc = lists[0]
        approximate = False
        for sources in lists[1:]:
            acc, inexact = _intersect_sources(acc, sources)
            approximate = approximate or inexact
        if not acc:
            # An explicit 'none' blocks everything by itself; only warn when the
            # lists each allowed something but have nothing in common.
            if all(any(s.raw.lower() != "'none'" for s in sources) for sources in lists):
                warnings.append(
                    f"Directive '{name}': intersection is empty — using 'none' for combined policy."
                )
            acc = (Source.from_string("'none'"),)
        elif approximate:
            warnings.append(
                f"Directive '{name}': the exact intersection cannot be written as one source "
                "list — the combined policy allows slightly more than a browser would."
            )
        out[name] = Directive(name=name, sources=acc)

    raw = "; ".join(str(out[k]) for k in sorted(out.keys()))
    # A directive ignored in <meta> is no gap if another policy in the stack sets it.
    ignored = {n for p in policies for n in p.ignored_directives} - out.keys()
    combined = Policy(
        raw=raw,
        directives=out,
        report_only=False,
        delivery="meta" if all(p.delivery == "meta" for p in policies) else "header",
        ignored_directives=tuple(sorted(ignored)),
        duplicate_directives=tuple(d for p in policies for d in p.duplicate_directives),
    )
    return combined, warnings


def policy_in_force(policies: list[Policy]) -> Policy | None:
    """The single policy that best describes a response carrying *policies*.

    Every enforced policy applies, so they are combined. Report-Only policies
    block nothing and are only used, first one first, when none is enforced.
    """
    enforced = [p for p in policies if not p.report_only]
    if enforced:
        return combine_policies(enforced)[0]
    return policies[0] if policies else None


def combine_enforced_header_policies(csp_strings: list[str]) -> tuple[Policy, list[str]]:
    """Parse each non-empty string as a CSP and :func:`combine_policies`."""
    policies = [parse(s.strip()) for s in csp_strings if s.strip()]
    return combine_policies(policies)

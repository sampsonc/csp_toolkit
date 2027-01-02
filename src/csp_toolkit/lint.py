"""Checks for mistakes in how a policy is written.

Browsers skip anything they cannot parse without failing the page, so a typo
silently changes what is enforced. Mistakes that do so are scored. Harmless ones
are INFO.
"""

from __future__ import annotations

import re
from difflib import get_close_matches

from .models import FALLBACK_CHAINS, KEYWORDS, VALID_DIRECTIVES, Finding, Policy, Severity
from .models import Directive, SourceType

_SOURCE_LIST_DIRECTIVES = frozenset(FALLBACK_CHAINS) | {
    "base-uri",
    "form-action",
    "frame-ancestors",
    "navigate-to",
}
#: Directives whose values are free-form names or URLs, not CSP syntax.
_FREE_FORM_DIRECTIVES = frozenset({"trusted-types", "report-uri", "report-to"})

_DIRECTIVE_NAME_RE = re.compile(r"^[a-z0-9-]+$")
_BARE_KEYWORDS = frozenset(k.strip("'") for k in KEYWORDS)
_BARE_NONCE_OR_HASH_RE = re.compile(r"^(nonce|sha256|sha384|sha512)-[a-z0-9+/=_-]+$", re.I)
_NONCE_OR_HASH_PREFIX_RE = re.compile(r"^\W*(nonce|sha256|sha384|sha512)-", re.I)
#: Newer hash forms this toolkit does not model but browsers may accept.
_NEWER_HASH_RE = re.compile(r"^'(url|eval)-sha(256|384|512)-[a-z0-9+/=_-]+'$", re.I)
_QUOTES = "'\"`\u2018\u2019\u201c\u201d"


def _subject(token: str) -> str:
    """Stable name for a token, leaving out nonce and hash values that change."""
    match = _NONCE_OR_HASH_PREFIX_RE.match(token)
    return match.group(1).lower() if match else token.lower()


def _swallowed_directives(directive: Directive) -> list[str]:
    """Directive names appearing among a directive's values."""
    if directive.name in _FREE_FORM_DIRECTIVES:
        return []
    return [s.raw for s in directive.sources if "-" in s.raw and s.raw.lower() in VALID_DIRECTIVES]


def check_unknown_directive(policy: Policy) -> list[Finding]:
    """A directive name browsers do not recognize is skipped entirely."""
    findings = []
    for name in policy.directives:
        if name in VALID_DIRECTIVES:
            continue
        close = get_close_matches(name, sorted(VALID_DIRECTIVES), n=1, cutoff=0.8)
        if close:
            severity = Severity.MEDIUM
            title = f"Unknown directive '{name}', did you mean '{close[0]}'?"
            hint = f"Nothing in it is enforced. Correct the name to {close[0]}."
        elif not _DIRECTIVE_NAME_RE.match(name):
            severity = Severity.MEDIUM
            title = f"'{name}' is not a directive name"
            hint = (
                "Every directive starts with its name. This often means a comma or semicolon "
                "was used between sources, which must be separated by spaces only."
            )
        else:
            severity = Severity.INFO
            title = f"Unrecognized directive '{name}'"
            hint = "It may be experimental, obsolete, or misspelled."
        findings.append(
            Finding(
                severity=severity,
                title=title,
                description=f"Browsers skip directives they do not recognize. {hint}",
                directive=name,
            )
        )
    return findings


def check_missing_semicolon(policy: Policy) -> list[Finding]:
    """A directive name inside another directive's values is never applied."""
    return [
        Finding(
            severity=Severity.MEDIUM,
            title=f"Missing semicolon before '{swallowed}' in {name}",
            description=(
                f"{swallowed} appears among the values of {name}, so browsers read it as a "
                f"hostname and do not apply it as a directive. The values after it are added "
                f"to {name} instead. Put a semicolon before {swallowed}."
            ),
            directive=name,
            subject=swallowed.lower(),
        )
        for name, directive in policy.directives.items()
        for swallowed in dict.fromkeys(_swallowed_directives(directive))
    ]


def check_unquoted_keyword(policy: Policy) -> list[Finding]:
    """Without quotes, a keyword, nonce, or hash is read as a hostname."""
    findings: dict[tuple[str, str], Finding] = {}
    for name, directive in policy.directives.items():
        for source in directive.sources:
            token = source.raw
            if name == "require-trusted-types-for":
                unquoted = token.lower() == "script"
            elif name in _SOURCE_LIST_DIRECTIVES:
                unquoted = token.lower() in _BARE_KEYWORDS or bool(
                    _BARE_NONCE_OR_HASH_RE.match(token)
                )
            else:
                unquoted = False
            if not unquoted:
                continue
            findings.setdefault(
                (name, _subject(token)),
                Finding(
                    severity=Severity.MEDIUM,
                    title=f"Unquoted {_subject(token)} in {name}",
                    description=(
                        f"{token} has no single quotes, so browsers do not treat it as a "
                        f"keyword and it has no effect. Write '{token}' instead."
                    ),
                    directive=name,
                    subject=_subject(token),
                ),
            )
    return list(findings.values())


def check_invalid_source(policy: Policy) -> list[Finding]:
    """Quoted values that are not a valid keyword, nonce, or hash are ignored."""
    findings: dict[tuple[str, str], Finding] = {}
    for name, directive in policy.directives.items():
        if name not in _SOURCE_LIST_DIRECTIVES:
            continue
        for source in directive.sources:
            token = source.raw
            if (
                source.source_type != SourceType.HOST
                or not any(q in token for q in _QUOTES)
                or _NEWER_HASH_RE.match(token)
            ):
                continue
            match = _NONCE_OR_HASH_PREFIX_RE.match(token)
            bare = token.lower().strip(_QUOTES)
            close = get_close_matches(bare, sorted(_BARE_KEYWORDS), n=1, cutoff=0.75)
            if match and match.group(1).lower() == "nonce":
                hint = (
                    "A nonce may only contain base64 characters. If this is a template "
                    "placeholder, analyze the policy the server actually sends."
                )
            elif match:
                hint = "The hash is not valid base64 or has the wrong length for its algorithm."
            elif close:
                hint = f"Did you mean '{close[0]}'? Keywords need straight single quotes."
            else:
                hint = "Only keywords, nonces, and hashes are quoted."
            findings.setdefault(
                (name, _subject(token)),
                Finding(
                    severity=Severity.MEDIUM,
                    title=f"Invalid source {token} in {name}",
                    description=f"Browsers ignore {token} because it is not valid. {hint}",
                    directive=name,
                    subject=_subject(token),
                ),
            )
    return list(findings.values())


def check_none_with_other_sources(policy: Policy) -> list[Finding]:
    """'none' only works alone; next to another source it is ignored."""
    findings = []
    for name, directive in policy.directives.items():
        # object-src has its own check; a missing semicolon explains the rest.
        if name == "object-src" or name not in _SOURCE_LIST_DIRECTIVES:
            continue
        if not directive.has_source("'none'") or _swallowed_directives(directive):
            continue
        others = [
            s.raw for s in directive.sources if s.raw.lower() not in ("'none'", "'report-sample'")
        ]
        if not others:
            continue
        findings.append(
            Finding(
                severity=Severity.MEDIUM,
                title=f"'none' in {name} is ignored because other sources are listed",
                description=(
                    f"'none' only blocks everything when it is the only source. {name} also "
                    f"lists {', '.join(others)}, which stays allowed. Remove 'none', or "
                    "remove the other sources."
                ),
                directive=name,
            )
        )
    return findings


def check_duplicate_directive(policy: Policy) -> list[Finding]:
    """Only the first occurrence of a directive is applied."""
    findings: dict[str, Finding] = {}
    for duplicate in policy.duplicate_directives:
        name = duplicate.name
        first = policy.get_directive(name)
        same = first is not None and set(first.sources) == set(duplicate.sources)
        if name in findings and (same or findings[name].severity != Severity.INFO):
            continue
        findings[name] = Finding(
            severity=Severity.INFO if same else Severity.MEDIUM,
            title=(
                f"Duplicate {name} directive repeats the first one"
                if same
                else f"Duplicate {name} directive is ignored"
            ),
            description=(
                f"Browsers apply only the first {name}. "
                + (
                    "The repeat has the same values, so it can be removed safely."
                    if same
                    else f'This later one has no effect: "{duplicate}". Merge them into one.'
                )
            ),
            directive=name,
        )
    return list(findings.values())

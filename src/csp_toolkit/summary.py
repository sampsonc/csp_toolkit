"""Markdown summaries of analyzed policies, for CI job pages and bug reports.

Policies and URLs come from sites we do not control, so everything they supply is
escaped before it goes into the document.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .models import Finding, Policy, Severity

_SEVERITY_ORDER = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
]
_MAX_POLICY_LENGTH = 4000
# Enough for text inside a line; "-", "+", and parentheses only matter elsewhere.
_SPECIAL = re.compile(r"([\\`*_\[\]#!|~])")


@dataclass
class SummarySection:
    """What to report about one policy, or about a URL that gave none."""

    title: str
    policy: Policy | None = None
    grade: str = ""
    score: int = 0
    findings: list[Finding] = field(default_factory=list)
    #: Fingerprints missing from the baseline, or None when there is no baseline.
    new: set[str] | None = None
    #: Shown instead of findings when there is no policy.
    note: str = ""


def _escape(text: str) -> str:
    text = " ".join(text.split())
    text = _SPECIAL.sub(r"\\\1", text)
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return text.replace("@", "&#64;")


def _code_block(text: str) -> list[str]:
    text = " ".join(text.split())
    if len(text) > _MAX_POLICY_LENGTH:
        text = text[:_MAX_POLICY_LENGTH] + " ..."
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return [fence, text, fence]


def _findings_table(section: SummarySection) -> list[str]:
    show_new = section.new is not None
    lines = [
        "| Severity | Finding | Directive | Details |" + (" New |" if show_new else ""),
        "|---|---|---|---|" + ("---|" if show_new else ""),
    ]
    for f in sorted(section.findings, key=lambda f: _SEVERITY_ORDER.index(f.severity)):
        cells = [
            f.severity.value.upper(),
            _escape(f.title),
            _escape(f.directive or ""),
            _escape(f.description),
        ]
        if section.new is not None:
            cells.append("**yes**" if f.fingerprint in section.new else "")
        lines.append("| " + " | ".join(cells) + " |")
    return lines


def format_summary(sections: list[SummarySection]) -> str:
    """Render *sections* as GitHub-flavored Markdown."""
    blocks = []
    for section in sections:
        lines = [f"### {_escape(section.title)}", ""]
        if section.policy is None:
            lines.append(_escape(section.note))
        else:
            mode = " (Report-Only)" if section.policy.report_only else ""
            lines += [f"**Grade: {section.grade}** ({section.score}/100){mode}", ""]
            lines += _findings_table(section) if section.findings else ["No findings."]
            lines += ["", "<details><summary>Policy</summary>", ""]
            lines += _code_block(section.policy.raw or str(section.policy))
            lines += ["", "</details>"]
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks) + "\n"

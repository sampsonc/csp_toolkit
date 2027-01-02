"""CSP diff — compare two policies and surface changes."""

from __future__ import annotations

from dataclasses import dataclass, field

from .analyzer import score_policy
from .models import Policy

_PERMISSIVE_SOURCES = {
    "'unsafe-inline'",
    "'unsafe-eval'",
    "*",
    "data:",
    "blob:",
    "https:",
    "http:",
}

#: Losing these changes what is reported, not what is blocked.
_REPORTING_DIRECTIVES = frozenset({"report-uri", "report-to"})


def _is_permissive(source: str) -> bool:
    return source.lower() in _PERMISSIVE_SOURCES or source.startswith("*.")


@dataclass
class DirectiveChange:
    directive: str
    change_type: str  # "added", "removed", "modified"
    old_sources: list[str] = field(default_factory=list)
    new_sources: list[str] = field(default_factory=list)
    added_sources: list[str] = field(default_factory=list)
    removed_sources: list[str] = field(default_factory=list)


@dataclass
class PolicyDiff:
    added_directives: list[DirectiveChange] = field(default_factory=list)
    removed_directives: list[DirectiveChange] = field(default_factory=list)
    modified_directives: list[DirectiveChange] = field(default_factory=list)
    unchanged_directives: list[str] = field(default_factory=list)

    @property
    def has_changes(self) -> bool:
        return bool(self.added_directives or self.removed_directives or self.modified_directives)

    @property
    def weakened(self) -> list[DirectiveChange]:
        """Changes that likely weaken the policy."""
        weak = []
        # Removed directives = weaker
        weak.extend(self.removed_directives)
        # Modified directives with added permissive sources
        for change in self.modified_directives:
            for src in change.added_sources:
                if _is_permissive(src):
                    weak.append(change)
                    break
        return weak

    @property
    def strengthened(self) -> list[DirectiveChange]:
        """Changes that likely strengthen the policy."""
        strong = []
        # Added directives = stronger
        strong.extend(self.added_directives)
        # Modified directives with removed permissive sources
        for change in self.modified_directives:
            for src in change.removed_sources:
                if _is_permissive(src):
                    strong.append(change)
                    break
        return strong


def diff_policies(old: Policy, new: Policy) -> PolicyDiff:
    """Compare two CSP policies and return the differences."""
    result = PolicyDiff()

    old_names = set(old.directives.keys())
    new_names = set(new.directives.keys())

    # Added directives
    for name in sorted(new_names - old_names):
        d = new.directives[name]
        result.added_directives.append(
            DirectiveChange(
                directive=name,
                change_type="added",
                new_sources=[s.raw for s in d.sources],
            )
        )

    # Removed directives
    for name in sorted(old_names - new_names):
        d = old.directives[name]
        result.removed_directives.append(
            DirectiveChange(
                directive=name,
                change_type="removed",
                old_sources=[s.raw for s in d.sources],
            )
        )

    # Shared directives — check for modifications
    for name in sorted(old_names & new_names):
        old_d = old.directives[name]
        new_d = new.directives[name]

        old_sources = {s.raw for s in old_d.sources}
        new_sources = {s.raw for s in new_d.sources}

        if old_sources == new_sources:
            result.unchanged_directives.append(name)
        else:
            added = sorted(new_sources - old_sources)
            removed = sorted(old_sources - new_sources)
            result.modified_directives.append(
                DirectiveChange(
                    directive=name,
                    change_type="modified",
                    old_sources=[s.raw for s in old_d.sources],
                    new_sources=[s.raw for s in new_d.sources],
                    added_sources=added,
                    removed_sources=removed,
                )
            )

    return result


def weakening_reasons(old: Policy, new: Policy) -> list[str]:
    """Why *new* protects less than *old*; empty when it does not.

    This is the rule behind ``diff --fail-on-weakened`` and the ``monitor`` alerts.
    A policy is weaker when a directive's protection is lost, a permissive source
    such as ``*`` or ``'unsafe-inline'`` is added, or the score falls. Allowing an
    ordinary host is not counted, since most policy changes do that.
    """
    diff = diff_policies(old, new)
    reasons = []
    # Restricting what nothing governed before is never weaker, whatever the score says.
    only_new_limits = not (diff.removed_directives or diff.modified_directives)

    for change in diff.removed_directives:
        if change.directive in _REPORTING_DIRECTIVES:
            continue
        fallback = new.effective_directive(change.directive)
        if fallback is None:
            reasons.append(f"{change.directive} was removed")
        elif not _covers(change.old_sources, [s.raw for s in fallback.sources]):
            reasons.append(f"{change.directive} was removed and now falls back to {fallback.name}")

    for change in diff.modified_directives + diff.added_directives:
        before = change.old_sources
        if change.change_type == "added":
            inherited = old.effective_directive(change.directive)
            if inherited is None:
                continue
            only_new_limits = False
            before = [s.raw for s in inherited.sources]
        known = {s.lower() for s in before}
        if "*" in known:
            known |= {"http:", "https:"}  # already covered
        opened = [s for s in change.new_sources if _is_permissive(s) and s.lower() not in known]
        if opened:
            reasons.append(f"{change.directive} now allows {' '.join(opened)}")

    old_score, new_score = score_policy(old)[1], score_policy(new)[1]
    if new_score < old_score and not only_new_limits:
        reasons.append(f"score fell from {old_score} to {new_score}")
    return reasons


def _covers(removed: list[str], fallback: list[str]) -> bool:
    """Whether a directive's fallback allows no more than the directive itself did."""
    was = {s.lower() for s in removed} - {"'none'"}
    now = {s.lower() for s in fallback} - {"'none'"}
    if was == now:
        return True
    # Nonces, hashes, and 'strict-dynamic' switch other sources off, so a subset of
    # such a list can allow more than the whole.
    if any(s.startswith(("'nonce-", "'sha", "'strict-dynamic'")) for s in was):
        return False
    if "*" in was:
        # * covers 'self' and every network source, but no keywords or data: and the like.
        now = {
            s
            for s in now
            if (s.startswith("'") and s != "'self'")
            or (s.endswith(":") and s not in ("http:", "https:", "ws:", "wss:"))
        }
    return now <= was


def diff_headers(old_header: str, new_header: str) -> PolicyDiff:
    """Convenience: diff two raw CSP header strings."""
    from .parser import parse

    return diff_policies(parse(old_header), parse(new_header))

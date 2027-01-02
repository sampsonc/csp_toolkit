"""Policy evolution tracker — store CSP snapshots and detect changes over time."""

from __future__ import annotations

import errno
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .analyzer import score_policy
from .diff import PolicyDiff, diff_policies
from .effective import policy_in_force
from .fetcher import fetch_csp
from .models import Policy
from .parser import parse


DEFAULT_STORE_DIR = Path.home() / ".csp-toolkit" / "snapshots"


@dataclass
class Snapshot:
    url: str
    timestamp: str
    csp_raw: str
    grade: str
    score: int
    report_only: bool
    #: Why the check failed. Set only on results that were never stored.
    error: str | None = None

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "timestamp": self.timestamp,
            "csp_raw": self.csp_raw,
            "grade": self.grade,
            "score": self.score,
            "report_only": self.report_only,
        }

    @classmethod
    def from_dict(cls, d: dict) -> Snapshot:
        return cls(**d)


@dataclass
class EvolutionAlert:
    url: str
    old_snapshot: Snapshot
    new_snapshot: Snapshot
    diff: PolicyDiff
    score_delta: int
    alert_type: str  # "weakened", "strengthened", "changed", "new", "csp_removed"

    @property
    def is_regression(self) -> bool:
        """True when protection that was being enforced got weaker or went away."""
        return self.alert_type in ("weakened", "csp_removed") and not self.old_snapshot.report_only


#: Losing these changes what is reported, not what is blocked.
_REPORTING_DIRECTIVES = frozenset({"report-uri", "report-to"})


def _store_path(store_dir: Path, url: str) -> Path:
    """Get the JSON file path for a URL's snapshot history.

    The readable part alone is ambiguous (``/a_b`` and ``/a/b`` look the same),
    so a digest of the full URL keeps each history separate.
    """
    readable = re.sub(r"[^A-Za-z0-9._-]", "_", re.sub(r"^https?://", "", url))[:80]
    digest = hashlib.sha256(url.encode()).hexdigest()[:16]
    return store_dir / f"{readable}-{digest}.json"


def _legacy_store_path(store_dir: Path, url: str) -> Path:
    """Where releases before 0.11.0 stored a URL's history."""
    safe = url.replace("https://", "").replace("http://", "").replace("/", "_").replace(":", "_")
    return store_dir / f"{safe}.json"


_NONCE_RE = re.compile(r"'nonce-[^']*'", re.IGNORECASE)


def _comparable(csp_raw: str) -> Policy:
    """Parse a stored policy with its per-request nonce values masked."""
    return parse(_NONCE_RE.sub("'nonce-masked'", csp_raw))


def load_history(url: str, *, store_dir: Path | None = None) -> list[Snapshot]:
    """Load snapshot history for a URL."""
    if store_dir is None:
        store_dir = DEFAULT_STORE_DIR
    for path in (_store_path(store_dir, url), _legacy_store_path(store_dir, url)):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            continue
        except OSError as exc:
            if exc.errno == errno.ENAMETOOLONG:
                continue
            raise
        # A legacy file can hold several URLs that shared a name.
        return [Snapshot.from_dict(d) for d in data if d["url"] == url]
    return []


def save_snapshot(snapshot: Snapshot, *, store_dir: Path | None = None) -> None:
    """Append a snapshot to the history for a URL."""
    if store_dir is None:
        store_dir = DEFAULT_STORE_DIR
    store_dir.mkdir(parents=True, exist_ok=True)
    history = [*load_history(snapshot.url, store_dir=store_dir), snapshot]
    path = _store_path(store_dir, snapshot.url)
    path.write_text(json.dumps([s.to_dict() for s in history], indent=2), encoding="utf-8")


def take_snapshot(
    url: str, *, store_dir: Path | None = None, timeout: float = 10.0
) -> tuple[Snapshot, EvolutionAlert | None]:
    """Fetch current CSP, store it, and compare against the previous snapshot.

    Returns the new snapshot and an alert if the policy changed. A new nonce
    value is not a change, since a correct site sends a different one each time.
    """
    result = fetch_csp(url, timeout=timeout)

    policy = policy_in_force(result.policies)
    if policy is not None:
        grade, score = score_policy(policy)
        csp_raw = str(policy)
        report_only = policy.report_only
    else:
        grade = "-"
        score = 0
        csp_raw = ""
        report_only = False

    now = datetime.now(timezone.utc).isoformat()
    new_snap = Snapshot(
        url=url,
        timestamp=now,
        csp_raw=csp_raw,
        grade=grade,
        score=score,
        report_only=report_only,
    )

    # Compare against previous
    history = load_history(url, store_dir=store_dir)
    alert = None

    if history:
        prev = history[-1]
        old_policy, new_policy = _comparable(prev.csp_raw), _comparable(csp_raw)
        diff = diff_policies(old_policy, new_policy)
        both_present = bool(prev.csp_raw and csp_raw)
        mode_changed = both_present and prev.report_only != report_only
        if diff.has_changes or mode_changed:
            score_delta = score - prev.score
            # Score both now: the stored score may come from an older release.
            scores_lower = score_policy(new_policy)[1] < score_policy(old_policy)[1]
            lost_protection = any(c.directive not in _REPORTING_DIRECTIVES for c in diff.weakened)

            if not prev.csp_raw and csp_raw:
                alert_type = "new"
            elif prev.csp_raw and not csp_raw:
                alert_type = "csp_removed"
            elif mode_changed:
                alert_type = "weakened" if report_only else "strengthened"
            elif scores_lower or lost_protection:
                alert_type = "weakened"
            elif diff.strengthened:
                alert_type = "strengthened"
            else:
                alert_type = "changed"

            alert = EvolutionAlert(
                url=url,
                old_snapshot=prev,
                new_snapshot=new_snap,
                diff=diff,
                score_delta=score_delta,
                alert_type=alert_type,
            )
    else:
        # First snapshot
        alert = EvolutionAlert(
            url=url,
            old_snapshot=new_snap,
            new_snapshot=new_snap,
            diff=PolicyDiff(),
            score_delta=0,
            alert_type="new",
        )

    save_snapshot(new_snap, store_dir=store_dir)
    return new_snap, alert


def evolution_status(snapshot: Snapshot, alert: EvolutionAlert | None) -> str:
    """One word for the outcome of a check.

    One of ``error``, ``first_snapshot``, ``unchanged``, ``added``, ``removed``,
    ``weakened``, ``strengthened``, or ``changed``.
    """
    if snapshot.error is not None:
        return "error"
    if alert is None:
        return "unchanged"
    if alert.alert_type == "new":
        return "first_snapshot" if alert.old_snapshot is alert.new_snapshot else "added"
    if alert.alert_type == "csp_removed":
        return "removed"
    return alert.alert_type


def evolution_to_json(results: list[tuple[Snapshot, EvolutionAlert | None]]) -> str:
    """Export :func:`check_evolution` results as JSON."""
    rows = []
    for snap, alert in results:
        status = evolution_status(snap, alert)
        previous = alert.old_snapshot if alert and status != "first_snapshot" else None
        changes = []
        if alert:
            diff = alert.diff
            for change in (
                *diff.added_directives,
                *diff.removed_directives,
                *diff.modified_directives,
            ):
                changes.append(
                    {
                        "directive": change.directive,
                        "change": change.change_type,
                        "old_sources": change.old_sources,
                        "new_sources": change.new_sources,
                    }
                )
        rows.append(
            {
                "url": snap.url,
                "timestamp": snap.timestamp,
                "status": status,
                "regression": alert is not None and alert.is_regression,
                "grade": snap.grade,
                "score": snap.score,
                "report_only": snap.report_only,
                "csp": snap.csp_raw,
                "previous": {
                    "timestamp": previous.timestamp,
                    "grade": previous.grade,
                    "score": previous.score,
                    "report_only": previous.report_only,
                    "csp": previous.csp_raw,
                }
                if previous
                else None,
                "changes": changes,
                "error": snap.error,
            }
        )
    return json.dumps(rows, indent=2)


def check_evolution(
    urls: list[str],
    *,
    store_dir: Path | None = None,
    timeout: float = 10.0,
) -> list[tuple[Snapshot, EvolutionAlert | None]]:
    """Check multiple URLs for CSP changes.

    The alert is None both for an unchanged policy and for a failed check; a
    failed check has ``Snapshot.error`` set.
    """
    results = []
    for url in urls:
        try:
            snap, alert = take_snapshot(url, store_dir=store_dir, timeout=timeout)
            results.append((snap, alert))
        except Exception as exc:
            now = datetime.now(timezone.utc).isoformat()
            error_snap = Snapshot(
                url=url,
                timestamp=now,
                csp_raw="",
                grade="?",
                score=0,
                report_only=False,
                error=str(exc) or type(exc).__name__,
            )
            results.append((error_snap, None))
    return results

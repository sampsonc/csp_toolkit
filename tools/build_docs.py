#!/usr/bin/env python3
"""Build the mkdocs site from README.md and the hand-written manual.

README.md remains the source of truth for the short reference pages under
`docs/` (CLI cheat-sheets, the check table, integrations). This script slices
the README by heading and writes those pages, so they cannot drift from it.

The user manual lives under `docs/manual/` and is written by hand. This script
never overwrites those files. `--check` verifies both that the generated pages
match the README and that every required manual page is present.

    python tools/build_docs.py
    python tools/build_docs.py --check
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"
DOCS = ROOT / "docs"

# Hand-written pages. Listed here so --check fails if a required page is missing,
# and so a generated path can never collide with a manual path.
MANUAL_PAGES: tuple[str, ...] = (
    "manual/index.md",
    "manual/getting-started.md",
    "manual/concepts.md",
    "manual/cli.md",
    "manual/checks.md",
    "manual/bypass.md",
    "manual/generating.md",
    "manual/probes.md",
    "manual/ci.md",
    "manual/library.md",
    "manual/recipes.md",
)

# Page layout: output path -> (H1 + intro, [README section headings, in order]).
# Section names are matched against the README's `### ` / `## ` headings.
PAGES: dict[str, tuple[str, list[str]]] = {
    "cli/analysis.md": (
        "# Analysis\n\nCommands that inspect a policy you already have.",
        ["`analyze`", "`bypass`", "`effective`"],
    ),
    "cli/live-targets.md": (
        "# Live targets\n\nCommands that reach out over the network.\n\n"
        "!!! warning\n    Only run these against systems you are authorized to test.",
        ["`fetch`", "`scan`", "`subdomains`", "`monitor`"],
    ),
    "cli/generation.md": (
        "# Generation and repair\n\nCommands that explain, produce, or fix a policy.",
        ["`explain`", "`harden`", "`auto`", "`generate`", "`violations`", "`diff`"],
    ),
    "cli/probes.md": (
        "# Active probes\n\nTargeted security tests against a live host.\n\n"
        "!!! warning\n    Only run these against systems you are authorized to test.",
        ["`nonce-check`", "`header-inject`", "`report-uri`"],
    ),
    "library.md": ("", ["Library Usage"]),
    "checks.md": ("", ["Analyzer Checks"]),
    "bypass-database.md": ("", ["Bypass Database"]),
    "ci/github-action.md": ("", ["GitHub Action"]),
    "integrations.md": ("# Integrations", ["Browser Extension", "Nuclei Templates"]),
    "development.md": ("", ["Development", "Keeping the manual current"]),
}

INDEX = """# csp-toolkit

Parse, analyze, generate, and find bypasses in Content Security Policy headers.

A Python library and CLI tool for security researchers and bug bounty hunters.
Auto-generate CSPs by crawling a website, analyze policies with 29 weakness
checks, find bypasses against a database of 49 domains (38 JSONP + 11 CDNs),
score policies A+ to F, emit a hardened policy, ratchet CI gates against a
baseline, diff policies, detect nonce reuse, and more.

The full user manual is at [manual/index.md](manual/index.md). The pages under
CLI, CI, and Reference are a short extract of the README.

Background on why I built it and how the checks were chosen:
[csp-toolkit: CSP Header Analysis at Scale](https://chs.us/2026/03/csp-toolkit/).

[![PyPI](https://img.shields.io/pypi/v/csp-toolkit)](https://pypi.org/project/csp-toolkit/)
[![License](https://img.shields.io/pypi/l/csp-toolkit)](https://github.com/sampsonc/csp_toolkit/blob/main/LICENSE)

{install}

## Quickstart

```bash
# Grade a policy you already have
csp-toolkit analyze "script-src 'self' 'unsafe-inline'"

# Pull the policy off a live site and analyze it
csp-toolkit fetch https://example.com --analyze

# Fail a CI build when a policy regresses
csp-toolkit analyze --fail-on high --min-grade B -f policy.txt
```

## Where to go next

| If you want to… | Start here |
|---|---|
| Learn the tool from scratch | [User manual](manual/index.md) |
| Check a policy for weaknesses | [Analysis commands](cli/analysis.md) |
| Work against live targets | [Live targets](cli/live-targets.md) |
| Build or repair a policy | [Generation](cli/generation.md) |
| Probe for nonce reuse or header injection | [Active probes](cli/probes.md) |
| Gate CI on CSP quality | [GitHub Action](ci/github-action.md) |
| Use it from Python | [Library usage](library.md) |
| Know what it checks for | [Analyzer checks](checks.md) |
| See the bypass data | [Bypass database](bypass-database.md) |

!!! warning "Authorization"
    Use active probes (`fetch`, `scan`, `header-inject`, `nonce-check`,
    `bypass --check-live`, and similar) only against systems you are
    **authorized** to test.

---

Built by Carl Sampson. More application security writing at
[chs.us](https://chs.us/).
"""


def parse_sections(text: str) -> dict[str, str]:
    """Map each `##`/`###` heading to its body, keyed by the heading text."""
    sections: dict[str, str] = {}
    current: str | None = None
    buf: list[str] = []
    for line in text.split("\n"):
        if re.match(r"^#{2,3} ", line):
            if current is not None:
                sections[current] = "\n".join(buf).rstrip()
            current = line.lstrip("#").strip()
            buf = [line]
        elif current is not None:
            buf.append(line)
    if current is not None:
        sections[current] = "\n".join(buf).rstrip()
    return sections


def find(sections: dict[str, str], needle: str) -> str:
    """Return the one section whose heading starts with *needle*."""
    matches = [v for k, v in sections.items() if k.startswith(needle)]
    if len(matches) != 1:
        raise SystemExit(
            f"README section {needle!r} matched {len(matches)} headings; "
            "update PAGES in tools/build_docs.py"
        )
    return matches[0]


REPO_BLOB = "https://github.com/sampsonc/csp_toolkit/blob/main/"


def absolutize(text: str) -> str:
    """Point repo-relative links at GitHub.

    The README lives at the repo root, so links like `CHANGELOG.md` resolve there
    but not on the docs site. Rewrite anything that is not an external URL or an
    on-page anchor to an absolute blob URL.
    """

    def repl(m: re.Match) -> str:
        target = m.group(2)
        if target.startswith(("http://", "https://", "#", "mailto:")):
            return m.group(0)
        return f"[{m.group(1)}]({REPO_BLOB}{target})"

    return re.sub(r"\[([^\]]+)\]\(([^)]+)\)", repl, text)


def render(readme: str) -> dict[str, str]:
    sections = parse_sections(readme)
    out = {"index.md": INDEX.format(install=find(sections, "Install"))}
    for path, (front, names) in PAGES.items():
        chunks = [find(sections, n) for n in names]
        if front:
            body = "\n\n".join([front] + [re.sub(r"^### ", "## ", c, flags=re.M) for c in chunks])
        else:
            # Single top-level section: promote it to the page H1.
            body = "\n\n".join(re.sub(r"^## ", "# ", c, count=1) for c in chunks)
        out[path] = absolutize(body).rstrip() + "\n"
    overlap = set(out) & set(MANUAL_PAGES)
    if overlap:
        raise SystemExit(f"generated paths collide with manual pages: {sorted(overlap)}")
    return out


def missing_manual_pages() -> list[str]:
    return [rel for rel in MANUAL_PAGES if not (DOCS / rel).is_file()]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="verify docs/ is in sync; do not write")
    args = ap.parse_args()

    pages = render(README.read_text())
    missing_manual = missing_manual_pages()

    if args.check:
        stale = []
        for rel, body in pages.items():
            target = DOCS / rel
            if not target.exists() or target.read_text() != body:
                stale.append(rel)
        if stale or missing_manual:
            if stale:
                print("docs/ is out of sync with README.md:", file=sys.stderr)
                for rel in stale:
                    print(f"  - docs/{rel}", file=sys.stderr)
                print("\nRun: python tools/build_docs.py", file=sys.stderr)
            if missing_manual:
                print("hand-written manual pages are missing:", file=sys.stderr)
                for rel in missing_manual:
                    print(f"  - docs/{rel}", file=sys.stderr)
            return 1
        print(
            f"docs/ is in sync with README.md ({len(pages)} generated pages, "
            f"{len(MANUAL_PAGES)} manual pages)"
        )
        return 0

    for rel, body in pages.items():
        target = DOCS / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(body)
        print(f"wrote docs/{rel}")
    if missing_manual:
        print("hand-written manual pages are missing:", file=sys.stderr)
        for rel in missing_manual:
            print(f"  - docs/{rel}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

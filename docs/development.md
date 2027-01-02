# Development

Use active probes (`fetch`, `scan`, `header-inject`, `nonce-check`, `bypass --check-live`, etc.) only against systems you are **authorized** to test.

Release history: [CHANGELOG.md](https://github.com/sampsonc/csp_toolkit/blob/main/CHANGELOG.md). Security reporting and dependency notes: [SECURITY.md](https://github.com/sampsonc/csp_toolkit/blob/main/SECURITY.md).

Pushing a tag `v*` runs [`.github/workflows/publish.yml`](https://github.com/sampsonc/csp_toolkit/blob/main/.github/workflows/publish.yml) (tests, then PyPI upload via [trusted publishing](https://docs.pypi.org/trusted-publishers/)). Configure the publisher once under [PyPI → csp-toolkit → Publishing](https://pypi.org/manage/project/csp-toolkit/settings/publishing/).

```bash
# Install dev dependencies
uv sync --all-extras

# Run tests (758 tests)
uv run pytest -v

# Same coverage gate as CI (optional locally)
uv run pytest --cov=csp_toolkit --cov-fail-under=75 -q

# Lint and format check
uv run ruff check src/ tests/
uv run ruff format --check src/ tests/

# Rebuild the short docs pages from this README, then build the site
python tools/build_docs.py
mkdocs build --strict
```

### Keeping the manual current

The docs site has two kinds of pages. `tools/build_docs.py` regenerates the short reference pages from this README. The user manual under `docs/manual/` is written by hand and is never overwritten. After a release, update the manual pages that cover the modules you changed:

| Manual page | Modules and files |
|---|---|
| `docs/manual/getting-started.md` | install, `analyze` first run, grades |
| `docs/manual/concepts.md` | `parser.py`, `models.py`, `analyzer.py` scoring, `effective.py` |
| `docs/manual/cli.md` | `cli.py` commands, flags, exit codes, output formats, `summary.py`, `export_ops.py` |
| `docs/manual/checks.md` | `analyzer.py` `CHECKS`, `lint.py` |
| `docs/manual/bypass.md` | `bypass.py`, `data/*.json` |
| `docs/manual/generating.md` | `generator.py`, `discover.py`, `harden.py`, `diff.py`, `explain.py`, `violations.py` |
| `docs/manual/probes.md` | `fetcher.py`, `scanner.py`, `subdomain.py`, `tracker.py`, `probes.py` |
| `docs/manual/ci.md` | `baseline.py`, `action.yml`, SARIF upload |
| `docs/manual/library.md` | `__init__.py` public API |
| `docs/manual/recipes.md` | workflows that span commands |

Re-run every command whose output you paste. Then run `python tools/build_docs.py --check` and `mkdocs build --strict`.

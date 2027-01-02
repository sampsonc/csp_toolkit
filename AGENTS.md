# CSP Toolkit — Agent Instructions

A Python library and CLI tool for Content Security Policy analysis, bypass detection, and security testing.

## Project Overview

**Purpose**: Security research tool for analyzing CSP headers, finding bypasses, and testing configurations at scale.  
**Users**: Security researchers, bug bounty hunters, penetration testers, developers  
**Current Version**: see `pyproject.toml`  

## Architecture

```
src/csp_toolkit/
├── analyzer.py      # 29 weakness checks, A+ to F scoring
├── bypass.py        # 38 JSONP + 11 CDN bypass database  
├── cli.py           # 17 Click commands
├── fetcher.py       # Live CSP header extraction
├── generator.py     # Policy generation from presets
├── discover.py      # Auto-generate CSP from live sites
├── violations.py    # Violation report analysis & patching
├── probes.py        # Nonce reuse, header injection tests
├── scanner.py       # Batch scanning and ranking
├── diff.py          # Policy comparison
├── effective.py     # Stacked policy combination
├── tracker.py       # Evolution monitoring
├── export_ops.py    # SARIF 2.1.0 and stable json-v1 output
├── lint.py          # Checks for mistakes in how a policy is written
├── baseline.py      # Regression gating against a recorded baseline
├── explain.py       # Fallback-chain resolution per resource type
├── harden.py        # Policy tightening with per-change risk labels
├── parser.py        # CSP header parsing
├── models.py        # Policy, Finding, Severity types
├── output.py        # Rich console rendering
├── subdomain.py     # Subdomain weakness checks
└── data/            # Bypass databases (JSONP, CDN gadgets)
```

**Dependencies**: Click (CLI), Rich (output), httpx (HTTP), BeautifulSoup (parsing)  
**Testing**: pytest (75% coverage gate in CI)

## Core Capabilities

### Analysis Engine
- **Weakness Detection**: 29 checks (CRITICAL to INFO severity)
- **Scoring**: A+ to F grades with 0-100 numeric scores  
- **Bypass Detection**: 49 domains (38 JSONP, 11 CDN), scheme abuse, directive gaps

### CLI Commands (17)
- `analyze` — Check policy weaknesses
- `bypass` — Find bypass vectors  
- `fetch` — Extract live headers
- `scan` — Batch scan and rank targets
- `auto` — Generate CSP from live sites
- `generate` — Create from presets
- `diff` — Compare policies
- `violations` — Parse reports, suggest fixes
- `monitor` — Track changes over time
- `effective` — Combine stacked policies
- `subdomains` — Check subdomain weaknesses
- `nonce-check` — Detect static nonce reuse
- `header-inject` — Test CRLF injection
- `report-uri` — Validate reporting endpoints
- `history` — View snapshots
- `explain` — Show which directive governs each resource type
- `harden` — Emit a tightened policy with per-change risk labels

**CI gating (0.8.0):** `analyze` and `fetch` accept `--fail-on <severity>`, `--min-grade <grade>`, and `--output <file>`; `fetch` also accepts `--fail-on-missing-csp`. A violated gate exits **3** — distinct from 1 (runtime error) and 2 (Click usage error). Report-Only policies are reported but never gated (enforced by `_gate_policy`, shared by `analyze` and `fetch`).

**CI gating (0.9.0):** `analyze` and `fetch` also accept `--baseline <file>` and `--update-baseline`.
A baseline gates on findings *absent from the recorded set* rather than on absolute state, so the
gate is adoptable on an already-weak policy. With a baseline, `--fail-on` filters which new findings
count; `--min-grade` stays absolute. Baselines key on `Finding.fingerprint` (derived from check id /
directive / subject, never message text), so rewording a finding does not invalidate one.


### Integration Tools
- **GitHub Action**: Composite `action.yml` wrapping analyze/fetch with SARIF upload and build gating
- **Browser Extension**: Chrome extension with CSP grading badge
- **Nuclei Templates**: 10 templates for mass scanning
- **Export Formats**: JSON, CSV, SARIF for tool integration

## Development Guidelines

### Code Quality
- **Python 3.11.5+** minimum
- **Ruff** for linting and formatting
- **Type hints** throughout codebase
- **Rich** for CLI output (no bare print statements)
- **Click** for command structure

### Security Focus
- All network probes require authorization context
- Safe defaults (no destructive actions)
- Comprehensive input validation
- Secure HTTP handling with proper SSL verification

### Testing Standards
- **New behavior needs tests**, and bug fixes need a regression test
- **HTTP mocking** with pytest-httpx for network tests
- **Coverage minimum**: 75% (enforced in CI)
- **Integration tests** for CLI commands

### Release Process
- Semantic versioning
- GitHub Actions for CI/CD
- PyPI publishing via trusted publishing
- Changelog maintenance in CHANGELOG.md

## Common Tasks

### Adding New Bypass Domains
1. Update bypass database in `src/csp_toolkit/data/`
2. Run `python tools/check_bypass_db.py --missing --update` to record whether the entry works
3. Add corresponding tests in `tests/test_bypass.py`
4. Update the bypass counts in README.md and `tools/build_docs.py`
5. Consider false positive impact: only add hosts whose response an attacker can control

### New CLI Commands
1. Implement in `src/csp_toolkit/cli.py`
2. Add Click decorators and help text
3. Create comprehensive tests in `tests/test_cli.py`
4. Update README.md command list
5. Consider output format consistency

### Analysis Rules
1. Add check in `src/csp_toolkit/analyzer.py` (or `lint.py` for mistakes in how a policy is written)
2. Define severity level (CRITICAL/HIGH/MEDIUM/LOW/INFO)
3. Include clear remediation guidance
4. Test against real-world CSP examples
5. Port it to `browser-extension/csp-analyzer.js`; `tests/test_extension_parity.py` fails if the two differ
6. Update the check counts in README.md and `tools/build_docs.py`

## File Locations

- **Main CLI**: `src/csp_toolkit/cli.py`
- **Core Library**: `src/csp_toolkit/__init__.py`
- **Tests**: `tests/` (pytest structure)
- **Documentation**: `README.md` (canonical), `CHANGELOG.md`, `SECURITY.md`, `ROADMAP.md`
- **Docs site**: short reference pages in `docs/` (except `docs/manual/`) are GENERATED from `README.md` by `tools/build_docs.py` — edit the README and re-run the script. The user manual in `docs/manual/` is hand-written; update the page that covers the module you changed (see README "Keeping the manual current"). CI runs `python tools/build_docs.py --check` and `mkdocs build --strict`.
- **GitHub Action**: `action.yml`
- **Browser Extension**: `browser-extension/`
- **Nuclei Templates**: `nuclei-templates/`
- **Project Config**: `pyproject.toml`

## Output Standards

- **CLI Tables**: Rich tables for structured data
- **JSON Export**: Consistent schema across commands  
- **Grades**: A+ to F with numeric scores (0-100)
- **Severity Levels**: CRITICAL > HIGH > MEDIUM > LOW > INFO
- **Colors**: Consistent severity-based color coding

## Security Considerations

- **Authorization Required**: All active probes (fetch, scan, header-inject, nonce-check, bypass --check-live)
- **Rate Limiting**: Respect target servers
- **SSL Verification**: Enabled by default, --no-verify-ssl flag available
- **Input Validation**: All CSP parsing handles malformed input safely
- **Dependency Security**: Regular updates, security scanning in CI

## Integration Points

- **Nuclei**: Templates for mass scanning
- **Bug Bounty Platforms**: JSON export for automation
- **Security Scanners**: SARIF export support
- **Browser Tools**: Extension for manual testing
- **CI/CD**: Exit codes for policy enforcement

# User manual

This manual documents **csp-toolkit 0.13.0**. It is written from the current
code. Command examples were run against that release; the output shown is the
real output, with terminal wrapping preserved.

csp-toolkit is a Python library and CLI for Content Security Policy headers. It
parses a policy, grades it from A+ to F, reports 29 weakness checks, looks up
known bypasses, generates and hardens policies, diffs two policies, and gates
CI on regressions.

## Contents

| Page | What it covers |
|---|---|
| [Getting started](getting-started.md) | Install, a first analysis, how to read findings and the grade |
| [Concepts](concepts.md) | CSP as this tool sees it, parsing, stacked policies, scoring |
| [CLI reference](cli.md) | Every subcommand and flag, exit codes, output formats |
| [Weakness checks](checks.md) | Every analyzer check, with severity, why it matters, and the fix |
| [Bypass database](bypass.md) | JSONP, CDN gadgets, host matching, `--check-live` |
| [Generating and repairing](generating.md) | `generate`, `auto`, hashes, nonces, `harden`, `diff`, `explain` |
| [Active probes](probes.md) | `fetch`, `scan`, `monitor`, `nonce-check`, and the other live commands |
| [CI integration](ci.md) | `--fail-on`, `--min-grade`, baselines, SARIF, the GitHub Action |
| [Python library](library.md) | Public functions and models, with runnable examples |
| [Recipes and FAQ](recipes.md) | Common workflows, troubleshooting, changelog |

The pages under **Quick reference** on this site are a short extract of the
README. Use this manual when you need the full behavior.

## Authorization

Commands that talk to a network (`fetch`, `scan`, `auto`, `subdomains`,
`monitor`, `nonce-check`, `header-inject`, `report-uri --url`, `diff` of URLs,
and `bypass --check-live`) send HTTP requests. Run them only against systems
you are authorized to test.

## Version

```bash
csp-toolkit --version
```

```
csp-toolkit, version 0.13.0
```

Release notes: [CHANGELOG.md](https://github.com/sampsonc/csp_toolkit/blob/main/CHANGELOG.md).

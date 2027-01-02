# CI integration

## Absolute gates

```bash
csp-toolkit analyze --fail-on high --min-grade B -f policy.txt
csp-toolkit fetch https://staging.example.com --fail-on high --min-grade B
```

`--fail-on high` fails when any finding is CRITICAL or HIGH. `--min-grade B`
fails when the grade is C, D, or F. Either flag on `fetch` implies
`--analyze`. A violated gate exits **3**.

`--fail-on none` disables the severity gate. Report-Only policies are never
gated.

Without a baseline, a policy that already grades D fails `--min-grade B` on
the first run and keeps failing. That is why baselines exist.

## Baseline ratcheting

A baseline records today's findings. Later runs fail only on findings that
are not in the file.

```bash
csp-toolkit analyze -f policy.txt --baseline .csp-baseline.json --update-baseline
```

```
recorded baseline for 'policy' in .csp-baseline.json
```

The file schema is `csp-toolkit-baseline-v1`. Each finding is stored under
its fingerprint, with `check_id`, severity, title, directive, and subject, so
the committed file is reviewable.

```bash
csp-toolkit analyze -f policy.txt --baseline .csp-baseline.json --fail-on high
```

Unchanged policy:

```
baseline policy: 0 new, 0 resolved, 6 unchanged (grade F -> F)
```

Exit `0`, even though the policy still has CRITICAL and HIGH findings.

After adding `data:` to `script-src`:

```
baseline policy: 1 new, 0 resolved, 6 unchanged (grade F -> F)
  NEW [critical] data: URI in script-src allows script injection in script-src
FAIL: 1 finding(s) not present in the baseline
```

Exit `3`.

With a baseline, `--fail-on` filters which **new** findings count. A
pre-existing HIGH does not fail the build. `--min-grade` stays absolute.

When a finding is fixed, the run reports it as resolved and suggests
`--update-baseline` to lock the improvement in.

`fetch --baseline` keys entries by URL. A second policy on the same URL is
`URL#2`. `analyze` uses the key `policy`, then `policy#2`.

A missing baseline file exits `1`:

```
Error: baseline file not found: /tmp/missing.json — create it with --update-baseline
```

If the file exists but has no entry for this target, the CLI prints that the
target is untracked and does not gate.

## `diff --fail-on-weakened`

Use this when a pull request should fail if the new policy protects less
than the old one, without a baseline file:

```bash
git show origin/main:csp.txt > old-csp.txt
csp-toolkit diff --old-file old-csp.txt --new-file csp.txt --fail-on-weakened
```

See [CLI reference](cli.md) for the exact rule. `monitor --fail-on-weakened`
uses the same rule against the previous snapshot.

## SARIF and GitHub code scanning

```bash
csp-toolkit analyze -o sarif --output csp.sarif -f policy.txt
csp-toolkit fetch https://a.example.com https://b.example.com \
  --analyze -o sarif --output csp.sarif
```

Upload `csp.sarif` with `github/codeql-action/upload-sarif`. Rule ids are
stable check ids. Partial fingerprints use `cspToolkitFindingV1`.

`--summary report.md` writes a Markdown grade-and-findings report you can
append to a job summary.

## GitHub Action (`v1`)

The composite action lives in `action.yml`. Pin the major tag:

```yaml
name: CSP Check
on: [pull_request]

permissions:
  contents: read
  security-events: write   # required for SARIF upload

jobs:
  csp:
    runs-on: ubuntu-latest
    steps:
      - uses: sampsonc/csp_toolkit@v1
        with:
          url: https://staging.example.com
          fail-on: high
          min-grade: B
```

Analyze a file instead of a URL:

```yaml
      - uses: sampsonc/csp_toolkit@v1
        with:
          policy-file: config/csp.txt
          fail-on: critical
          upload-sarif: false
```

Ratchet an already-weak policy:

```yaml
      - uses: sampsonc/csp_toolkit@v1
        with:
          policy-file: config/csp.txt
          baseline: .csp-baseline.json
          fail-on: high
```

| Input | Default | Description |
|---|---|---|
| `url` | — | URL to fetch and analyze |
| `policy` | — | CSP header string |
| `policy-file` | — | File containing a CSP header string |
| `fail-on` | `high` | Severity gate, or `none` |
| `min-grade` | empty | Grade floor |
| `fail-on-missing-csp` | `false` | With `url`, fail when no CSP is served |
| `baseline` | empty | Baseline file |
| `update-baseline` | `false` | Record and exit without gating |
| `bypass` | `false` | Also run the bypass finder (`url` only) |
| `report-only` | `false` | Treat `policy` / `policy-file` as Report-Only |
| `upload-sarif` | `true` | Upload SARIF (`security-events: write`) |
| `sarif-file` | `csp-toolkit.sarif` | SARIF path |
| `version` | `latest` | PyPI version, or `local` to install the checkout |
| `working-directory` | `.` | Used when `version` is `local` |
| `python-version` | `3.12` | Python used to run the tool |

Outputs: `passed` (`true` / `false`) and `sarif-file`. Exactly one of `url`,
`policy`, or `policy-file` must be set. The action installs csp-toolkit from
PyPI (`latest` or a pinned version) unless `version` is `local`. From 0.13.0
it also writes the grade and findings to the job summary, and marks new
findings in baseline mode. Older installed versions skip `--summary`.

The action treats exit 3 as a gate failure (`passed=false`) and any other
non-zero status as an error.

Create the baseline once, locally, and commit it:

```bash
csp-toolkit analyze -f config/csp.txt --baseline .csp-baseline.json --update-baseline
git add .csp-baseline.json
```

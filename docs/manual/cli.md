# CLI reference

```
csp-toolkit [OPTIONS] COMMAND [ARGS]...
```

`--version` prints the installed version. `--help` on any command lists its
flags. The 17 commands are `analyze`, `auto`, `bypass`, `diff`, `effective`,
`explain`, `fetch`, `generate`, `harden`, `header-inject`, `history`,
`monitor`, `nonce-check`, `report-uri`, `scan`, `subdomains`, and `violations`.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success. Also used when a gate flag is absent, even if the policy is weak. |
| 1 | Runtime error: missing input, unreadable baseline, invalid `--add-source`, `monitor --fail-on-weakened` when a URL could not be checked. |
| 2 | Click usage error: unknown option, `--update-baseline` without `--baseline`, `Cookie` sent to several hosts. |
| 3 | A gate failed: `--fail-on`, `--min-grade`, `--baseline`, `--fail-on-missing-csp`, `diff --fail-on-weakened`, or `monitor --fail-on-weakened`. |

Examples from 0.13.0:

```bash
csp-toolkit analyze --fail-on high "script-src 'self' 'unsafe-inline'"
# FAIL: 2 finding(s) at or above 'high' (1 critical, 1 high)
# exit 3

csp-toolkit analyze --min-grade B "script-src 'self'"
# FAIL: grade C is below the required minimum B
# exit 3

csp-toolkit analyze --not-a-flag
# Error: No such option '--not-a-flag'.
# exit 2

csp-toolkit analyze --update-baseline "default-src 'self'"
# Error: --update-baseline requires --baseline <file>
# exit 2
```

Without a gate flag, `analyze` of a failing policy still exits `0`.

## Output formats

`analyze`, `bypass`, and `fetch` accept `-o` / `--format`:

| Format | What you get |
|---|---|
| `table` | Rich findings table. Default for `analyze` and `fetch`. |
| `detail` | Full description, references, and bypass type. Default for `bypass`. |
| `json` | Array of findings. `analyze` still prints the policy summary first, so stdout is not pure JSON. |
| `json-v1` | Stable document: `schema_version` `1.1`, `tool`, and findings with fingerprint `id` and `check_id`. Stdout is JSON only. |
| `sarif` | SARIF 2.1.0. Rule ids are check ids. Stdout is JSON only. |

`--output FILE` writes `json`, `json-v1`, or `sarif` to a file. Console formats
still render to the terminal.

`--summary FILE` on `analyze` and `fetch` writes the grade and findings as
Markdown next to the normal output. `fetch --summary` implies `--analyze`.

Other commands have their own format lists; each section below names them.

### json-v1 (truncated)

```bash
csp-toolkit analyze -o json-v1 "script-src 'self' 'unsafe-inline'"
```

```json
{
  "schema_version": "1.1",
  "tool": "csp_analyze",
  "findings": [
    {
      "id": "5d13a57f7770711a",
      "check_id": "unsafe-inline-script",
      "severity": "critical",
      "title": "'unsafe-inline' allows arbitrary inline scripts",
      "directive": "script-src",
      "subject": null,
      "bypass_type": null
    }
  ]
}
```

### SARIF (truncated)

```bash
csp-toolkit analyze -o sarif "script-src 'self' 'unsafe-inline'"
```

The report uses SARIF 2.1.0. Each rule id is the check id
(`unsafe-inline-script`, `object-src`, …). CRITICAL and HIGH map to SARIF
`error`, MEDIUM to `warning`, LOW and INFO to `note`. GitHub
`security-severity` values are 9.5, 8.0, 5.5, 3.0, and 1.0.

### Markdown summary

```bash
csp-toolkit analyze -f policy.txt --summary report.md
```

The file starts:

```markdown
### CSP

**Grade: F** (40/100)

| Severity | Finding | Directive | Details |
|---|---|---|---|
| CRITICAL | 'unsafe-inline' allows arbitrary inline scripts | script-src | ... |
```

Policy text and finding text are escaped for Markdown.

## `analyze`

Analyze a CSP header for weaknesses.

```
csp-toolkit analyze [OPTIONS] [CSP]
```

| Flag | Meaning |
|---|---|
| `-f`, `--file` | Read the policy from a file. `-` reads stdin. |
| `-o`, `--format` | `table`, `detail`, `json`, `json-v1`, `sarif`. Default `table`. |
| `--report-only` | Treat the input as a Report-Only header. |
| `--fail-on` | `critical`, `high`, `medium`, `low`, `info`, or `none`. Exit 3 if any finding is at or above this severity. |
| `--min-grade` | `A+`, `A`, `B`, `C`, `D`, or `F`. Exit 3 if the grade is below this letter. |
| `--output` | Write json / json-v1 / sarif to this file. |
| `--baseline` | Gate on findings absent from this baseline file. |
| `--update-baseline` | Record current findings to `--baseline` and exit without gating. |
| `--summary` | Also write grade and findings as Markdown. |

A comma-separated input is analyzed as several policies. `--fail-on none`
never fails on findings.

`--report-only --fail-on high` still prints findings, then:

```
skipping gate for Report-Only policy
```

and exits `0`.

## `bypass`

Find potential CSP bypasses.

```
csp-toolkit bypass [OPTIONS] [CSP]
```

| Flag | Meaning |
|---|---|
| `-f`, `--file` | Read the policy from a file. `-` reads stdin. |
| `-o`, `--format` | Same five formats as `analyze`. Default `detail`. |
| `--check-live` | Probe JSONP endpoints and mark each `[LIVE]` or `[UNVERIFIED]`. |
| `--probe-delay` | Seconds to sleep between live probes. |

```bash
csp-toolkit bypass -o table "script-src 'self' data:"
```

```
│  CRIT  │ script-src     │ data: URI script injection bypass       │
│  MED   │ -              │ <base> tag injection (missing base-uri) │
│  MED   │ -              │ Form hijacking (missing form-action)    │

Total: 3 potential bypasses found
```

See [Bypass database](bypass.md).

## `fetch`

Fetch CSP headers and meta tags from one or more URLs.

```
csp-toolkit fetch [OPTIONS] URLS...
```

| Flag | Meaning |
|---|---|
| `--analyze` / `--no-analyze` | Run the analyzer. Default off. |
| `--bypass` / `--no-bypass` | Run the bypass finder. Default off. |
| `--all` | Both analyzer and bypass finder. |
| `-o`, `--format` | Same five formats as `analyze`. |
| `--no-verify-ssl` | Skip TLS verification. |
| `--check-live` | Probe JSONP endpoints. |
| `--probe-delay` | Seconds between live probes. |
| `--fail-on` | Implies `--analyze`. Exit 3 on a matching finding. |
| `--min-grade` | Implies `--analyze`. Exit 3 if any policy grades below the letter. |
| `--fail-on-missing-csp` | Exit 3 if a URL serves no CSP. |
| `--output` | Write pooled json / json-v1 / sarif findings to a file. |
| `--baseline` | Gate each URL. Implies `--analyze`. Keys are the URL, then `URL#2`, … |
| `--update-baseline` | Record each URL and exit. |
| `-H`, `--header` | Extra request header, repeatable, as `Name: value`. |
| `--summary` | Markdown summary. Implies `--analyze`. |

```bash
csp-toolkit fetch https://example.com
```

```
URL: https://example.com
Status: 200

No CSP found on this page.
No additional security headers found.
```

That run exits `0`. With `--fail-on-missing-csp`:

```
https://example.com: FAIL: no CSP header served
```

and the exit code is `3`.

`fetch https://github.com --analyze` prints each policy, the findings, the
grade, and related security headers. github.com graded **A+ (98/100)** when
this manual was written.

### Request headers

`-H` may be repeated. Headers are sent to the requested origin and to its
upgrade from HTTP to HTTPS. They are not sent to another host on a redirect;
a warning goes to stderr. `Cookie`, `Authorization`, and
`Proxy-Authorization` are refused when the URL list covers several hosts:

```
Error: --header Cookie would be sent to several hosts. Run the command once per host.
```

Exit code `2`. `--check-live` probes never send these headers.

## `scan`

Scan URLs and rank them.

```
csp-toolkit scan [OPTIONS] [URLS]...
```

| Flag | Meaning |
|---|---|
| `-f`, `--file` | Read URLs from a file, one per line. `-` reads stdin. |
| `-o`, `--format` | `table` (default), `csv`, `json`. |
| `--no-verify-ssl` | Skip TLS verification. |
| `--timeout` | Seconds per request. Default 10. |
| `-c`, `--concurrency` | Hosts to scan at once. Default 5, range 1–50. |
| `--host-delay` | Seconds between requests to the same host. Default 0. |
| `-H`, `--header` | Extra request header, same rules as `fetch`. |

URLs on the same host are scanned one at a time. Results with a CSP are
sorted by score ascending. Sites with no CSP follow, then errors.

```bash
csp-toolkit scan https://example.com https://github.com --concurrency 2
```

```
│  A+   │    98 │ https://gi… │ enforced     │        2 │        0 │       0/0 │
│   -   │     - │ https://ex… │ no CSP       │        - │        - │         - │

1 with CSP, 1 without CSP, 0 errors
```

`-o json` writes only JSON to stdout.

Each URL is graded on the combination of every enforced policy.

## `subdomains`

Check common subdomains of a domain.

```
csp-toolkit subdomains [OPTIONS] DOMAIN
```

| Flag | Meaning |
|---|---|
| `-p`, `--prefixes` | Comma-separated prefixes. Overrides the default list. |
| `-o`, `--format` | `table`, `csv`, `json`. |
| `--no-verify-ssl` | Skip TLS verification. |
| `--timeout` | Seconds per request. Default 8. |

The default list has 36 prefixes: `www`, `app`, `api`, `admin`, `staging`,
`stage`, `dev`, `beta`, `test`, `qa`, `m`, `mobile`, `portal`, `dashboard`,
`console`, `accounts`, `auth`, `login`, `sso`, `mail`, `docs`, `help`,
`support`, `status`, `cdn`, `static`, `assets`, `media`, `img`, `images`,
`blog`, `shop`, `store`, `pay`, `checkout`, `internal`. The apex host is
checked as well. Unreachable names are omitted.

```bash
csp-toolkit subdomains example.com -p www --timeout 5
```

```
2 reachable, 0 with CSP, 2 without CSP
```

## `monitor` and `history`

Track CSP changes. Snapshots are stored in `~/.csp-toolkit/snapshots/`.

```
csp-toolkit monitor [OPTIONS] [URLS]...
csp-toolkit history URL
```

| Flag | Meaning |
|---|---|
| `-f`, `--file` | Read URLs from a file. |
| `--timeout` | Seconds per request. Default 10. |
| `-o`, `--format` | `table` (default) or `json`. |
| `--fail-on-weakened` | Exit 3 if an enforced policy got weaker, was removed, or became Report-Only. Exit 1 if a URL could not be checked. |

The first run of a URL records a snapshot. Later runs compare against the
previous one. A new nonce value is not a change. Several enforced policies
are combined first.

Whether a policy got weaker is the same rule as `diff --fail-on-weakened`
(0.13.0): a new directive that is looser than the one it used to inherit
from counts as weaker; removing a directive does not, when the fallback is
at least as strict.

```bash
csp-toolkit monitor https://example.com
# https://example.com: - (0) (first snapshot)

csp-toolkit monitor https://example.com
# No change https://example.com: - (0)

csp-toolkit history https://example.com
```

`history` of a URL that was never monitored exits `0` and prints
`No snapshots found`.

## `diff`

Compare two policies.

```
csp-toolkit diff [OPTIONS] [OLD_CSP] [NEW_CSP]
```

| Flag | Meaning |
|---|---|
| `--old-file` | Read the old policy from a file. |
| `--new-file` | Read the new policy from a file. |
| `-o`, `--format` | `table` (default) or `json`. |
| `--fail-on-weakened` | Exit 3 if the new policy protects less. |

Each side may be a policy string, a file, or an `http://` / `https://` URL.
`--old-file` and `--new-file` work without positional arguments. A URL or
input with several enforced policies is combined first. If a URL has no CSP,
the notice goes to stderr so `-o json` stays valid.

```bash
csp-toolkit diff "script-src 'self' 'unsafe-inline'" "script-src 'self' 'nonce-abc' 'strict-dynamic'"
```

```
Score: F (40) → C (70) (+30)

Modified directives (1):
  script-src:
    + 'nonce-abc'
    + 'strict-dynamic'
    - 'unsafe-inline'

Policy strengthened in 1 directive(s):
  script-src (modified)
```

With `--fail-on-weakened`, `diff` exits 3 and prints the reasons when the new
policy loses a directive (unless the fallback is at least as strict), allows
a broad source it did not allow before (`*`, `https:`, `'unsafe-inline'`, and
the other permissive sources), scores lower, is missing, or is now
Report-Only. Allowing another ordinary host does not fail. Losing only
`report-uri` or `report-to` does not fail. A Report-Only old policy skips
the gate.

```bash
csp-toolkit diff --fail-on-weakened "default-src 'self'" "default-src 'self'; img-src *"
```

```
  img-src now allows *
  score fell from 80 to 75
FAIL: the new policy is weaker
```

Exit code `3`.

## `explain`

Show which directive governs each resource type.

```
csp-toolkit explain [OPTIONS] [CSP]
```

| Flag | Meaning |
|---|---|
| `-f`, `--file` | Read the policy from a file. |
| `-o`, `--format` | `table` (default) or `json`. |
| `--report-only` | Treat as Report-Only. |
| `--resource` | One resource type or directive (`worker-src`, `workers`). |
| `--inherited-only` | Only resource types that inherit from a fallback. |

`explain` uses `parse()`, so a comma-separated input is explained as the
intersection.

## `harden`

Emit a tightened policy, with the risk of each change.

```
csp-toolkit harden [OPTIONS] [CSP]
```

| Flag | Meaning |
|---|---|
| `-f`, `--file` | Read the policy from a file. |
| `--level` | `safe` (default) or `strict`. |
| `--allow-breaking` | Apply high-risk changes. Required for `--level strict` to apply them. |
| `-o`, `--format` | `table` (default), `header`, `json`. |
| `--report-only` | Treat as Report-Only. |

See [Generating and repairing](generating.md).

## `generate`

Build a policy from a preset.

```
csp-toolkit generate [OPTIONS]
```

| Flag | Meaning |
|---|---|
| `--preset` | `strict` (default), `moderate`, `permissive`. |
| `--add-source` | Repeatable. `'directive source'`. |
| `-o`, `--format` | `header` (default), `meta`, `nginx`, `apache`. |
| `--nonce` | Nonce for the strict preset. Generated if omitted. |

An invalid `--add-source` exits `1`.

## `auto`

Crawl a site and generate a policy from the resources it loads.

```
csp-toolkit auto [OPTIONS] URL
```

| Flag | Meaning |
|---|---|
| `-d`, `--depth` | Crawl depth. Default 0 (one page). |
| `--max-pages` | Page cap. Default 50. |
| `-o`, `--format` | `header` (default), `nginx`, `apache`, `meta`, `json`. |
| `--nonce` | Use this nonce for inline scripts and styles. |
| `--auto-nonce` | Generate one nonce and show which tags need it. |
| `--hash` | SHA-256 hashes for inline scripts and styles. |
| `--analyze` / `--no-analyze` | Analyze the generated policy. |
| `--no-verify-ssl` | Skip TLS verification. |
| `--timeout` | Seconds per request. Default 10. |

## `effective`

Combine stacked enforced policies from a file, one policy per line. At least
two non-empty lines are required.

```
csp-toolkit effective -f FILE [-o table|detail|json]
```

## `violations`

Summarize CSP violation reports and, with a policy, suggest fixes.

```
csp-toolkit violations [OPTIONS] PATH
```

| Flag | Meaning |
|---|---|
| `--csp` | Policy string to compare against. |
| `--csp-file` | Read that policy from a file. |
| `--fix-mode` | `suggest` (default) or `patch`. |
| `--write-patch` | Write the patched draft. Needs `--fix-mode patch` and a policy. |
| `--ai-enhance` | Call Claude. Needs `anthropic` and `ANTHROPIC_API_KEY`. |
| `--context` | Business context for `--ai-enhance`. |
| `-o`, `--format` | `table` (default) or `json`. |

`PATH` is a file of JSON: one report, an array, or `csp-report`-wrapped
reports.

## `nonce-check`

Fetch a URL several times and report whether the CSP nonce stays the same.

```
csp-toolkit nonce-check URL [-n REQUESTS] [--no-verify-ssl]
```

Default `-n` is 5.

## `header-inject`

Test whether a URL reflects CRLF sequences into response headers.

```
csp-toolkit header-inject URL [--no-verify-ssl]
```

## `report-uri`

Check the reporting endpoint named by a policy.

```
csp-toolkit report-uri [CSP] [-f FILE] [--url URL] [--no-verify-ssl]
```

`--url` fetches the policy first. `report-to` is printed as a group name; the
endpoint itself lives in the `Report-To` header and is not requested.

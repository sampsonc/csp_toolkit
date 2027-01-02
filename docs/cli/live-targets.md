# Live targets

Commands that reach out over the network.

!!! warning
    Only run these against systems you are authorized to test.

## `fetch` — Fetch and analyze live URLs

```bash
# Fetch CSP headers and meta tags
csp-toolkit fetch https://example.com

# Fetch + analyze + find bypasses
csp-toolkit fetch https://example.com --all

# Multiple URLs
csp-toolkit fetch https://example.com https://github.com --all

# Probe JSONP endpoints live
csp-toolkit fetch https://example.com --all --check-live

# Skip SSL verification
csp-toolkit fetch https://example.com --all --no-verify-ssl

# Check a page behind a login
csp-toolkit fetch https://app.example.com/account -H "Cookie: session=$SESSION" --all

# CI gating against a live target (exit 3 on a violated gate)
csp-toolkit fetch https://staging.example.com --fail-on high --min-grade B

# Fail when a target serves no CSP at all
csp-toolkit fetch https://example.com --fail-on-missing-csp

# Pool findings from every URL into one SARIF report
csp-toolkit fetch https://a.example.com https://b.example.com \
  --analyze -o sarif --output csp.sarif

# Also write the grade and findings for every URL as Markdown
csp-toolkit fetch https://example.com --summary report.md
```

`--fail-on` and `--min-grade` imply `--analyze`, and use the same exit codes as
`analyze` (`3` = gate violated). Report-Only policies are reported but never
gated — they are advisory by definition.

`fetch` and `scan` accept `-H`/`--header` more than once:

- Headers go only to the site you asked for, including its upgrade from HTTP to
  HTTPS. If it redirects to another host, they are not sent there, and a warning
  says so.
- `Cookie` and `Authorization` are refused when the URLs cover several hosts. Any
  other header, such as `X-Api-Key`, is sent to every host you list.
- Live probes (`--check-live`) never send them.

## `scan` — Batch scan and rank targets

```bash
# Scan multiple URLs, ranked weakest-first
csp-toolkit scan https://google.com https://github.com https://facebook.com

# From a file of URLs
csp-toolkit scan -f targets.txt

# Export as CSV or JSON
csp-toolkit scan -f targets.txt -o csv > results.csv
csp-toolkit scan -f targets.txt -o json

# Scan 20 hosts at once, waiting 2 seconds between URLs on the same host
csp-toolkit scan -f targets.txt --concurrency 20 --host-delay 2

# Identify your traffic, as some bug bounty programs require
csp-toolkit scan -f targets.txt -H "X-Bug-Bounty: my-handle"
```

Five hosts are scanned at once by default. URLs on the same host are always
scanned one at a time. Use `--concurrency 1` to scan everything in sequence.

## `subdomains` — Find weak subdomains

```bash
# Check ~35 common subdomains
csp-toolkit subdomains example.com

# Custom prefixes
csp-toolkit subdomains example.com -p "www,api,staging,admin,internal"

# Export
csp-toolkit subdomains example.com -o json
```

## `monitor` — Track CSP evolution over time

```bash
# Take snapshots and alert on changes
csp-toolkit monitor https://facebook.com https://github.com

# From a file of URLs (run via cron)
csp-toolkit monitor -f targets.txt

# For cron or CI: JSON output, and exit 3 if a policy got weaker
csp-toolkit monitor -f targets.txt -o json --fail-on-weakened

# View snapshot history
csp-toolkit history https://facebook.com
```

Stores snapshots in `~/.csp-toolkit/snapshots/`. Alerts when policies are weakened, strengthened, or removed, or switch between enforced and Report-Only. A new nonce value is not reported as a change. When a site sends several enforced policies, they are combined first.

With `--fail-on-weakened`, `monitor` exits `3` when an enforced policy got weaker,
was removed, or became Report-Only, and `1` when a URL could not be checked. Each run
compares against the previous one, so a weakened policy fails once, not on every run.

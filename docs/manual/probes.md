# Active probes and live targets

These commands send HTTP requests. Use them only against systems you are
authorized to test. TLS verification is on unless you pass `--no-verify-ssl`.

## `fetch`

`fetch` GETs each URL, follows redirects, and collects:

- every `Content-Security-Policy` header, split on commas
- every `Content-Security-Policy-Report-Only` header, split on commas
- `<meta http-equiv="Content-Security-Policy">` tags, when the body is HTML
- related headers: `X-Frame-Options`, `X-Content-Type-Options`,
  `X-XSS-Protection`, `Strict-Transport-Security`, `Referrer-Policy`,
  `Permissions-Policy`, and the Cross-Origin-* headers

```bash
csp-toolkit fetch https://github.com --analyze
```

github.com returned one enforced policy and graded **A+ (98/100)** when this
manual was written.

`-H` / `--header` is documented in the [CLI reference](cli.md). Use it for a
session cookie or an identifying header on a host you are allowed to test.

`--fail-on`, `--min-grade`, `--baseline`, and `--summary` imply `--analyze`.
`--fail-on-missing-csp` exits 3 when a URL serves no CSP. Report-Only
policies are printed and never gated.

## `scan`

`scan` fetches each URL, combines enforced policies, grades the result, and
counts analyzer findings and bypasses. Default concurrency is 5 hosts.
`--concurrency 1` restores sequential scanning. `--host-delay` pauses between
URLs on the same host.

```bash
csp-toolkit scan https://example.com https://github.com --concurrency 2
```

github.com appeared as A+ (98) with 2 findings; example.com appeared as no
CSP. Sites with a CSP are listed weakest score first; sites with no CSP
follow.

## `subdomains`

`subdomains` checks the apex and 36 default prefixes (or `-p`). Unreachable
names are left out. Each reachable host is scanned the same way as `scan`.

## `monitor` and `history`

`monitor` stores a snapshot per URL under `~/.csp-toolkit/snapshots/`.
Histories are keyed so that `/a_b` and `/a/b`, and `http` versus `https`,
stay separate.

Alert types: first snapshot, no change, weakened, strengthened, changed,
CSP added, CSP removed. A switch between enforced and Report-Only is
reported. From 0.13.0, "weakened" uses `weakening_reasons()`, the same rule
as `diff --fail-on-weakened`.

`--fail-on-weakened` exits 3 on a regression and 1 if a URL could not be
checked. A weakened policy fails on the run that sees the change, then the
new snapshot becomes the baseline for the next run.

## `nonce-check`

`nonce-check` GETs the URL `-n` times (default 5) and reads nonces from
`script-src`, `default-src`, and `style-src` in enforced and Report-Only
headers.

| Result | Meaning |
|---|---|
| Static nonce | The same nonce appeared on every successful response that had one. Exit 0; the CLI prints `VULNERABLE`. |
| Rotating | More than one distinct nonce. |
| No nonce | HTTP responses arrived, and no nonce was present. |
| Unreachable | No HTTP response. The last error is printed. |

```bash
csp-toolkit nonce-check https://example.com -n 2
```

```
No nonces found in CSP headers (2 successful response(s), policy has no nonce
sources).
```

example.com served no CSP at all; the CLI still uses that "no nonce" wording.

A static nonce lets an attacker reuse the value. Nonces must be unique per
response and unguessable.

## `header-inject`

`header-inject` requests the URL with CRLF sequences in a query parameter
and looks for an injected `Content-Security-Policy` header or the payload in
another response header.

```bash
csp-toolkit header-inject https://example.com
```

```
No header injection vectors detected.
```

A positive result means the application reflected the injected header. That
can override or add a CSP.

## `report-uri`

`report-uri` reads `report-uri` or `report-to` from a policy string, a file,
or `--url`. For an absolute `report-uri` it sends a GET, then a POST of a
minimal CSP report. Any POST status below 500 is treated as "Accepts POST".

```bash
csp-toolkit report-uri "script-src 'self'; report-uri https://example.com/csp"
```

```
report-uri: https://example.com/csp
  Reachable (HTTP 404)
  Accepts POST with CSP violation reports
```

`report-to` names a group. The collector URL is configured in the `Report-To`
header, which this command does not fetch.

## `auto`, `diff` of URLs

`auto` is covered in [Generating and repairing](generating.md). `diff` of two
URLs fetches each one and compares the policy in force. If the first URL has
no CSP, the notice is printed and the empty policy is compared:

```bash
csp-toolkit diff https://example.com https://github.com
```

```
No CSP found at https://example.com

Score: F (40) → A+ (98) (+58)
```

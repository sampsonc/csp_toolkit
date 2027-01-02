# Concepts

## What a CSP is, for this tool

A Content Security Policy is a list of directives. Each directive names a
resource type and the sources that may load it:

```
default-src 'none'; script-src 'nonce-abc' 'strict-dynamic'; object-src 'none'
```

Directives are separated by semicolons. Sources are separated by spaces.
Keywords, nonces, and hashes are written in single quotes (`'self'`,
`'nonce-abc'`, `'sha256-...'`). Hosts, schemes, and `*` are unquoted.

Browsers skip a directive they do not recognize, skip a repeated directive
after the first, and ignore a keyword that is missing its quotes. Those
mistakes do not fail the page, so `analyze` reports them. See the lint checks
on [Weakness checks](checks.md).

### Fallback

Most fetch directives inherit from another directive when they are absent.
`Policy.resolve()` and `csp-toolkit explain` follow the CSP Level 3 chains:

| Directive | Fallback chain |
|---|---|
| `script-src` | `script-src` → `default-src` |
| `script-src-elem` | `script-src-elem` → `script-src` → `default-src` |
| `script-src-attr` | `script-src-attr` → `script-src` → `default-src` |
| `style-src` / `-elem` / `-attr` | same pattern as scripts |
| `img-src`, `font-src`, `connect-src`, `media-src`, `object-src`, `manifest-src`, `prefetch-src`, `child-src` | that directive → `default-src` |
| `frame-src` | `frame-src` → `child-src` → `default-src` |
| `worker-src` | `worker-src` → `child-src` → `script-src` → `default-src` |
| `frame-ancestors`, `form-action`, `base-uri`, `sandbox`, reporting | no fallback |

A missing `base-uri` therefore means unrestricted `<base>` URLs, even when
`default-src` is `'none'`.

### Delivery

A policy can arrive as:

- a `Content-Security-Policy` response header (enforced)
- a `Content-Security-Policy-Report-Only` header (reported, not enforced)
- a `<meta http-equiv="Content-Security-Policy">` tag

`parse_meta()` drops `report-uri`, `frame-ancestors`, and `sandbox`, because
browsers ignore those directives in a meta policy. The dropped names are kept
on `Policy.ignored_directives`, and `analyze` reports `meta-ignored-directives`.

```python
from csp_toolkit import parse_meta
print(parse_meta("default-src 'self'; frame-ancestors 'none'; report-uri /csp"))
```

```
default-src 'self'
```

## Parsing

### One policy

`parse()` splits on `;`, lowercases directive names, and keeps the first copy
of a repeated directive. Later copies are stored on `Policy.duplicate_directives`.

### Comma-separated policies

A single header field may carry several policies separated by commas. Source
lists do not use commas, so a comma is a policy boundary.

`parse_list()` returns one `Policy` per serialized policy.

`parse()` returns the **intersection** of those policies: the combination a
browser enforces. Use `parse_list()` when you need each policy on its own.

```python
from csp_toolkit import parse, parse_list, score_policy

header = "script-src 'self', object-src 'none'"
print(len(parse_list(header)))
for policy in parse_list(header):
    print(policy)
print(parse(header))
print(score_policy(parse(header)))
```

```
2
script-src 'self'
object-src 'none'
object-src 'none'; script-src 'self'
('B', 85)
```

`analyze` on the CLI uses `parse_list()`, so a comma-separated input is
analyzed as separate policies, each with its own grade:

```bash
csp-toolkit analyze "script-src 'self', object-src 'none'"
```

Policy #1 (`script-src 'self'`) grades **C (70/100)**. Policy #2
(`object-src 'none'`) grades **D (55/100)** because that policy alone does not
restrict scripts. The intersection grades **B (85/100)**.

### Several header fields

A response may send more than one `Content-Security-Policy` header. `fetch`
parses each field, and each comma-separated policy inside a field, as its own
policy. `scan`, `subdomains`, `monitor`, and `diff` of a URL combine every
enforced policy with the same intersection `parse()` uses. Report-Only
policies are used only when nothing is enforced.

### Intersection

`combine_policies()` intersects source lists by what the sources match, so
`https:` combined with `https://cdn.example` yields `https://cdn.example`.
When the exact intersection cannot be written as one source list, the result
allows slightly more and a warning says so. Directives with no fallback, such
as `base-uri`, are kept when any policy in the stack sets them.

```bash
# stacked.txt
# default-src 'self'
# script-src https://cdn.example
csp-toolkit effective -f stacked.txt
```

```
Combined policy (intersection heuristic)

Directive 'script-src': intersection is empty — using 'none' for combined
policy.
default-src 'self'; script-src 'none'
```

`'self'` and `https://cdn.example` do not overlap, so scripts are blocked.

## Severity, score, and grade

`analyze(policy)` runs the 29 checks in `CHECKS` and stamps each finding with
a stable `check_id`. Findings are sorted by severity.

`score_policy(policy)` re-runs `analyze`, subtracts the weights in
[Getting started](getting-started.md), applies the any-script cap of 69, and
maps the number to a letter grade.

The any-script cap applies when a HIGH or CRITICAL finding comes from
`no-script-src`, `unsafe-inline-script`, `data-uri-script`,
`https-scheme-script`, or `any-origin-script`, or from `wildcard-source` on
the directive that governs `script-src-elem`. Findings that current browsers
ignore, such as a host next to `'strict-dynamic'`, are lowered to INFO and do
not trigger the cap.

`'strict-dynamic'` with a nonce, plus `https:` and `http:` fallbacks for old
browsers, can still grade A+:

```python
from csp_toolkit import parse, score_policy
print(score_policy(parse(
    "script-src 'nonce-R4nd0mR4nd0mR4nd0mAA==' 'strict-dynamic' https: http: "
    "'unsafe-inline'; object-src 'none'; base-uri 'none'; form-action 'self'; "
    "frame-ancestors 'none'"
)))
```

```
('A+', 95)
```

An empty policy is unrestricted and grades F:

```python
print(score_policy(parse("")))
```

```
('F', 40)
```

## Report-Only

`--report-only` (or a Report-Only header from `fetch`) marks the policy as
advisory. Findings are still reported, including the INFO `report-only` check.
`--fail-on`, `--min-grade`, and `--baseline` never fail a Report-Only policy.
The CLI prints `skipping gate for Report-Only policy` and exits `0`.

## Fingerprints

`Finding.fingerprint` is a 16-character hash of `check_id`, directive, and
subject. Message text is not part of it, so rewording a finding does not
invalidate a baseline or open a new SARIF alert. Baselines and json-v1 `id`
fields use this fingerprint.

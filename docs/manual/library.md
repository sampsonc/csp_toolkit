# Python library

```python
import csp_toolkit
print(csp_toolkit.__version__)
```

```
0.13.0
```

The public names are listed in `csp_toolkit.__all__`.

## Parse, analyze, score

```python
import csp_toolkit

policy = csp_toolkit.parse("script-src 'self' 'unsafe-inline' *.googleapis.com")
findings = csp_toolkit.analyze(policy)
grade, score = csp_toolkit.score_policy(policy)
print(f"{grade} ({score}/100), {len(findings)} findings")
```

```
F (35/100), 7 findings
```

`parse()` intersects a comma-separated header. `parse_list()` returns each
policy. `parse_meta()` drops directives browsers ignore in a meta tag.
`analyze_header(header)` runs `parse_list` and pools the findings.

`CHECKS` is the tuple of `(check_id, function)` pairs. `Finding.fingerprint`
is the baseline and SARIF identity.

`Policy.resolve(name)` returns `(directive, governing_name)`.
`Policy.effective_directive(name)` follows the fallback chain.
`FALLBACK_CHAINS` is the chain table.

## Bypass, explain, harden

```python
bypasses = csp_toolkit.find_bypasses(policy)
print(len(bypasses), bypasses[0])

for r in csp_toolkit.explain_policy(policy):
    if r.resource in ("scripts", "workers", "objects"):
        print(r.resource, r.governed_by, r.status)

result = csp_toolkit.harden_policy(policy, level="safe")
print(result.hardened)
```

```
9 [HIGH] JSONP bypass via ajax.googleapis.com (in script-src)
scripts script-src explicit
workers script-src inherited
objects None unrestricted
script-src 'self' 'unsafe-inline' *.googleapis.com; object-src 'none'; base-uri 'none'; form-action 'self'
```

`find_bypasses(policy, check_live=False, probe_delay=0.0)` is the library
entry. `check_domain_jsonp` and `check_domain_gadgets` look up one host.
`explain_json(policy)` is the JSON form of `explain_policy`.
`harden_json(result)` is the JSON form of `harden_policy`.

## Diff and weakening

```python
old = csp_toolkit.parse("script-src 'self'")
new = csp_toolkit.parse("script-src 'self' 'unsafe-inline'")
print(csp_toolkit.weakening_reasons(old, new))
diff = csp_toolkit.diff_policies(old, new)
print(diff.has_changes)
```

```
["script-src now allows 'unsafe-inline'", 'score fell from 70 to 40']
True
```

`diff_headers(old, new)` parses both strings with `parse()` (intersection)
and diffs the result. `weakening_reasons` is the 0.13.0 rule used by
`diff --fail-on-weakened` and `monitor`.

## Baselines

```python
baseline = csp_toolkit.Baseline(
    targets={"policy": csp_toolkit.entry_for_policy(old)}
)
comparison = csp_toolkit.compare_to_baseline(new, baseline, "policy")
print([f.title for f in comparison.new_findings])
```

`Comparison.regressions(threshold)` applies a severity floor to the new
findings. `BaselineError` is raised for a missing or invalid file; the CLI
helpers `load` / `update` live in `csp_toolkit.baseline`.

## Generate and discover

```python
print(csp_toolkit.CSPBuilder.strict(nonce="abc123").build())
```

```
default-src 'none'; script-src 'nonce-abc123' 'strict-dynamic'; style-src 'nonce-abc123'; img-src 'self'; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'
```

`CSPBuilder.moderate()` and `CSPBuilder.permissive()` match the CLI presets.
`discover_resources(url)` crawls a site. `generate_csp(resources, nonce=...,
use_hashes=..., auto_nonce=...)` builds a policy from that crawl.

## Stacked policies

```python
combined, warnings = csp_toolkit.combine_enforced_header_policies(
    ["default-src 'self'", "script-src https://cdn.example.com"]
)
print(combined)
print(warnings)
```

```
default-src 'self'; script-src 'none'
["Directive 'script-src': intersection is empty — using 'none' for combined policy."]
```

`combine_policies(policies)` takes already-parsed `Policy` objects.

## Live helpers

These send HTTP requests. Use them only with authorization.

```python
result = csp_toolkit.fetch_csp("https://example.com")
# result.policies, result.csp_headers, result.security_headers

results = csp_toolkit.scan_urls(["https://example.com", "https://github.com"])
# scan_urls(..., concurrency=5, host_delay=0.0, headers=None)

subs = csp_toolkit.check_subdomains("example.com")

snapshot, alert = csp_toolkit.take_snapshot("https://example.com")
# evolution_status, evolution_to_json, check_evolution
# EvolutionAlert.is_regression

nonce = csp_toolkit.detect_nonce_reuse("https://example.com")
# nonce.status is ANALYZED, NO_NONCE, or FETCH_FAILED

inject = csp_toolkit.check_header_injection("https://example.com")
report = csp_toolkit.analyze_report_uri(policy)
```

`fetch_csp`, `scan_url`, and `scan_urls` accept `headers=` with the same
origin rules as the CLI `-H` flag.

## Violations and export

```python
reports = csp_toolkit.parse_violations_json(open("reports.json").read())
suggestions = csp_toolkit.suggest_violation_fixes(reports, policy)
patched = csp_toolkit.build_patched_csp(policy, suggestions)

print(csp_toolkit.format_findings_stable_json(findings, tool="csp_analyze"))
print(csp_toolkit.format_findings_sarif_json(findings))
```

## Models

| Name | Role |
|---|---|
| `Policy` | Parsed directives, `report_only`, `delivery`, `ignored_directives`, `duplicate_directives` |
| `Directive` | Name and sources |
| `Source` / `SourceType` | One source token and its class |
| `Finding` | Severity, title, description, `check_id`, `subject`, `fingerprint` |
| `Severity` | `critical`, `high`, `medium`, `low`, `info` |
| `FetchResult` | URL, status, headers, policies, `headers_withheld` |
| `ScanResult` | Grade, score, finding counts, mode, error |

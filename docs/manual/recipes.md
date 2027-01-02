# Recipes, FAQ, and troubleshooting

## Recipes

### Grade a policy from a response header

```bash
curl -sI https://github.com | grep -i '^content-security-policy:' | cut -d: -f2- | csp-toolkit analyze -f -
```

Or let `fetch` do it:

```bash
csp-toolkit fetch https://github.com --analyze
```

### Fail a pull request on a weaker policy

```bash
git show origin/main:config/csp.txt > /tmp/old-csp.txt
csp-toolkit diff --old-file /tmp/old-csp.txt --new-file config/csp.txt --fail-on-weakened
```

### Adopt a gate on a policy that already grades F

```bash
csp-toolkit analyze -f config/csp.txt --baseline .csp-baseline.json --update-baseline
git add .csp-baseline.json
# later, in CI:
csp-toolkit analyze -f config/csp.txt --baseline .csp-baseline.json --fail-on high
```

### Scan a host list and keep JSON

```bash
csp-toolkit scan -f targets.txt -o json > scan.json
```

Identify your traffic when a program asks for it:

```bash
csp-toolkit scan -f targets.txt -H "X-Bug-Bounty: my-handle"
```

### Check a page behind a login

```bash
csp-toolkit fetch "https://app.example.com/account" -H "Cookie: session=$SESSION" --all
```

Run one host per command when you send `Cookie` or `Authorization`.

### Build a policy from a staging site, then tighten it

```bash
csp-toolkit auto https://staging.example.com --hash -o header > generated.csp
csp-toolkit harden -f generated.csp
csp-toolkit analyze -f generated.csp
csp-toolkit bypass -f generated.csp
```

### Watch production headers from cron

```bash
csp-toolkit monitor -f targets.txt -o json --fail-on-weakened
```

Exit 3 means an enforced policy got weaker, was removed, or became
Report-Only. Exit 1 means a URL could not be checked.

### Explain a surprising worker load

```bash
csp-toolkit explain -f policy.txt --resource workers
```

If workers inherit `child-src` and that list is broader than `script-src`,
`analyze` also reports `missing-worker-src`.

## FAQ

**Why did a strict-looking policy grade D?**
If script-src allows any origin (`https:`, `http:`, `*`, `*.com`, and
similar), the score is capped at 69. See [Getting started](getting-started.md).

**Why does `analyze` show two grades for one string?**
A comma separates policies. `analyze` grades each one. `parse()` returns
their intersection. See [Concepts](concepts.md).

**Why is `analyze -o json` not valid JSON?**
`json` still prints the policy summary first. Use `-o json-v1` or
`-o sarif` when stdout must be JSON only, or pass `--output file`.

**Does a high grade mean there is no bypass?**
No. The grade uses analyzer findings only. Run `bypass` as well. A pinned
CDN file can avoid a gadget finding while a directory prefix does not.

**Why did `bypass` results change after 0.12.1?**
Sources with a path are now checked, `*.example.com` no longer matches
`example.com`, non-default ports no longer match, and entries that no longer
work were removed. Grades did not change.

**Why did `monitor --fail-on-weakened` change in 0.13.0?**
`monitor` now uses the same rule as `diff --fail-on-weakened`. A new
directive that is looser than the one it used to inherit from is a
regression. Removing a directive is not, when the fallback is at least as
strict.

**Does the browser extension match `analyze`?**
It runs the same checks and scoring. When a page sends several policies, it
shows the strictest one, which is a different combination from the
intersection that `scan` grades.

**Where is `fetch --combine-enforced`?**
Older notes mention it. The 0.13.0 CLI has no such flag. Use `effective`,
or `scan` / `diff`, which already combine enforced policies.

## Troubleshooting

| Symptom | What to check |
|---|---|
| `Error: provide a CSP string or --file` | Pass a policy or `-f`. Exit 1. |
| Exit 2 on `-H Cookie` | Several hosts in one command. Run once per host. |
| Exit 2 on `--update-baseline` | Also pass `--baseline FILE`. |
| Exit 1 on `--baseline` | Create the file with `--update-baseline`. |
| `skipping gate for Report-Only policy` | Expected. Report-Only is never gated. |
| `No CSP found` | The URL sent no CSP header or meta tag. `fetch` still exits 0 unless `--fail-on-missing-csp`. |
| TLS errors | Fix the certificate, or pass `--no-verify-ssl` on a host you control. |
| `violations --ai-enhance` fails | Install `csp-toolkit[ai]` and set `ANTHROPIC_API_KEY`. |
| Baseline reports every finding as new | The target key does not match (`policy` vs a URL, or `URL#2`). |
| `history` finds nothing | Run `monitor` first. Snapshots live in `~/.csp-toolkit/snapshots/`. |

## Changelog

Release notes, including the 0.13.0 upgrade note for `monitor`:
[CHANGELOG.md](https://github.com/sampsonc/csp_toolkit/blob/main/CHANGELOG.md).

Security reports: [SECURITY.md](https://github.com/sampsonc/csp_toolkit/blob/main/SECURITY.md).

# Getting started

## Install

csp-toolkit needs Python 3.11.5 or newer.

```bash
pip install csp-toolkit
# or
uv pip install csp-toolkit
```

From a checkout:

```bash
pip install -e .
```

Optional extras:

```bash
pip install "csp-toolkit[ai]"    # violations --ai-enhance (needs ANTHROPIC_API_KEY)
pip install "csp-toolkit[docs]"  # mkdocs-material, to build this site
```

Confirm the install:

```bash
csp-toolkit --version
```

```
csp-toolkit, version 0.13.0
```

## A first analysis

Pass a policy string:

```bash
csp-toolkit analyze "script-src 'self' 'unsafe-inline'"
```

Real output from 0.13.0:

```
Policy mode: Enforced
            CSP Directives
┏━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Directive  ┃ Sources                ┃
┡━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━┩
│ script-src │ 'self' 'unsafe-inline' │
└────────────┴────────────────────────┘

                             CSP Analysis Findings
┏━━━━━━━━┳━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Sever… ┃ Directive      ┃ Finding                                            ┃
┡━━━━━━━━╇━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│  CRIT  │ script-src     │ 'unsafe-inline' allows arbitrary inline scripts    │
├────────┼────────────────┼────────────────────────────────────────────────────┤
│  HIGH  │ -              │ Missing object-src — plugin-based code execution   │
│        │                │ possible                                           │
├────────┼────────────────┼────────────────────────────────────────────────────┤
│  MED   │ -              │ Missing base-uri — <base> tag injection possible   │
├────────┼────────────────┼────────────────────────────────────────────────────┤
│  MED   │ -              │ Missing form-action — form data exfiltration       │
│        │                │ possible                                           │
├────────┼────────────────┼────────────────────────────────────────────────────┤
│  MED   │ -              │ Missing frame-ancestors — clickjacking possible    │
├────────┼────────────────┼────────────────────────────────────────────────────┤
│  INFO  │ -              │ Missing require-trusted-types-for — no Trusted     │
│        │                │ Types enforcement                                  │
└────────┴────────────────┴────────────────────────────────────────────────────┘

Policy Score: F (40/100)
Total: 6 findings (1 critical, 1 high, 3 medium, 1 info)
```

The command exits `0` unless you asked for a CI gate. See [CLI reference](cli.md)
for `--fail-on` and `--min-grade`.

Read the same policy from a file or stdin:

```bash
csp-toolkit analyze -f policy.txt
printf '%s\n' "default-src 'self'" | csp-toolkit analyze -f -
```

An empty file is treated as an empty policy, which grades **F (40/100)** because
scripts are unrestricted. Omitting both the string and `--file` exits `1`:

```
Error: provide a CSP string or --file
```

## Reading the findings

Each finding has a severity, an optional directive, and a title. The table is
sorted CRITICAL, HIGH, MEDIUM, LOW, INFO.

| Column | Meaning |
|---|---|
| Severity | `CRIT`, `HIGH`, `MED`, `LOW`, or `INFO` |
| Directive | The directive the finding is about, or `-` when it is about a missing directive |
| Finding | Short title. Use `-o detail` for the description, references, and bypass type |

`-o detail` on the same policy starts like this:

```
[CRITICAL] 'unsafe-inline' allows arbitrary inline scripts
  Directive: script-src
  The 'unsafe-inline' source in script-src allows execution of inline <script>
tags, onclick handlers, and javascript: URIs. This completely undermines CSP's
XSS protection.
```

The full catalog is on [Weakness checks](checks.md).

## Reading the grade

The score starts at 100. Each finding subtracts a weight:

| Severity | Points |
|---|---|
| CRITICAL | 30 |
| HIGH | 15 |
| MEDIUM | 5 |
| LOW | 2 |
| INFO | 0 |

The score never goes below 0. If any finding shows that an attacker can run
any script — missing script controls, `'unsafe-inline'`, `data:`, `https:`,
`http:`, `*`, and similar sources when the browser acts on them — the score is
capped at **69**, the top of D.

| Score | Grade |
|---|---|
| 95–100 | A+ |
| 90–94 | A |
| 80–89 | B |
| 70–79 | C |
| 50–69 | D |
| 0–49 | F |

The first example scores `100 - 30 - 15 - 5 - 5 - 5 = 40`, which is F. INFO
findings do not change the score.

A policy that allows scripts from any HTTPS origin, with everything else locked
down, grades D because of the cap:

```bash
csp-toolkit analyze "script-src https:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; require-trusted-types-for 'script'"
```

```
Policy Score: D (69/100)
Total: 1 findings (1 high)
```

Without the cap that single HIGH finding would have scored 85 (B).

A nonce policy with every recommended directive can grade A+:

```bash
csp-toolkit analyze "default-src 'none'; script-src 'nonce-abc' 'strict-dynamic'; style-src 'nonce-abc'; img-src 'self'; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; require-trusted-types-for 'script'"
```

```
No findings.

Policy Score: A+ (100/100)
```

## Next steps

- Pull a live header: `csp-toolkit fetch https://github.com --analyze`
  (github.com graded **A+ (98/100)** when this manual was written: LOW
  `'unsafe-inline'` in `style-src`, and INFO missing Trusted Types).
- Look for known bypasses: `csp-toolkit bypass -f policy.txt`
- See which directive actually applies: `csp-toolkit explain -f policy.txt`
- Gate a build: [CI integration](ci.md)

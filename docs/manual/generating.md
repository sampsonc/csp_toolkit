# Generating and repairing policies

## `generate` presets

```bash
csp-toolkit generate --preset strict --nonce demo-nonce
```

```
default-src 'none'; script-src 'nonce-demo-nonce' 'strict-dynamic'; style-src 'nonce-demo-nonce'; img-src 'self'; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'
```

If `--nonce` is omitted, the strict preset generates a random nonce. That
value is only useful if the server puts the same nonce on the matching tags
and sends a new nonce on every response.

```bash
csp-toolkit generate --preset moderate
```

```
default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'; object-src 'none'
```

```bash
csp-toolkit generate --preset permissive
```

```
default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src *; font-src *; connect-src 'self'; object-src 'none'
```

```bash
csp-toolkit generate --preset moderate --add-source "script-src cdn.example.com"
csp-toolkit generate --preset strict --nonce demo-nonce -o nginx
csp-toolkit generate --preset strict --nonce demo-nonce -o apache
csp-toolkit generate --preset strict --nonce demo-nonce -o meta
```

## `auto`: crawl a live site

`auto` fetches a page, collects script, style, image, font, connect, media,
frame, object, form, and manifest origins, and builds a policy that starts
from `default-src 'none'`. Same-origin links are followed when `--depth` is
1 or more, up to `--max-pages` (default 50).

```bash
csp-toolkit auto https://example.com --analyze
```

Real output from 0.13.0:

```
Discovering resources on https://example.com...
Crawled 1 page(s)

Discovered resources:
  style-src: 'self' + inline

Generated CSP:
default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'

Note: Inline styles detected. 'unsafe-inline' was added to style-src.
For better security, use --auto-nonce, --nonce, or --hash.

Policy Score: A+ (98/100)
```

### Inline scripts and styles

| Flags | What `auto` puts in the policy |
|---|---|
| none | `'unsafe-inline'` when inline content is present, plus a warning |
| `--auto-nonce` | one generated nonce for both scripts and styles |
| `--nonce VALUE` | that nonce for both scripts and styles |
| `--hash` | a `'sha256-…'` hash of each inline block |

Hashes need no HTML changes, and they break if the inline content changes.
Nonces need `nonce="…"` on each inline tag, and a new nonce on every
response.

`--hash` cannot hash `style="…"` attributes. When those are present, `auto`
adds `'unsafe-hashes'` and prints a note.

`auto` always sets `base-uri 'self'`, `form-action` (plus discovered form
origins), and `frame-ancestors 'none'`. `object-src` is `'none'` unless
objects were found.

Review the generated policy before deploying it. `--analyze` grades it;
`bypass` is a separate step.

## `explain`

`explain` resolves each resource type through the fallback chain and labels
it `explicit`, `inherited`, or `unrestricted`.

```bash
csp-toolkit explain "script-src 'nonce-a' 'strict-dynamic'; child-src https://cdn.example"
```

Workers and frames inherit `https://cdn.example` from `child-src`, while
scripts stay on the nonce policy. `--inherited-only` keeps only the inherited
rows. `--resource workers` keeps one row.

## `harden`

`harden` applies analyzer remediations and labels each change:

| Risk | Meaning |
|---|---|
| `none` | No-op for modern browsers, for example dropping `'unsafe-inline'` when a nonce already makes CSP2+ ignore it |
| `low` | Rarely breaks a page: add `object-src 'none'`, `base-uri 'none'`, `form-action 'self'`; pin `worker-src` when workers inherit a looser `child-src` |
| `high` | Removes capability the page may need. Applied only with `--allow-breaking` |

`--level safe` (default) applies `none` and `low`. `--level strict` also
considers `high` changes, and still needs `--allow-breaking` to apply them.

```bash
csp-toolkit harden "script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'"
```

Safe mode adds `object-src`, `base-uri`, and `form-action`, and holds back
removal of `'unsafe-inline'` and `'unsafe-eval'`.

```bash
csp-toolkit harden --level strict --allow-breaking "script-src 'self' 'unsafe-inline'"
```

```
script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self';
frame-ancestors 'none'; require-trusted-types-for 'script'
```

`-o header` prints only the policy:

```bash
csp-toolkit harden -o header "default-src 'self'; script-src 'self' 'unsafe-inline'"
```

```
default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; form-action 'self'
```

Limits: `harden` will not strip `'unsafe-inline'` from `script-src` unless a
nonce or hash is already present, unless you pass `--allow-breaking`. It
leaves wildcards in non-script directives alone. Hardening does not lower
the score. The held-back rationale for `'unsafe-inline'` currently says
"see the discover command"; the CLI command that crawls a page is `auto`.

## `diff`

`diff` shows added, removed, and modified directives and the score change.
`--fail-on-weakened` is the CI gate; see [CLI reference](cli.md) and
[CI integration](ci.md).

The table's "weakened" / "strengthened" labels are coarser than
`--fail-on-weakened`. Adding `img-src *` under `default-src 'self'` is
printed as strengthened (a directive was added) and still fails
`--fail-on-weakened`, because `img-src` now allows `*` and the score fell
from 80 to 75.

## `violations`

Feed violation JSON from a browser or a report collector:

```bash
csp-toolkit violations reports.json
csp-toolkit violations reports.json --csp "default-src 'self'; script-src 'self'"
csp-toolkit violations reports.json --csp-file policy.txt --fix-mode patch
csp-toolkit violations reports.json --csp-file policy.txt --fix-mode patch --write-patch patched.csp
```

With the sample report used for this manual, patch mode produced:

```
Patched CSP draft:
default-src 'self'; script-src 'self' https://cdn.example
```

The suggested source is the blocked URI's origin. Inline violations may
suggest `'unsafe-inline'`; prefer a nonce or hash. `--ai-enhance` needs the
`ai` extra and `ANTHROPIC_API_KEY`.

## `effective`

When a response sends several enforced policies, browsers enforce the
intersection. `effective` computes that intersection from a file with one
policy per line. See [Concepts](concepts.md).

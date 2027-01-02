# Weakness checks

`analyze` runs 29 checks. Each finding carries a stable `check_id` used by
baselines, json-v1, and SARIF. Severities below are the usual ones; a few
checks lower the severity when `'strict-dynamic'` makes the browser ignore
the source, or when `script-src-elem` / `script-src-attr` override
`script-src` in CSP3 browsers (those overridden HIGH/CRITICAL findings are
capped at MEDIUM, except a wildcard in an overridden `script-src`, which
stays HIGH).

INFO findings do not change the score.

## CRITICAL

### `no-script-src`

**Title:** No script-src or default-src — scripts are unrestricted

Fires when the policy has none of `script-src`, `script-src-elem`, or
`default-src`. Any origin can serve JavaScript.

**Fix:** Set `script-src` (or `default-src`) to the origins, nonces, or hashes
the page needs. Prefer `'nonce-…' 'strict-dynamic'` or hashes over a host list.

### `unsafe-inline-script`

**Title:** `'unsafe-inline'` allows arbitrary inline scripts

`'unsafe-inline'` in `script-src`, `script-src-elem`, or `script-src-attr`
lets injected markup run. If a nonce or hash is also present, CSP3 browsers
ignore `'unsafe-inline'`; the finding is then MEDIUM and only on `script-src`,
because older browsers still honor it there.

**Fix:** Remove `'unsafe-inline'`. Allow the inline blocks you need with a
per-response nonce or a hash.

### `data-uri-script`

**Title:** `data:` URI in script-src allows script injection

`data:` in `script-src` or `script-src-elem` lets a page load
`<script src="data:text/javascript,…">`.

**Fix:** Remove `data:` from script directives.

## HIGH

### `unsafe-eval`

**Title:** `'unsafe-eval'` allows eval() and dynamic code execution

Checked against the effective `script-src` only. CSP3 does not consult
`-elem` or `-attr` for eval.

**Fix:** Remove `'unsafe-eval'`. If WebAssembly must compile, `'wasm-unsafe-eval'`
is the narrower keyword; this check looks for `'unsafe-eval'` specifically.

### `wildcard-source`

**Title:** Wildcard `'*'` allows loading from any origin

HIGH in `script-src`, `script-src-elem`, and `default-src`. MEDIUM in other
directives. A `default-src *` stays MEDIUM even with `'strict-dynamic'`,
because it still applies to images, frames, and the rest.

**Fix:** Replace `*` with the origins the page needs.

### `blob-uri-script`

**Title:** `blob:` URI in script-src allows blob-based script injection

**Fix:** Remove `blob:` from script directives unless the page loads workers
or scripts from blob URLs you control.

### `object-src`

**Title:** Missing object-src — plugin-based code execution possible

HIGH when neither `object-src` nor `default-src` is set. MEDIUM when the
effective list is anything other than `'none'` alone (`'none' 'self'` is not
locked down).

**Fix:** `object-src 'none'`.

### `strict-dynamic-without-nonce`

**Title:** `'strict-dynamic'` without nonce or hash — no scripts can load

**Fix:** Add a nonce or hash that bootstraps trust, or drop `'strict-dynamic'`.

### `https-scheme-script`

**Title:** `https:` scheme in script-src allows scripts from any HTTPS origin

**Fix:** List the HTTPS origins the page needs, or use nonces.

### `any-origin-script`

**Title:** `http:` / `https://*` / `*:443` / `*.com` in script-src allows scripts from almost any origin

Covers sources that match hosts anyone can register, other than `*` and
`https:` (those have their own checks). `http:` also matches HTTPS URLs.

**Fix:** List specific origins, or use nonces.

## MEDIUM

### `missing-base-uri`

**Fix:** `base-uri 'none'` or `base-uri 'self'`. `base-uri` does not fall back
to `default-src`.

### `missing-form-action`

**Fix:** `form-action 'self'` plus any other origins that receive form posts.

### `missing-frame-ancestors`

**Fix:** `frame-ancestors 'none'`, or the parents that may embed the page.
`X-Frame-Options` can cover older browsers; this check looks only at CSP.

### `broad-host`

**Title:** Broad wildcard domain may host bypassable endpoints

Flags these hosts in script-loading directives: `*.googleapis.com`,
`*.gstatic.com`, `*.google.com`, `*.cloudflare.com`, `*.amazonaws.com`,
`*.azurewebsites.net`, `*.herokuapp.com`, `*.firebaseapp.com`,
`*.cloudfront.net`, `*.akamaihd.net`. A scheme, port, or path on the source
is still recognized.

**Fix:** Pin the specific host, or run `bypass` for the concrete endpoints.

### `unsafe-hashes`

**Title:** `'unsafe-hashes'` allows specific inline event handlers

**Fix:** Move handlers into nonced or hashed script files.

### `unsafe-inline-style`

This check is LOW; see below. The CSP2 downgrade of `'unsafe-inline'` with a
nonce is the MEDIUM case of `unsafe-inline-script`.

### `data-uri-non-script`

**Title:** `data:` URI in object-src / frame-src / child-src may allow content injection

**Fix:** Remove `data:` unless the page embeds data-URL frames or objects.

### `missing-worker-src`

**Title:** Missing worker-src — workers inherit broader child-src sources

Fires only when `worker-src` is absent, the fallback is `child-src`, and
`child-src` allows a host, scheme, or `*` that `script-src` does not.

**Fix:** Set `worker-src` explicitly, for example `worker-src 'self'`.

### `meta-ignored-directives`

**Title:** Meta-delivered policy specifies ignored directive(s)

**Fix:** Send the policy as a response header.

### `unknown-directive`

Misspelled names close to a real directive (`scrpt-src`) are MEDIUM.
Unrecognized names that are not close to a real one are INFO.

**Fix:** Correct the name. Browsers skip unknown directives.

### `missing-semicolon`

A directive name appearing among another directive's values is read as a
hostname.

**Fix:** Put a semicolon before the swallowed directive.

### `unquoted-keyword`

`self` without quotes is a hostname, not the keyword `'self'`. The same
applies to other keywords, nonces, and hashes.

**Fix:** Add the single quotes.

### `invalid-source`

A quoted token that is not a valid keyword, nonce, or hash is ignored.
Hashes must be valid base64 of the right length (32 / 48 / 64 bytes).

**Fix:** Correct the token. Analyze the policy the server actually sends if
the quotes wrap a template placeholder.

### `none-with-other-sources`

`'none'` only blocks everything when it is the only source.

**Fix:** Remove `'none'`, or remove the other sources.

### `duplicate-directive`

Browsers apply only the first copy. A later copy with different values is
MEDIUM. An identical repeat is INFO.

**Fix:** Merge into one directive.

## LOW

### `unsafe-inline-style`

`'unsafe-inline'` in `style-src`, `style-src-elem`, or `style-src-attr`.

**Fix:** Use nonces or hashes for inline CSS.

### `http-scheme-source`

`http:` in any directive. On an HTTPS page this allows mixed content.

**Fix:** Use `https:` or list HTTPS hosts. Prefer `upgrade-insecure-requests`
only as extra, not as a substitute for removing `http:`.

### `ip-address-source`

An IPv4 address as a source.

**Fix:** Use a hostname, and keep internal addresses out of production policies.

## INFO

### `report-only`

The policy is Report-Only and is not enforced.

**Fix:** After the reports look right, send `Content-Security-Policy`.

### `missing-trusted-types`

No `require-trusted-types-for`. Trusted Types are enforced in Chromium.

**Fix:** `require-trusted-types-for 'script'`, after the application produces
Trusted Types for DOM sinks.

## Example: lint findings

```bash
csp-toolkit analyze "script-src self; scrpt-src 'none'"
```

```
│  MED   │ scrpt-src      │ Unknown directive 'scrpt-src', did you mean        │
│        │                │ 'script-src'?                                      │
│  MED   │ script-src     │ Unquoted self in script-src                        │
```

Grade: **D (60/100)**.

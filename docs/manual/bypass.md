# Bypass database

`bypass` (and `fetch --bypass` / `--all`) looks for ways a policy that looks
restrictive can still load attacker-controlled script. Findings are separate
from `analyze` findings and are not part of the A+ to F score. The browser
extension shows arbitrary-hosting findings and does not score them either.

## What is in the database

Counts from the 0.13.0 data files:

| Set | Count |
|---|---|
| JSONP domains | 38 domains, 39 endpoints (`data/jsonp_endpoints.json`) |
| CDN gadget domains | 11 domains, 29 gadgets (`data/cdn_gadgets.json`) |
| Arbitrary hosting domains | 14 (`bypass.py`) |
| Scheme and missing-directive patterns | `data/bypass_patterns.json` |

JSONP domains include Google properties (`ajax.googleapis.com`,
`maps.googleapis.com`, `www.google.com`, and others), `graph.facebook.com`,
`api.github.com`, Wikipedia, Pinterest, Tumblr, Vimeo, SoundCloud,
Dailymotion, WordPress, Bing, reCAPTCHA, Cloudflare Turnstile, Mixpanel,
Segment, Hotjar, and similar hosts.

CDN gadget domains: `cdnjs.cloudflare.com`, `cdn.jsdelivr.net`, `unpkg.com`,
`ajax.googleapis.com`, `code.jquery.com`, `stackpath.bootstrapcdn.com`,
`cdn.bootcss.com`, `lib.sinaapp.com`, `cdn.staticfile.org`, `gitcdn.xyz`,
`cdn.statically.io`.

Gadget libraries include AngularJS, Vue.js, Knockout, Lodash, Underscore,
Handlebars, Dojo, Mithril, Prototype, Ember, and jQuery-family files.

Arbitrary hosting: `pastebin.com`, `paste.ee`, `ideone.com`, `jsbin.com`,
`codepen.io`, `jsfiddle.net`, `plnkr.co`, `surge.sh`, `netlify.app`,
`vercel.app`, `pages.dev`, `workers.dev`, `web.app`, `firebaseapp.com`.

`bypass` also reports:

- `data:` and `blob:` in a script-loading directive
- missing `base-uri`
- missing `form-action`
- `'unsafe-inline'` together with a nonce or hash (CSP2 downgrade)

Lists with `'strict-dynamic'` are skipped for host and scheme bypasses,
because browsers that support it ignore those sources.

## Host matching

A CSP host source matches a database domain when:

1. The source parses as a host.
2. The port is omitted, `*`, `80`, or `443`. A source such as
   `*.googleapis.com:8443` matches nothing in the database.
3. An exact host equals the database domain.
4. A wildcard `*.example.com` matches `maps.example.com` and does **not**
   match `example.com` itself, as CSP specifies.

```bash
csp-toolkit bypass "script-src googleapis.com"
```

That run reports only the missing `base-uri` and `form-action` findings. The
apex `googleapis.com` does not match `ajax.googleapis.com`.

```bash
csp-toolkit bypass "script-src 'self' *.googleapis.com"
```

reports JSONP (and related) findings for the Google hosts in the database,
including `ajax.googleapis.com` and `maps.googleapis.com`.

### Paths

A source with a path is reported when the path still allows a known endpoint
or gadget:

- no path, or path `/`, allows every entry on that host
- a trailing slash is a prefix (`/ajax/libs/` allows files under that prefix)
- any other path is one exact file
- gadget paths may contain `*` for a version; a pin at or above
  `max_safe_version` does not match

```bash
csp-toolkit bypass "script-src https://cdnjs.cloudflare.com/ajax/libs/"
```

reports CDN gadgets on cdnjs.

```bash
csp-toolkit bypass "script-src https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.min.js"
```

does **not** report those gadgets. The remaining findings are the missing
`base-uri` and `form-action` checks:

```
Total: 2 potential bypasses found
```

A path on an arbitrary-hosting source also suppresses that finding, because
the path limits the source to one project.

### Open script sources

`https:`, `http:`, `*`, and host wildcards such as `https://*` admit every
database host. `bypass` then reports the JSONP, gadget, and arbitrary-hosting
entries against that token.

## Verification notes

Each JSONP and gadget finding ends with a note from `data/verification.json`,
for example `Database entry last verified: 2027-01-02.` "Not confirmed" means
the last check did not see the expected script. That does not prove the entry
is dead: some endpoints need an API key, and some sites refuse automated
requests.

Maintainers refresh the file with:

```bash
python tools/check_bypass_db.py
python tools/check_bypass_db.py --update
python tools/check_bypass_db.py --missing --update
```

## `--check-live`

`--check-live` re-fetches each JSONP URL with a harmless callback marker and
prefixes the title with `[LIVE]` or `[UNVERIFIED]`. Other finding types are
left unchanged. `--probe-delay` sleeps between probes.

```bash
csp-toolkit bypass --check-live --probe-delay 0.2 "script-src maps.googleapis.com"
```

```
[HIGH] [LIVE] JSONP bypass via maps.googleapis.com
```

Live probes send ordinary GETs to the third-party endpoints named in the
database. They do not send `-H` headers from `fetch`. Run them only when you
are authorized to generate that traffic.

## Library

```python
import csp_toolkit

print(csp_toolkit.check_domain_jsonp("maps.googleapis.com"))
print(len(csp_toolkit.check_domain_gadgets("cdnjs.cloudflare.com")))
```

```
[{'path': '/maps/api/js?callback=CALLBACK', 'notes': 'Google Maps API JSONP'}]
10
```

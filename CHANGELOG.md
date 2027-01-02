# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.13.0] - 2027-01-02

**Upgrade note:** `monitor` decides differently whether a policy got weaker, so `monitor --fail-on-weakened` may fail, or stop failing, on some changes. See Changed below. Grades and findings do not change.

### Added

- **`diff --fail-on-weakened`** exits 3 and says why when the new policy protects less than the old one, so a pull request can fail without a baseline file. `weakening_reasons()` is the same check for library users.
- **`fetch` and `scan` accept `-H`/`--header`**, so you can check pages behind a login or identify your traffic. Headers are not sent to other hosts on a redirect, and `Cookie` and `Authorization` are refused when the URLs cover several hosts. `fetch_csp()`, `scan_url()`, and `scan_urls()` take the same as `headers`.
- **`analyze` and `fetch` accept `--summary <file>`**, which writes the grade and findings as Markdown alongside the normal output.
- **The GitHub Action shows the grade and findings in the job summary**, and marks new ones in baseline mode. It used to say only whether the gate passed.

### Changed

- **`monitor` uses the same rule as `diff --fail-on-weakened`.** It now alerts when a new directive is looser than the one it used to inherit from, such as `img-src *` under `default-src 'self'`. Removing a directive is no longer an alert when its fallback is at least as strict.
- **`diff` combines every enforced policy** when a URL or input has more than one. It compared only the first.
- **PyPI metadata:** the development status is now Beta, with more classifiers, keywords, and links.

### Fixed

- **`diff --old-file` and `--new-file` work on their own.** The command still asked for both policies as arguments.
- **`diff -o json` stays valid when a URL has no CSP.** The notice now goes to stderr.

## [0.12.1] - 2027-01-01

**Upgrade note:** `bypass` results change on unchanged policies. Sources with a path are now checked, which adds findings, and entries that no longer work are gone, which removes some. Grades do not change.

### Fixed

- **`bypass` checks sources that include a path.** `https://cdnjs.cloudflare.com/ajax/libs/`, and even `https://cdnjs.cloudflare.com/`, reported nothing. A source is now reported when its path still allows a known endpoint or gadget. One pinned to a single safe file, such as a patched jQuery version, is not.
- **`*.example.com` no longer matches `example.com` in `bypass`**, as CSP specifies.
- **Sources on a non-default port no longer match database entries**, which are all served on the default port.
- **Seven database entries had outdated URLs** and now use working ones: `api.bing.com`, `api.github.com`, `vimeo.com`, `public-api.wordpress.com`, `clients6.google.com`, `static.hotjar.com`, and `www.gstatic.com`. The SoundCloud entry moved from `api.soundcloud.com` to `soundcloud.com`.

### Added

- **`tools/check_bypass_db.py --missing`** checks only entries with no recorded result.

### Removed

- **Bypass entries that browsers can no longer use.** Each was checked on 2027-01-02:
  - Hosts no longer in DNS: `tiles.pinterest.com`, `uss.yahoo.com`.
  - Endpoints that return an error: `accounts.google.com`, `api.twitter.com`, `api.vimeo.com`, `player.vimeo.com`, `buttons.reddit.com`, `gdata.youtube.com`, `stats.wp.com`, `www.linkedin.com`.
  - Responses browsers will not run as a script: `api.openstreetmap.org`, `api.wordpress.com`, `embed.spotify.com`, `open.spotify.com`, `translate.googleapis.com`, `www.facebook.com`, `www.reddit.com`, `www.youtube.com`, `raw.githubusercontent.com`, `gist.githubusercontent.com`.
  - Callback ignored: `cdn.syndication.twimg.com`, `oembed.com`.
  - Redirects to another host, which CSP checks separately: `api.instagram.com`, `publish.twitter.com`, `cdn.rawgit.com`, and the `/jsapi` endpoint on `www.google.com`.
  - Service shut down: `rawgit.com`.
- **Hosts that only serve a fixed script an attacker cannot control.** They were reported as HIGH JSONP bypasses: `js.stripe.com`, `www.google-analytics.com`, `connect.facebook.net`, `platform.twitter.com`, `platform.linkedin.com`, and `player.twitch.tv`.

## [0.12.0] - 2027-01-01

**Upgrade note:** policies that let an attacker run any script now grade D at best, so CI gates that use `--min-grade` may start failing. For example, `script-src https:` with everything else locked down drops from B to D. Findings and `--fail-on` gates do not change.

### Added

- **Bypass findings say when their database entry was last checked** and whether it worked. In the first check, 52 of 100 entries were live, 43 answered with something else, and 5 did not respond. No entries were removed.
- **`tools/check_bypass_db.py`** checks every entry, and a monthly workflow reports the results.
- **`scan --concurrency`** scans several hosts at once. URLs on the same host are still scanned one at a time, and `--host-delay` adds a pause between them. `scan_urls()` takes the same options and stays sequential by default.
- **`monitor -o json`** reports the status, grades, and directive changes for each URL.
- **`monitor --fail-on-weakened`** exits 3 when an enforced policy got weaker, was removed, or became Report-Only, and 1 when a URL could not be checked. Without it, `monitor` still exits 0.
- **Public API:** `evolution_status`, `evolution_to_json`, and `EvolutionAlert.is_regression`.

### Changed

- **Scores are capped at 69 (D) when any script can run.** This applies to a missing `script-src`, and to `'unsafe-inline'`, `data:`, `https:`, `http:`, `*`, and similar sources when browsers act on them. Previously one such source cost 15 or 30 points, so an otherwise strict policy still got a B or C.
- **The browser extension runs the same checks and scoring as `analyze`.** It was missing policy linting, the 0.10.1 fixes, and most LOW checks. It also handles pages that send several policies, where it used to grade only the last header. Arbitrary-hosting findings are still shown but no longer scored, as in the CLI.
- **The `scan` command scans five hosts at once by default.** Use `--concurrency 1` for the previous behavior.
- **`monitor` reports any change that lowers the score as weakened.** Adding `script-src *` under a strict `default-src` was reported as strengthened, because a directive was added. Losing only `report-uri` or `report-to` is now a plain change.

## [0.11.0] - 2027-01-01

**Upgrade note:** `scan`, `subdomains`, and `monitor` grade all enforced policies together, so sites that send more than one may get a different grade. `monitor` may report one change for those sites on its first run after upgrading. `analyze` now scores mistakes in how a policy is written, so policies with typos may grade lower and CI gates and baselines may report new findings.

### Added

- **Policy linting.** Browsers skip what they cannot parse without any visible failure, so these mistakes used to go unnoticed. Six new checks (29 total) report them: `unknown-directive`, `missing-semicolon`, `unquoted-keyword`, `invalid-source`, `none-with-other-sources`, and `duplicate-directive`. Mistakes that change what the browser enforces are MEDIUM. Harmless ones, such as an identical duplicate, are INFO. The browser extension does not include these checks yet.
- **`Policy.duplicate_directives`**, the repeated directives browsers ignore.

### Fixed

- **`monitor` reports unchanged sites as "No change".** It printed "Error checking" for them, the same as for a failed request. Real errors now include the reason, available to library users as `Snapshot.error`.
- **`monitor` no longer alerts when only the nonce value changed.** Sites that correctly send a new nonce per response were reported as changed on every run.
- **`monitor` keeps a separate history for each URL.** URLs such as `/a_b` and `/a/b`, or the `http` and `https` versions of a page, shared one file. Existing histories are still read, and mixed ones are separated.
- **`monitor` alerts when a policy switches between enforced and Report-Only.**
- **`scan`, `subdomains`, and `monitor` combine every enforced policy.** They graded only the first, so a site sending `frame-ancestors 'self'` followed by a strict policy got an F.
- **`scan` and `subdomains` write only data to stdout with `-o json` and `-o csv`.** A status line came first and made the output invalid.
- **Combined policies keep the record of directives ignored in `<meta>`**, so that finding is no longer lost.

### Removed

- **The `missing-navigate-to` check.** `navigate-to` was removed from the CSP specification. The finding was INFO, so grades do not change.

## [0.10.2] - 2027-01-01

**Upgrade note:** some grades change on unchanged policies. Policies that allow scripts from any origin score lower, and CI gates and baselines may report new findings for them. Policies that use `'strict-dynamic'` with fallback sources score higher.

### Fixed

- **`http:`, `https://*`, `*:443`, and `*.com` in script sources are now HIGH.** They allow scripts from almost any origin but graded A+. `http:` also matches HTTPS URLs, so it is broader than `https:`. The new check is `any-origin-script`, and `bypass` treats `http:` and `https://*` like `https:`.
- **Broad shared-hosting wildcards are recognized with a scheme, port, or path.** `https://*.googleapis.com` was missed while `*.googleapis.com` was reported.
- **Host, scheme, and wildcard sources next to `'strict-dynamic'` are now INFO, and `bypass` no longer lists them.** Browsers that support `'strict-dynamic'` ignore them, so the recommended nonce policy with `https:` and `http:` fallbacks graded C.
- **Stacked policies are intersected by what their sources match.** `https:` combined with `https://cdn.example` produced `'none'`; it now produces `https://cdn.example`. This affects `effective`, `fetch --combine-enforced`, and comma-separated policies.
- **Combining policies no longer drops directives without a fallback**, such as `base-uri`, `form-action`, `frame-ancestors`, and `sandbox`. `Policy.resolve()` and `Policy.effective_directive()` returned nothing for them.
- **The browser extension** received the same script-source fixes.

## [0.10.1] - 2027-01-01

### Fixed

- **An empty policy no longer grades A+ or passes CI gates.** `analyze` returned no findings for a policy with no directives, so `score_policy` reported A+ (100) and `--fail-on` / `--min-grade` exited 0. An empty policy is unrestricted, so it is now analyzed like any other missing-directive policy and grades F.
- **The bypass finder treats `https:` and `*` in script sources as allowing every database host.** JSONP, CDN gadget, and arbitrary-hosting checks only looked at host sources, so `script-src https:` or `script-src *` reported none of those bypasses.
- **`auto --auto-nonce` uses one nonce for scripts and styles, and the CLI prints that nonce on `<style>` tags.** Scripts and styles previously received different nonces, while the CLI told the user to put the script nonce on both.
- **`object-src 'none' 'self'` is no longer treated as locked down.** `'none'` matches nothing; any other source still allows that load. A mixed list is reported as object-src not being `'none'`.
- **Comma-separated CSP policies are parsed as separate policies.** A combined header value was tokenized as one policy, so sources such as `'none',` and `script-src` were treated as hosts. `fetch` and `analyze` now expose each policy; `parse()` returns their intersection, which is what a browser enforces.
- **Invalid hash-sources are not treated as hashes.** A token such as `'sha256-abc'` is ignored by browsers because the digest length is wrong. It no longer downgrades `'unsafe-inline'` or satisfies `'strict-dynamic'`.
- **`script-src-elem` alone is not reported as unrestricted script loads.** The missing-script-src check ignored `script-src-elem`, so `script-src-elem 'none'` was flagged CRITICAL even though `<script>` elements were blocked.

## [0.10.0] - 2027-01-01

**Upgrade note:** this release closes a false negative, so policies that use `script-src-elem`, `script-src-attr`, `style-src-elem`, or `style-src-attr` may score lower, and CI gates and baselines may report new findings on an unchanged policy. The new result is the accurate one. Each directive is reported and scored separately.

### Fixed

- **`analyze` and `bypass` now evaluate the `-elem` and `-attr` directives.** The script and style checks only resolved `script-src` and `style-src`, but in CSP3 an explicit `script-src-elem` or `script-src-attr` replaces `script-src` for that use. A policy such as `script-src 'self'; script-src-elem 'unsafe-inline' data: https:` could therefore score A+/100 while allowing arbitrary inline script, and the `--fail-on` / `--min-grade` gates, SARIF output, and baselines inherited the error. Inline checks now cover both variants; scheme, `'strict-dynamic'`, broad-host, and bypass-domain checks cover `script-src-elem`. `'unsafe-eval'` is still checked against `script-src` alone, as CSP3 specifies. Reported by [Wandi](https://github.com/User311003).
- **A wildcard in `script-src-elem` is now HIGH**, matching `script-src`; it was MEDIUM.
- **Weak `script-src` sources that CSP3 browsers never apply are capped at MEDIUM.** When explicit variants override `script-src` for the use in question, the finding says so and remains only because older browsers still enforce `script-src`. The wildcard check is the exception: an overridden `script-src *` is still HIGH.
- **The browser extension had the same gap** in its script checks and received the same fix.

### Added

- **`Policy.source_scopes()`** and **`SourceScope`**, which return each distinct source list governing a directive and its variants.

### Changed

- **Python 3.11.5 is now the minimum** (was 3.11.0), because patched releases of `soupsieve`, which Beautiful Soup depends on, require it.

### Security

- **Requires `certifi>=2026.10.19`.** Older bundles trust an emSign root whose intermediate CA keys were compromised ([GHSA-6q48-6c7w-9gw2](https://github.com/advisories/GHSA-6q48-6c7w-9gw2)), and `httpx` verifies every live request against that bundle. Upgrading csp-toolkit now upgrades certifi too.
- **Updated `anyio`, `urllib3`, and `soupsieve` in `uv.lock`** to clear open advisories. csp-toolkit does not appear to use the affected code paths.

## [0.9.0] - 2026-09-19

### Added

- **Baseline ratcheting for CI gates.** `analyze` and `fetch` accept `--baseline <file>` and `--update-baseline`. An absolute gate (`--fail-on high`) only works on a policy that is already good; a policy grading D fails on day one and keeps failing until someone removes the check. A baseline records the findings a policy has today, and later runs fail only on findings that are not in it — so the gate is adoptable at any starting quality while remediation proceeds separately. With a baseline, `--fail-on` narrows *which new findings* count as a regression rather than gating on the policy's total state; `--min-grade` stays absolute. Report-Only policies are still never gated. `fetch` keys entries by URL, so one file covers several deployed targets. New `baseline` input on the GitHub Action.
- **`explain` command.** Resolves every resource type through its real CSP Level 3 fallback chain and labels each `explicit`, `inherited`, or `unrestricted`. Catches the policy that looks strict because `script-src` is strict while workers inherit a much looser `child-src`. `--resource` narrows to one type, `--inherited-only` shows just the inherited ones, and `-o json` emits the chains.
- **`harden` command.** Emits a tightened policy from an existing one — the executable form of the remediation prose already carried on every finding. Each change is labelled by risk: `none` (a no-op for modern browsers, like dropping `'unsafe-inline'` that a nonce already neutralises), `low` (rarely breaks a page), `high` (removes capability the page may rely on, and needs `--allow-breaking`). `--level safe` is the default and never applies a `high` change; `-o header` prints just the policy for piping into config. Hardening is idempotent and never lowers a policy's score.
- **Stable finding identity.** Every `Finding` now carries a `check_id` from the analyzer's check registry, a `subject` for checks that emit several findings per directive, and a `fingerprint` derived from those rather than from the message text — so rewording a finding does not invalidate a committed baseline or churn a code-scanning alert.
- **Public API:** `explain_policy`, `explain_json`, `Resolution`, `harden_policy`, `harden_json`, `HardenResult`, `Change`, `Baseline`, `compare_to_baseline`, `entry_for_policy`, `Comparison`, `BaselineError`, `CHECKS`, `FALLBACK_CHAINS`.
- **Tests:** 105 new tests (422 total), including invariants that hardening is idempotent and never lowers a score, that finding fingerprints never collide within a report, and that a reworded title cannot look like a baseline regression.

### Fixed

- **`Policy.effective_directive` now follows the real CSP Level 3 fallback chains.** It previously fell back from any fetch directive straight to `default-src`, skipping the intermediate hops: `worker-src` actually resolves through `child-src` then `script-src`, `frame-src` through `child-src`, and the `-elem`/`-attr` variants through their parent directive. Callers asking what governs a worker or a frame got `default-src` when a `child-src` was present and in force. The chains are now declared in `models.FALLBACK_CHAINS` and exposed through `Policy.fallback_chain()` and `Policy.resolve()`, which also reports *which* directive a value came from.

### Changed

- **json-v1 is now `schema_version` 1.1.** The `id` field was a fresh `uuid4` on every run, so nothing could key on it; it is now the finding's stable fingerprint. Added `check_id` and `subject` fields. Any consumer that depended on the previous `id` was already unable to match a finding across two runs, so this cannot break a working integration.
- **SARIF `ruleId` is now the stable check id** (e.g. `unsafe-inline-script`) rather than the finding's prose title, which means rewording a message no longer creates a new GitHub code-scanning alert. Results now also carry `partialFingerprints`, and the run declares `rules` metadata with `security-severity` so alerts sort correctly in the Security tab.

## [0.8.2] - 2026-09-18

### Fixed

- **`<meta>`-delivered policies no longer get credit for directives browsers ignore.** `parse_meta` documented that `report-uri`, `frame-ancestors`, and `sandbox` are ignored in a `<meta http-equiv>` policy, but parsed them anyway. A site serving `<meta ... content="frame-ancestors 'none'">` therefore suppressed the "Missing frame-ancestors" finding and scored as protected against clickjacking that the browser never enforced. Those directives are now dropped from the parsed policy, and the names are recorded on `Policy.ignored_directives`. Because this removes a false negative, affected meta-delivered policies will score lower than on 0.8.1 — the new grade is the accurate one.

### Added

- **Check: missing `worker-src` inheriting a broader `child-src`** (MEDIUM). Workers fall back `worker-src` → `child-src` → `script-src` → `default-src`. When `child-src` is present and allows hosts or schemes that `script-src` does not, worker code loads from origins the `script-src` was written to exclude — e.g. `script-src 'nonce-x' 'strict-dynamic'; child-src https://cdn.example`. Brings the analyzer to **23 checks**.
- **Check: meta-delivered policy specifies ignored directives** (MEDIUM). Names the directives that were discarded so the gap is reported rather than silently dropped.
- **`Policy.delivery`** (`"header"` or `"meta"`) and **`Policy.ignored_directives`**, so callers can distinguish a header policy from a meta one. Both default to header-equivalent values, so existing constructions are unaffected.
- **Tests:** 14 new tests covering the meta-restriction fix, the clickjacking-regression case, and the `worker-src` fallback chain (including negatives where the finding must not fire). 317 tests total.

## [0.8.1] - 2026-08-28

### Fixed

- **Report-Only policies are no longer gated by `analyze`.** `fetch` already skipped gating for Report-Only policies, but `analyze --report-only --fail-on <severity>` still exited 3, contradicting the documented behavior. A Report-Only header blocks nothing, so a weakness in one is not exploitable and must never fail a build. Both commands now route through one `_gate_policy` helper, so they cannot drift apart again. Findings are still reported either way.

## [0.8.0] - 2026-08-28

### Added

- **CI policy gating:** `analyze` and `fetch` accept `--fail-on <severity>` (fail when any finding is at or above `critical`/`high`/`medium`/`low`/`info`, or `none` to disable) and `--min-grade <grade>` (fail when the policy grades below `A+`…`F`). A violated gate exits **3** — deliberately distinct from `1` (runtime error) and `2` (Click usage error) so CI can tell a policy regression apart from a broken invocation. Without a gate flag both commands still always exit `0`.
- **`fetch --fail-on-missing-csp`:** fail when a URL serves no CSP header at all.
- **`--output <file>`:** `analyze` and `fetch` can write `json`/`json-v1`/`sarif` output to a file instead of stdout, so machine output stays clean while gate messages go to stderr. On `fetch`, findings from every URL and policy are pooled into a single report.
- **GitHub Action:** a composite `action.yml` wrapping the above — analyze a `url`, `policy`, or `policy-file`, gate the build on `fail-on`/`min-grade`, and upload SARIF to GitHub code scanning. Exposes `passed` and `sarif-file` outputs. Report-Only policies are reported but never gated.
- **Action self-test workflow:** `.github/workflows/action-test.yml` exercises the action end to end (passing policy, failing policy, policy file, ambiguous input) against the local checkout via `version: local`.
- **Tests:** 25 new CLI tests covering severity threshold ordering, grade comparison, exit-code separation, file output, and gating over mocked live responses.

## [0.7.2] - 2026-05-07

### Fixed

- **CI:** `TestVersionFlag.test_version` now reads `__version__` from package metadata instead of hardcoding the version string, so future patch releases don't break CI. This release contains the same functionality as the unpublished 0.7.1 tag plus this test fix.

## [0.7.1] - 2026-05-07

### Added

- **Live-probe pacing:** `find_bypasses` / `find_bypasses_header` accept a new `probe_delay` parameter (seconds) that sleeps between JSONP liveness probes when `check_live=True`. Exposed on the CLI as `--probe-delay <seconds>` for `csp-toolkit fetch` and `csp-toolkit bypass`.
- **Probe observability:** `probe_jsonp_endpoint` now emits `DEBUG`-level log records for failed probes (recording the exception type and message) and for redirect chains followed during a probe. No behavior change at the default log level.
- **Tests:** New tests verifying `probe_delay` sleeps `n - 1` times for `n` probes and never sleeps when `probe_delay=0`.

### Changed

- **README:** Install instructions updated to use `pip install csp-toolkit` / `uv pip install csp-toolkit` instead of the editable local install.

## [0.7.0] - 2026-04-11

### Added

- **AI-Enhanced Violations Analysis:** New `--ai-enhance` flag for `violations` command provides contextual explanations, security impact assessment, and implementation guidance using Claude AI.
- **Business Context Support:** `--context` option allows specifying business type (e-commerce, saas, etc.) for more relevant AI recommendations.
- **Enhanced JSON Output:** AI analysis included in JSON output when `--ai-enhance` is used.
- **Optional AI Dependencies:** `anthropic` package available as optional dependency (`pip install csp-toolkit[ai]`).
- **Comprehensive Testing:** 7 new tests covering AI enhancement features with proper error handling.

### Changed

- **Documentation:** Updated README.md with AI enhancement examples and installation instructions.
- **Roadmap:** Added detailed feature roadmap with priorities for Burp Suite integration, GitHub Actions, and advanced AI features.

## [0.6.3] - 2026-04-03

### Added

- **`[project.urls]`** in `pyproject.toml` — Homepage, Repository, Documentation, and Author links (shown on the [PyPI project page](https://pypi.org/project/csp-toolkit/)).

### Changed

- **`.gitignore`:** ignore `.letta/` (local session/tooling artifacts).

## [0.6.2] - 2026-04-01

### Added

- **`violations` CLI:** Compare violation report JSON to a supplied CSP (`--csp` / `--csp-file`), show suggested directive/source fixes, optional patched CSP draft (`--fix-mode patch`), and write the draft to a file (`--write-patch`).
- **Library:** `suggest_violation_fixes` and `build_patched_csp` in `csp_toolkit.violations`, re-exported from `csp_toolkit`.

## [0.6.1] - 2026-03-29

### Fixed

- Ship `effective`, `violations`, and `export_ops` in the package so the `effective` and `violations` CLI commands and `json-v1` / SARIF outputs match the 0.6.0 changelog.

## [0.6.0] - 2026-03-27

### Added (bug bounty)

- **Effective / stacked CSP:** `combine_policies` and `combine_enforced_header_policies` — intersection heuristic for multiple enforced policies; `fetch --combine-enforced`; `effective` CLI command.
- **Violation reports:** `parse_violations_json`, grouping, remediation hints; `violations` CLI.
- **Automation exports:** stable `json-v1` document and **SARIF 2.1.0** for `analyze` / `bypass` (`-o json-v1`, `-o sarif`).

## [0.5.1] - 2026-03-27

### Changed

- Patch release; version alignment across package, CLI, and browser extension.

## [0.5.0] - 2026-03-27

### Changed

- Version alignment across package metadata, CLI `--version`, and browser extension manifest.

## [0.4.0] - 2026-03-27

### Added

- `NonceReuseStatus` (`ANALYZED`, `NO_NONCE`, `FETCH_FAILED`) for `detect_nonce_reuse`; results always return `NonceReuseResult` with `http_responses` and `last_error` where relevant.
- `FetchResult.csp_headers` / `csp_report_only_headers` with multiple `Content-Security-Policy` header fields parsed as separate policies; `csp_header` / `csp_report_only_header` remain as first-value properties.
- `py.typed` for type checkers; `__version__` from package metadata (`_version.py`).
- CI: `ruff format --check`, pytest coverage with `--cov-fail-under=75`.
- GitHub Actions workflow to publish tagged releases to PyPI via trusted publishing.

### Changed

- CLI `fetch` and `nonce-check` messaging for multi-header policies and unreachable vs no-nonce cases.
- `report-uri` (fetch mode) prefers a policy that declares `report-uri` / `report-to`.
- Browser extension `manifest.json` version aligned to **0.4.0**.

### Development

- README: authorized-use note for active probes; optional local coverage command.

## [0.3.0] - 2026-03-27

### Added

- `auto` command: `--hash`, `--auto-nonce`, and `--nonce` for inline scripts and styles; `InlineContent` with SHA-256 and nonce assignment; JSON output for inline hashes and nonces.

## [0.2.0] - 2026-03-27

### Added

- `auto` command to crawl pages and generate CSP from discovered resources; crawl depth and page limits.

## [0.1.0] - 2026-03-27

### Added

- Initial release: CSP parse/analyze/bypass/scan/diff/subdomains/monitor, CLI, browser extension, Nuclei templates.

[0.7.2]: https://github.com/sampsonc/csp_toolkit/releases/tag/v0.7.2
[0.7.1]: https://github.com/sampsonc/csp_toolkit/releases/tag/v0.7.1
[0.7.0]: https://github.com/sampsonc/csp_toolkit/releases/tag/v0.7.0
[0.6.3]: https://github.com/sampsonc/csp_toolkit/releases/tag/v0.6.3
[0.6.2]: https://github.com/sampsonc/csp_toolkit/releases/tag/v0.6.2
[0.6.1]: https://github.com/sampsonc/csp_toolkit/releases/tag/v0.6.1
[0.6.0]: https://github.com/sampsonc/csp_toolkit/releases/tag/v0.6.0
[0.5.1]: https://github.com/sampsonc/csp_toolkit/releases/tag/v0.5.1
[0.5.0]: https://github.com/sampsonc/csp_toolkit/releases/tag/v0.5.0
[0.4.0]: https://github.com/sampsonc/csp_toolkit/releases/tag/v0.4.0
[0.3.0]: https://github.com/sampsonc/csp_toolkit/releases/tag/v0.3.0
[0.2.0]: https://github.com/sampsonc/csp_toolkit/releases/tag/v0.2.0
[0.1.0]: https://github.com/sampsonc/csp_toolkit/releases/tag/v0.1.0

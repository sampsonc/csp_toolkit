# Roadmap

Security-research and bug-bounty oriented work for **csp-toolkit**. Priorities are automation-friendly output, realistic multi-header behavior, and triage helpers.

## Shipped — 0.6.0

| Priority | Theme | Delivered |
|----------|--------|-----------|
| **P1** | Stacked / effective CSP | `combine_policies`, `combine_enforced_header_policies` (intersection heuristic + warnings); `fetch --combine-enforced`; `effective` CLI. |
| **P2** | Violation JSON workflow | `parse_violations_json`, grouping, hints, `violations_summary_json`; `violations` CLI (stdin/file). |
| **P3** | Stable machine output | **json-v1** and **SARIF 2.1.0** for `analyze` / `bypass` (`-o json-v1`, `-o sarif`). |

Details: [CHANGELOG.md](CHANGELOG.md) (0.6.0).

## Shipped — 0.7.x – 0.13.x

| Version | Theme | Delivered |
|---------|-------|-----------|
| **0.7.0** | AI-Enhanced Violations | `violations --ai-enhance` for contextual explanations, impact assessment, and fix guidance via Claude; `--context <business-type>`; AI output in JSON; optional `csp-toolkit[ai]` extra. |
| **0.7.1** | Live-probe pacing & observability | `--probe-delay` for `fetch` / `bypass` (sleeps between JSONP liveness probes); `DEBUG` logging for failed probes and redirect chains. |
| **0.7.2** | CI hardening | Version test reads `__version__` from package metadata so patch releases no longer break CI. |
| **0.8.0** | GitHub Actions / CI integration | `--fail-on` / `--min-grade` exit-code gating (exit 3) and `--output` for `analyze` / `fetch`; `fetch --fail-on-missing-csp`; composite `action.yml` with SARIF upload to code scanning. |
| **0.8.2** | Delivery-aware parsing & worker-src | `parse_meta` drops `report-uri` / `frame-ancestors` / `sandbox` (ignored in `<meta>`) instead of crediting them; `Policy.delivery` / `Policy.ignored_directives`; two new checks (missing `worker-src` inheriting a broader `child-src`; meta-ignored directives) bring the analyzer to 23. |
| **0.9.0** | Ratcheting, explanation, and repair | `--baseline` / `--update-baseline` regression gating for `analyze` / `fetch` plus a `baseline` Action input; `explain` resolves real CSP3 fallback chains; `harden` emits a tightened policy with per-change risk labels; stable finding fingerprints (json-v1 1.1, SARIF `ruleId` = check id); `effective_directive` fixed to follow the real fallback chains. |
| **0.10.0** | `-elem` / `-attr` coverage | `analyze`, `bypass`, and the browser extension evaluate `script-src-elem` / `script-src-attr`, and `analyze` the `style-src` equivalents; overridden `script-src` findings are capped at MEDIUM; `certifi` floor and Python 3.11.5 minimum. |
| **0.10.1** | High-severity analysis fixes | Empty policies grade F and fail gates; `https:` / `*` script sources match bypass-database hosts; comma-separated policies are split; invalid hashes are ignored; `object-src 'none'` mixed with other sources is flagged; `script-src-elem` alone is not treated as unrestricted; `auto --auto-nonce` shares one nonce for scripts and styles. |
| **0.10.2** | Grading accuracy | `http:`, `https://*`, `*:443`, and `*.com` script sources are HIGH (new `any-origin-script` check, 24 total); sources ignored because of `'strict-dynamic'` are INFO; stacked policies are intersected by what their sources match and keep directives without a fallback. |
| **0.11.0** | Policy linting & command fixes | Six checks for typos, missing semicolons, unquoted keywords, invalid sources, misplaced `'none'`, and duplicates (29 checks total); `monitor` separates unchanged from failed, ignores new nonce values, and keeps one history per URL; `scan` / `subdomains` / `monitor` combine all enforced policies; `missing-navigate-to` retired. |
| **0.12.0** | Automation & grading | `scan --concurrency` / `--host-delay`; `monitor -o json` / `--fail-on-weakened`; scores capped at D when any script can run; bypass findings quote when their database entry was last checked, with a monthly check; browser extension runs every `analyze` check with identical scoring. |
| **0.12.1** | Bypass accuracy | `bypass` checks sources that include a path; outdated endpoint URLs repaired; entries browsers can no longer use and hosts with only a fixed script removed (49 domains, 68 entries). |
| **0.13.0** | Logged-in pages & PR gating | `fetch` / `scan` `-H` sends custom request headers, never to other hosts on a redirect; `diff --fail-on-weakened`, sharing one rule with `monitor`; `--summary` writes Markdown, used for the GitHub Action job summary. |

Details: [CHANGELOG.md](CHANGELOG.md) (0.7.0–0.13.0).

## Planned — Future Releases

### High Priority
| Priority | Theme | Description |
|----------|-------|-------------|
| **P1** | Burp Suite Integration | Browser extension for real-time CSP analysis in Burp Suite. |

### Medium Priority  
| Priority | Theme | Description |
|----------|-------|-------------|
| **P2** | AI Policy Recommendations | Full LLM-powered CSP policy generation with business context. |
| **P3** | Real-time Bypass Intelligence | Auto-updating bypass database from threat intelligence. |
| **P4** | Advanced Reporting | Executive dashboards and trend analysis. |

### Integration & Automation
| Priority | Theme | Description |
|----------|-------|-------------|
| **P5** | Security Tool Integration | ZAP, Nessus, OpenVAS plugin formats. |
| **P6** | Cloud Security Integration | AWS CloudFront, Azure Front Door, Cloudflare analysis. |
| **P7** | Supply Chain Security | Third-party script analysis and SBOM integration. |
| **P8** | Performance Analysis | CSP impact on page load with Lighthouse integration. |

### Research & Innovation
| Priority | Theme | Description |
|----------|-------|-------------|
| **P9** | ML Bypass Detection | Machine learning models for bypass pattern prediction. |
| **P10** | Anomaly Detection | Unusual policy combination analysis. |

## Legacy Future Items
- **Combine semantics:** Document edge cases; optional stricter modes or union paths where research needs differ from “effective minimum.”
- **Violations:** Richer parsers (e.g. browser export variants), optional correlation with `fetch` / policy text.
- **SARIF / JSON:** More rule metadata, fingerprints, or integration notes for CI (CodeQL-style consumers).
- **Extension / nuclei:** Align versions and workflows with CLI/library feature set where it helps hunters.

Update this file when priorities change.

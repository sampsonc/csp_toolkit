"""CSP weakness detection engine — checks a Policy for misconfigurations and vulnerabilities."""

from __future__ import annotations

from . import lint
from .models import Finding, Policy, Severity, SourceScope, SourceType, parse_host_source
from .parser import parse


def analyze(policy: Policy) -> list[Finding]:
    """Run all weakness checks against a policy and return findings sorted by severity."""
    findings: list[Finding] = []
    for check_id, check in CHECKS:
        for finding in check(policy):
            if finding.check_id is None:
                finding.check_id = check_id
            findings.append(finding)

    severity_order = {
        Severity.CRITICAL: 0,
        Severity.HIGH: 1,
        Severity.MEDIUM: 2,
        Severity.LOW: 3,
        Severity.INFO: 4,
    }
    findings.sort(key=lambda f: severity_order[f.severity])
    return findings


def analyze_header(header: str, report_only: bool = False) -> list[Finding]:
    """Convenience: parse a raw CSP header string and analyze it.

    A comma-separated policy list is analyzed as separate policies, matching
    how browsers treat a combined header field. Findings from every policy
    are returned together.
    """
    from .parser import parse_list

    policies = parse_list(header, report_only=report_only)
    if not policies:
        return analyze(parse(header, report_only=report_only))
    findings: list[Finding] = []
    for policy in policies:
        findings.extend(analyze(policy))
    severity_order = {
        Severity.CRITICAL: 0,
        Severity.HIGH: 1,
        Severity.MEDIUM: 2,
        Severity.LOW: 3,
        Severity.INFO: 4,
    }
    findings.sort(key=lambda f: severity_order[f.severity])
    return findings


_SEVERITY_WEIGHTS = {
    Severity.CRITICAL: 30,
    Severity.HIGH: 15,
    Severity.MEDIUM: 5,
    Severity.LOW: 2,
    Severity.INFO: 0,
}


#: Checks whose HIGH or CRITICAL findings mean an attacker can run any script.
_ANY_SCRIPT_CHECKS = frozenset(
    {
        "no-script-src",
        "unsafe-inline-script",
        "data-uri-script",
        "https-scheme-script",
        "any-origin-script",
    }
)

#: Best score for a policy that lets an attacker run any script: the top of D.
ANY_SCRIPT_SCORE_CAP = 69


def allows_any_script(policy: Policy, findings: list[Finding]) -> bool:
    """True when *findings* show the policy does not limit which scripts can run.

    Findings that current browsers do not act on are already below HIGH, except
    for a wildcard in an overridden directive, which is checked here.
    """
    _, governs_script_loads = policy.resolve("script-src-elem")
    return any(
        f.severity in (Severity.CRITICAL, Severity.HIGH)
        and (
            f.check_id in _ANY_SCRIPT_CHECKS
            or (f.check_id == "wildcard-source" and f.directive == governs_script_loads)
        )
        for f in findings
    )


def score_policy(policy: Policy) -> tuple[str, int]:
    """Score a policy and return a letter grade (A+ to F) and numeric score (0-100).

    100 = perfect (no findings), deducted by severity-weighted findings. A policy
    that lets an attacker run any script scores at most a D, however strict the
    rest of it is.
    """
    findings = analyze(policy)
    penalty = sum(_SEVERITY_WEIGHTS[f.severity] for f in findings)
    numeric = max(0, 100 - penalty)
    if allows_any_script(policy, findings):
        numeric = min(numeric, ANY_SCRIPT_SCORE_CAP)

    if numeric >= 95:
        grade = "A+"
    elif numeric >= 90:
        grade = "A"
    elif numeric >= 80:
        grade = "B"
    elif numeric >= 70:
        grade = "C"
    elif numeric >= 50:
        grade = "D"
    else:
        grade = "F"

    return grade, numeric


# --- Individual checks ---

#: Directives whose host and wildcard sources can govern <script src>. Hosts in
#: script-src-attr do nothing, since event handlers are never fetched.
_SCRIPT_LOAD_DIRECTIVES = ("script-src", "script-src-elem", "default-src")


def _check_missing_script_src_and_default_src(policy: Policy) -> list[Finding]:
    """No script-src, script-src-elem, or default-src means script loads are unrestricted."""
    if (
        policy.has_directive("script-src")
        or policy.has_directive("script-src-elem")
        or policy.has_directive("default-src")
    ):
        return []
    return [
        Finding(
            severity=Severity.CRITICAL,
            title="No script-src or default-src — scripts are unrestricted",
            description=(
                "Without script-src, script-src-elem, or default-src, there are no "
                "restrictions on script loading. Any origin can serve JavaScript to "
                "this page."
            ),
            references=[
                "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/script-src"
            ],
        )
    ]


_INLINE_TITLES = {
    "script-src": "'unsafe-inline' allows arbitrary inline scripts",
    "script-src-elem": "'unsafe-inline' in script-src-elem allows arbitrary inline scripts",
    "script-src-attr": "'unsafe-inline' in script-src-attr allows arbitrary inline event handlers",
}

_INLINE_ALLOWS = {
    "script-src": "inline <script> tags, onclick handlers, and javascript: URIs",
    "script-src-elem": "inline <script> tags and javascript: URIs",
    "script-src-attr": "inline event handlers such as onclick and onerror",
}


def _check_unsafe_inline_script(policy: Policy) -> list[Finding]:
    """'unsafe-inline' for scripts defeats CSP's XSS protection."""
    findings = []
    for scope in policy.source_scopes("script-src", "script-src-elem", "script-src-attr"):
        if not scope.has("'unsafe-inline'"):
            continue
        # If nonce or hash is also present, unsafe-inline is ignored by any browser
        # that understands them. Older browsers still honor it in script-src, so
        # flag it there; they ignore -elem and -attr, where it is harmless.
        if scope.has_nonce_or_hash():
            if scope.directive != "script-src":
                continue
            findings.append(
                scope.finding(
                    severity=Severity.MEDIUM,
                    title="'unsafe-inline' with nonce/hash — bypassed in CSP2 browsers",
                    description=(
                        "When nonce or hash is present, CSP3 browsers ignore 'unsafe-inline'. "
                        "However, CSP2 browsers (older) still honor 'unsafe-inline', allowing "
                        "arbitrary inline script execution."
                    ),
                )
            )
            continue
        findings.append(
            scope.finding(
                severity=Severity.CRITICAL,
                title=_INLINE_TITLES[scope.directive],
                description=(
                    f"The 'unsafe-inline' source in {scope.directive} allows execution of "
                    f"{_INLINE_ALLOWS[scope.directive]}. This completely undermines CSP's "
                    "XSS protection."
                ),
                references=[
                    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/script-src#unsafe_inline_script"
                ],
            )
        )
    return findings


def _check_data_uri_script(policy: Policy) -> list[Finding]:
    """data: for script elements allows script injection via data URIs."""
    return [
        scope.load_finding(
            severity=Severity.CRITICAL,
            title=f"data: URI in {scope.directive} allows script injection",
            description=(
                f"The data: scheme in {scope.directive} allows loading scripts from data URIs, "
                "e.g. <script src='data:text/javascript,alert(1)'></script>. This is "
                "trivially exploitable for XSS."
            ),
        )
        for scope in policy.source_scopes("script-src", "script-src-elem")
        if scope.has("data:")
    ]


def _check_unsafe_eval_script(policy: Policy) -> list[Finding]:
    """'unsafe-eval' allows eval() and similar dynamic code execution.

    CSP3 checks eval against script-src, then default-src. The -elem and -attr
    variants play no part, so they are deliberately not consulted here.
    """
    sources = policy.effective_sources("script-src")
    if any(s.raw.lower() == "'unsafe-eval'" for s in sources):
        return [
            Finding(
                severity=Severity.HIGH,
                title="'unsafe-eval' allows eval() and dynamic code execution",
                description=(
                    "The 'unsafe-eval' source allows eval(), Function(), setTimeout(string), "
                    "and setInterval(string). If an attacker can control a string passed to "
                    "any of these, they achieve arbitrary code execution."
                ),
                directive="script-src",
            )
        ]
    return []


def _check_wildcard_source(policy: Policy) -> list[Finding]:
    """Wildcard * in fetch directives allows loading from any origin."""
    findings = []
    for name, directive in policy.directives.items():
        if any(s.source_type == SourceType.WILDCARD for s in directive.sources):
            scope = SourceScope(name, directive.sources)
            build = scope.finding
            sev = Severity.HIGH if name in _SCRIPT_LOAD_DIRECTIVES else Severity.MEDIUM
            if scope.has("'strict-dynamic'"):
                if name == "default-src":
                    sev = Severity.MEDIUM  # still applies to images, frames, and so on
                elif name in _SCRIPT_LOAD_DIRECTIVES:
                    build = scope.load_finding
            findings.append(
                build(
                    severity=sev,
                    title="Wildcard '*' allows loading from any origin",
                    description=(
                        f"The wildcard source in {name} allows loading resources from any "
                        f"origin. For script loading this is equivalent to no CSP protection."
                    ),
                )
            )
    return findings


def _check_blob_uri_script(policy: Policy) -> list[Finding]:
    """blob: for script elements allows script creation from blobs."""
    return [
        scope.load_finding(
            severity=Severity.HIGH,
            title=f"blob: URI in {scope.directive} allows blob-based script injection",
            description=(
                f"The blob: scheme in {scope.directive} allows creating scripts from Blob URLs. "
                "If an attacker has any JS execution, they can create and load arbitrary "
                "scripts via blob: URLs."
            ),
        )
        for scope in policy.source_scopes("script-src", "script-src-elem")
        if scope.has("blob:")
    ]


def _check_missing_object_src(policy: Policy) -> list[Finding]:
    """Missing object-src allows plugin-based XSS (Flash, Java applets)."""
    effective = policy.effective_directive("object-src")
    if effective is None:
        return [
            Finding(
                severity=Severity.HIGH,
                title="Missing object-src — plugin-based code execution possible",
                description=(
                    "Without object-src (and no default-src fallback), <object>, <embed>, "
                    "and <applet> elements can load content from any origin. Flash-based "
                    "XSS and other plugin attacks are possible."
                ),
            )
        ]
    # 'none' matches nothing; any other source still allows that load. A list
    # such as "'none' 'self'" is therefore not locked down.
    if not effective.sources or any(s.raw.lower() != "'none'" for s in effective.sources):
        return [
            Finding(
                severity=Severity.MEDIUM,
                title="object-src is not 'none' — plugins may be loadable",
                description=(
                    "object-src should be set to 'none' unless plugins are explicitly needed. "
                    "Permissive object-src can allow Flash-based XSS."
                ),
                directive="object-src",
            )
        ]
    return []


def _check_missing_base_uri(policy: Policy) -> list[Finding]:
    """Missing base-uri allows <base> tag injection."""
    if not policy.has_directive("base-uri"):
        return [
            Finding(
                severity=Severity.MEDIUM,
                title="Missing base-uri — <base> tag injection possible",
                description=(
                    "Without base-uri, an attacker who can inject HTML can use a <base> tag "
                    "to change the base URL for all relative URLs on the page, redirecting "
                    "script loads and form submissions to an attacker-controlled server."
                ),
                references=[
                    "https://html.spec.whatwg.org/multipage/semantics.html#the-base-element"
                ],
            )
        ]
    return []


def _check_missing_form_action(policy: Policy) -> list[Finding]:
    """Missing form-action allows form data exfiltration."""
    if not policy.has_directive("form-action"):
        return [
            Finding(
                severity=Severity.MEDIUM,
                title="Missing form-action — form data exfiltration possible",
                description=(
                    "Without form-action, forms on the page can submit data to any URL. "
                    "An attacker who can inject HTML can create or modify forms to send "
                    "sensitive data (CSRF tokens, credentials) to an attacker-controlled server."
                ),
            )
        ]
    return []


def _check_missing_frame_ancestors(policy: Policy) -> list[Finding]:
    """Missing frame-ancestors allows clickjacking."""
    if not policy.has_directive("frame-ancestors"):
        return [
            Finding(
                severity=Severity.MEDIUM,
                title="Missing frame-ancestors — clickjacking possible",
                description=(
                    "Without frame-ancestors, this page can be embedded in frames/iframes "
                    "on any origin, enabling clickjacking attacks. Note: X-Frame-Options "
                    "header may provide equivalent protection if present."
                ),
            )
        ]
    return []


# Domains known to host JSONP or other bypassable endpoints
_BROAD_DOMAINS = frozenset(
    {
        "*.googleapis.com",
        "*.gstatic.com",
        "*.google.com",
        "*.cloudflare.com",
        "*.amazonaws.com",
        "*.azurewebsites.net",
        "*.herokuapp.com",
        "*.firebaseapp.com",
        "*.cloudfront.net",
        "*.akamaihd.net",
    }
)


def _check_overly_broad_hosts(policy: Policy) -> list[Finding]:
    """Flag broad wildcard domains known to host bypassable endpoints."""
    findings = []
    for name in _SCRIPT_LOAD_DIRECTIVES:
        directive = policy.get_directive(name)
        if directive is None:
            continue
        scope = SourceScope(name, directive.sources)
        for source in directive.host_sources():
            parts = parse_host_source(source.raw)
            if parts is not None and parts.host in _BROAD_DOMAINS:
                findings.append(
                    scope.load_finding(
                        severity=Severity.MEDIUM,
                        title=f"Broad wildcard domain '{source.raw}' may host bypassable endpoints",
                        description=(
                            f"The domain {source.raw} in {name} is a large shared-hosting or CDN "
                            f"domain that likely hosts JSONP endpoints, script gadgets, or "
                            f"attacker-controllable content. Use the bypass finder for specifics."
                        ),
                        subject=source.raw,
                        bypass_type="broad_domain",
                    )
                )
    return findings


def _check_unsafe_hashes(policy: Policy) -> list[Finding]:
    """'unsafe-hashes' allows specific inline event handlers and javascript: URLs."""
    findings = []
    for scope in policy.source_scopes("script-src", "script-src-elem", "script-src-attr"):
        if not scope.has("'unsafe-hashes'"):
            continue
        # javascript: navigations are checked against script-src-elem; event
        # handlers against script-src-attr.
        what = (
            "javascript: URLs" if scope.directive == "script-src-elem" else "inline event handlers"
        )
        findings.append(
            scope.finding(
                severity=Severity.MEDIUM,
                title=f"'unsafe-hashes' allows specific {what}",
                description=(
                    f"'unsafe-hashes' allows execution of specific {what} "
                    "whose content matches a hash in the policy. While more restrictive than "
                    "'unsafe-inline', it still permits inline JS execution."
                ),
            )
        )
    return findings


def _check_unsafe_inline_style(policy: Policy) -> list[Finding]:
    """'unsafe-inline' for styles — lower severity but enables CSS-based attacks."""
    return [
        scope.finding(
            severity=Severity.LOW,
            title=f"'unsafe-inline' in {scope.directive} allows CSS injection",
            description=(
                f"'unsafe-inline' in {scope.directive} allows arbitrary inline styles. While less "
                "dangerous than script injection, CSS can be used for data exfiltration "
                "via attribute selectors and @font-face unicode-range tricks."
            ),
        )
        for scope in policy.source_scopes("style-src", "style-src-elem", "style-src-attr")
        if scope.has("'unsafe-inline'")
    ]


def _check_strict_dynamic_without_nonce_hash(policy: Policy) -> list[Finding]:
    """'strict-dynamic' without nonce or hash is a misconfiguration."""
    return [
        scope.finding(
            severity=Severity.HIGH,
            title="'strict-dynamic' without nonce or hash — no scripts can load",
            description=(
                "'strict-dynamic' tells the browser to trust scripts loaded by already-trusted "
                "scripts, but without a nonce or hash to bootstrap trust, no scripts will "
                "execute at all. This is likely a misconfiguration."
            ),
        )
        for scope in policy.source_scopes("script-src", "script-src-elem")
        if scope.has("'strict-dynamic'") and not scope.has_nonce_or_hash()
    ]


def _check_report_only(policy: Policy) -> list[Finding]:
    """Report-Only policies are not enforced."""
    if policy.report_only:
        return [
            Finding(
                severity=Severity.INFO,
                title="Policy is Content-Security-Policy-Report-Only (not enforced)",
                description=(
                    "This policy uses the Report-Only header, meaning violations are logged "
                    "but not blocked. This is useful for testing but provides no protection."
                ),
            )
        ]
    return []


def _check_http_sources(policy: Policy) -> list[Finding]:
    """HTTP scheme sources on HTTPS pages allow MitM injection."""
    findings = []
    for name, directive in policy.directives.items():
        scope = SourceScope(name, directive.sources)
        if scope.has("http:"):
            build = (
                scope.load_finding if name in ("script-src", "script-src-elem") else scope.finding
            )
            findings.append(
                build(
                    severity=Severity.LOW,
                    title=f"http: scheme in {name} allows mixed content",
                    description=(
                        f"The http: scheme source in {name} allows loading resources over "
                        f"unencrypted HTTP. On an HTTPS page, this enables man-in-the-middle "
                        f"injection of malicious content."
                    ),
                )
            )
    return findings


def _check_ip_address_sources(policy: Policy) -> list[Finding]:
    """IP address sources are unusual and may indicate internal services."""
    import re

    ip_re = re.compile(r"^(?:https?://)?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})")
    findings = []
    for name, directive in policy.directives.items():
        for source in directive.host_sources():
            if ip_re.match(source.raw):
                findings.append(
                    Finding(
                        severity=Severity.LOW,
                        title=f"IP address source '{source.raw}' in {name}",
                        description=(
                            "IP address sources are unusual in production CSP policies and "
                            "may indicate internal/development services that could be accessible "
                            "or exploitable."
                        ),
                        directive=name,
                        subject=source.raw,
                    )
                )
    return findings


def _check_data_uri_in_non_script(policy: Policy) -> list[Finding]:
    """data: URI in non-script directives — lower severity but notable."""
    findings = []
    for name in ("object-src", "frame-src", "child-src"):
        sources = policy.effective_sources(name)
        if any(s.raw.lower() == "data:" for s in sources):
            findings.append(
                Finding(
                    severity=Severity.MEDIUM,
                    title=f"data: URI in {name} may allow content injection",
                    description=(
                        f"The data: scheme in {name} allows embedding arbitrary content via "
                        f"data URIs. For object-src this may enable plugin-based attacks; for "
                        f"frame-src it may enable phishing via embedded frames."
                    ),
                    directive=name,
                )
            )
    return findings


def _check_https_scheme_script(policy: Policy) -> list[Finding]:
    """https: for script elements allows loading scripts from any HTTPS origin."""
    return [
        scope.load_finding(
            severity=Severity.HIGH,
            title=f"https: scheme in {scope.directive} allows scripts from any HTTPS origin",
            description=(
                f"The https: scheme source in {scope.directive} allows loading JavaScript from "
                "any HTTPS origin. This is nearly as permissive as a wildcard — any "
                "attacker-controlled HTTPS domain can serve malicious scripts."
            ),
        )
        for scope in policy.source_scopes("script-src", "script-src-elem")
        if scope.has("https:")
    ]


def _check_any_origin_script(policy: Policy) -> list[Finding]:
    """Sources that allow any origin to serve scripts without being ``*`` or ``https:``.

    ``http:`` matches HTTPS URLs too, so it is broader than ``https:``. Host
    wildcards such as ``https://*``, ``*:443``, and ``*.com`` are just as open.
    """
    findings = []
    for scope in policy.source_scopes("script-src", "script-src-elem"):
        # Already reported by the wildcard and https: checks, which cover these.
        if scope.has("*") or scope.has("https:"):
            continue
        tokens = []
        for source in scope.sources:
            parts = parse_host_source(source.raw)
            if source.raw.lower() == "http:" or (parts is not None and parts.allows_any_host):
                tokens.append(source.raw)
        if not tokens:
            continue
        listed = ", ".join(tokens)
        findings.append(
            scope.load_finding(
                severity=Severity.HIGH,
                title=f"{listed} in {scope.directive} allows scripts from almost any origin",
                description=(
                    f"{scope.directive} allows {listed}, which matches hosts anyone can "
                    "register. An attacker can serve a malicious script from a host they "
                    "control. Note that http: also matches HTTPS URLs. List the specific "
                    "origins the page needs, or use nonces."
                ),
            )
        )
    return findings


def _check_missing_trusted_types(policy: Policy) -> list[Finding]:
    """Missing require-trusted-types-for — no DOM XSS sink protection."""
    if not policy.has_directive("require-trusted-types-for"):
        return [
            Finding(
                severity=Severity.INFO,
                title="Missing require-trusted-types-for — no Trusted Types enforcement",
                description=(
                    "Trusted Types prevent DOM XSS by requiring typed objects for dangerous "
                    "DOM sinks (innerHTML, eval, etc.). Adding "
                    "\"require-trusted-types-for 'script'\" enforces this protection. "
                    "Supported in Chromium-based browsers."
                ),
                references=[
                    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/require-trusted-types-for"
                ],
            )
        ]
    return []


def _check_worker_src_fallback(policy: Policy) -> list[Finding]:
    """Missing worker-src inherits a broader source list than script-src allows.

    Workers fall back worker-src -> child-src -> script-src -> default-src (see
    models.FALLBACK_CHAINS). When child-src is present and looser than script-src,
    worker code can be loaded from origins the script-src was written to exclude.
    """
    if policy.has_directive("worker-src"):
        return []

    _, inherited_from = policy.resolve("worker-src")
    # Only child-src widens things; inheriting script-src or default-src directly
    # cannot be looser than script-src, and having nothing at all is already
    # reported by the missing-script-src check.
    if inherited_from != "child-src":
        return []

    child_src = policy.get_directive("child-src")
    script_src = policy.effective_directive("script-src")
    if child_src is None or script_src is None:
        return []

    script_allowed = {s.raw.lower() for s in script_src.sources}
    # Nonces and hashes cannot be satisfied by a worker script URL, so a
    # nonce-based script-src is strictly narrower than any host/scheme list.
    extra = [
        s
        for s in child_src.sources
        if s.source_type in (SourceType.HOST, SourceType.SCHEME, SourceType.WILDCARD)
        and s.raw.lower() not in script_allowed
    ]
    if not extra:
        return []

    sources = ", ".join(f"'{s.raw}'" if not s.raw.startswith("'") else s.raw for s in extra)
    return [
        Finding(
            severity=Severity.MEDIUM,
            title="Missing worker-src — workers inherit broader child-src sources",
            description=(
                "worker-src is absent, so Workers, SharedWorkers, and ServiceWorkers "
                f"fall back to child-src, which allows {sources} that script-src does "
                "not. An attacker who can inject a worker URL executes script from "
                "those origins, bypassing the tighter script-src. Set worker-src "
                "explicitly (e.g. \"worker-src 'self'\")."
            ),
            directive="worker-src",
            references=["https://www.w3.org/TR/CSP3/#directive-worker-src"],
        )
    ]


def _check_meta_ignored_directives(policy: Policy) -> list[Finding]:
    """Directives specified in a <meta> policy that the browser ignores outright."""
    if not policy.ignored_directives:
        return []

    names = ", ".join(policy.ignored_directives)
    return [
        Finding(
            severity=Severity.MEDIUM,
            title=f"Meta-delivered policy specifies ignored directive(s): {names}",
            description=(
                f"This policy was delivered via <meta http-equiv>, where {names} "
                "is ignored by the browser. The protection it appears to provide is "
                "not in effect and has been excluded from this analysis. Move the "
                "policy to a Content-Security-Policy response header to enforce it."
            ),
            references=[
                "https://www.w3.org/TR/CSP3/#meta-element",
            ],
        )
    ]


#: The analyzer's checks, paired with the stable ids that appear in json-v1
#: output, SARIF rule ids, and stored baselines. Ids are part of the output
#: contract: rename a check function freely, but changing an id here breaks
#: every baseline in the wild.
CHECKS: tuple[tuple[str, object], ...] = (
    ("no-script-src", _check_missing_script_src_and_default_src),
    ("unsafe-inline-script", _check_unsafe_inline_script),
    ("data-uri-script", _check_data_uri_script),
    ("unsafe-eval", _check_unsafe_eval_script),
    ("wildcard-source", _check_wildcard_source),
    ("blob-uri-script", _check_blob_uri_script),
    ("object-src", _check_missing_object_src),
    ("missing-base-uri", _check_missing_base_uri),
    ("missing-form-action", _check_missing_form_action),
    ("missing-frame-ancestors", _check_missing_frame_ancestors),
    ("broad-host", _check_overly_broad_hosts),
    ("unsafe-hashes", _check_unsafe_hashes),
    ("unsafe-inline-style", _check_unsafe_inline_style),
    ("strict-dynamic-without-nonce", _check_strict_dynamic_without_nonce_hash),
    ("https-scheme-script", _check_https_scheme_script),
    ("any-origin-script", _check_any_origin_script),
    ("report-only", _check_report_only),
    ("http-scheme-source", _check_http_sources),
    ("ip-address-source", _check_ip_address_sources),
    ("data-uri-non-script", _check_data_uri_in_non_script),
    ("missing-trusted-types", _check_missing_trusted_types),
    ("missing-worker-src", _check_worker_src_fallback),
    ("meta-ignored-directives", _check_meta_ignored_directives),
    ("unknown-directive", lint.check_unknown_directive),
    ("missing-semicolon", lint.check_missing_semicolon),
    ("unquoted-keyword", lint.check_unquoted_keyword),
    ("invalid-source", lint.check_invalid_source),
    ("none-with-other-sources", lint.check_none_with_other_sources),
    ("duplicate-directive", lint.check_duplicate_directive),
)

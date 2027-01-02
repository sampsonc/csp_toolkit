/**
 * CSP Analyzer — pure JS implementation of the core analysis logic.
 * Runs in the browser extension context (no Python dependency).
 */

const KEYWORDS = new Set([
  "'self'", "'none'", "'unsafe-inline'", "'unsafe-eval'",
  "'strict-dynamic'", "'unsafe-hashes'", "'unsafe-allow-redirects'",
  "'report-sample'", "'wasm-unsafe-eval'", "'inline-speculation-rules'",
]);

const SCHEMES = new Set(["https:", "http:", "data:", "blob:", "mediastream:", "filesystem:"]);

const FETCH_DIRECTIVES = new Set([
  "script-src", "script-src-elem", "script-src-attr",
  "style-src", "style-src-elem", "style-src-attr",
  "img-src", "font-src", "connect-src", "media-src",
  "object-src", "prefetch-src", "child-src", "frame-src",
  "worker-src", "manifest-src",
]);

const BROAD_DOMAINS = new Set([
  "*.googleapis.com", "*.gstatic.com", "*.google.com",
  "*.cloudflare.com", "*.amazonaws.com", "*.azurewebsites.net",
  "*.herokuapp.com", "*.firebaseapp.com", "*.cloudfront.net", "*.akamaihd.net",
]);

const ARBITRARY_HOSTING = new Set([
  "raw.githubusercontent.com", "cdn.rawgit.com", "rawgit.com",
  "gist.githubusercontent.com", "pastebin.com", "codepen.io",
  "jsfiddle.net", "plnkr.co", "surge.sh", "netlify.app",
  "vercel.app", "pages.dev", "workers.dev", "web.app", "firebaseapp.com",
]);

const SEVERITY_WEIGHT = { critical: 30, high: 15, medium: 5, low: 2, info: 0 };

function parseCSP(header) {
  const directives = {};
  if (!header || !header.trim()) return directives;

  for (const raw of header.split(";")) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const tokens = trimmed.split(/\s+/);
    const name = tokens[0].toLowerCase();
    if (!(name in directives)) {
      directives[name] = tokens.slice(1);
    }
  }
  return directives;
}

function effectiveSources(directives, name) {
  if (directives[name]) return directives[name];
  if (FETCH_DIRECTIVES.has(name) && directives["default-src"]) return directives["default-src"];
  return [];
}

function hasSrc(sources, value) {
  return sources.some(s => s.toLowerCase() === value.toLowerCase());
}

/**
 * Every source list that can govern `parent` and its -elem/-attr variants.
 * Mirrors Policy.source_scopes in the Python package: an explicit variant
 * replaces its parent, which then only matters to pre-CSP3 browsers.
 */
function sourceScopes(directives, parent, ...variants) {
  const explicit = variants.filter(v => directives[v]);
  const scopes = [];
  if (directives[parent] || directives["default-src"]) {
    const overriddenBy = explicit.length === variants.length ? explicit : [];
    scopes.push({ directive: parent, sources: effectiveSources(directives, parent), overriddenBy });
  }
  for (const v of explicit) scopes.push({ directive: v, sources: directives[v], overriddenBy: [] });
  return scopes;
}

function scopeFinding(scope, severity, title) {
  if (scope.overriddenBy.length) {
    if (severity === "critical" || severity === "high") severity = "medium";
    title += ` (overridden by ${scope.overriddenBy.join(" and ")})`;
  }
  return { severity, title, directive: scope.directive };
}

/**
 * Finding about a host, scheme, or wildcard that can load scripts. Mirrors
 * SourceScope.load_finding: browsers ignore these next to 'strict-dynamic'.
 */
function loadFinding(scope, severity, title) {
  if (hasSrc(scope.sources, "'strict-dynamic'")) {
    severity = "info";
    title += " (ignored because of 'strict-dynamic')";
  }
  return scopeFinding(scope, severity, title);
}

const PRIVATE_SUFFIXES = new Set([
  "corp", "home", "internal", "intranet", "lan", "local", "localhost", "test",
]);

/** Lowercased host of a host-source, or null. Mirrors parse_host_source. */
function sourceHost(raw) {
  const match = /^(?:[a-z][a-z0-9+.-]*:\/\/)?(\*|(?:\*\.)?[a-z0-9_-]+(?:\.[a-z0-9_-]+)*\.?)(?::(?:\d+|\*))?(?:\/.*)?$/i.exec(raw);
  return match ? match[1].toLowerCase().replace(/\.$/, "") : null;
}

/** True for sources as open as `*`: http:, https://*, *:443, *.com. */
function allowsAnyOrigin(raw) {
  if (raw.toLowerCase() === "http:") return true;
  const host = sourceHost(raw);
  if (host === "*") return true;
  if (!host || !host.startsWith("*.")) return false;
  const suffix = host.slice(2);
  return !suffix.includes(".") && !PRIVATE_SUFFIXES.has(suffix);
}

function hasNonceOrHash(sources) {
  return sources.some(s => /^'(nonce|sha(256|384|512))-/i.test(s));
}

function analyzeCSP(header, reportOnly = false) {
  const directives = parseCSP(header);
  const findings = [];

  if (Object.keys(directives).length === 0) return { findings, grade: "-", score: 0, directives };

  const scriptSrcs = effectiveSources(directives, "script-src");

  // No script-src or default-src
  if (!directives["script-src"] && !directives["default-src"]) {
    findings.push({ severity: "critical", title: "No script-src or default-src", directive: null });
  }

  const loadScopes = sourceScopes(directives, "script-src", "script-src-elem");

  // unsafe-inline for script elements and event handlers
  for (const scope of sourceScopes(directives, "script-src", "script-src-elem", "script-src-attr")) {
    if (!hasSrc(scope.sources, "'unsafe-inline'")) continue;
    if (!hasNonceOrHash(scope.sources)) {
      const what = scope.directive === "script-src-attr" ? "inline event handlers" : "inline scripts";
      findings.push(scopeFinding(scope, "critical", `'unsafe-inline' allows ${what}`));
    } else if (scope.directive === "script-src") {
      // Pre-CSP3 browsers ignore -elem/-attr, so the downgrade only exists here.
      findings.push(scopeFinding(scope, "medium", "'unsafe-inline' + nonce/hash (CSP2 downgrade)"));
    }
  }

  // data:
  for (const scope of loadScopes) {
    if (hasSrc(scope.sources, "data:")) {
      findings.push(loadFinding(scope, "critical", `data: URI in ${scope.directive}`));
    }
  }

  // unsafe-eval (CSP3 checks eval against script-src only, never -elem/-attr)
  if (hasSrc(scriptSrcs, "'unsafe-eval'")) {
    findings.push({ severity: "high", title: "'unsafe-eval' allows eval()", directive: "script-src" });
  }

  // https:, wildcard, blob:
  for (const scope of loadScopes) {
    if (hasSrc(scope.sources, "https:")) {
      findings.push(loadFinding(scope, "high", "https: allows any HTTPS origin"));
    }
    if (hasSrc(scope.sources, "*")) {
      findings.push(loadFinding(scope, "high", `Wildcard * in ${scope.directive}`));
    }
    if (!hasSrc(scope.sources, "https:") && !hasSrc(scope.sources, "*")) {
      const open = scope.sources.filter(allowsAnyOrigin);
      if (open.length) {
        findings.push(loadFinding(scope, "high", `${open.join(", ")} allows almost any origin`));
      }
    }
    if (hasSrc(scope.sources, "blob:")) {
      findings.push(loadFinding(scope, "high", `blob: URI in ${scope.directive}`));
    }
  }

  // Missing object-src
  const objSrcs = effectiveSources(directives, "object-src");
  if (objSrcs.length === 0 && !directives["object-src"]) {
    findings.push({ severity: "high", title: "Missing object-src", directive: null });
  } else if (!hasSrc(objSrcs, "'none'")) {
    findings.push({ severity: "medium", title: "object-src not 'none'", directive: "object-src" });
  }

  // strict-dynamic without nonce/hash
  for (const scope of loadScopes) {
    if (hasSrc(scope.sources, "'strict-dynamic'") && !hasNonceOrHash(scope.sources)) {
      findings.push(scopeFinding(scope, "high", "'strict-dynamic' without nonce/hash"));
    }
  }

  // Missing directives
  if (!directives["base-uri"]) {
    findings.push({ severity: "medium", title: "Missing base-uri", directive: null });
  }
  if (!directives["form-action"]) {
    findings.push({ severity: "medium", title: "Missing form-action", directive: null });
  }
  if (!directives["frame-ancestors"]) {
    findings.push({ severity: "medium", title: "Missing frame-ancestors", directive: null });
  }

  // Broad domains and arbitrary hosting
  for (const scope of loadScopes) {
    for (const src of scope.sources) {
      const host = sourceHost(src);
      if (BROAD_DOMAINS.has(host)) {
        findings.push(loadFinding(scope, "medium", `Broad domain: ${src}`));
      }
      if (ARBITRARY_HOSTING.has(host)) {
        findings.push(loadFinding(scope, "critical", `Arbitrary hosting: ${host}`));
      }
    }
  }

  // Report-only
  if (reportOnly) {
    findings.push({ severity: "info", title: "Report-Only (not enforced)", directive: null });
  }

  // Score
  const penalty = findings.reduce((sum, f) => sum + (SEVERITY_WEIGHT[f.severity] || 0), 0);
  const score = Math.max(0, 100 - penalty);
  let grade;
  if (score >= 95) grade = "A+";
  else if (score >= 90) grade = "A";
  else if (score >= 80) grade = "B";
  else if (score >= 70) grade = "C";
  else if (score >= 50) grade = "D";
  else grade = "F";

  // Sort by severity
  const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  findings.sort((a, b) => order[a.severity] - order[b.severity]);

  return { findings, grade, score, directives };
}

// Export for use in other extension scripts
if (typeof globalThis !== "undefined") {
  globalThis.cspAnalyzer = { parseCSP, analyzeCSP };
}

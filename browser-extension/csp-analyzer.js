/**
 * CSP Analyzer: JS port of analyzer.py and lint.py.
 * Runs in the browser extension context (no Python dependency).
 *
 * Findings, scores, and grades must match the Python package.
 * tests/test_extension_parity.py compares the two.
 */

const KEYWORDS = new Set([
  "'self'", "'none'", "'unsafe-inline'", "'unsafe-eval'",
  "'strict-dynamic'", "'unsafe-hashes'", "'unsafe-allow-redirects'",
  "'report-sample'", "'wasm-unsafe-eval'", "'inline-speculation-rules'",
  "'trusted-types-eval'", "'report-sha256'", "'report-sha384'", "'report-sha512'",
]);

const SCHEMES = new Set(["https:", "http:", "data:", "blob:", "mediastream:", "filesystem:"]);

const VALID_DIRECTIVES = new Set([
  "default-src", "script-src", "script-src-elem", "script-src-attr",
  "style-src", "style-src-elem", "style-src-attr", "img-src", "font-src",
  "connect-src", "media-src", "object-src", "prefetch-src", "child-src",
  "frame-src", "fenced-frame-src", "worker-src", "frame-ancestors", "form-action",
  "base-uri", "navigate-to", "manifest-src", "plugin-types", "sandbox",
  "report-uri", "report-to", "require-trusted-types-for", "trusted-types",
  "upgrade-insecure-requests", "block-all-mixed-content",
]);

const FALLBACK_CHAINS = {
  "default-src": ["default-src"],
  "script-src": ["script-src", "default-src"],
  "script-src-elem": ["script-src-elem", "script-src", "default-src"],
  "script-src-attr": ["script-src-attr", "script-src", "default-src"],
  "style-src": ["style-src", "default-src"],
  "style-src-elem": ["style-src-elem", "style-src", "default-src"],
  "style-src-attr": ["style-src-attr", "style-src", "default-src"],
  "img-src": ["img-src", "default-src"],
  "font-src": ["font-src", "default-src"],
  "connect-src": ["connect-src", "default-src"],
  "media-src": ["media-src", "default-src"],
  "object-src": ["object-src", "default-src"],
  "manifest-src": ["manifest-src", "default-src"],
  "prefetch-src": ["prefetch-src", "default-src"],
  "child-src": ["child-src", "default-src"],
  "frame-src": ["frame-src", "child-src", "default-src"],
  "worker-src": ["worker-src", "child-src", "script-src", "default-src"],
};

const SOURCE_LIST_DIRECTIVES = new Set([
  ...Object.keys(FALLBACK_CHAINS), "base-uri", "form-action", "frame-ancestors", "navigate-to",
]);

const FREE_FORM_DIRECTIVES = new Set(["trusted-types", "report-uri", "report-to"]);

const SCRIPT_LOAD_DIRECTIVES = ["script-src", "script-src-elem", "default-src"];

const BROAD_DOMAINS = new Set([
  "*.googleapis.com", "*.gstatic.com", "*.google.com",
  "*.cloudflare.com", "*.amazonaws.com", "*.azurewebsites.net",
  "*.herokuapp.com", "*.firebaseapp.com", "*.cloudfront.net", "*.akamaihd.net",
]);

const ARBITRARY_HOSTING = new Set([
  "pastebin.com", "codepen.io",
  "jsfiddle.net", "plnkr.co", "surge.sh", "netlify.app",
  "vercel.app", "pages.dev", "workers.dev", "web.app", "firebaseapp.com",
]);

const PRIVATE_SUFFIXES = new Set([
  "corp", "home", "internal", "intranet", "lan", "local", "localhost", "test",
]);

const SEVERITY_WEIGHT = { critical: 30, high: 15, medium: 5, low: 2, info: 0 };
const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

/** Best score for a policy that lets an attacker run any script: the top of D. */
const ANY_SCRIPT_SCORE_CAP = 69;
const ANY_SCRIPT_CHECKS = new Set([
  "no-script-src", "unsafe-inline-script", "data-uri-script",
  "https-scheme-script", "any-origin-script",
]);

// --- Parsing ---

/** Parse one policy. Only the first of a repeated directive applies. */
function parsePolicy(header) {
  // No prototype: directive names come from the page.
  const directives = Object.create(null);
  const duplicates = [];
  for (const raw of (header || "").split(";")) {
    const tokens = raw.trim().split(/\s+/).filter(Boolean);
    if (!tokens.length) continue;
    const name = tokens[0].toLowerCase();
    if (name in directives) duplicates.push({ name, sources: tokens.slice(1) });
    else directives[name] = tokens.slice(1);
  }
  return { directives, duplicates };
}

function parseCSP(header) {
  return parsePolicy(header).directives;
}

/** Name of the directive that governs `name`, or null. */
function resolve(directives, name) {
  return (FALLBACK_CHAINS[name] || [name]).find(d => d in directives) || null;
}

function effectiveSources(directives, name) {
  const governing = resolve(directives, name);
  return governing ? directives[governing] : [];
}

function hasSrc(sources, value) {
  return sources.some(s => s.toLowerCase() === value);
}

function isHash(raw) {
  const match = /^'sha(256|384|512)-([A-Za-z0-9+/]+)(=*)'$/.exec(raw);
  if (!match || match[2].length % 4 === 1) return false;
  return Math.floor(match[2].length * 3 / 4) === { 256: 32, 384: 48, 512: 64 }[match[1]];
}

function isNonce(raw) {
  return /^'nonce-[A-Za-z0-9+/=_-]+'$/.test(raw);
}

function hasNonceOrHash(sources) {
  return sources.some(s => isNonce(s) || isHash(s));
}

/** True for anything that is not a keyword, scheme, nonce, hash, or `*`. */
function isHostSource(raw) {
  const lower = raw.toLowerCase();
  return lower !== "*" && !KEYWORDS.has(lower) && !SCHEMES.has(lower) && !isNonce(raw) && !isHash(raw);
}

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

/**
 * Every source list that can govern `parent` and its -elem/-attr variants.
 * Mirrors Policy.source_scopes in the Python package: an explicit variant
 * replaces its parent, which then only matters to pre-CSP3 browsers.
 */
function sourceScopes(directives, parent, ...variants) {
  const explicit = variants.filter(v => v in directives);
  const scopes = [];
  if (resolve(directives, parent)) {
    const overriddenBy = explicit.length === variants.length ? explicit : [];
    scopes.push({ directive: parent, sources: effectiveSources(directives, parent), overriddenBy });
  }
  for (const v of explicit) scopes.push({ directive: v, sources: directives[v], overriddenBy: [] });
  return scopes;
}

// --- Findings ---

function finding(check, severity, title, directive = null) {
  return { check, severity, title, directive };
}

function scopeFinding(scope, check, severity, title) {
  if (scope.overriddenBy && scope.overriddenBy.length) {
    if (severity === "critical" || severity === "high") severity = "medium";
    title += ` (overridden by ${scope.overriddenBy.join(" and ")})`;
  }
  return finding(check, severity, title, scope.directive);
}

/**
 * Finding about a host, scheme, or wildcard that can load scripts. Mirrors
 * SourceScope.load_finding: browsers ignore these next to 'strict-dynamic'.
 */
function loadFinding(scope, check, severity, title) {
  if (hasSrc(scope.sources, "'strict-dynamic'")) {
    severity = "info";
    title += " (ignored because of 'strict-dynamic')";
  }
  return scopeFinding(scope, check, severity, title);
}

function scriptFindings(directives) {
  const out = [];
  if (!resolve(directives, "script-src-elem")) {
    out.push(finding("no-script-src", "critical", "No script-src or default-src"));
  }

  const loadScopes = sourceScopes(directives, "script-src", "script-src-elem");
  const allScopes = sourceScopes(directives, "script-src", "script-src-elem", "script-src-attr");

  for (const scope of allScopes) {
    if (hasSrc(scope.sources, "'unsafe-inline'")) {
      if (!hasNonceOrHash(scope.sources)) {
        const what = scope.directive === "script-src-attr" ? "inline event handlers" : "inline scripts";
        out.push(scopeFinding(scope, "unsafe-inline-script", "critical", `'unsafe-inline' allows ${what}`));
      } else if (scope.directive === "script-src") {
        // Pre-CSP3 browsers ignore -elem/-attr, so the downgrade only exists here.
        out.push(scopeFinding(scope, "unsafe-inline-script", "medium", "'unsafe-inline' + nonce/hash (CSP2 downgrade)"));
      }
    }
    if (hasSrc(scope.sources, "'unsafe-hashes'")) {
      out.push(scopeFinding(scope, "unsafe-hashes", "medium", "'unsafe-hashes' allows specific inline code"));
    }
  }

  // CSP3 checks eval against script-src only, never -elem/-attr.
  if (hasSrc(effectiveSources(directives, "script-src"), "'unsafe-eval'")) {
    out.push(finding("unsafe-eval", "high", "'unsafe-eval' allows eval()", "script-src"));
  }

  for (const scope of loadScopes) {
    const { directive, sources } = scope;
    if (hasSrc(sources, "data:")) {
      out.push(loadFinding(scope, "data-uri-script", "critical", `data: URI in ${directive}`));
    }
    if (hasSrc(sources, "blob:")) {
      out.push(loadFinding(scope, "blob-uri-script", "high", `blob: URI in ${directive}`));
    }
    if (hasSrc(sources, "https:")) {
      out.push(loadFinding(scope, "https-scheme-script", "high", "https: allows any HTTPS origin"));
    } else if (!hasSrc(sources, "*")) {
      const open = sources.filter(allowsAnyOrigin);
      if (open.length) {
        out.push(loadFinding(scope, "any-origin-script", "high", `${open.join(", ")} allows almost any origin`));
      }
    }
    if (hasSrc(sources, "'strict-dynamic'") && !hasNonceOrHash(sources)) {
      out.push(scopeFinding(scope, "strict-dynamic-without-nonce", "high", "'strict-dynamic' without nonce/hash"));
    }
  }

  for (const name of SCRIPT_LOAD_DIRECTIVES) {
    for (const src of directives[name] || []) {
      if (isHostSource(src) && BROAD_DOMAINS.has(sourceHost(src))) {
        out.push(loadFinding({ directive: name, sources: directives[name] }, "broad-host", "medium", `Broad domain: ${src}`));
      }
    }
  }

  // Workers fall back to child-src before script-src, which can be looser.
  if (!("worker-src" in directives) && "child-src" in directives && resolve(directives, "script-src")) {
    const allowed = new Set(effectiveSources(directives, "script-src").map(s => s.toLowerCase()));
    const extra = directives["child-src"].filter(s => {
      const lower = s.toLowerCase();
      return !allowed.has(lower) && (lower === "*" || SCHEMES.has(lower) || isHostSource(s));
    });
    if (extra.length) {
      out.push(finding("missing-worker-src", "medium", `Workers inherit broader child-src: ${extra.join(", ")}`, "worker-src"));
    }
  }
  return out;
}

function otherFindings(directives) {
  const out = [];
  for (const [name, sources] of Object.entries(directives)) {
    const scope = { directive: name, sources };
    const loadsScripts = SCRIPT_LOAD_DIRECTIVES.includes(name);
    if (hasSrc(sources, "*")) {
      const title = `Wildcard * in ${name}`;
      if (loadsScripts && name !== "default-src") {
        out.push(loadFinding(scope, "wildcard-source", "high", title));
      } else {
        const high = loadsScripts && !hasSrc(sources, "'strict-dynamic'");
        out.push(finding("wildcard-source", high ? "high" : "medium", title, name));
      }
    }
    if (hasSrc(sources, "http:")) {
      const build = name === "script-src" || name === "script-src-elem" ? loadFinding : scopeFinding;
      out.push(build(scope, "http-scheme-source", "low", `http: in ${name} allows mixed content`));
    }
    for (const src of sources) {
      if (isHostSource(src) && /^(?:https?:\/\/)?\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(src)) {
        out.push(finding("ip-address-source", "low", `IP address source: ${src}`, name));
      }
    }
  }

  for (const scope of sourceScopes(directives, "style-src", "style-src-elem", "style-src-attr")) {
    if (hasSrc(scope.sources, "'unsafe-inline'")) {
      out.push(scopeFinding(scope, "unsafe-inline-style", "low", `'unsafe-inline' in ${scope.directive}`));
    }
  }

  for (const name of ["object-src", "frame-src", "child-src"]) {
    if (hasSrc(effectiveSources(directives, name), "data:")) {
      out.push(finding("data-uri-non-script", "medium", `data: URI in ${name}`, name));
    }
  }

  const objectSources = effectiveSources(directives, "object-src");
  if (!resolve(directives, "object-src")) {
    out.push(finding("object-src", "high", "Missing object-src"));
  } else if (!objectSources.length || objectSources.some(s => s.toLowerCase() !== "'none'")) {
    out.push(finding("object-src", "medium", "object-src not 'none'", "object-src"));
  }

  for (const name of ["base-uri", "form-action", "frame-ancestors"]) {
    if (!(name in directives)) out.push(finding(`missing-${name}`, "medium", `Missing ${name}`));
  }
  if (!("require-trusted-types-for" in directives)) {
    out.push(finding("missing-trusted-types", "info", "Missing require-trusted-types-for"));
  }
  return out;
}

// --- Linting: mistakes browsers skip silently (port of lint.py) ---

/** Port of Python's difflib.SequenceMatcher.ratio for short strings. */
function similarity(a, b) {
  function matches(aLo, aHi, bLo, bHi) {
    let bestA = aLo, bestB = bLo, size = 0;
    for (let i = aLo; i < aHi; i++) {
      for (let j = bLo; j < bHi; j++) {
        let k = 0;
        while (i + k < aHi && j + k < bHi && a[i + k] === b[j + k]) k++;
        if (k > size) [bestA, bestB, size] = [i, j, k];
      }
    }
    if (!size) return 0;
    return size + matches(aLo, bestA, bLo, bestB) + matches(bestA + size, aHi, bestB + size, bHi);
  }
  return (2 * matches(0, a.length, 0, b.length)) / (a.length + b.length || 1);
}

function closest(word, candidates, cutoff) {
  // Directive names are short. Skip long tokens, which the page controls.
  if (word.length > 64) return null;
  let best = null, bestScore = cutoff;
  for (const candidate of [...candidates].sort()) {
    const score = similarity(candidate, word);
    if (score >= bestScore) [best, bestScore] = [candidate, score];
  }
  return best;
}

const BARE_KEYWORDS = new Set([...KEYWORDS].map(k => k.slice(1, -1)));
const QUOTES = /['"`\u2018\u2019\u201c\u201d]/;
const NONCE_OR_HASH_PREFIX = /^[^\p{L}\p{N}_]*(nonce|sha256|sha384|sha512)-/iu;

/** Name for a token without nonce and hash values, so repeats collapse. */
function tokenSubject(token) {
  const match = NONCE_OR_HASH_PREFIX.exec(token);
  return match ? match[1].toLowerCase() : token.toLowerCase();
}

function swallowedDirectives(name, sources) {
  if (FREE_FORM_DIRECTIVES.has(name)) return [];
  return [...new Set(sources.filter(s => s.includes("-") && VALID_DIRECTIVES.has(s.toLowerCase())))];
}

function lintFindings({ directives, duplicates }) {
  const out = [];
  for (const [name, sources] of Object.entries(directives)) {
    if (!VALID_DIRECTIVES.has(name)) {
      const close = closest(name, VALID_DIRECTIVES, 0.8);
      if (close) {
        out.push(finding("unknown-directive", "medium", `Unknown directive '${name}', did you mean '${close}'?`, name));
      } else if (!/^[a-z0-9-]+$/.test(name)) {
        out.push(finding("unknown-directive", "medium", `'${name}' is not a directive name`, name));
      } else {
        out.push(finding("unknown-directive", "info", `Unrecognized directive '${name}'`, name));
      }
    }

    const swallowed = swallowedDirectives(name, sources);
    for (const other of swallowed) {
      out.push(finding("missing-semicolon", "medium", `Missing semicolon before '${other}' in ${name}`, name));
    }

    const isSourceList = SOURCE_LIST_DIRECTIVES.has(name);
    const seenUnquoted = new Set(), seenInvalid = new Set();
    for (const token of sources) {
      const lower = token.toLowerCase(), subject = tokenSubject(token);
      const unquoted = name === "require-trusted-types-for"
        ? lower === "script"
        : isSourceList && (BARE_KEYWORDS.has(lower) || /^(nonce|sha256|sha384|sha512)-[a-z0-9+/=_-]+$/i.test(token));
      if (unquoted && !seenUnquoted.has(subject)) {
        seenUnquoted.add(subject);
        out.push(finding("unquoted-keyword", "medium", `Unquoted ${subject} in ${name}`, name));
      }
      const invalid = isSourceList && isHostSource(token) && QUOTES.test(token)
        && !/^'(url|eval)-sha(256|384|512)-[a-z0-9+/=_-]+'$/i.test(token);
      if (invalid && !seenInvalid.has(subject)) {
        seenInvalid.add(subject);
        out.push(finding("invalid-source", "medium", `Invalid source ${token} in ${name}`, name));
      }
    }

    // object-src has its own check; a missing semicolon explains the rest.
    if (isSourceList && name !== "object-src" && !swallowed.length && hasSrc(sources, "'none'")
      && sources.some(s => !["'none'", "'report-sample'"].includes(s.toLowerCase()))) {
      out.push(finding("none-with-other-sources", "medium", `'none' in ${name} is ignored because other sources are listed`, name));
    }
  }

  const byName = new Map();
  for (const { name, sources } of duplicates) {
    const first = new Set(directives[name]), repeat = new Set(sources);
    const same = first.size === repeat.size && [...repeat].every(s => first.has(s));
    byName.set(name, (byName.has(name) ? byName.get(name) : true) && same);
  }
  for (const [name, same] of byName) {
    out.push(same
      ? finding("duplicate-directive", "info", `Duplicate ${name} directive repeats the first one`, name)
      : finding("duplicate-directive", "medium", `Duplicate ${name} directive is ignored`, name));
  }
  return out;
}

/** Hosts where anyone can publish a script. Python reports these in `bypass`, unscored. */
function hostingFindings(directives) {
  const out = [];
  for (const scope of sourceScopes(directives, "script-src", "script-src-elem")) {
    for (const src of scope.sources) {
      const host = isHostSource(src) ? sourceHost(src) : null;
      // A path limits the source to one project, which others cannot publish to.
      const hasPath = /\/./.test(src.replace(/^[^/]*:\/\//, ""));
      if (host && !hasPath && ARBITRARY_HOSTING.has(host.replace(/^\*\./, ""))) {
        out.push({ ...loadFinding(scope, "arbitrary-hosting", "critical", `Bypass: anyone can host scripts on ${host}`), scored: false });
      }
    }
  }
  return out;
}

// --- Scoring ---

function gradeFor(score) {
  if (score >= 95) return "A+";
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 70) return "C";
  if (score >= 50) return "D";
  return "F";
}

function analyzeCSP(header, reportOnly = false) {
  const policy = parsePolicy(header);
  const { directives } = policy;
  if (!Object.keys(directives).length) return { findings: [], grade: "-", score: 0, directives };

  const scored = [...scriptFindings(directives), ...otherFindings(directives), ...lintFindings(policy)];
  if (reportOnly) scored.push(finding("report-only", "info", "Report-Only (not enforced)"));

  const penalty = scored.reduce((sum, f) => sum + SEVERITY_WEIGHT[f.severity], 0);
  let score = Math.max(0, 100 - penalty);
  const governing = resolve(directives, "script-src-elem");
  const anyScript = scored.some(f => (f.severity === "critical" || f.severity === "high")
    && (ANY_SCRIPT_CHECKS.has(f.check) || (f.check === "wildcard-source" && f.directive === governing)));
  if (anyScript) score = Math.min(score, ANY_SCRIPT_SCORE_CAP);

  const findings = [...scored, ...hostingFindings(directives)]
    .sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);
  return { findings, grade: gradeFor(score), score, directives };
}

/**
 * Analyze every policy a response sent, from repeated headers or a
 * comma-separated value. Browsers enforce all of them, so the page is at least
 * as protected as its strictest policy, which is the one returned.
 */
function analyzeHeaders(values, reportOnly = false) {
  const results = values
    .flatMap(v => v.split(","))
    .filter(v => v.trim())
    .map(v => analyzeCSP(v, reportOnly))
    .filter(r => r.grade !== "-");
  if (!results.length) return analyzeCSP("", reportOnly);
  const best = results.reduce((a, b) => (b.score > a.score ? b : a));
  if (results.length > 1) {
    best.findings.push(finding("stacked", "info", `Strictest of ${results.length} policies shown`));
  }
  return best;
}

// Export for use in other extension scripts
if (typeof globalThis !== "undefined") {
  globalThis.cspAnalyzer = { parseCSP, analyzeCSP, analyzeHeaders };
}

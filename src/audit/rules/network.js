"use strict";

const { EXEC_REGEX, DYNAMIC_EVAL_REGEX, findDynamicEval, NETWORK_REGEX, findExfilDomain, findUrlShortener } = require("../patterns");
const { findPublicIpInCode } = require("../public-ip");
const { clip, clipAround, snippetForPatterns } = require("../text");

// require()/import() called with a NON-string-literal argument (a variable or
// expression). This is the building block of "hide the sink behind a dynamic
// require": `const m = "ht"+"tps"; require(m).request(...)`. The negative
// lookahead skips ordinary `require("fs")` / `import("./x")` literal loads; the
// `_` boundary on \b keeps `__webpack_require__(id)` and friends from matching.
// A bare `require(expr)` / `import(expr)`, NOT a method call. The negative
// lookbehind excludes `b.require(x)` (browserify's bundler API), `grunt.require`,
// `foo_require` and `$require` — a `.require(` is a library method, not Node's
// module loader, so it must not trip the dynamic-require exfil shape.
const DYNAMIC_REQUIRE_REGEX = /(?<![.\w$])(?:require|import)\s*\(\s*(?!['"`])[A-Za-z_$]/;
const SHELL_NETWORK_REGEX = /(?:^|[\s;&|`$(])(?:curl|wget|Invoke-WebRequest)\s/m;

// Exfil sinks that need more than a single keyword to be a network signal
// (and would false-positive as bare keywords): a dynamic `import()` of a
// remote URL, and the `new Image(); img.src = <url>` GET-beacon pattern. Both
// are OR'd into the network check below; like every other network primitive
// they're INFO on their own and only escalate when co-located with a bulk-env
// harvest, a hardcoded IP, or an exfil domain.
const IMPORT_REMOTE_REGEX = /\bimport\s*\(\s*['"`]https?:\/\//i;
const IMAGE_BEACON_REGEX = /new\s+Image\s*\([^)]{0,40}\)[\s\S]{0,120}?\.src\s*=/i;

// A read of a NON-code data file whose bytes are then handed to eval is the
// classic "stage-2 loader" shape: the payload hides in a .dat/.bin/.txt blob
// (or a doc file we deliberately don't scan) and a tiny code file decodes+runs
// it. Template engines legitimately `new Function` over .html/.ejs/.hbs, so
// those extensions are excluded; the listed extensions have no legitimate
// reason to be eval'd.
const READ_DATA_BLOB_REGEX =
  /\b(?:readFileSync|readFile|createReadStream|fsp\.readFile|file_get_contents|Get-Content)\b[\s\S]{0,120}?["'`][^"'`\n]*\.(?:txt|text|dat|data|bin|b64|base64|enc|payload|blob|md|markdown)["'`]/i;
// The opaque, payload-shaped subset of the blob extensions above. Reading one of
// these and eval'ing it is a stage-2 loader even inside a test/ path (a payload
// hidden in a .dat doesn't become benign for living under test/). A human-readable
// fixture (.txt/.md) read + vm, by contrast, is exactly what a source-transform's
// own tests do (brfs, watchify) — so that case is allowed the test-path downgrade.
const READ_OPAQUE_BLOB_REGEX =
  /\b(?:readFileSync|readFile|createReadStream|fsp\.readFile|file_get_contents|Get-Content)\b[\s\S]{0,120}?["'`][^"'`\n]*\.(?:dat|data|bin|b64|base64|enc|payload|blob)["'`]/i;

// Exec / network / eval capability and outbound destinations, gathered once.
function execNetworkSignals(scan) {
  const { content, normalized, normChanged } = scan;
  // Capabilities are matched in the full text, and in the de-obfuscated text so
  // split-string sinks (`require("ht"+"tps")`) count too: a real exec/network
  // primitive is real wherever it sits.
  const hasExec = scan.testRaw(EXEC_REGEX);
  // Only a COMPUTED-argument eval/Function/vm gates (see findDynamicEval). A
  // literal eval (`eval("…")`, `new Function("return this")`) is recorded as
  // info — it's bundler/idiom noise, not a runtime payload.
  const contentEvalIndex = findDynamicEval(content);
  const dynamicEvalIndex =
    contentEvalIndex >= 0 ? contentEvalIndex : normChanged ? findDynamicEval(normalized) : -1;
  const hasDynamicEval = dynamicEvalIndex >= 0;
  const hasLiteralEval = !hasDynamicEval && DYNAMIC_EVAL_REGEX.test(content);
  const hasNetwork =
    scan.testRaw(NETWORK_REGEX) ||
    SHELL_NETWORK_REGEX.test(content) ||
    scan.testRaw(IMPORT_REMOTE_REGEX) ||
    scan.testRaw(IMAGE_BEACON_REGEX);
  // Destinations (IP / domain / shortener) are searched in COMMENT-STRIPPED text
  // so an example IP or URL in a comment isn't read as an exfil target — e.g.
  // superagent's `// request.get('https://1.2.3.4/')`.
  const hasCapability = hasExec || hasDynamicEval || hasNetwork;
  return {
    hasExec,
    dynamicEvalIndex,
    hasDynamicEval,
    hasLiteralEval,
    hasNetwork,
    hasCapability,
    // Destinations only matter alongside a capability.
    hardcodedIp: hasCapability ? findPublicIpInCode(scan.code) || (normChanged ? findPublicIpInCode(scan.codeNorm) : null) : null,
    // Split the discriminator by confidence. A no-legitimate-use exfil/callback
    // domain (paste / webhook / OAST / tunnel) co-located with a capability is a
    // strong signal → HIGH. A dual-use URL shortener is NOT: legitimate libraries
    // ship shortener doc/error links (bluebird → goo.gl, immer → bit.ly, pm2 →
    // bit.ly, firebase / react-scripts / node-gyp → goo.gl), and in a large file
    // "has a network/exec capability" is almost always true, so a shortener alone
    // would false-BLOCK popular packages. A shortener is only reviewed.
    // scan.exfilDomain covers the unstripped text, so it gates the lookup.
    highConfidenceDomain: hasCapability && scan.exfilDomain !== undefined ? findExfilDomain(scan.codeLower, scan.codeNlower) : undefined
  };
}

function inspectExecNetworkCombinations(scan, findings) {
  const signals = execNetworkSignals(scan);
  const blocking = blockingLoaderFinding(scan, signals);
  if (blocking) findings.push(blocking);
  else findings.push(...advisoryExecNetworkFindings(scan, signals));
}

// The three HIGH shapes, strongest first. Only one is reported per file.
function blockingLoaderFinding(scan, { hasCapability, hasDynamicEval, hasNetwork, hardcodedIp, highConfidenceDomain }) {
  const { file, content } = scan;
  // Execution OR network plus a hardcoded IP or a no-legitimate-use
  // exfil/callback domain.
  if (hasCapability && (hardcodedIp || highConfidenceDomain)) {
    return {
      severity: "high",
      category: "network-exfil-or-loader",
      file: file.path,
      snippet: hardcodedIp ? clip(hardcodedIp) : clip(highConfidenceDomain),
      rationale:
        "Code reaches a hardcoded public IP, paste, webhook, or callback destination from a file that also has execution or outbound-network capability."
    };
  }

  // Stage-2 loader — dynamic eval in a file that also reads an opaque data
  // blob (.dat/.bin/.txt/.enc/.md ...). Closes the "payload hidden in a non-code
  // file, eval'd by a code file" gap left by not scanning data/doc files.
  if (hasDynamicEval && READ_DATA_BLOB_REGEX.test(content)) {
    return {
      severity: "high",
      category: "network-exfil-or-loader",
      file: file.path,
      // Opaque payload blobs stay HIGH even in test paths; a plain .txt/.md
      // fixture read + vm is allowed the test-path downgrade (brfs/watchify).
      keepHighInTests: READ_OPAQUE_BLOB_REGEX.test(content),
      snippet: snippetForPatterns(content, ["eval(", "new Function", "readFileSync", "readFile"]),
      rationale:
        "Reads a non-code data file and feeds it to eval / new Function — classic stage-2 loader that hides its payload in a blob the static scanner would otherwise treat as inert data."
    };
  }

  // Bulk env-var harvest in the same file as outbound network. This shape
  // (read the whole environment, send it somewhere) is essentially never a
  // legitimate test fixture, so it stays HIGH even in test/ paths — flagged
  // keepHighInTests so the test-file downgrade skips it.
  if (hasNetwork && scan.hasBulkEnv) {
    return {
      severity: "high",
      category: "network-exfil-or-loader",
      file: file.path,
      keepHighInTests: true,
      snippet: snippetForPatterns(content, ["process.env", "os.environ", "fetch(", "http"]),
      rationale:
        "Bulk environment harvest appears in the same file as outbound network calls — classic token-exfil shape."
    };
  }
  return null;
}

// Review (MEDIUM) and record-only (INFO) findings when nothing blocked.
function advisoryExecNetworkFindings(scan, { hasExec, hasNetwork, hasCapability, hasDynamicEval, hasLiteralEval, dynamicEvalIndex }) {
  const { file, content, normalized, normChanged } = scan;
  const out = [];
  // A high-confidence exfil/callback/tunneling domain referenced without a
  // co-located capability (that case is HIGH). The network call may live in
  // another module — still worth review since these domains (webhook.site,
  // pastebin, ngrok, oast.*, burpcollaborator …) have essentially no legitimate
  // reason to appear in a published package. URL shorteners are excluded:
  // they're dual-use (legit doc/error links).
  if (scan.exfilDomain) {
    out.push({
      severity: "medium",
      category: "network-exfil-or-loader",
      file: file.path,
      snippet: clip(scan.exfilDomain),
      rationale:
        "References a known paste / webhook / tunneling / OAST / request-inspector domain. Legitimate packages essentially never embed these; the matching network call may be in another file."
    });
  }

  // A dual-use URL shortener co-located with a capability. Shorteners can
  // conceal a redirect target (so they warrant review), but also appear in
  // legitimate doc/error links, so this is reviewed rather than blocked.
  const shortener = hasCapability ? findUrlShortener(scan.codeLower, scan.codeNlower) : undefined;
  if (shortener) {
    out.push({
      severity: "medium",
      category: "network-exfil-or-loader",
      file: file.path,
      snippet: clip(shortener),
      rationale:
        "A URL shortener appears in a file that also has execution or outbound-network capability. Shorteners can hide a redirect target, but are also used for legitimate documentation and error links, so this is flagged for review rather than blocked."
    });
  }

  // eval / new Function / vm on a COMPUTED argument is genuinely dynamic code
  // execution and warrants review even in isolation.
  if (hasDynamicEval) {
    out.push({
      severity: "medium",
      category: "code-execution",
      file: file.path,
      snippet: clipAround(content, dynamicEvalIndex),
      rationale:
        "Uses eval / new Function / vm on a computed (non-literal) argument — dynamic code execution warrants human review."
    });
  } else if (hasLiteralEval) {
    // eval/Function on a string literal — a bundler's eval-source-map module
    // wrapper or a `new Function("return this")` globalThis probe. The executed
    // text is in the artifact and is scanned as code, so record it for
    // transparency but don't push minified bundles into the review pile.
    out.push({
      severity: "info",
      category: "code-execution",
      file: file.path,
      snippet: clip(content.match(DYNAMIC_EVAL_REGEX)[0]),
      rationale:
        "Uses eval / new Function on a string literal (e.g. a bundler eval-source-map wrapper or a feature-detection probe). The executed text ships in the artifact and is scanned as code."
    });
  }

  // Exec or network alone is common in legitimate build tools, language
  // servers, request libraries — record it but don't gate the verdict.
  if (hasExec) {
    // hasExec may have matched only the normalized (de-obfuscated) text, so an
    // EXEC_REGEX match against `content` alone can be null — fall back to the
    // normalized match, then to a description, rather than dereferencing null.
    const execMatch = content.match(EXEC_REGEX) || (normChanged ? normalized.match(EXEC_REGEX) : null);
    out.push({
      severity: "info",
      category: "code-execution",
      file: file.path,
      snippet: clip(execMatch ? execMatch[0] : "child_process / shell execution"),
      rationale: "Uses child_process / shell execution. Common in build tools and CLIs."
    });
  }
  if (hasNetwork) {
    out.push({
      severity: "info",
      category: "network-access",
      file: file.path,
      snippet: snippetForPatterns(content, ["fetch(", "axios.", "http.request", "https.request"]),
      rationale: "Performs outbound network activity."
    });
  }
  return out;
}

const CLIPBOARD_API_REGEX = /\b(?:navigator\.clipboard\.|clipboard\.(?:read|write)|pbpaste(?:\s|$)|pbcopy(?:\s|$)|Get-Clipboard|Set-Clipboard|win32clipboard)\b/;

function inspectCapabilities(scan, findings) {
  const { file, content } = scan;
  if (CLIPBOARD_API_REGEX.test(content)) {
    findings.push({
      severity: "medium",
      category: "data-access",
      file: file.path,
      snippet: clip(content.match(CLIPBOARD_API_REGEX)[0]),
      rationale: "Clipboard read/write access can expose secrets copied by the user."
    });
  }
}

// Dynamic require/import hides the network/exec primitive: when the loaded
// module name is computed, NETWORK_REGEX/EXEC_REGEX can't see what it resolves
// to. Severity is corroboration-gated:
//   • bulk environment harvest in the same file → HIGH (env-exfil shape).
//   • a suspicious DESTINATION in the same file (hardcoded public IP or a known
//     exfil/callback domain) → MEDIUM. This is "computed module load hiding a
//     sink that points at a known-bad target", which legit loaders don't do.
//   • otherwise → INFO. A bare dynamic require is ubiquitous in legitimate
//     plugin loaders (babel loads presets, express loads its view engine), so —
//     exactly like a lone exec/network keyword — it's recorded but does not gate
//     the verdict. Escalating it would false-flag most plugin architectures
//     without adding coverage, since a real hidden sink needs a destination,
//     which IS corroborated above.
function inspectDynamicRequire(scan, findings) {
  const { file, content, hasBulkEnv, normalized, normChanged } = scan;
  const match =
    DYNAMIC_REQUIRE_REGEX.exec(content) ||
    (normChanged ? DYNAMIC_REQUIRE_REGEX.exec(normalized) : null);
  if (!match) return;

  if (hasBulkEnv) {
    findings.push({
      severity: "high",
      category: "network-exfil-or-loader",
      file: file.path,
      // No keepHighInTests: a genuine token-exfil sink lives in the runtime path
      // (the malicious fixture is in load.js and stays HIGH). A dynamic require +
      // env read inside a package's own test/ path — e.g. node-sass's commented
      // `require(extensionsPath)` beside SASS_BINARY env reads — is allowed the
      // test-path downgrade to review rather than auto-blocking on test code.
      snippet: clipAround(file.content, match.index),
      rationale:
        "Loads a module by a computed (non-literal) name in the same file as a bulk environment harvest. The network/exec sink is hidden behind the dynamic require, evading static network detection — the classic shape of token exfil."
    });
    return;
  }

  // Corroborating destination signal in the same file (also checked against the
  // de-obfuscated text so a split-fragment IP/domain still counts).
  const { nlower } = scan;
  const destinationIp =
    findPublicIpInCode(content) || (normChanged ? findPublicIpInCode(normalized) : null);
  const destinationDomain = scan.exfilDomain === undefined ? undefined : findExfilDomain(nlower);

  if (destinationIp || destinationDomain) {
    findings.push({
      severity: "medium",
      category: "dynamic-require",
      file: file.path,
      snippet: clipAround(file.content, match.index),
      rationale:
        `Loads a module by a computed (non-literal) name in the same file as a suspicious destination (${destinationIp ? `hardcoded IP ${destinationIp}` : destinationDomain}). The require hides the network/exec sink from static analysis while a known-bad target sits alongside it — flagged for review.`
    });
    return;
  }

  findings.push({
    severity: "info",
    category: "dynamic-require",
    file: file.path,
    snippet: clipAround(file.content, match.index),
    rationale:
      "Loads a module by a computed (non-literal) name. Common in legitimate plugin loaders; recorded but not gating on its own (no bulk-env harvest or suspicious destination in the same file)."
  });
}

module.exports = { inspectExecNetworkCombinations, inspectCapabilities, inspectDynamicRequire };

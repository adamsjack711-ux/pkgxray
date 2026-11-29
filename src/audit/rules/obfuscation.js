"use strict";

const { findDynamicEval, HIGH_CONFIDENCE_EXFIL_DOMAINS } = require("../patterns");
const { clip, clipAround, snippetForPatterns } = require("../text");

// A real CODE EXECUTOR (not a mere decoder). Note this deliberately omits
// `atob` / `String.fromCharCode` — those only DECODE; a base64 blob sitting
// next to `atob(...)` or `new Function("return this")` is the everyday
// inlined-asset / feature-detection shape in bundles, not a packed payload. The
// malware shape is a blob that gets decoded AND executed, which we require via
// findDynamicEval (computed-arg eval/Function/vm) or child_process exec below.
const OBFUSCATION_CHILD_PROC_REGEX = /\b(?:child_process|spawn\s*\(|execSync\b)/;
// Node's standard base64 decoder: `Buffer.from(<arg>, "base64")`. The bounded
// `[\s\S]{0,200}?` tolerates a non-trivial first argument (variable, nested
// call) without letting a runaway match span an entire minified line.
// A base64 DECODE: `Buffer.from(<data>, "base64")` — "base64" is the SECOND
// argument of Buffer.from. This must NOT match the ENCODE form
// `Buffer.from(x, "utf8").toString("base64")` (webpack's inline-sourcemap
// devtool), where "base64" is an argument to a trailing `.toString()`, not to
// Buffer.from. Anchoring on a Buffer.from arg (no `)` before the "base64")
// excludes the `.toString("base64")` encode.
const NODE_BASE64_DECODE_REGEX = /Buffer\.from\s*\([^)]*,\s*['"]base64['"]\s*\)/i;
// A BULK String.fromCharCode / fromCodePoint decode — the charcode-array
// obfuscation that turns `[114,101,…]` back into source. Three bulk forms:
// eight-plus comma-separated numeric args, `.apply(null, arr)`, or spread
// `(...arr)`. A one/two-arg fromCharCode (an escaped newline, a single glyph)
// is deliberately NOT matched, so ordinary string-building doesn't count — only
// the mass decode a packer emits. Treated like atob/base64 in the
// decode-then-execute proximity check below.
const CHARCODE_DECODE_REGEX =
  /\bfrom(?:CharCode|CodePoint)\s*\(\s*(?:0x[0-9a-f]+|\d{1,7})(?:\s*,\s*(?:0x[0-9a-f]+|\d{1,7})){7,}|\bfrom(?:CharCode|CodePoint)\s*\.\s*apply\s*\(|\bfrom(?:CharCode|CodePoint)\s*\(\s*\.\.\./gi;
// Aliased / indirect dynamic executor — the forms findDynamicEval MISSES because
// they never spell `eval(` or `new Function(` literally. Packed malware invokes
// the executor indirectly to dodge the literal-name matchers:
//   (0,_g)(code)          indirect call through a BAREWORD ref (classic (0,eval))
//   ""["constructor"]["constructor"](code)   Function via the .constructor chain
//   Function(code)        bare Function call (no `new`) on a computed argument
// The `(0,IDENT)(` arm requires a bareword (no dot), so Babel/bundler interop
// calls like `(0, _mod.fn)(...)` do NOT match. These are looser than
// findDynamicEval, so hasDynamicExecutor only trusts them when a DECODE call
// (DECODE_CALL_RE) also sits in the window — a bare `(0,cb)()` next to an
// embedded base64 asset carries no decode step and must not fire. (An earlier
// `= Function`/`= eval` ALIAS-assignment arm was dropped: a bare `const C =
// Function` reference is not an executor, and the keyv payload is already caught
// by the `(0,_g)(` CALL arm.)
const INDIRECT_EVAL_REGEX =
  /\(\s*0\s*,\s*[A-Za-z_$][\w$]*\s*\)\s*\(|\[\s*['"]constructor['"]\s*\]\s*\[\s*['"]constructor['"]\s*\]|\bFunction\s*\(\s*[A-Za-z_$]/;
// A decode call near a blob — the sign the blob is being turned back into
// code/data (base64/hex Buffer.from, atob, or a fromCharCode/fromCodePoint).
const DECODE_CALL_RE =
  /Buffer\.from\s*\([^)]*,\s*['"](?:base64|hex)['"]\s*\)|\batob\s*\(|\bfrom(?:CharCode|CodePoint)\s*\(/i;
// A large inline numeric array — the ENCODED form of a charcode/byte payload
// (`[114,101,116,…]`, 24+ elements). Required alongside a fromCharCode decode
// before the charcode arm counts, so an escaping helper doing
// fromCharCode.apply(null, someVar) with no inline payload array (a template
// compiler's escapeHtml, say) is not mistaken for a packed charcode payload.
const NUMERIC_ARRAY_BLOB_RE =
  /\[\s*(?:0x[0-9a-f]+|\d{1,7})(?:\s*,\s*(?:0x[0-9a-f]+|\d{1,7})){23,}/i;
const BASE64_RUN_REGEX = /(?:^|[^A-Za-z0-9+/])([A-Za-z0-9+/]{240,}={0,2})(?:[^A-Za-z0-9+/]|$)/g;
const MIN_BASE64_RUN = 240;
const BASE64_CHAR = new Uint8Array(128);
for (const ch of "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") BASE64_CHAR[ch.charCodeAt(0)] = 1;
const isBase64Char = (code) => code < 128 && BASE64_CHAR[code] === 1;

// True exactly when BASE64_RUN_REGEX can match: the text holds a run of at
// least MIN_BASE64_RUN base64 characters. Skip-ahead scan: if the character
// MIN_BASE64_RUN - 1 positions ahead is not base64, no qualifying run can cover
// that window, so the scan jumps past it. Ordinary code is rejected after
// reading a small fraction of its characters, where the regex visits all of them.
function hasLongBase64Run(text) {
  const n = text.length;
  let start = 0;
  while (start + MIN_BASE64_RUN <= n) {
    const probe = start + MIN_BASE64_RUN - 1;
    if (!isBase64Char(text.charCodeAt(probe))) {
      start = probe + 1;
      continue;
    }
    let first = probe;
    while (first > start && isBase64Char(text.charCodeAt(first - 1))) first -= 1;
    let end = probe + 1;
    while (end < n && isBase64Char(text.charCodeAt(end))) end += 1;
    if (end - first >= MIN_BASE64_RUN) return true;
    start = end + 1;
  }
  return false;
}
// Hoisted out of the inner loop — the literal regex was being recompiled on
// every base64-blob match in every file.
const DATA_URI_REGEX = /data:[\w/+.-]+;base64,$/;

// A dynamic code executor near a packed blob: a literal eval/Function/vm on a
// computed arg (findDynamicEval, specific), OR an aliased/indirect executor
// (INDIRECT_EVAL_REGEX) — but the looser indirect forms only signal a packed
// payload when the blob is actually DECODED in the same window, so an embedded
// base64 asset next to an ordinary `(0,cb)()` call doesn't false-positive.
function hasDynamicExecutor(window) {
  if (findDynamicEval(window) !== -1) return true;
  return INDIRECT_EVAL_REGEX.test(window) && DECODE_CALL_RE.test(window);
}

function inspectObfuscation(scan, findings) {
  const { file, content, lower } = scan;
  // Require base64 + execution primitive in close proximity (within ~600
  // chars). Skip data: URIs (PNG/JPEG embeds in reporters, etc.).
  let match;
  const hasLongRun = hasLongBase64Run(content);
  BASE64_RUN_REGEX.lastIndex = 0;
  while (hasLongRun && (match = BASE64_RUN_REGEX.exec(content)) !== null) {
    const blob = match[1];
    const blobIndex = match.index + match[0].indexOf(blob);
    const prefix = content.slice(Math.max(0, blobIndex - 32), blobIndex);
    if (DATA_URI_REGEX.test(prefix)) continue; // data URI
    const windowStart = Math.max(0, blobIndex - 600);
    const windowEnd = Math.min(content.length, blobIndex + blob.length + 600);
    const window = content.slice(windowStart, windowEnd);
    if (hasDynamicExecutor(window) || OBFUSCATION_CHILD_PROC_REGEX.test(window)) {
      findings.push({
        severity: "high",
        category: "obfuscation",
        file: file.path,
        snippet: clip(blob),
        rationale:
          "Large encoded-looking blob within ~600 chars of a code executor (dynamic/aliased eval, new Function, or child_process) — common packed-payload shape."
      });
      return;
    }
  }

  // Decode-then-execute: a base64/atob DECODER feeding a genuinely dynamic
  // executor IN CLOSE PROXIMITY (~600 chars). The proximity window is the fix
  // for large legitimate bundles: pouchdb ships an unrelated atob polyfill (for
  // attachments) far from an unrelated `new Function` (its map/reduce view
  // compiler), and a whole-file co-location test flags that as packed malware.
  // Only a co-located decode→exec pair (`eval(atob(...))`) is the real shape.
  // findDynamicEval ignores `eval("literal")`, so bundlers/minifiers don't trip.
  const decoderPositions = [];
  for (let i = lower.indexOf("atob("); i !== -1; i = lower.indexOf("atob(", i + 1)) {
    decoderPositions.push(i);
  }
  const globalDecode = new RegExp(NODE_BASE64_DECODE_REGEX.source, "gi");
  let dm;
  while ((dm = globalDecode.exec(content)) !== null) decoderPositions.push(dm.index);
  // Charcode decode only counts as a decoder when a large inline numeric array
  // (the encoded payload) is also present — otherwise fromCharCode.apply used for
  // ordinary string-building near a `new Function` compiler would false-positive.
  if (NUMERIC_ARRAY_BLOB_RE.test(content)) {
    CHARCODE_DECODE_REGEX.lastIndex = 0;
    let cm;
    while ((cm = CHARCODE_DECODE_REGEX.exec(content)) !== null) decoderPositions.push(cm.index);
  }
  if (decoderPositions.length) {
    const evalIdx = findDynamicEval(content);
    const execIdx = lower.indexOf("execsync");
    const indirectIdx = content.search(INDIRECT_EVAL_REGEX);
    const execPositions = [evalIdx, execIdx, indirectIdx].filter((i) => i !== -1);
    const OBF_PROXIMITY = 600;
    const near = decoderPositions.some((d) =>
      execPositions.some((e) => Math.abs(e - d) <= OBF_PROXIMITY)
    );
    if (near) {
      findings.push({
        severity: "high",
        category: "obfuscation",
        file: file.path,
        snippet: snippetForPatterns(file.content, ["atob(", "Buffer.from(", "eval(", "execSync"]),
        rationale:
          "A base64 / atob decoder feeds a dynamic executor within close proximity — the decode-then-execute packed-payload shape."
      });
    }
  }
}

// Sensitive tokens whose presence ONLY in the normalized text (i.e. they were
// split across fragments in the original) is itself suspicious — string-
// splitting around a credential path or exfil domain is an evasion shape.
// `.env` is deliberately excluded: too short/common to split-detect safely.
const ASSEMBLY_SENSITIVE_TOKENS = [
  ".ssh",
  "id_rsa",
  "id_dsa",
  "id_ecdsa",
  "id_ed25519",
  ".aws/credentials",
  ".npmrc",
  ...HIGH_CONFIDENCE_EXFIL_DOMAINS
];

// Flag a sensitive path/domain that is assembled from split fragments and only
// becomes visible after normalization. Review-level, and suppressed when a
// stronger credential/exfil HIGH already covers this file (so the deliberately
// split F1 SSH read reports once, as the HIGH, not twice).
function inspectObfuscatedAssembly(scan, findings) {
  const { file, lower, normalized, normChanged } = scan;
  if (!normChanged) return;
  const alreadyHigh = findings.some(
    (f) =>
      f.file === file.path &&
      (f.category === "credential-access" || f.category === "network-exfil-or-loader")
  );
  if (alreadyHigh) return;
  const { nlower } = scan;
  for (const token of ASSEMBLY_SENSITIVE_TOKENS) {
    if (nlower.includes(token) && !lower.includes(token)) {
      const index = nlower.indexOf(token);
      findings.push({
        severity: "medium",
        category: "obfuscated-token",
        file: file.path,
        snippet: clipAround(normalized, index),
        rationale:
          `A sensitive token (${token}) is assembled from split string fragments and only appears after de-obfuscation. String-splitting around a credential path or exfil domain is an evasion shape and warrants review.`
      });
      return;
    }
  }
}

module.exports = { inspectObfuscation, inspectObfuscatedAssembly, hasLongBase64Run };

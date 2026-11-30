"use strict";

const { base64Utf8 } = require("./text");

// --- Deobfuscation / normalization (F1) -----------------------------------
// SUSPICIOUS_READ_TARGETS and NETWORK_REGEX only match literal substrings, so
// `".s"+"sh"` or `[".s","sh","id_r","sa"][0]+...` defeats them. A light
// normalization pass folds two common, statically-resolvable obfuscations —
// adjacent string-literal concatenation and integer indexing into a const
// array of string literals — then the existing regexes run against the
// normalized text as well as the original. This is NOT a JS parser: it bails
// on large inputs and caps the work so a minified/huge bundle can't blow up
// scan time.
// Files at or below this size are normalized in a single pass. Larger files are
// normalized over bounded, overlapping windows (NORMALIZE_WINDOW) so a huge
// minified bundle can't blow up scan time while a split credential path in a
// 150 KB file is still de-obfuscated. The old behavior — bail entirely over the
// cap — let `".s"+"sh/id_r"+"sa"` in a large file score SAFE.
const NORMALIZE_MAX_INPUT = 100000;
// Window size and overlap for the large-file path. The overlap must comfortably
// exceed the longest split target we expect to reassemble (a credential path /
// exfil domain spelled in fragments) so a token straddling a window boundary is
// still folded whole in one of the two windows that cover it.
const NORMALIZE_WINDOW = 100000;
const NORMALIZE_WINDOW_OVERLAP = 4096;
// Hard cap on total input we will window over, so a pathological multi-megabyte
// bundle still terminates in bounded time. Beyond this we normalize only the
// leading portion (payloads dropped near the top of a file are the common case).
const NORMALIZE_MAX_WINDOWED_INPUT = 4000000;
const MAX_ARRAY_ELEMENTS = 64;
const MAX_FOLD_PASSES = 40;
const STRING_LITERAL_RE = /^(['"`])((?:\\.|(?!\1)[^\\\r\n])*)\1$/;
const ADJACENT_CONCAT_RE = /(['"`])([^'"`\\\r\n]*)\1\s*\+\s*(['"`])([^'"`\\\r\n]*)\3/g;
// Every ADJACENT_CONCAT_RE match contains this seam (closing quote, `+`, opening
// quote). Testing for the seam alone is far cheaper than a fold pass, so text
// without one skips folding entirely.
const CONCAT_SEAM_RE = /['"`]\s*\+\s*['"`]/;
const STRING_ARRAY_DECL_RE = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*\[([^[\]]*)\]/g;

function resolveStringArrays(text) {
  const arrays = [];
  let m;
  STRING_ARRAY_DECL_RE.lastIndex = 0;
  while ((m = STRING_ARRAY_DECL_RE.exec(text)) !== null) {
    const inner = m[2].trim();
    if (!inner) continue;
    const parts = inner.split(",").map((s) => s.trim());
    if (parts.length === 0 || parts.length > MAX_ARRAY_ELEMENTS) continue;
    const values = [];
    let ok = true;
    for (const part of parts) {
      const lit = part.match(STRING_LITERAL_RE);
      if (!lit) { ok = false; break; }
      values.push(lit[2]);
    }
    if (ok) arrays.push({ name: m[1], values });
  }
  let out = text;
  for (const { name, values } of arrays) {
    const accessRe = new RegExp("\\b" + name + "\\s*\\[\\s*(\\d+)\\s*\\]", "g");
    out = out.replace(accessRe, (full, idx) => {
      const i = Number(idx);
      return i >= 0 && i < values.length ? '"' + values[i] + '"' : full;
    });
  }
  return out;
}

// `['web','hook','.si','te'].join('')` (or `.join('.')`, or a bare `.join()`
// which defaults to a comma) assembles a split path/domain from an INLINE array
// literal — the sibling of the named-array + index form resolveStringArrays
// covers. Fold `[<string literals>].join(<sep>)` to the joined literal so the
// downstream path/domain regexes see it and foldConcats can splice it onto an
// adjacent `'https://' + [...]` prefix. Any non-string element (a runtime value)
// or non-literal separator bails the whole match untouched, so
// `[a, host].join('')` is left alone.
const ARRAY_JOIN_CALL_RE = /\[([^[\]]*)\]\s*\.\s*join\s*\(([^)]*)\)/g;

function resolveArrayJoins(text) {
  if (text.indexOf("join") === -1) return text;
  return text.replace(ARRAY_JOIN_CALL_RE, (full, inner, sepArg) => {
    const body = inner.trim();
    if (!body) return full;
    const parts = body.split(",").map((s) => s.trim());
    if (parts.length === 0 || parts.length > MAX_ARRAY_ELEMENTS) return full;
    const values = [];
    for (const part of parts) {
      const lit = part.match(STRING_LITERAL_RE);
      if (!lit) return full;
      values.push(lit[2]);
    }
    // Separator: an empty arg is `.join()` → the JS default ","; a string
    // literal is its value; anything else (a variable/expression) bails so we
    // never guess a runtime separator.
    const sepTrim = sepArg.trim();
    let sep;
    if (sepTrim === "") {
      sep = ",";
    } else {
      const sepLit = sepTrim.match(STRING_LITERAL_RE);
      if (!sepLit) return full;
      sep = sepLit[2];
    }
    return wrapAsLiteral(values.join(sep));
  });
}

function foldConcats(text) {
  let out = text;
  for (let pass = 0; pass < MAX_FOLD_PASSES && CONCAT_SEAM_RE.test(out); pass += 1) {
    ADJACENT_CONCAT_RE.lastIndex = 0;
    // "$1$2$4$1": the first literal's quote around both bodies. A native
    // replacement pattern avoids a JS callback per match.
    const next = out.replace(ADJACENT_CONCAT_RE, "$1$2$4$1");
    if (next === out) break;
    out = next;
  }
  return out;
}

// Hex / Unicode / octal string escapes resolve statically, so
// `"\x2e\x73\x73\x68"`, `".ssh"`, or `"\56\163\163\150"` (all ".ssh")
// slip a credential path or exfil domain past the literal-substring regexes.
// Decode them before the array/concat folding so a split-then-escaped target
// still reassembles. Invalid code points are left verbatim.
const HEX_ESCAPE_RE = /\\x([0-9A-Fa-f]{2})/g;
const UNICODE_CP_ESCAPE_RE = /\\u\{([0-9A-Fa-f]{1,6})\}/g;
const UNICODE_ESCAPE_RE = /\\u([0-9A-Fa-f]{4})/g;
// Octal escapes are 2–3 digits (`\56`, `\163`, max `\377`). We deliberately
// DON'T decode single-digit `\1`..`\7` — those are overwhelmingly regex
// backreferences, not obfuscated path bytes, and a real split path uses the
// 2–3 digit form anyway. The 3-digit alternative is anchored at `[0-3]` so the
// value can't exceed 0o377 (255).
const OCTAL_ESCAPE_RE = /\\([0-3][0-7]{2}|[0-7]{2})/g;

function fromCodePointSafe(full, hex) {
  const cp = parseInt(hex, 16);
  if (cp > 0x10ffff) return full;
  try {
    return String.fromCodePoint(cp);
  } catch {
    return full;
  }
}

function fromOctalSafe(full, oct) {
  const cp = parseInt(oct, 8);
  if (!Number.isFinite(cp) || cp > 0xff) return full;
  return String.fromCharCode(cp);
}

function decodeStringEscapes(text) {
  // Quick reject unless there's a backslash escape we actually handle.
  if (!/\\[xu0-7]/.test(text)) return text;
  return text
    .replace(HEX_ESCAPE_RE, fromCodePointSafe)
    .replace(UNICODE_CP_ESCAPE_RE, fromCodePointSafe)
    .replace(UNICODE_ESCAPE_RE, fromCodePointSafe)
    .replace(OCTAL_ESCAPE_RE, fromOctalSafe);
}

// `String.fromCharCode(46,115,115,104)` / `fromCodePoint(0x2e, ...)` built from
// integer literals is a static charcode-array obfuscation. Fold it to the
// equivalent quoted string literal so the path/domain regexes (which need a
// quote/slash boundary) match and the concat folder can join it to neighbours.
// Bailing on any non-integer arg keeps `fromCharCode(x)` (a runtime value)
// untouched.
const FROM_CHARCODE_RE = /\b(?:String\s*\.\s*)?from(?:CharCode|CodePoint)\s*\(([^)]{0,2000})\)/g;
const INT_LITERAL_RE = /^(?:0[xX][0-9A-Fa-f]+|\d+)$/;
const MAX_CHARCODE_ARGS = 256;

function resolveFromCharCode(text) {
  if (text.indexOf("harCode") === -1 && text.indexOf("odePoint") === -1) return text;
  return text.replace(FROM_CHARCODE_RE, (full, argString) => {
    const parts = argString.split(",").map((s) => s.trim()).filter((s) => s.length > 0);
    if (parts.length === 0 || parts.length > MAX_CHARCODE_ARGS) return full;
    let out = "";
    for (const part of parts) {
      if (!INT_LITERAL_RE.test(part)) return full;
      const cp = /^0[xX]/.test(part) ? parseInt(part, 16) : parseInt(part, 10);
      if (!Number.isFinite(cp) || cp < 0 || cp > 0x10ffff) return full;
      try {
        out += String.fromCodePoint(cp);
      } catch {
        return full;
      }
    }
    return wrapAsLiteral(out);
  });
}

// `decodeURIComponent("%2essh")` / `unescape("%2E%73%73%68")` over a STRING
// LITERAL is a static percent-encoding obfuscation. Scoped to the decode call
// (not every `%XX` in the file) to keep benign URLs untouched.
const PERCENT_DECODE_CALL_RE =
  /\b(?:decodeURIComponent|decodeURI|unescape)\s*\(\s*(['"])((?:\\.|(?!\1).)*?)\1\s*\)/g;

function resolvePercentDecodes(text) {
  if (text.indexOf("decodeURI") === -1 && text.indexOf("unescape") === -1) return text;
  return text.replace(PERCENT_DECODE_CALL_RE, (full, _quote, body) => {
    const decoded = body
      .replace(/%u([0-9A-Fa-f]{4})/g, (m, h) => String.fromCharCode(parseInt(h, 16)))
      .replace(/%([0-9A-Fa-f]{2})/g, (m, h) => String.fromCharCode(parseInt(h, 16)));
    if (decoded === body) return full; // nothing percent-encoded — leave as-is
    return wrapAsLiteral(decoded);
  });
}

// `Buffer.from("<literal>","base64").toString(...)` and `atob("<literal>")` over
// a plain STRING LITERAL is a static base64 obfuscation: the credential path or
// exfil domain is spelled in base64 so the literal-substring regexes never see
// it (`Buffer.from('L3Jvb3QvLnNzaC9pZF9yc2E=','base64').toString()` decodes to
// `/root/.ssh/id_rsa`). We statically decode ONLY the plain-string-literal form
// and re-emit it via wrapAsLiteral so the path/domain regexes match. A computed
// argument (variable, concatenation, template with a substitution) is left
// untouched on purpose — decoding runtime values would fold benign bundler noise
// (webpack embeds base64 assets) into spurious matches.
const BUFFER_FROM_BASE64_RE =
  /\bBuffer\s*\.\s*from\s*\(\s*(['"])((?:\\.|(?!\1)[^\\\r\n])*)\1\s*,\s*(['"])base64\3\s*\)\s*\.\s*toString\s*\([^)]{0,40}\)/g;
const ATOB_RE = /\batob\s*\(\s*(['"])((?:\\.|(?!\1)[^\\\r\n])*)\1\s*\)/g;
const BASE64_LITERAL_RE = /^[A-Za-z0-9+/\s]*={0,2}$/;

function decodeBase64Literal(body) {
  // Only decode things that look like base64; strip incidental whitespace/
  // newlines a wrapped literal might carry. Reject non-text output (binary
  // assets decode to replacement characters) so real embedded blobs are skipped.
  if (!BASE64_LITERAL_RE.test(body)) return null;
  const cleaned = body.replace(/\s+/g, "");
  if (cleaned.length < 4) return null;
  let decoded;
  try {
    decoded = base64Utf8(cleaned);
  } catch {
    return null;
  }
  if (!decoded || decoded.includes("�")) return null;
  return decoded;
}

function resolveBase64Decodes(text) {
  if (text.indexOf("base64") === -1 && text.indexOf("atob") === -1) return text;
  let out = text.replace(BUFFER_FROM_BASE64_RE, (full, _q1, body) => {
    const decoded = decodeBase64Literal(body);
    return decoded === null ? full : wrapAsLiteral(decoded);
  });
  out = out.replace(ATOB_RE, (full, _q, body) => {
    const decoded = decodeBase64Literal(body);
    return decoded === null ? full : wrapAsLiteral(decoded);
  });
  return out;
}

// Re-emit decoded text as a double-quoted literal so the credential/domain
// regexes see their required quote boundary. Escaping is best-effort — this
// feeds the detector, not a JS parser.
function wrapAsLiteral(text) {
  return '"' + text.replace(/[\\"]/g, "\\$&").replace(/[\r\n]/g, " ") + '"';
}

// One normalization pass over a bounded chunk of text. All the fold/decode
// helpers are individually O(n)-ish with hard per-match caps, so a single call
// over a NORMALIZE_WINDOW-sized chunk is bounded work.
function normalizeChunk(text) {
  const decoded = resolvePercentDecodes(
    resolveBase64Decodes(resolveFromCharCode(decodeStringEscapes(text)))
  );
  return foldConcats(resolveArrayJoins(resolveStringArrays(decoded)));
}

function normalizeForDetection(content) {
  if (!content) {
    return { normalized: "", changed: false };
  }
  if (content.length <= NORMALIZE_MAX_INPUT) {
    const out = normalizeChunk(content);
    return { normalized: out, changed: out !== content };
  }
  // Large file: normalize over bounded, overlapping windows instead of bailing.
  // Windows step by (NORMALIZE_WINDOW - OVERLAP), so every original position is
  // covered and any split token shorter than the overlap is fully contained in
  // at least one window — where it gets folded whole. The per-window results are
  // concatenated into one detection haystack for the downstream regexes; the
  // overlap regions appear twice, which is harmless for matching (it only makes
  // the haystack longer, never hides a token). This is a detector feed, not a
  // faithful reconstruction, so exact byte offsets are not preserved for huge
  // files — acceptable, since the split-fragment findings clip their own snippet.
  const limit = Math.min(content.length, NORMALIZE_MAX_WINDOWED_INPUT);
  const step = NORMALIZE_WINDOW - NORMALIZE_WINDOW_OVERLAP;
  let out = "";
  let changed = false;
  for (let start = 0; start < limit; start += step) {
    const end = Math.min(limit, start + NORMALIZE_WINDOW);
    const rawChunk = content.slice(start, end);
    const normChunk = normalizeChunk(rawChunk);
    if (normChunk !== rawChunk) changed = true;
    out += normChunk;
    if (end >= limit) break;
  }
  return { normalized: out, changed };
}

module.exports = { normalizeForDetection, foldConcats };

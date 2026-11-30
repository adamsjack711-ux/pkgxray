"use strict";

// An envelope recognizer, not a shell interpreter or decoded-language analyzer.
// Decode only canonical literal data; never execute, inventory or return it.
const crypto = require("node:crypto");
const { TextDecoder } = require("node:util");
const LIMITS = Object.freeze({ maxReferences: 200, maxFiles: 100, maxFileBytes: 128 * 1024, maxTotalBytes: 2 * 1024 * 1024, maxStageBytes: 64 * 1024 });
function supportedLiteralStagePath(value, interpreter) {
  if (value.length > 1024 || !/^[A-Za-z0-9/._-]+$/.test(value)) return false;
  const parts = (value.startsWith("/") ? value.slice(1) : value).split("/");
  if (parts.length > 32 || new Set(parts).size !== parts.length || parts.some(part => !/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(part) || part.endsWith(".") ||
      /^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i.test(part) ||
      /^(?:credentials?|secrets?|passwords?|passwd|shadow|tokens?|private[-_]?key|id_(?:rsa|dsa|ecdsa|ed25519))(?:[._-]|$)/i.test(part))) return false;
  return interpreter === "python3" ? /\.py$/.test(value) : /\.(?:sh|bash)$/.test(value);
}
function supportedStageVariable(name) {
  // A positive namespace avoids claiming an exhaustive list of special shell
  // variables. Inherited state/readonly bindings remain unverified even here.
  return name.length <= 64 && /^(?:stage_|script_)[A-Za-z0-9_]+$/.test(name);
}
function inspectShellStage(file, text, interpreter) {
  const result = (status, reason) => ({ status, reason, matches: [] });
  if (typeof file !== "string" || !/\.(?:sh|bash)$/.test(file) || /(?:^|\/)(?:docs?|examples?|tests?|fixtures?)(?:\/|$)/i.test(file) || !["shell", "direct"].includes(interpreter)) return result("excluded", "not-referenced-shell");
  if (typeof text !== "string") return result("abstained", "unsupported-text");
  if (text.length > LIMITS.maxFileBytes || Buffer.byteLength(text) > LIMITS.maxFileBytes) return result("budget", "file-byte-budget");
  if (/[^\x09\x0a\x0d\x20-\x7e]|\r(?!\n)/.test(text)) return result("abstained", "unsupported-text");
  const lines = text.split(/\r?\n/);
  const shebang = /^#![ \t]*\/(?:usr\/bin\/|bin\/)(?:ba)?sh[ \t]*$/.test(lines[0]);
  if (interpreter === "direct" && !shebang) return result("abstained", "direct-shell-identity-unresolved");
  if (lines[0].startsWith("#!") && !shebang) return result("abstained", "unsupported-shebang");
  const commands = []; let offset = 0, seenOptions = false;
  for (let n = 0; n < lines.length; n++) {
    const line = lines[n].trim();
    if (line && !line.startsWith("#")) {
      if (/^set[ \t]+-(?:e|u|eu|ue)$/.test(line) && !seenOptions && commands.length === 0) seenOptions = true;
      else if (commands.length < 3) commands.push({ text: line, index: offset + lines[n].indexOf(line) });
      else return result("abstained", "unsupported-whole-file-syntax");
    }
    offset += lines[n].length + (text[offset + lines[n].length] === "\r" ? 2 : 1);
  }
  // Match source spelling only. Staged forms request a write and a later
  // interpreter operand with the same literal path or named quoted parameter.
  // They do not establish a shared physical file or runtime binding.
  let match, stageInterpreter, pathname, envelopeKind;
  if (commands.length === 1) {
    match = /^printf[ \t]+'%s'[ \t]+'([A-Za-z0-9+/]+={0,2})'[ \t]*\|[ \t]*base64[ \t]+(?:--decode|-d)[ \t]*\|[ \t]*(sh|bash|python3)[ \t]*$/.exec(commands[0].text);
    if (match) { stageInterpreter = match[2]; envelopeKind = "pipeline"; }
  } else if (commands.length === 2) {
    match = /^printf[ \t]+'%s'[ \t]+'([A-Za-z0-9+/]+={0,2})'[ \t]*\|[ \t]*base64[ \t]+(?:--decode|-d)[ \t]*>[ \t]*'([^'\r\n]+)'$/.exec(commands[0].text);
    const invocation = /^(sh|bash|python3)[ \t]+'([^'\r\n]+)'$/.exec(commands[1].text);
    if (match && invocation && match[2] === invocation[2] && supportedLiteralStagePath(match[2], invocation[1])) {
      stageInterpreter = invocation[1]; pathname = match[2]; envelopeKind = "file-staged-literal-path";
    }
  } else if (commands.length === 3) {
    const assignment = /^([A-Za-z_][A-Za-z0-9_]*)='([^'\r\n]+)'$/.exec(commands[0].text);
    match = /^printf[ \t]+'%s'[ \t]+'([A-Za-z0-9+/]+={0,2})'[ \t]*\|[ \t]*base64[ \t]+(?:--decode|-d)[ \t]*>[ \t]*"(?:\$([A-Za-z_][A-Za-z0-9_]*)|\$\{([A-Za-z_][A-Za-z0-9_]*)\})"$/.exec(commands[1].text);
    const invocation = /^(sh|bash|python3)[ \t]+"(?:\$([A-Za-z_][A-Za-z0-9_]*)|\$\{([A-Za-z_][A-Za-z0-9_]*)\})"$/.exec(commands[2].text);
    if (assignment && supportedStageVariable(assignment[1]) && match && invocation &&
        (match[2] || match[3]) === assignment[1] && (invocation[2] || invocation[3]) === assignment[1] &&
        supportedLiteralStagePath(assignment[2], invocation[1])) {
      stageInterpreter = invocation[1]; pathname = assignment[2]; envelopeKind = "file-staged-quoted-variable";
    }
  }
  if (!match || !envelopeKind) return result("abstained", "unsupported-stage-envelope");
  const index = commands[0].index;
  if (match[1].length > Math.ceil(LIMITS.maxStageBytes / 3) * 4) return result("budget", "stage-byte-budget");
  const bytes = Buffer.from(match[1], "base64");
  if (!bytes.length || bytes.toString("base64") !== match[1]) return result("abstained", "noncanonical-base64");
  if (bytes.length > LIMITS.maxStageBytes) return result("budget", "stage-byte-budget");
  try { new TextDecoder("utf-8", { fatal: true }).decode(bytes); } catch { return result("abstained", "non-utf8-stage"); }
  if (bytes.includes(0)) return result("abstained", "binary-stage");
  return { status: "matched", matches: [{ file, index, line: text.slice(0, index).split("\n").length,
    interpreter: stageInterpreter, envelopeKind, ...(pathname === undefined ? {} : { pathnameSha256: crypto.createHash("sha256").update(pathname).digest("hex") }), decodedBytes: bytes.length, decodedSha256: crypto.createHash("sha256").update(bytes).digest("hex") }] };
}
function inspectShellStages(sourceFiles, references = []) {
  const matches = [], statuses = { matched: 0, abstained: 0, excluded: 0, budget: 0 }, envelopeCounts = { pipeline: 0, fileStaged: 0 }, selected = new Map();
  let files = 0, bytes = 0, quotedVariableStages = 0;
  // Only collector-resolved shell candidates, never arbitrary .sh inventory.
  const edges = Array.isArray(references) ? references : [];
  // A later role conflict must not disappear behind a prefix admission limit.
  for (const edge of edges.length > LIMITS.maxReferences ? [] : edges) if (edge?.kind === "composite-script" && edge.status === "collected" && typeof edge.target === "string") {
    if (!selected.has(edge.target)) selected.set(edge.target, new Set());
    selected.get(edge.target).add(edge.interpreter);
  }
  for (const [file, roles] of selected) {
    if (!Object.hasOwn(sourceFiles, file) || roles.size !== 1) { statuses.excluded++; continue; }
    const text = sourceFiles[file], interpreter = [...roles][0];
    if (!["shell", "direct"].includes(interpreter)) { statuses.excluded++; continue; }
    const size = typeof text === "string" && text.length <= LIMITS.maxFileBytes ? Buffer.byteLength(text) : LIMITS.maxFileBytes + 1;
    if (files >= LIMITS.maxFiles || size > LIMITS.maxFileBytes || bytes + size > LIMITS.maxTotalBytes) { statuses.budget++; continue; }
    files++; bytes += size;
    const result = inspectShellStage(file, text, interpreter); statuses[result.status]++; matches.push(...result.matches);
    for (const match of result.matches) {
      envelopeCounts[match.envelopeKind === "pipeline" ? "pipeline" : "fileStaged"]++;
      if (match.envelopeKind === "file-staged-quoted-variable") quotedVariableStages++;
    }
  }
  return { matches, coverage: { complete: false, scope: "referenced-literal-base64-interpreter-envelope", filesReadForSignals: files,
    bytesReadForSignals: bytes, referenceLimitReached: edges.length > LIMITS.maxReferences, statusCounts: statuses, envelopeCounts, quotedVariableStages, limits: LIMITS, decodedSourceReturned: false, decodedBehaviorModeled: false, runtimeBindingsVerified: false } };
}
function publicShellStageCoverage(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  const count = (n, max = Number.MAX_SAFE_INTEGER) => Number.isSafeInteger(n) && n >= 0 && n <= max ? n : null;
  const statusCounts = Object.fromEntries(["matched", "abstained", "excluded", "budget"].map(key => [key, count(value.statusCounts?.[key], ["matched", "abstained"].includes(key) ? LIMITS.maxFiles : LIMITS.maxReferences)]));
  const filesReadForSignals = count(value.filesReadForSignals, LIMITS.maxFiles);
  let envelopeCounts = { pipeline: count(value.envelopeCounts?.pipeline, LIMITS.maxFiles), fileStaged: count(value.envelopeCounts?.fileStaged, LIMITS.maxFiles) };
  if (filesReadForSignals === null || statusCounts.matched === null || statusCounts.matched > filesReadForSignals ||
      envelopeCounts.pipeline === null || envelopeCounts.fileStaged === null || envelopeCounts.pipeline + envelopeCounts.fileStaged !== statusCounts.matched) {
    envelopeCounts = { pipeline: null, fileStaged: null };
  }
  return { complete: false, scope: "referenced-literal-base64-interpreter-envelope", filesReadForSignals,
    bytesReadForSignals: count(value.bytesReadForSignals, LIMITS.maxTotalBytes),
    referenceLimitReached: value.referenceLimitReached === true,
    statusCounts, envelopeCounts, quotedVariableStages: envelopeCounts.fileStaged === null ? null : count(value.quotedVariableStages, envelopeCounts.fileStaged),
    limits: { ...LIMITS }, decodedSourceReturned: false, decodedBehaviorModeled: false, runtimeBindingsVerified: false };
}
module.exports = { inspectShellStage, inspectShellStages, publicShellStageCoverage, LIMITS };

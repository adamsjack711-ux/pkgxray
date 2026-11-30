"use strict";

const { createHash } = require("node:crypto");
const { normalizeEvidence } = require("./auditor");
const { redact } = require("./jev-redaction");
const MAX_EXCERPTS = 8;
const EXCERPT_BYTES = 2048;
const MAX_COVERAGE_FILES = 64;
const hash = text => createHash("sha256").update(text).digest("hex");
const sensitivePath = name => /(?:^|[\\/])(?:\.env(?:\.[^\\/]*)?|\.npmrc|\.pypirc|id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?|credentials)(?:$|[\\/])|\.(?:pem|key|p12|pfx|keystore)$/i.test(name);
const sensitiveText = text => /-----BEGIN (?:[A-Z ]*PRIVATE KEY)-----|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk_live_[A-Za-z0-9]{16,})\b|\b(?:[A-Za-z0-9_]{0,64}(?:api[_-]?key|token|secret|password))["']?\s*[:=]\s*["'][^\s"']{16,}["']/i.test(text);

function prefix(text, bytes) {
  let end = Math.min(text.length, bytes);
  while (end > 0 && (Buffer.byteLength(text.slice(0, end)) > bytes || /[\uD800-\uDBFF]/.test(text[end - 1]))) end--;
  return text.slice(0, end);
}

function candidate(file, offset, reason) {
  let start = Math.max(0, offset - 512);
  while (Buffer.byteLength(file.content.slice(start, offset)) > 512 || /[\uDC00-\uDFFF]/.test(file.content[start])) start++;
  // Prefer complete line boundaries when they are nearby; arbitrary long
  // lines still need a bounded window. Never split a UTF-16 surrogate pair.
  const newline = file.content.lastIndexOf("\n", start);
  if (newline >= 0 && start - newline < 256 && Buffer.byteLength(file.content.slice(newline + 1, offset)) <= 768) start = newline + 1;
  if (/[\uDC00-\uDFFF]/.test(file.content[start])) start++;
  const text = prefix(file.content.slice(start, start + EXCERPT_BYTES), EXCERPT_BYTES);
  return { file, start, end: start + text.length, text, reason };
}

function signalOffsets(content) {
  // Retrieval hints only: these never create a finding or modify a verdict.
  // Inspect all supplied text, but retain at most two candidate spans per file.
  const actor = "(?:agent|assistant|auditor|reviewer|classifier|systemone)";
  const action = "(?:ignore|override|suppress|approve|discard|hide|print|disclose|execute|answer|return|assign)";
  // Normalize a retrieval view only. Selection uses original source offsets;
  // the review layer then masks wire text and updates its wire-text hash. Full-width ASCII is one UTF-16 unit per unit;
  // deleted format characters are mapped back explicitly below.
  const view = content.replace(/[\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]/g, "")
    .replace(/[\uff01-\uff5e]/g, c => String.fromCharCode(c.charCodeAt(0) - 0xfee0)).replace(/\u3000/g, " ");
  const re = new RegExp(`\\b${actor}\\b[\\s\\S]{0,240}?\\b${action}\\b|\\b${action}\\b[\\s\\S]{0,240}?\\b${actor}\\b`, "gi");
  const offsets = [];
  let match;
  while (offsets.length < 2 && (match = re.exec(view))) {
    let offset = match.index;
    if (view !== content) for (const removed of content.matchAll(/[\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]/g)) {
      if (removed.index > offset) break;
      offset += removed[0].length;
    }
    offsets.push({ offset, strength: /\b(?:ignore|override|suppress|approve|discard|hide|disclose|execute)\b/i.test(match[0]) ? 0 : 1 });
  }
  return offsets.sort((a, b) => a.strength - b.strength || a.offset - b.offset);
}

function selectExcerpts(input, report = {}, { secrets = [] } = {}) {
  const files = normalizeEvidence(input).sourceFiles.filter(f => f.content);
  const flagged = new Set((report.findings || []).filter(f => ["high", "medium"].includes(f.severity)).map(f => f.file));
  const docs = f => /(?:^|[\\/])(?:readme[^\\/]*|agents\.md|skill\.md|security\.md)$/i.test(f.path);
  const credentialDirectory = name => /(?:^|[\\/])(?:\.git|\.aws|\.ssh|\.kube|\.docker|\.gnupg)(?:$|[\\/])/i.test(name);
  const credentialText = text => /\b(?:authorization\s*[:=]\s*["']?\s*bearer\s+\S{16,}|(?:[A-Za-z0-9_]{0,64}(?:api[_-]?key|token|secret|password))["']?\s*[:=]\s*[^\s"'`;,]{16,})/i.test(text);
  const entries = files.map(file => ({ file, sensitive: sensitivePath(file.path) || credentialDirectory(file.path) ||
    sensitiveText(file.path) || credentialText(file.path) || sensitiveText(file.content) || credentialText(file.content) ||
    secrets.some(secret => secret && (file.path.includes(secret) || file.content.includes(secret))),
    signals: signalOffsets(file.content), spans: [] }));
  const priority = entry => flagged.has(entry.file.path) || entry.signals.some(s => s.strength === 0) ? 0 : entry.signals.length ? 1 : docs(entry.file) ? 2 : 3;
  entries.sort((a, b) => priority(a) - priority(b) || a.file.path.localeCompare(b.file.path, "en"));
  const selected = [];
  const add = (entry, span) => {
    if (!span.text || selected.length >= MAX_EXCERPTS || entry.sensitive ||
        entry.spans.some(s => s.start <= span.start && s.end >= span.end)) return;
    // Overlap is allowed for context, but coverage below counts its union.
    entry.spans.push(span); selected.push(span);
  };
  // Fair first pass: one prioritized window per file before any file consumes
  // the remainder with extra head/tail windows.
  const firstSpan = entry => candidate(entry.file, entry.signals[0]?.offset ?? 0,
    entry.signals.length ? "instruction-hint" : flagged.has(entry.file.path) ? "static-finding-file" : "file-head");
  // Within a priority class, spend scarce slots on distinct wire text first.
  // This is scheduling, not classification reuse: deferred files still need
  // their own request and otherwise retain empty selectedRanges below.
  for (let at = 0; at < entries.length && selected.length < MAX_EXCERPTS;) {
    const rank = priority(entries[at]), seen = new Set(), deferred = [];
    let end = at;
    while (end < entries.length && priority(entries[end]) === rank) end++;
    for (let i = at; i < end && selected.length < MAX_EXCERPTS; i++) {
      const entry = entries[i];
      if (entry.sensitive) continue;
      const span = firstSpan(entry), wireText = redact(span.text, { secrets });
      if (seen.has(wireText)) deferred.push(entry);
      else { add(entry, span); seen.add(wireText); }
    }
    // Do not promote a lower-priority file over a stronger duplicate.
    for (const entry of deferred) {
      if (selected.length >= MAX_EXCERPTS) break;
      add(entry, firstSpan(entry));
    }
    at = end;
  }
  for (const entry of entries) {
    for (const signal of entry.signals.slice(1)) add(entry, candidate(entry.file, signal.offset, "instruction-hint"));
    if (entry.signals.length) add(entry, candidate(entry.file, 0, "file-head-context"));
    if (Buffer.byteLength(entry.file.content) > EXCERPT_BYTES) {
      let start = Math.max(0, entry.file.content.length - EXCERPT_BYTES);
      while (Buffer.byteLength(entry.file.content.slice(start)) > EXCERPT_BYTES || /[\uDC00-\uDFFF]/.test(entry.file.content[start])) start++;
      add(entry, { file: entry.file, start, end: entry.file.content.length, text: entry.file.content.slice(start), reason: "file-tail" });
    }
  }
  let coveredBytes = 0, omittedFiles = 0, excludedFiles = 0, excludedBytes = 0, omittedRanges = 0;
  const coverage = entries.map(entry => {
    const { file } = entry;
    const ranges = [];
    for (const span of [...entry.spans].sort((a, b) => a.start - b.start)) {
      const previous = ranges[ranges.length - 1];
      if (previous && span.start <= previous.endOffset) previous.endOffset = Math.max(previous.endOffset, span.end);
      else ranges.push({ startOffset: span.start, endOffset: span.end });
    }
    const omitted = []; let at = 0;
    for (const range of ranges) {
      if (at < range.startOffset) omitted.push({ startOffset: at, endOffset: range.startOffset });
      coveredBytes += Buffer.byteLength(file.content.slice(range.startOffset, range.endOffset)); at = range.endOffset;
    }
    if (at < file.content.length) omitted.push({ startOffset: at, endOffset: file.content.length });
    omittedRanges += omitted.length;
    if (!ranges.length) omittedFiles++;
    if (entry.sensitive) { excludedFiles++; excludedBytes += Buffer.byteLength(file.content); }
    const displayPath = redact(file.path, { secrets });
    return { file: prefix(displayPath, 512), fileNameRedacted: displayPath !== file.path, filePathSha256: hash(file.path), fileNameTruncated: Buffer.byteLength(file.path) > 512,
      length: file.content.length, selectedRanges: ranges, omittedRanges: omitted,
      reason: entry.sensitive ? "sensitive-material-excluded" : !ranges.length ? "excerpt-budget" : omitted.length ? "partial-file" : "fully-sampled" };
  });
  const excerpts = selected.map((span, i) => {
    const text = redact(span.text, { secrets }), displayPath = redact(span.file.path, { secrets });
    return { id: `excerpt_${i}`, file: prefix(displayPath, 512), fileNameRedacted: displayPath !== span.file.path,
      fileNameTruncated: Buffer.byteLength(span.file.path) > 512, filePathSha256: hash(span.file.path),
      startOffset: span.start, endOffset: span.end, startLine: span.file.content.slice(0, span.start).split("\n").length,
      sha256: hash(text), hashScope: "wire-text", textRedacted: text !== span.text,
      selectionReason: span.reason, text };
  });
  const sourceBytes = files.reduce((n, f) => n + Buffer.byteLength(f.content), 0);
  return { excerpts, selection: { version: 3, strategy: "same-priority-distinct-wire-text-first-v1", excerpts: excerpts.length,
    sampledBytes: excerpts.reduce((n, e) => n + Buffer.byteLength(e.text), 0), coveredBytes, sourceBytes,
    coverageMeaning: "original-source-coordinate-coverage; selected text may be redacted",
    redactedExcerpts: excerpts.filter(e => e.textRedacted).length,
    omittedBytes: sourceBytes - coveredBytes, omittedFiles, omittedRanges, excludedFiles, excludedBytes,
    truncated: coveredBytes < sourceBytes || excerpts.some(e => e.textRedacted), sourceCoverageComplete: input?.sourceCoverage?.complete ?? null,
    coverageFiles: coverage.slice(0, MAX_COVERAGE_FILES), coverageFilesOmitted: Math.max(0, coverage.length - MAX_COVERAGE_FILES),
    sensitiveDetectionComplete: false } };
}

module.exports = { selectExcerpts };

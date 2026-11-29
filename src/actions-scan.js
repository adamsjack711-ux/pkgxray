"use strict";

// Experimental, bounded workflow inspection, not a YAML interpreter or a
// transitive audit of referenced actions. Unsupported syntax stays visible.
const fs = require("node:fs/promises");
const constants = require("node:fs").constants;
const path = require("node:path");
const { TextDecoder } = require("node:util");
const { auditEvidence, decideVerdict, normalizeEvidence, computeRiskBands } = require("./auditor");
const { authorizationFor } = require("./approval-policy");
const DEFAULT_LIMITS = Object.freeze({ maxFiles: 100, maxFileBytes: 256 * 1024, maxTotalBytes: 4 * 1024 * 1024 });

function finding(file, line, category, rationale, snippet, severity = "medium") {
  return { file, line, category, severity, rationale, snippet: snippet.slice(0, 512) };
}

// Parse a single-line YAML scalar without treating # inside quotes as comment.
// Other YAML constructs are deliberately unsupported, rather than guessed.
function scalar(raw) {
  raw = raw.trim();
  if (!raw || /^[>|[\]{}&*!]/.test(raw)) return null;
  if (raw[0] === '"') {
    const match = raw.match(/^"(?:[^"\\]|\\.)*"/);
    if (!match || !/^\s*(?:#.*)?$/.test(raw.slice(match[0].length))) return null;
    try { return JSON.parse(match[0]); } catch { return null; }
  }
  if (raw[0] === "'") {
    const match = raw.match(/^'(?:[^']|'')*'/);
    if (!match || !/^\s*(?:#.*)?$/.test(raw.slice(match[0].length))) return null;
    return match[0].slice(1, -1).replace(/''/g, "'");
  }
  return raw.replace(/\s+#.*$/, "").trim();
}

function inspectUses(file, line, value, findings) {
  if (value.includes("${{")) {
    findings.push(finding(file, line, "actions-unresolved-reference", "An action reference contains an expression; its source could not be resolved statically.", value));
  } else if (value.startsWith("./")) {
    findings.push(finding(file, line, "actions-local-source", "This local action or reusable workflow is not recursively inspected by this workflow scan.", value, "info"));
  } else if (value.startsWith("docker://")) {
    if (!/^docker:\/\/[^\s@]+@sha256:[a-f0-9]{64}$/i.test(value)) {
      findings.push(finding(file, line, "actions-unpinned-container", "The Docker action is not pinned to a SHA-256 image digest. Tags can change without a workflow edit.", value));
    }
  } else if (/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.\/-]+)?@[a-f0-9]{40}$/i.test(value)) {
    // Immutable identity is not evidence of harmless behavior or repo ownership.
  } else if (/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.\/-]+)?@[^\s]+$/.test(value)) {
    findings.push(finding(file, line, "actions-unpinned-reference", "This action or reusable workflow uses a mutable tag, branch, or short commit reference instead of a full 40-character commit SHA.", value));
  } else {
    findings.push(finding(file, line, "actions-unresolved-reference", "The action reference is not a recognized local, Docker, or owner/repository@ref form.", value));
  }
}

function inspectRun(file, line, script, findings) {
  // A known untrusted event field inserted directly into run source can become
  // shell/program syntax. Passing it through env instead is a benign neighbor.
  if (/\$\{\{\s*github\.event\.(?:issue|pull_request|comment|review|discussion)\.(?:title|body)|\$\{\{\s*github\.head_ref\b/.test(script)) {
    findings.push(finding(file, line, "actions-script-injection", "An attacker-controlled event field is interpolated directly into run source. Pass it through an environment variable and quote its use instead.", script, "high"));
  }
  if (/^\s*(?:curl|wget)\s+[^\n]*\|\s*(?:sh|bash|zsh|python\d*)\b/m.test(script)) {
    findings.push(finding(file, line, "actions-remote-execution", "This run step pipes downloaded content directly into an interpreter. The downloaded bytes are not part of this scan.", script));
  }
}

function inspectGithubActions(sourceFiles, suppliedCoverage = {}) {
  const findings = [], reasons = new Set(suppliedCoverage.reasons || []);
  // Source collection and semantic coverage are separate. No result from this
  // first slice authorizes executing workflows, even if all YAML was read.
  reasons.add("Workflow execution, referenced action code, container contents and downloaded scripts are not fully modeled");
  let references = 0, runSteps = 0;
  for (const [file, content] of Object.entries(sourceFiles)) {
    const lines = content.split(/\r?\n/), stack = [];
    let block = null;
    const flush = () => { if (block?.run) { runSteps++; inspectRun(file, block.line, block.lines.join("\n"), findings); } block = null; };
    for (let index = 0; index < lines.length; index++) {
      const text = lines[index];
      if (/^\s*(?:#.*)?$/.test(text)) { if (block) block.lines.push(text); continue; }
      const indent = text.match(/^ */)[0].length;
      if (block && indent > block.indent) { block.lines.push(text); continue; }
      flush();
      if (/^ *\t/.test(text)) { reasons.add(`${file}:${index + 1}: tab indentation is unsupported`); continue; }
      if (/^\s*(?:---|\.\.\.)\s*$/.test(text)) { reasons.add(`${file}:${index + 1}: document markers require YAML review`); continue; }
      const entry = text.match(/^( *)(-\s+)?(?:([A-Za-z_][\w-]*)|'([^']+)'|"([^"\\]+)")\s*:\s*(.*)$/);
      if (!entry) { reasons.add(`${file}:${index + 1}: YAML syntax outside the supported block-mapping subset`); continue; }
      const effectiveIndent = indent + (entry[2] ? entry[2].length : 0);
      while (stack.length && stack[stack.length - 1].indent >= effectiveIndent) stack.pop();
      const key = entry[3] || entry[4] || entry[5], raw = entry[6];
      const ancestors = stack.map(node => node.key);
      const job = ancestors.length === 2 && ancestors[0] === "jobs";
      const step = ancestors.includes("steps") && ancestors[0] === "jobs";
      if (/^[>|][1-9+-]*(?:\s+#.*)?$/.test(raw)) {
        block = { indent: effectiveIndent, line: index + 1, run: key === "run" && step, lines: [] };
        if (key === "uses" || key === "permissions") reasons.add(`${file}:${index + 1}: multiline ${key} scalar is unsupported`);
      } else if (raw.trim()) {
        const value = scalar(raw);
        if (value === null) reasons.add(`${file}:${index + 1}: complex YAML scalar/flow/alias is unsupported`);
        else if (key === "uses" && (job || step)) { references++; inspectUses(file, index + 1, value, findings); }
        else if (key === "run" && step) { runSteps++; inspectRun(file, index + 1, value, findings); }
        else if (key === "permissions" && value === "write-all" && (ancestors.length === 0 || job)) {
          findings.push(finding(file, index + 1, "actions-excessive-permissions", "write-all grants every available GITHUB_TOKEN permission at this scope. Review whether specific permissions would suffice.", raw));
        }
      }
      stack.push({ key, indent: effectiveIndent });
    }
    flush();
  }
  const sourceCoverage = { ...suppliedCoverage, complete: false, behavioralScope: "github-actions-block-mapping-subset", reasons: [...reasons] };
  const evidence = { packageName: "GitHub Actions workflows", ecosystem: "GitHubActions", sourceFiles, sourceCoverage };
  const report = auditEvidence(evidence);
  // npm registry/manifest completeness does not describe this local workflow
  // scan. Retain neutral text findings and the explicit workflow coverage hold.
  report.findings = report.findings.filter(f => !["missing-package-json", "missing-metadata"].includes(f.category)).concat(findings);
  report.verdict = decideVerdict(report.findings, normalizeEvidence(evidence));
  report.riskBands = computeRiskBands(report.findings);
  const counts = { references, runSteps, workflows: Object.keys(sourceFiles).length };
  report.summary = `Experimental GitHub Actions scan: ${report.verdict.toUpperCase()}; ${counts.workflows} workflow(s), ${references} action reference(s), ${runSteps} run step(s). Referenced code and runtime behavior require review.`;
  // Package-reputation grades are inapplicable to this specialized scan.
  report.grade = "N/A"; report.score = null; report.parameters = {};
  return { schemaVersion: 1, kind: "github-actions", report, sourceFiles, sourceCoverage, counts,
    assessment: { authorization: authorizationFor(report, { sourceCoverage }), sourceComplete: false }, allowed: false };
}

async function scanGithubActions(projectPath, options = {}) {
  if (![undefined, "preview", "live"].includes(options.jevReview)) throw new Error("jevReview must be preview or live");
  const limits = { ...DEFAULT_LIMITS };
  for (const key of Object.keys(limits)) if (options[key] !== undefined) {
    if (!Number.isSafeInteger(options[key]) || options[key] < 1 || options[key] > limits[key]) throw new Error(`${key} must be a positive integer within the scanner limit`);
    limits[key] = options[key];
  }
  options.signal?.throwIfAborted();
  const requested = path.resolve(projectPath);
  if (!(await fs.lstat(requested)).isDirectory()) throw new Error("Project root must be a real directory, not a symlink");
  const root = await fs.realpath(requested);
  const sourceFiles = Object.create(null), reasons = [];
  let totalBytes = 0, skippedFiles = 0;
  const workflows = path.join(root, ".github", "workflows");
  try {
    for (const directory of [path.join(root, ".github"), workflows]) {
      if (!(await fs.lstat(directory)).isDirectory()) throw new Error("Workflow directory must not be a symlink or special file");
    }
    const directory = await fs.opendir(workflows);
    let entries = 0;
    try {
      for await (const entry of directory) {
        options.signal?.throwIfAborted();
        if (++entries > 1000) { reasons.push("Workflow directory inventory limit reached"); break; }
        if (!/\.ya?ml$/i.test(entry.name)) continue;
        const file = `.github/workflows/${entry.name}`;
        if (!entry.isFile()) { reasons.push(`${file}: links and special files are not inspected`); skippedFiles++; continue; }
        if (Object.keys(sourceFiles).length >= limits.maxFiles || totalBytes >= limits.maxTotalBytes) { reasons.push("Workflow source budget exhausted"); skippedFiles++; continue; }
        const handle = await fs.open(path.join(workflows, entry.name), constants.O_RDONLY | (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0));
        try {
          const stat = await handle.stat();
          const absolute = path.join(workflows, entry.name), current = await fs.lstat(absolute);
          if (await fs.realpath(absolute) !== absolute || current.dev !== stat.dev || current.ino !== stat.ino) { reasons.push(`${file}: source traversed a link or changed during collection`); skippedFiles++; continue; }
          const cap = Math.min(limits.maxFileBytes, limits.maxTotalBytes - totalBytes);
          if (!stat.isFile() || stat.size > cap) { reasons.push(`${file}: oversized or non-regular workflow was omitted`); skippedFiles++; continue; }
          const buffer = Buffer.alloc(cap + 1);
          let read = 0;
          while (read < buffer.length) { const chunk = await handle.read(buffer, read, buffer.length - read, read); if (!chunk.bytesRead) break; read += chunk.bytesRead; }
          const after = await handle.stat();
          if (await fs.realpath(absolute) !== absolute || after.size !== stat.size || after.mtimeMs !== stat.mtimeMs || after.ctimeMs !== stat.ctimeMs) { reasons.push(`${file}: workflow changed during collection`); skippedFiles++; continue; }
          if (read > cap || read !== stat.size) { reasons.push(`${file}: workflow changed or exceeded budget while reading`); skippedFiles++; continue; }
          try { sourceFiles[file] = new TextDecoder("utf-8", { fatal: true }).decode(buffer.subarray(0, read)); }
          catch { reasons.push(`${file}: workflow is not valid UTF-8`); skippedFiles++; continue; }
          totalBytes += read;
        } finally { await handle.close(); }
      }
    } finally { await directory.close().catch(() => {}); }
  } catch (error) {
    if (options.signal?.aborted) throw error;
    // Missing workflows and filesystem failures are explicit scan limitations.
    reasons.push(error.code === "ENOENT" ? "No .github/workflows directory found" : "Workflow directory or file could not be read safely");
  }
  if (!Object.keys(sourceFiles).length) reasons.push("No workflow source files were inspected");
  const result = inspectGithubActions(sourceFiles, { complete: false, scannedFiles: Object.keys(sourceFiles).length, skippedFiles, scannedBytes: totalBytes, reasons });
  if (options.jevReview) {
    const { reviewWithJev } = require("./jev-review");
    result.jevReview = await reviewWithJev({ sourceFiles, sourceCoverage: result.sourceCoverage }, result.report,
      { ...options.jevOptions, dryRun: options.jevReview === "preview", signal: options.signal });
  }
  return result;
}

module.exports = { scanGithubActions, inspectGithubActions, DEFAULT_LIMITS };

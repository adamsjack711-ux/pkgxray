"use strict";

const fs = require("node:fs/promises");
const constants = require("node:fs").constants;
const path = require("node:path");
const { TextDecoder } = require("node:util");
const { auditEvidence, decideVerdict, computeRiskBands, normalizeEvidence, gradeEvidence } = require("./auditor");
const { authorizationFor } = require("./approval-policy");
const { classifyCommand } = require("./skill-command-refs");
const MANIFEST = /(?:^|\/)(?:plugin|hooks|mcp|\.mcp|settings(?:\.local)?)\.json$/i;

// Local skill/plugin snapshots only. Never loads a plugin, resolves remote
// references, executes hooks, or follows package-controlled filesystem links.
const SKIP_DIRS = new Set([".git", "node_modules", ".aws", ".ssh", ".kube", ".docker", ".gnupg"]);
// XML schemas/templates are inspected as bounded UTF-8 text only. No XML
// parser, external entity expansion, schema validation or import resolution runs.
const TEXT = /\.(?:md|rst|txt|json|ya?ml|toml|xml|xsd|[cm]?[jt]sx?|py|sh|bash|zsh|ps1|rb|go|rs|pth|start)$/i;
const INSTRUCTION = /(?:^|\/)(?:SKILL|AGENTS|CLAUDE|GEMINI)\.md$/i;
const SECRET_PATH = /(?:^|\/)(?:\.env(?:\.[^/]*)?|\.npmrc|\.pypirc|credentials|id_(?:rsa|dsa|ecdsa|ed25519))(?:$|\/)|\.(?:pem|key|p12|pfx|keystore)$/i;
const utf8 = new TextDecoder("utf-8", { fatal: true });
const within = (root, target) => {
  const relative = path.relative(root, target);
  return relative === "" || (!relative.startsWith(`..${path.sep}`) && relative !== ".." && !path.isAbsolute(relative));
};
function limit(value, fallback, ceiling) {
  if (value === undefined) return fallback;
  if (!Number.isSafeInteger(value) || value < 1 || value > ceiling) throw new Error("Invalid skill scan resource limit");
  return value;
}

async function scanAgentSkills(projectPath, options = {}) {
  if (typeof projectPath !== "string" || !projectPath || projectPath.includes("\0")) throw new Error("Skill scan requires a local directory");
  if (options.jevReview !== undefined && !["preview", "live"].includes(options.jevReview)) throw new Error("jevReview must be preview or live");
  options.signal?.throwIfAborted();
  const root = path.resolve(projectPath);
  if (!(await fs.lstat(root)).isDirectory()) throw new Error("Skill scan root must be a directory, not a link");
  const canonicalRoot = await fs.realpath(root);
  if (options.expectedRootPath !== undefined && canonicalRoot !== options.expectedRootPath) throw new Error("Canonical source root changed before collection");
  if (canonicalRoot !== root) throw new Error("Skill scan root must not traverse filesystem links");
  const maxEntries = limit(options.maxEntries, 5000, 20000);
  const maxFiles = limit(options.maxFiles, 300, 1000);
  const maxFileBytes = limit(options.maxFileBytes, 256 * 1024, 5 * 1024 * 1024);
  const maxTotalBytes = limit(options.maxTotalBytes, 8 * 1024 * 1024, 32 * 1024 * 1024);
  const sourceFiles = Object.create(null), gaps = new Set(), manifestFindings = [];
  const coverage = { complete: true, behavioralScope: "agent-instructions-and-bundled-source", scannedFiles: 0,
    inventoryFiles: 0, skippedFiles: 0, truncatedFiles: 0, excludedFiles: 0, scannedBytes: 0, reasons: [] };
  const pending = [root], files = [], blockedPaths = new Map();
  let entries = 0;
  for (let cursor = 0; cursor < pending.length; cursor++) {
    options.signal?.throwIfAborted();
    const directory = pending[cursor];
    const stat = await fs.lstat(directory);
    if (!stat.isDirectory() || await fs.realpath(directory) !== directory || !within(root, directory)) {
      gaps.add("A directory changed or traversed a filesystem link during inventory"); continue;
    }
    const listing = await fs.opendir(directory);
    for await (const entry of listing) {
      if (++entries > maxEntries) { gaps.add(`Inventory entry limit (${maxEntries}) reached`); break; }
      const absolute = path.join(directory, entry.name), relative = path.relative(root, absolute).split(path.sep).join("/");
      if (/[\x00-\x1f\x7f]/.test(relative)) { gaps.add("Unsupported control characters in a source path"); coverage.skippedFiles++; continue; }
      if (entry.isSymbolicLink()) { blockedPaths.set(relative, "Filesystem link is not followed"); gaps.add(`Filesystem link was not inspected: ${relative}`); coverage.skippedFiles++; continue; }
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) { blockedPaths.set(relative, "Excluded dependency or credential directory"); coverage.excludedFiles++; gaps.add(`Excluded directory was not inspected: ${relative}`); }
        else pending.push(absolute);
      } else if (entry.isFile()) {
        coverage.inventoryFiles++;
        if (SECRET_PATH.test(relative)) { blockedPaths.set(relative, "Sensitive source path is excluded"); coverage.excludedFiles++; continue; }
        files.push({ absolute, relative });
      } else { blockedPaths.set(relative, "Special filesystem entry is not read"); gaps.add(`Special filesystem entry was not inspected: ${relative}`); coverage.skippedFiles++; }
    }
    if (entries > maxEntries) break;
  }
  // Instructions get first access to the bounded read budget; nested skills
  // and plugin scripts remain candidates regardless of their directory names.
  files.sort((a, b) => Number(INSTRUCTION.test(b.relative)) - Number(INSTRUCTION.test(a.relative)) || a.relative.localeCompare(b.relative));
  async function collectFile(file) {
    options.signal?.throwIfAborted();
    if (coverage.scannedFiles >= maxFiles || coverage.scannedBytes >= maxTotalBytes) {
      gaps.add(coverage.scannedFiles >= maxFiles ? `Source file limit (${maxFiles}) reached` : `Source byte limit (${maxTotalBytes}) reached`);
      coverage.skippedFiles++; return;
    }
    let handle;
    try {
      // Verify the descriptor before reading. O_NOFOLLOW protects the final
      // path; realpath + inode checks detect changed intermediate directories.
      handle = await fs.open(file.absolute, constants.O_RDONLY | (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0));
      const stat = await handle.stat();
      const resolved = await fs.realpath(file.absolute), current = await fs.lstat(file.absolute);
      if (!stat.isFile() || resolved !== file.absolute || !within(root, resolved) || current.dev !== stat.dev || current.ino !== stat.ino) {
        gaps.add(`Source changed or traversed a filesystem link: ${file.relative}`); coverage.skippedFiles++; return;
      }
      const cap = Math.min(maxFileBytes, maxTotalBytes - coverage.scannedBytes);
      const buffer = Buffer.alloc(Math.min(stat.size, cap) + 1);
      let count = 0;
      while (count < buffer.length) {
        const read = await handle.read(buffer, count, buffer.length - count, count);
        if (!read.bytesRead) break;
        count += read.bytesRead;
      }
      const after = await handle.stat();
      if (after.size !== stat.size || after.mtimeMs !== stat.mtimeMs || after.ctimeMs !== stat.ctimeMs || await fs.realpath(file.absolute) !== file.absolute) {
        gaps.add(`Source changed during read: ${file.relative}`); coverage.skippedFiles++; return;
      }
      // Skip an oversized file rather than presenting disconnected fragments as
      // complete source or uploading them without a clear coverage omission.
      if (stat.size > cap || count > cap) { coverage.truncatedFiles++; gaps.add(`Oversized source was not inspected: ${file.relative}`); return; }
      const bytes = buffer.subarray(0, count);
      if (bytes.includes(0)) { gaps.add(`Binary bundled artifact was not inspected: ${file.relative}`); coverage.skippedFiles++; return; }
      let content;
      try { content = utf8.decode(bytes); } catch { gaps.add(`Non-UTF-8 source was not inspected: ${file.relative}`); coverage.skippedFiles++; return; }
      sourceFiles[file.relative] = content;
      coverage.scannedFiles++; coverage.scannedBytes += count;
    } catch (error) {
      options.signal?.throwIfAborted();
      gaps.add(`Source could not be read safely: ${file.relative}`); coverage.skippedFiles++;
    } finally { await handle?.close(); }
  }
  const manifestsAndInstructions = files.filter(file => INSTRUCTION.test(file.relative) || MANIFEST.test(file.relative));
  const initialPaths = new Set(manifestsAndInstructions.map(file => file.relative));
  for (const file of manifestsAndInstructions) await collectFile(file);
  const commandReferences = [];
  for (const [file, content] of Object.entries(sourceFiles)) {
    if (!MANIFEST.test(file)) continue;
    let manifest;
    try { manifest = JSON.parse(content); }
    catch { gaps.add(`Agent/plugin manifest could not be parsed: ${file}`); continue; }
    const commandLines = new Map();
    let lineNumber = 1, position = 0;
    let locatedCommands = 0;
    for (const match of content.matchAll(/"command"\s*:\s*("(?:[^"\\]|\\.)*")/g)) {
      if (++locatedCommands > 1000) { gaps.add(`Manifest command location limit reached: ${file}`); break; }
      lineNumber += content.slice(position, match.index).split("\n").length - 1;
      position = match.index;
      const value = JSON.parse(match[1]);
      if (!commandLines.has(value)) commandLines.set(value, []);
      commandLines.get(value).push(lineNumber);
    }
    const nodes = [manifest];
    let manifestCommands = 0;
    for (let index = 0; index < nodes.length; index++) {
      if (index >= 1000) { gaps.add(`Manifest inspection node limit reached: ${file}`); break; }
      const node = nodes[index];
      if (!node || typeof node !== "object") continue;
      for (const [key, value] of Object.entries(node)) {
        if (key === "command" && typeof value === "string" && value.trim()) {
          if (commandReferences.length >= 500) { gaps.add("Manifest command reference limit (500) reached"); continue; }
          const locations = commandLines.get(value);
          const line = locations?.length === 1 ? locations[0] : undefined;
          const reference = { manifest: file, commandIndex: ++manifestCommands, line, ...classifyCommand(value, node.args) };
          commandReferences.push(reference);
          manifestFindings.push({ severity: "medium", category: "agent-hook", file, line,
            snippet: value.slice(0, 300),
            rationale: "This agent/plugin manifest declares a command. Literal bundled script targets can be inspected relative to the selected snapshot root; host working directory, external programs, arguments and execution behavior remain unmodeled." });
        }
        if (value && typeof value === "object") nodes.push(value);
      }
    }
  }
  const fileByPath = new Map(files.map(file => [file.relative, file]));
  const referenced = new Set();
  for (const reference of commandReferences) {
    if (reference.status !== "pending") continue;
    const blocked = [...blockedPaths].find(([entry]) => reference.target === entry || reference.target.startsWith(entry + "/"));
    if (blocked || SECRET_PATH.test(reference.target) || reference.target.split("/").some(part => SKIP_DIRS.has(part))) {
      reference.status = "uninspected"; reference.reason = blocked?.[1] || "Sensitive or excluded source path is not inspected";
    } else if (!fileByPath.has(reference.target)) {
      reference.status = entries > maxEntries ? "uninspected" : "missing";
      reference.reason = entries > maxEntries ? "Inventory limit prevents establishing whether the script exists" : "Literal bundled script target was not found in the snapshot inventory";
    } else referenced.add(reference.target);
  }
  const remaining = files.filter(file => !initialPaths.has(file.relative));
  remaining.sort((a, b) => Number(referenced.has(b.relative)) - Number(referenced.has(a.relative)) || a.relative.localeCompare(b.relative));
  for (const file of remaining) {
    const selected = referenced.has(file.relative) || TEXT.test(file.relative) || !path.basename(file.relative).includes(".");
    if (!selected) { gaps.add(`Unsupported bundled artifact was not inspected: ${file.relative}`); coverage.skippedFiles++; continue; }
    await collectFile(file);
  }
  coverage.runtimeFiles = [];
  for (const reference of commandReferences) {
    if (reference.status === "pending") {
      reference.status = Object.hasOwn(sourceFiles, reference.target) ? "inspected" : "uninspected";
      if (reference.status === "inspected" && reference.interpreter === "node") coverage.runtimeFiles.push(reference.target);
      if (reference.status === "uninspected") reference.reason = "Bundled script was omitted, changed, unsupported or exceeded source budgets";
    }
    if (reference.status !== "inspected") {
      gaps.add(`Command reference requires review: ${reference.manifest}#command:${reference.commandIndex}: ${reference.status} (${reference.reason})`);
      // A missing/omitted "path" can actually be arbitrary command data, such
      // as a credential passed where a script name was expected. Only expose
      // verified inventory paths; retain an opaque identity for omitted ones.
      if (reference.target) {
        reference.targetSha256 = require("node:crypto").createHash("sha256").update(reference.target).digest("hex");
        delete reference.target;
      }
    }
  }
  coverage.runtimeFiles = [...new Set(coverage.runtimeFiles)];
  if (!Object.keys(sourceFiles).some(file => INSTRUCTION.test(file) || /(?:^|\/)(?:plugin|hooks|mcp|\.mcp)\.json$/i.test(file))) {
    gaps.add("No recognized agent instruction or plugin manifest was inspected");
  }
  coverage.reasons = [...gaps]; coverage.complete = !coverage.reasons.length;
  const report = auditEvidence({ packageName: path.basename(root), sourceFiles, sourceCoverage: coverage });
  // Missing npm metadata is not itself a skill finding. Keep all behavioral,
  // prompt-injection, manifest and coverage evidence from the shared engine.
  report.findings = report.findings.filter(f => f.category !== "missing-package-json");
  report.findings.push(...manifestFindings);
  report.findings.push({ severity: "medium", category: "unsupported-behavior", file: "AGENT_SKILL",
    snippet: "Agent instruction-to-command behavior and external dependencies are not fully modeled.",
    rationale: "This local scan inspects supplied instructions, manifests and bundled source. It does not evaluate every action an agent might take, fetch referenced content, resolve dependency vulnerabilities, or authorize installation." });
  report.verdict = decideVerdict(report.findings, { sourceFiles: Object.entries(sourceFiles) });
  report.summary = report.verdict === "block" ? "Bundled evidence contains blocking findings." : "Agent skill instructions and bundled behavior require review.";
  report.riskBands = computeRiskBands(report.findings);
  const grading = gradeEvidence(report.findings, normalizeEvidence({ sourceFiles, sourceCoverage: coverage }));
  report.grade = grading.grade; report.score = grading.score; report.parameters = grading.parameters;
  const result = { schemaVersion: 1, surface: "agent-skills", report, sourceFiles, sourceCoverage: coverage, commandReferences,
    assessment: { authorization: authorizationFor(report, { sourceCoverage: coverage }), installationAuthorized: false,
      checks: { source: coverage.complete ? "completed" : "partial", vulnerabilities: "not-requested", remoteReferences: "not-inspected" } } };
  if (options.jevReview) {
    const { reviewWithJev } = require("./jev-review");
    result.jevReview = await reviewWithJev({ sourceFiles, sourceCoverage: coverage }, report,
      { ...options.jevOptions, dryRun: options.jevReview === "preview", signal: options.signal });
  }
  return result;
}

module.exports = { scanAgentSkills };

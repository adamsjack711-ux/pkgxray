"use strict";

// Experimental inventory and local-text audit, never cargo/go execution. This
// does not resolve Go's selected module graph, verify downloaded checksums, or
// model Rust/Go behavior. Those limitations are mandatory review findings.
const fs = require("node:fs/promises");
const constants = require("node:fs").constants;
const path = require("node:path");
const { TextDecoder } = require("node:util");
const { auditEvidence, decideVerdict, gradeEvidence, computeRiskBands, normalizeEvidence } = require("./auditor");
const utf8 = new TextDecoder("utf-8", { fatal: true });
const LIMITS = Object.freeze({ maxFiles: 256, maxFileBytes: 256 * 1024, maxTotalBytes: 8 * 1024 * 1024, maxEntries: 5000, maxDependencies: 500, timeoutMs: 15000 });
const CRATES_SOURCES = new Set(["registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/"]);
const SEMVER = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

function stripTomlComment(line) {
  let quoted = false, escaped = false;
  for (let i = 0; i < line.length; i++) {
    if (escaped) { escaped = false; continue; }
    if (quoted && line[i] === "\\") { escaped = true; continue; }
    if (line[i] === '"') quoted = !quoted;
    if (!quoted && line[i] === "#") return line.slice(0, i).trim();
  }
  return line.trim();
}

function parseCargoLock(text) {
  const dependencies = [], unresolved = [], reasons = [];
  let entry = null, depth = 0, lockVersion = null, unsupported = false;
  function finish() {
    if (!entry) return;
    if (entry.invalid || !/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(entry.name || "") || (entry.version || "").length > 128 || !SEMVER.test(entry.version || "")) {
      unresolved.push({ ecosystem: "crates.io", name: entry.name || null, version: entry.version || null, reason: "Malformed or unsupported Cargo package record" });
    } else if (!CRATES_SOURCES.has(entry.source)) {
      unresolved.push({ ecosystem: "crates.io", name: entry.name, version: entry.version, reason: entry.source ? "Git/private registry source is not a crates.io package identity" : "Local/workspace package source is not registry-audited" });
    } else {
      dependencies.push({ ecosystem: "crates.io", name: entry.name, version: entry.version, source: entry.source, manifest: "Cargo.lock" });
    }
    entry = null;
  }
  for (const raw of text.split(/\r?\n/)) {
    const line = stripTomlComment(raw);
    if (!line) continue;
    // Generated Cargo.lock dependency arrays contain quoted strings only. A
    // multiline TOML string or another syntax is deliberately not guessed.
    if (depth) {
      if (line === "]") { depth = 0; continue; }
      if (!/^"(?:[^"\\]|\\.)*",?$/.test(line)) unsupported = true;
      continue;
    }
    if (line === "[[package]]") { finish(); entry = {}; continue; }
    if (/^\[/.test(line)) { finish(); unsupported = true; continue; }
    const assignment = /^([A-Za-z_][A-Za-z0-9_-]*)\s*=\s*(.*)$/.exec(line);
    if (!assignment) { unsupported = true; if (entry) entry.invalid = true; continue; }
    const [, key, value] = assignment;
    if (!entry) {
      if (key === "version" && /^[34]$/.test(value)) lockVersion = Number(value);
      else unsupported = true;
      continue;
    }
    if (key === "dependencies" && value === "[") { depth = 1; continue; }
    if (key === "dependencies" && value === "[]") continue;
    if (!["name", "version", "source", "checksum"].includes(key)) { unsupported = true; continue; }
    if (Object.hasOwn(entry, key)) { entry.invalid = true; continue; }
    try {
      const decoded = JSON.parse(value);
      if (typeof decoded !== "string" || /[\x00-\x1f\x7f]/.test(decoded)) throw new Error();
      entry[key] = decoded;
      if (key === "checksum" && !/^[a-f0-9]{64}$/i.test(decoded)) entry.invalid = true;
    } catch { entry.invalid = true; }
  }
  finish();
  if (depth || unsupported || !lockVersion) reasons.push("Cargo.lock uses malformed or unsupported syntax; only ordinary Cargo v3/v4 package records are parsed");
  if (!dependencies.length && !unresolved.length) reasons.push("No exact Cargo package records found");
  const unique = new Map(dependencies.map(dep => [`${dep.name}@${dep.version}`, dep]));
  return { dependencies: [...unique.values()], unresolved, reasons };
}

function parseGoSum(text) {
  const dependencies = new Map(), unresolved = [], reasons = ["go.sum is a checksum inventory, not the selected or reachable module graph; stale versions and go.mod-only records may be present"];
  let lineNumber = 0;
  for (const raw of text.split(/\r?\n/)) {
    lineNumber++;
    const line = raw.trim();
    if (!line) continue;
    const fields = line.split(/\s+/), [name, pin, hash] = fields;
    const version = (pin || "").replace(/\/go\.mod$/, "");
    const validPath = (name || "").length <= 1024 && /^[A-Za-z0-9][A-Za-z0-9._~/-]*$/.test(name || "") && !name.split("/").some(p => !p || p === "." || p === "..");
    if (fields.length !== 3 || !validPath || version.length > 128 || !/^v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+incompatible)?$/.test(version) ||
        !/^h1:[A-Za-z0-9+/]{43}=$/.test(hash || "") || Buffer.from(hash.slice(3), "base64").length !== 32) {
      unresolved.push({ ecosystem: "Go", line: lineNumber, reason: "Malformed or unsupported go.sum record" }); continue;
    }
    const key = `${name}@${version}`;
    const previous = dependencies.get(key);
    dependencies.set(key, { ecosystem: "Go", name, version, manifest: "go.sum", archiveChecksumPresent: !pin.endsWith("/go.mod") || Boolean(previous?.archiveChecksumPresent) });
  }
  if (!dependencies.size && !unresolved.length) reasons.push("go.sum is empty; module selection and local replacements were not resolved");
  return { dependencies: [...dependencies.values()], unresolved, reasons };
}

function boundedOptions(options) {
  const limits = {};
  for (const [key, ceiling] of Object.entries(LIMITS)) {
    const requested = options[key] ?? ceiling;
    if (!Number.isSafeInteger(requested) || requested < 1 || requested > ceiling) throw new Error(`${key} must be an integer from 1 to ${ceiling}`);
    limits[key] = requested;
  }
  return limits;
}

function within(root, candidate) {
  const relative = path.relative(root, candidate);
  return relative === "" || (!path.isAbsolute(relative) && relative !== ".." && !relative.startsWith(`..${path.sep}`));
}

async function readBounded(root, relative, cap) {
  const file = path.join(root, relative);
  if (!within(root, file) || await fs.realpath(file) !== file) throw new Error("Source path traverses a filesystem link or escapes the project root");
  const handle = await fs.open(file, constants.O_RDONLY | (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0));
  try {
    const before = await handle.stat();
    // O_NOFOLLOW covers only the final component. Before reading, bind the
    // opened descriptor to the expected canonical path and its current inode
    // so a changed intermediate directory cannot supply outside-root content.
    const canonical = await fs.realpath(file), current = await fs.lstat(file);
    if (!before.isFile() || !current.isFile() || canonical !== file || !within(root, canonical) ||
        current.dev !== before.dev || current.ino !== before.ino) throw new Error("Source changed or traversed a filesystem link before read");
    const buffer = Buffer.alloc(Math.min(before.size, cap) + 1);
    let count = 0;
    while (count < buffer.length) { const read = await handle.read(buffer, count, buffer.length - count, count); if (!read.bytesRead) break; count += read.bytesRead; }
    const after = await handle.stat();
    const afterCanonical = await fs.realpath(file), afterPath = await fs.lstat(file);
    if (before.size !== after.size || before.mtimeMs !== after.mtimeMs || before.ctimeMs !== after.ctimeMs ||
        afterCanonical !== file || !afterPath.isFile() || afterPath.dev !== before.dev || afterPath.ino !== before.ino ||
        afterPath.size !== after.size || afterPath.mtimeMs !== after.mtimeMs || afterPath.ctimeMs !== after.ctimeMs) throw new Error("Source changed during collection");
    const truncated = count > cap || before.size > cap;
    const bytes = buffer.subarray(0, Math.min(count, cap));
    if (bytes.includes(0)) throw new Error("Binary content is not inspected as source text");
    return { text: utf8.decode(bytes), bytes: bytes.length, truncated };
  } finally { await handle.close(); }
}

async function collectProject(root, explicit, limits, signal) {
  const sourceFiles = Object.create(null), reasons = [], paths = [], directories = [""];
  let entries = 0, inventoryComplete = true;
  for (let cursor = 0; cursor < directories.length; cursor++) {
    signal?.throwIfAborted();
    const relative = directories[cursor];
    const directory = path.join(root, relative);
    try {
      const stat = await fs.lstat(directory);
      if (!stat.isDirectory() || !within(root, directory) || await fs.realpath(directory) !== directory) {
        reasons.push(`Directory changed or traversed a filesystem link: ${relative}`); continue;
      }
    } catch { reasons.push(`Directory could not be safely inventoried: ${relative}`); continue; }
    for await (const entry of await fs.opendir(directory)) {
      if (++entries > limits.maxEntries) { inventoryComplete = false; break; }
      const file = path.posix.join(relative.replace(/\\/g, "/"), entry.name);
      if (entry.isSymbolicLink()) { reasons.push(`Link was not followed: ${file}`); continue; }
      if (entry.isDirectory()) {
        if ([".git", "target", "vendor", "node_modules", ".cache"].includes(entry.name)) continue;
        if (file.split("/").length > 32) { reasons.push("Source directory depth limit reached"); continue; }
        directories.push(file); continue;
      }
      if (!entry.isFile()) { reasons.push(`Special file was not read: ${file}`); continue; }
      if (/\.(?:rs|go|md|rst|sh|toml)$/i.test(file) || /(?:^|\/)(?:Cargo\.lock|go\.(?:sum|mod|work)|AGENTS\.md|SKILL\.md|Makefile|config)$/.test(file) || file === explicit) paths.push(file);
    }
    if (!inventoryComplete) break;
  }
  if (!inventoryComplete) reasons.push("Source inventory entry limit reached");
  const priority = file => file === explicit ? -1 : ["Cargo.lock", "go.sum", "Cargo.toml", "go.mod", "build.rs"].includes(file) ? 0 : 1;
  paths.sort((a, b) => priority(a) - priority(b) || a.localeCompare(b));
  let bytes = 0, skippedFiles = 0, truncatedFiles = 0;
  for (const file of paths) {
    signal?.throwIfAborted();
    if (Object.keys(sourceFiles).length >= limits.maxFiles || bytes >= limits.maxTotalBytes) { skippedFiles++; continue; }
    try {
      const read = await readBounded(root, file, Math.min(limits.maxFileBytes, limits.maxTotalBytes - bytes));
      if (read.truncated) { truncatedFiles++; reasons.push(`Source file exceeds read limit: ${file}`); }
      sourceFiles[file] = read.text; bytes += read.bytes;
    } catch { skippedFiles++; reasons.push(`Source file could not be safely read as UTF-8 text: ${file}`); }
  }
  if (skippedFiles) reasons.push("Some source files were skipped or exceeded collection budgets");
  return { sourceFiles, sourceCoverage: { complete: reasons.length === 0, scannedFiles: Object.keys(sourceFiles).length, skippedFiles, truncatedFiles, scannedBytes: bytes, inventoryEntries: entries, reasons: [...new Set(reasons)], behavioralScope: "rust-go-inventory-and-text", dependencySourcesInspected: false } };
}

function buildFindings(sourceFiles) {
  const findings = [];
  for (const [file, text] of Object.entries(sourceFiles)) {
    const add = (category, snippet, rationale) => findings.push({ severity: "medium", category, file, snippet: snippet.slice(0, 240), rationale });
    if (/(?:^|\/)build\.rs$/.test(file)) add("native-build-hook", "build.rs", "A build.rs file is present; Cargo can use it as a build script unless metadata disables or replaces it. This scan does not resolve that configuration or model build-script behavior.");
    if (/(?:^|\/)Cargo\.toml$/.test(file)) {
      const build = /^\s*build\s*=\s*("(?:[^"\\]|\\.)*"|true)\s*(?:#.*)?$/m.exec(text);
      if (build) add("native-build-hook", build[0], "Cargo metadata declares a build script. This bounded text scan does not resolve or execute its behavior.");
    }
    if (/^\.cargo\/(?:config|config\.toml)$/.test(file)) {
      const command = /^\s*(?:rustc-wrapper|rustc-workspace-wrapper|runner|linker|rustdoc|rustc)\s*=/m.exec(text);
      const alias = /^\s*\[alias\]/m.exec(text);
      if (command || alias) add("native-build-hook", (command || alias)[0], "Cargo configuration contains an execution customization. Command targets and shell aliases require manual review; they were not executed.");
    }
    if (/\.go$/i.test(file)) {
      const directive = /^\s*\/\/go:generate\s+(.+)$/m.exec(text);
      if (directive) add("native-build-hook", directive[0], "go:generate declares an explicit generation command. Ordinary go build does not run it; this scanner never runs it or models the command.");
      const cgo = /^\s*import\s+(?:"C"|\([\s\S]*?^\s*"C"\s*(?:\/\/[^\n]*)?$)/m.exec(text);
      if (cgo) add("unsupported-behavior", 'import "C"', "This Go source uses cgo. C code, compiler/linker flags and native behavior are outside this scan.");
    }
    if (/(?:^|\/)go\.(?:mod|work)$/.test(file) && /^\s*(?:replace|use)\s/m.test(text)) add("incomplete-dependency-scan", "Go replacement or workspace directive", "Local replacements and workspace modules are not resolved; go.sum candidates do not establish the dependency graph.");
  }
  return findings;
}

async function queryDependency(dep, options, deadline) {
  const vulnerabilities = [], seenPages = new Set();
  let pageToken;
  for (let page = 0; page < 4; page++) {
    options.signal?.throwIfAborted();
    if (Date.now() >= deadline) return { vulnerabilities, complete: false, reason: "Dependency query deadline reached" };
    const payload = { package: { name: dep.name, ecosystem: dep.ecosystem }, version: dep.version, ...(pageToken ? { page_token: pageToken } : {}) };
    let response;
    try {
      response = await (options.osvRequest || require("./http-client").requestJson)("https://api.osv.dev/v1/query", {
        method: "POST", headers: { "content-type": "application/json", "user-agent": `pkgxray/${require("../package.json").version}` },
        body: JSON.stringify(payload), timeoutMs: options.timeoutMs, deadline, maxBytes: 64 * 1024, signal: options.signal
      });
      if (!response || typeof response !== "object" || Array.isArray(response) || (response.vulns !== undefined && !Array.isArray(response.vulns))) throw new Error();
      if ((response.vulns || []).some(v => !v || typeof v !== "object" || typeof v.id !== "string" || !v.id)) throw new Error();
      vulnerabilities.push(...(response.vulns || []).filter(v => !v.withdrawn));
      if (vulnerabilities.length > 1000) return { vulnerabilities: vulnerabilities.slice(0, 1000), complete: false, reason: "Dependency vulnerability result limit reached" };
      pageToken = response.next_page_token;
      if (pageToken === undefined || pageToken === "") return { vulnerabilities, complete: true };
      if (typeof pageToken !== "string" || pageToken.length > 4096 || seenPages.has(pageToken)) throw new Error();
      seenPages.add(pageToken);
    } catch {
      options.signal?.throwIfAborted();
      return { vulnerabilities, complete: false, reason: "Dependency vulnerability query failed or returned invalid data" };
    }
  }
  return { vulnerabilities, complete: false, reason: "Dependency vulnerability page limit reached" };
}

async function scanRustGo(projectPathOrManifest, options = {}) {
  if (options.jevReview !== undefined && !["preview", "live"].includes(options.jevReview)) throw new Error("jevReview must be preview or live");
  const limits = boundedOptions(options);
  options.signal?.throwIfAborted();
  const requested = path.resolve(projectPathOrManifest);
  const stat = await fs.lstat(requested);
  if (!stat.isFile() && !stat.isDirectory()) throw new Error("Rust/Go scan requires a regular manifest or project directory, not a link/special file");
  const root = await fs.realpath(stat.isDirectory() ? requested : path.dirname(requested));
  const explicit = stat.isFile() ? path.basename(requested) : null;
  const { sourceFiles, sourceCoverage } = await collectProject(root, explicit, limits, options.signal);
  const manifests = explicit ? [explicit] : ["Cargo.lock", "go.sum"].filter(file => Object.hasOwn(sourceFiles, file));
  const dependencies = [], unresolved = [], parserReasons = [];
  for (const manifest of manifests) {
    if (!["Cargo.lock", "go.sum"].includes(manifest)) { parserReasons.push(`Unsupported dependency manifest: ${manifest}`); continue; }
    if (!Object.hasOwn(sourceFiles, manifest) || sourceCoverage.reasons.some(reason => reason === `Source file exceeds read limit: ${manifest}`)) { parserReasons.push(`Dependency manifest was not completely read: ${manifest}`); continue; }
    const parsed = manifest === "Cargo.lock" ? parseCargoLock(sourceFiles[manifest]) : parseGoSum(sourceFiles[manifest]);
    dependencies.push(...parsed.dependencies); unresolved.push(...parsed.unresolved); parserReasons.push(...parsed.reasons);
  }
  if (!manifests.length) parserReasons.push("No Cargo.lock or go.sum dependency inventory found");
  if (dependencies.length > limits.maxDependencies) parserReasons.push("Dependency query count limit reached");
  const selected = dependencies.slice(0, limits.maxDependencies), results = [];
  const disabled = options.vulnerabilityCheck === false;
  const deadline = Date.now() + limits.timeoutMs;
  let cursor = 0;
  if (!disabled) await Promise.all(Array.from({ length: Math.min(4, selected.length) }, async () => {
    while (cursor < selected.length) {
      const index = cursor++, dep = selected[index];
      results[index] = { ...dep, ...await queryDependency(dep, { ...options, timeoutMs: limits.timeoutMs }, deadline) };
    }
  }));
  const dependencyCoverage = {
    complete: !disabled && parserReasons.length === 0 && unresolved.length === 0 && results.every(result => result.complete),
    scanned: results.length, candidates: dependencies.length, unresolved, reasons: [...new Set([...parserReasons, ...(disabled ? ["Vulnerability queries disabled"] : []), ...results.filter(result => !result.complete).map(result => result.reason)])],
    graphResolved: false, checksumsVerified: false, sourceArtifactsScanned: false
  };
  const evidence = { packageName: path.basename(root), ecosystem: "Rust/Go", sourceFiles, sourceCoverage };
  const report = auditEvidence(evidence);
  // package.json is irrelevant to these explicitly parsed ecosystems. Preserve
  // other engine findings, including text-level injection and scan gaps.
  report.findings = report.findings.filter(f => f.category !== "missing-package-json");
  report.findings.push(...buildFindings(sourceFiles), {
    severity: "medium", category: "unsupported-behavior", file: "RUST_GO_BEHAVIOR",
    snippet: "Rust/Go behavior and third-party source artifacts were not analyzed",
    rationale: "This experimental scan inspects local text and dependency inventory only. It does not model Rust/Go execution, native code, dependency build scripts or artifact integrity and cannot authorize installation."
  });
  if (!dependencyCoverage.complete) report.findings.push({ severity: "medium", category: "incomplete-dependency-scan", file: manifests.join(", ") || "DEPENDENCY_INVENTORY", snippet: [...dependencyCoverage.reasons, ...unresolved.map(dep => dep.reason)].join("; ").slice(0, 600), rationale: "Dependency coverage is incomplete. Findings identify inventory candidates, not a resolved or reachable build graph." });
  for (const result of results) {
    for (const vulnerability of result.vulnerabilities) report.findings.push({ severity: "high", category: "known-vulnerability", file: result.manifest, snippet: `${result.name}@${result.version}: ${vulnerability.id}`.slice(0, 600), rationale: result.ecosystem === "Go" ? "OSV reports a vulnerability for this go.sum inventory candidate. It may be stale or go.mod-only; selected-version and symbol reachability were not established." : "OSV reports a vulnerability for this exact crates.io package/version in Cargo.lock. Feature and symbol reachability were not established." });
  }
  report.verdict = decideVerdict(report.findings, normalizeEvidence(evidence));
  const grading = gradeEvidence(report.findings, normalizeEvidence(evidence));
  Object.assign(report, { grade: grading.grade, score: grading.score, parameters: grading.parameters, riskBands: computeRiskBands(report.findings), summary: report.verdict === "block" ? "Rust/Go inventory or local text contains blocking findings; inspect the cited scope and evidence." : "Rust/Go inventory and text review completed with mandatory behavioral and coverage limitations." });
  const result = { schemaVersion: 1, scanType: "rust-go", report, decision: report.verdict === "block" ? "block" : "review", sourceFiles, sourceCoverage, dependencyCoverage, dependencies: results, installationApproval: false };
  if (options.jevReview) result.jevReview = await require("./jev-review").reviewWithJev({ sourceFiles, sourceCoverage }, report, { ...options.jevOptions, dryRun: options.jevReview === "preview", signal: options.signal });
  return result;
}

module.exports = { scanRustGo, parseCargoLock, parseGoSum, LIMITS };

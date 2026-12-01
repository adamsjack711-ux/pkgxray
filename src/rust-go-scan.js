"use strict";

// Experimental inventory and local-text audit, never cargo/go execution. This
// does not resolve Go's selected module graph or model Rust/Go behavior.
// Selected exact Cargo/Go checksums may be verified only with explicit opt-in.
const fs = require("node:fs/promises");
const constants = require("node:fs").constants;
const path = require("node:path");
const { TextDecoder } = require("node:util");
const crypto = require("node:crypto");
const cargoSources = require("./cargo-source-references");
const cargoRoles = require("./cargo-source-roles");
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
      dependencies.push({ ecosystem: "crates.io", name: entry.name, version: entry.version, source: entry.source, checksum: entry.checksum || null, manifest: "Cargo.lock" });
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
  const unique = new Map(), conflicts = new Set();
  for (const dep of dependencies) {
    const key = `${dep.name}@${dep.version}`, previous = unique.get(key);
    if (previous && (previous.source !== dep.source || previous.checksum !== dep.checksum)) conflicts.add(key);
    else unique.set(key,dep);
  }
  for (const key of conflicts) { const dep = unique.get(key); unique.delete(key); unresolved.push({...dep,reason:"Conflicting Cargo records for the same package/version"}); }
  return { dependencies: [...unique.values()], unresolved, reasons };
}

function parseGoSum(text) {
  const dependencies = new Map(), unresolved = [], conflicts = new Set(), reasons = ["go.sum is a checksum inventory, not the selected or reachable module graph; stale versions and go.mod-only records may be present"];
  if (typeof text !== "string" || text.length > LIMITS.maxFileBytes || Buffer.byteLength(text) > LIMITS.maxFileBytes) return { dependencies: [], unresolved, reasons: [...reasons, "go.sum parser byte limit exceeded"], mappingComplete: false };
  let lineNumber = 0;
  for (const raw of text.split(/\r?\n/)) {
    lineNumber++;
    const line = raw.trim();
    if (!line) continue;
    const fields = line.split(/\s+/), [name, pin, hash] = fields;
    const version = (pin || "").replace(/\/go\.mod$/, "");
    const validPath = (name || "").length <= 1024 && /^[A-Za-z0-9][A-Za-z0-9._~/-]*$/.test(name || "") && !name.split("/").some(p => !p || p === "." || p === "..");
    if (fields.length !== 3 || !validPath || version.length > 128 || !/^v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+incompatible)?$/.test(version) ||
        !/^h1:[A-Za-z0-9+/]{43}=$/.test(hash || "") || Buffer.from(hash.slice(3), "base64").toString("base64") !== hash.slice(3)) {
      unresolved.push({ ecosystem: "Go", line: lineNumber, reason: "Malformed or unsupported go.sum record" }); continue;
    }
    const key = `${name}@${version}`, kind = pin.endsWith("/go.mod") ? "goModChecksum" : "archiveChecksum";
    const previous = dependencies.get(key) || { ecosystem: "Go", name, version, manifest: "go.sum", archiveChecksumPresent: false, archiveChecksum: null, goModChecksum: null };
    if (previous[kind] && previous[kind] !== hash) conflicts.add(key);
    previous[kind] = hash; previous.archiveChecksumPresent = Boolean(previous.archiveChecksum);
    dependencies.set(key, previous);
  }
  for (const key of conflicts) { const dep = dependencies.get(key); dependencies.delete(key); unresolved.push({ ecosystem: "Go", name: dep.name, version: dep.version, reason: "Conflicting go.sum checksums for the same module/version and artifact kind" }); }
  if (!dependencies.size && !unresolved.length) reasons.push("go.sum is empty; module selection and local replacements were not resolved");
  return { dependencies: [...dependencies.values()], unresolved, reasons, mappingComplete: !unresolved.length };
}

// A conservative line/block subset of the Go module grammar. Requirements
// declare minimum versions, not a solved build list. Replacements/exclusions
// are retained as unresolved rather than attributed to the original source.
const GO_VERSION = /^v(0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+incompatible)?$/;
function goPath(value, registry = true) {
  if (typeof value !== "string" || !value || value.length > 1024 || !/^[A-Za-z0-9][A-Za-z0-9._~/-]*$/.test(value) || value.split("/").some(p => !p || p === "." || p === "..")) return false;
  const domain = value.split("/")[0];
  return !registry || (domain.includes(".") && /^[a-z0-9][a-z0-9.-]*[a-z0-9]$/.test(domain) && !domain.includes(".."));
}
function goVersion(value) {
  if (typeof value !== "string" || value.length > 128) return false;
  const match = value.match(GO_VERSION);
  return Boolean(match && !(match[2] || "").split(".").some(part => /^0\d+$/.test(part)));
}
function goIdentity(name, version) {
  if (!goPath(name) || !goVersion(version)) return false;
  const major = version.match(GO_VERSION)[1];
  const suffix = name.startsWith("gopkg.in/") ? /\.v(0|[1-9]\d*)(?:-unstable)?$/.exec(name) : /\/v([1-9]\d*)$/.exec(name);
  if (suffix) return suffix[1] === major && !version.endsWith("+incompatible") && (name.startsWith("gopkg.in/") || !["0", "1"].includes(major));
  return ["0", "1"].includes(major) || version.endsWith("+incompatible");
}
function goLine(raw) {
  const tokens = [];
  let i = 0, comment = "";
  while (i < raw.length) {
    if (/[ \t\r]/.test(raw[i])) { i++; continue; }
    if (raw.slice(i, i + 2) === "//") { comment = raw.slice(i + 2).trim(); break; }
    if (raw[i] === '"' || raw[i] === "`") {
      const start = i, quote = raw[i++]; let escaped = false, done = false;
      for (; i < raw.length; i++) {
        if (escaped) { escaped = false; continue; }
        if (quote === '"' && raw[i] === "\\") { escaped = true; continue; }
        if (raw[i] === quote) { i++; done = true; break; }
      }
      if (!done) return null;
      try { tokens.push(quote === "`" ? raw.slice(start + 1, i - 1) : JSON.parse(raw.slice(start, i))); }
      catch { return null; }
      if (i < raw.length && !/[ \t\r()]/.test(raw[i]) && raw.slice(i, i + 2) !== "//" && raw.slice(i, i + 2) !== "=>") return null;
    } else if (raw[i] === "(" || raw[i] === ")") tokens.push(raw[i++]);
    else if (raw.slice(i, i + 2) === "=>") { tokens.push("=>"); i += 2; }
    else {
      const start = i;
      while (i < raw.length && !/[ \t\r()"`]/.test(raw[i]) && raw.slice(i, i + 2) !== "//" && raw.slice(i, i + 2) !== "=>") i++;
      if (i === start) return null;
      tokens.push(raw.slice(start, i));
    }
  }
  return tokens.some(token => /[\x00-\x1f\x7f]/.test(token)) ? null : { tokens, comment };
}
function parseGoMod(text) {
  const requirements = [], replacements = [], exclusions = [], unresolved = [], reasons = [];
  if (Buffer.byteLength(text) > LIMITS.maxFileBytes) return { module: null, requirements, dependencies: [], replacements, exclusions, unresolved, reasons: ["go.mod parser byte limit exceeded; requirement identities were not queried"], mappingComplete: false };
  const seenRequirements = new Set(), seenReplacements = new Set();
  let block = null, module = null, mappingComplete = true, seenGo = false, seenToolchain = false;
  const invalid = line => {
    mappingComplete = false;
    if (reasons.length < 64) reasons.push(`go.mod:${line}: malformed or unsupported directive syntax; requirement identities were not queried`);
    else if (reasons.length === 64) reasons.push("Additional go.mod syntax diagnostics omitted");
  };
  function entry(kind, tokens, comment, line) {
    if (kind === "require") {
      if (tokens.length !== 2 || !goIdentity(tokens[0], tokens[1]) || seenRequirements.has(tokens[0])) { invalid(line); return; }
      seenRequirements.add(tokens[0]);
      requirements.push({ ecosystem: "Go", name: tokens[0], version: tokens[1], indirect: comment === "indirect", manifest: "go.mod", line, candidateScope: "minimum-requirement" });
    } else if (kind === "replace") {
      const arrow = tokens.indexOf("=>"), left = tokens.slice(0, arrow), right = tokens.slice(arrow + 1);
      const local = right.length === 1 && /^(?:\.\.?[\\/]|[\\/]|[A-Za-z]:[\\/])/.test(right[0]);
      if (![1, 2].includes(arrow) || !goPath(left[0]) || (left.length === 2 && !goIdentity(left[0], left[1])) ||
          (!local && (right.length !== 2 || !goIdentity(right[0], right[1]))) || tokens.filter(t => t === "=>").length !== 1) { invalid(line); return; }
      const key = `${left[0]}@${left[1] || "*"}`;
      if (seenReplacements.has(key)) { invalid(line); return; }
      seenReplacements.add(key);
      replacements.push({ name: left[0], version: left[1] || null, target: right[0], targetVersion: right[1] || null, local, line });
    } else if (kind === "exclude") {
      if (tokens.length !== 2 || !goIdentity(tokens[0], tokens[1])) { invalid(line); return; }
      exclusions.push({ name: tokens[0], version: tokens[1], line });
    } else invalid(line);
  }
  const lines = text.split(/\r?\n/);
  for (let index = 0; index < lines.length; index++) {
    if (requirements.length + replacements.length + exclusions.length >= 2000) { mappingComplete = false; reasons.push("go.mod record limit reached; requirement identities were not queried"); break; }
    const parsed = goLine(lines[index]);
    if (!parsed) { invalid(index + 1); continue; }
    const { tokens, comment } = parsed;
    if (!tokens.length) continue;
    if (block) {
      if (tokens.length === 1 && tokens[0] === ")") block = null;
      else entry(block, tokens, comment, index + 1);
      continue;
    }
    const [kind, ...args] = tokens;
    if (["require", "replace", "exclude"].includes(kind)) {
      if (args.length === 1 && args[0] === "(") block = kind;
      else entry(kind, args, comment, index + 1);
    } else if (kind === "module") {
      if (module !== null || args.length !== 1 || !goPath(args[0], false)) invalid(index + 1);
      else module = args[0];
    } else if (kind === "go" && args.length === 1 && /^\d+\.\d+(?:\.\d+)?(?:[a-z]+\d+)?$/.test(args[0])) {
      if (seenGo) invalid(index + 1); seenGo = true;
    } else if (kind === "toolchain" && args.length === 1 && /^(?:default|go\d+\.\d+(?:\.\d+)?(?:[a-z]+\d+)?)$/.test(args[0])) {
      if (seenToolchain) invalid(index + 1); seenToolchain = true;
    }
    else invalid(index + 1);
  }
  if (block) invalid(lines.length);
  if (module === null) { mappingComplete = false; reasons.push("go.mod has no recognized module directive; requirement identities were not queried"); }
  reasons.push("go.mod requirements declare minimum versions, not the selected or reachable module graph; transitive requirements, workspace and environment overrides are not resolved");
  const dependencies = [];
  for (const requirement of requirements) {
    const replacement = replacements.find(r => r.name === requirement.name && (r.version === null || r.version === requirement.version));
    const excluded = exclusions.some(e => e.name === requirement.name && e.version === requirement.version);
    if (!mappingComplete || replacement || excluded) unresolved.push({ ...requirement, reason: !mappingComplete ? "go.mod syntax or identity is incomplete" : replacement ? "Required module is replaced; replacement source and effective graph were not resolved" : "Required version is excluded; effective version was not resolved", ...(replacement ? { replacement } : {}) });
    else dependencies.push(requirement);
  }
  for (const replacement of replacements) unresolved.push({ ecosystem: "Go", manifest: "go.mod", name: replacement.name, version: replacement.version, line: replacement.line, reason: "Replacement directive retained without fetching or resolving its target; a replacement alone does not add a dependency", replacement });
  for (const exclusion of exclusions) unresolved.push({ ecosystem: "Go", manifest: "go.mod", ...exclusion, reason: "Excluded version retained; alternative selected versions were not resolved" });
  return { module, requirements, dependencies, replacements, exclusions, unresolved, reasons: [...new Set(reasons)], mappingComplete };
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
    if (!before.isFile() || before.nlink!==1 || !current.isFile() || current.nlink!==1 || canonical !== file || !within(root, canonical) ||
        current.dev !== before.dev || current.ino !== before.ino) throw new Error("Source changed or traversed a filesystem link before read");
    const buffer = Buffer.alloc(Math.min(before.size, cap) + 1);
    let count = 0;
    while (count < buffer.length) { const read = await handle.read(buffer, count, buffer.length - count, count); if (!read.bytesRead) break; count += read.bytesRead; }
    const after = await handle.stat();
    const afterCanonical = await fs.realpath(file), afterPath = await fs.lstat(file);
    if (after.nlink!==1 || afterPath.nlink!==1 || before.size !== after.size || before.mtimeMs !== after.mtimeMs || before.ctimeMs !== after.ctimeMs ||
        afterCanonical !== file || !afterPath.isFile() || afterPath.dev !== before.dev || afterPath.ino !== before.ino ||
        afterPath.size !== after.size || afterPath.mtimeMs !== after.mtimeMs || afterPath.ctimeMs !== after.ctimeMs) throw new Error("Source changed during collection");
    const truncated = count > cap || before.size > cap;
    const bytes = buffer.subarray(0, Math.min(count, cap));
    if (bytes.includes(0)) throw new Error("Binary content is not inspected as source text");
    return { text: utf8.decode(bytes), bytes: bytes.length, truncated, nlink:after.nlink, sha256:crypto.createHash("sha256").update(bytes).digest("hex") };
  } finally { await handle.close(); }
}

async function collectProject(root, explicit, limits, signal) {
  const sourceFiles = Object.create(null), reasons = [], paths = [], directories = [""];
  const truncatedSourcePaths = new Set();
  const inventoryFiles=new Set(),inventoryLinks=new Set(),inventorySpecial=new Set(),reads=new Map(),cargoTargets=new Set();
  let entries = 0, inventoryComplete = true,sensitivePathsExcluded=0,cargoBuildReferences,cargoSourceRoles;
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
      if(/[\\\x00-\x1f\x7f]/.test(entry.name)){reasons.push("Unsupported source path was not inventoried");continue;}
      if(cargoSources.sensitivePath(file)){sensitivePathsExcluded++;reasons.push("Sensitive paths were excluded from source inventory");continue;}
      if (entry.isSymbolicLink()) { inventoryLinks.add(file);reasons.push(`Link was not followed: ${file}`); continue; }
      if (entry.isDirectory()) {
        if ([".git", "target", "vendor", "node_modules", ".cache"].includes(entry.name)) continue;
        if (file.split("/").length > 32) { reasons.push("Source directory depth limit reached"); continue; }
        directories.push(file); continue;
      }
      if (!entry.isFile()) { inventorySpecial.add(file);reasons.push(`Special file was not read: ${file}`); continue; }
      inventoryFiles.add(file);
      if (/\.(?:rs|go|md|rst|sh|toml)$/i.test(file) || /(?:^|\/)(?:Cargo\.lock|go\.(?:sum|mod|work)|AGENTS\.md|SKILL\.md|Makefile|config)$/.test(file) || file === explicit) paths.push(file);
    }
    if (!inventoryComplete) break;
  }
  if (!inventoryComplete) reasons.push("Source inventory entry limit reached");
  const cargoReferenceAuthority=["Cargo.lock","Cargo.toml"].includes(explicit)||
    inventoryComplete&&!["go.mod","go.sum"].includes(explicit)&&!inventoryFiles.has("go.mod")&&!inventoryLinks.has("go.mod")&&!inventorySpecial.has("go.mod");
  const priority = file => file === explicit ? -1 : ["Cargo.lock", "go.sum", "Cargo.toml", "go.mod", "build.rs"].includes(file) ? 0 : 1;
  paths.sort((a, b) => priority(a) - priority(b) || a.localeCompare(b));
  let bytes = 0, skippedFiles = 0, truncatedFiles = 0;
  for (let cursor=0;cursor<paths.length;cursor++) {
    const file=paths[cursor];
    signal?.throwIfAborted();
    if (Object.keys(sourceFiles).length >= limits.maxFiles || bytes >= limits.maxTotalBytes) { skippedFiles++;reads.set(file,{status:"budget"});continue; }
    try {
      const read = await readBounded(root, file, Math.min(limits.maxFileBytes, limits.maxTotalBytes - bytes));
      if (read.truncated) { truncatedFiles++; truncatedSourcePaths.add(file); reasons.push(`Source file exceeds read limit: ${file}`); }
      sourceFiles[file] = read.text; bytes += read.bytes;
      reads.set(file,{status:read.nlink!==1?"link":read.truncated?"partial":"collected",sha256:read.sha256,bytes:read.bytes});
      if(file==="Cargo.toml") {
        cargoBuildReferences=cargoSources.createBuildReferences(read.text,{complete:!read.truncated,files:inventoryFiles,links:inventoryLinks,special:inventorySpecial});
        for(const ref of cargoBuildReferences.references)if(ref.target) {
          if(!cargoReferenceAuthority){ref.status="scope-ambiguous";continue;}
          if(ref.status==="pending"&&!reads.has(ref.target)) {
            const queued=paths.indexOf(ref.target,cursor+1);if(queued!==-1)paths.splice(queued,1);
            paths.splice(cursor+1,0,ref.target);
          }
        }
        cargoSourceRoles=cargoRoles.createSourceRoleReferences(read.text,{complete:!read.truncated,authority:cargoReferenceAuthority,buildReferences:cargoBuildReferences,files:inventoryFiles,links:inventoryLinks,special:inventorySpecial,manifestRead:read});
        for(const ref of [...cargoSourceRoles.references].reverse())if(ref.status==="pending"&&ref.target&&!reads.has(ref.target)) {
          const queued=paths.indexOf(ref.target,cursor+1);if(queued!==-1)paths.splice(queued,1);
          paths.splice(cursor+1,0,ref.target);
        }
      }
    } catch { skippedFiles++;reads.set(file,{status:"unreadable"});reasons.push(`Source file could not be safely read as UTF-8 text: ${file}`); }
  }
  if(inventoryFiles.has("Cargo.toml")) {
    cargoBuildReferences ||= cargoSources.createBuildReferences(null,{complete:false});
    cargoSources.finishBuildReferences(cargoBuildReferences,reads);
    cargoSourceRoles ||= cargoRoles.createSourceRoleReferences(null,{complete:false});
    cargoRoles.finishSourceRoleReferences(cargoSourceRoles,reads,sourceFiles);
    if(cargoReferenceAuthority)for(const file of cargoSources.nativeBuildSources(cargoBuildReferences,Object.keys(sourceFiles)))cargoTargets.add(file);
    if(cargoReferenceAuthority)for(const file of cargoSources.nativeBuildSources(cargoSourceRoles,Object.keys(sourceFiles)))cargoTargets.add(file);
    if(!cargoBuildReferences.complete)reasons.push("Cargo build source references were not completely collected");
    if(cargoSourceRoles.references.some(ref=>ref.status!=="collected"))reasons.push("Cargo declared source roles were not completely bound to original captured bytes");
  }
  if (skippedFiles) reasons.push("Some source files were skipped or exceeded collection budgets");
  return { sourceFiles, truncatedSourcePaths, cargoTargets, cargoSourceProfiles:cargoRoles.capturedSourceProfiles(cargoSourceRoles), sourceCoverage: { complete: reasons.length === 0, scannedFiles: Object.keys(sourceFiles).length, skippedFiles, truncatedFiles, scannedBytes: bytes, inventoryEntries: entries,sensitivePathsExcluded,...(cargoBuildReferences?{cargoBuildReferences}:{}),...(cargoSourceRoles?{cargoSourceRoles}:{}), manifestsPresent: paths.filter(file => ["Cargo.lock", "go.sum", "go.mod", "go.work"].includes(file)), reasons: [...new Set(reasons)], behavioralScope: "rust-go-inventory-and-text", dependencySourcesInspected: false } };
}

function buildFindings(sourceFiles,truncatedSourcePaths=new Set()) {
  const findings = [];
  for (const [file, text] of Object.entries(sourceFiles)) {
    const add = (category, snippet, rationale) => findings.push({ severity: "medium", category, file, snippet: snippet.slice(0, 240), rationale });
    if (/(?:^|\/)build\.rs$/.test(file)) add("native-build-hook", "build.rs", "A build.rs file is present; Cargo can use it as a build script unless metadata disables or replaces it. This scan does not resolve that configuration or model build-script behavior.");
    if (/(?:^|\/)Cargo\.toml$/.test(file)&&!truncatedSourcePaths.has(file)) {
      const build = require("./cargo-toml-identity").packageBuildReference(text);
      if(build.kind==="path"||build.kind==="default")add("native-build-hook","Cargo package build-source declaration",
        build.kind==="path"?"Cargo package metadata declares a literal build-source path. Collection coverage is reported separately; Rust compilation, build selection and native behavior remain unmodeled.":"Cargo package metadata requests the default build-source candidate. This is a conservative source reference, not a claim of documented execution semantics or selected/native behavior.");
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
  if (options.verifyArtifacts !== undefined && typeof options.verifyArtifacts !== "boolean") throw new Error("verifyArtifacts must be a boolean");
  if (options.jevReview !== undefined && !["preview", "live"].includes(options.jevReview)) throw new Error("jevReview must be preview or live");
  const limits = boundedOptions(options);
  options.signal?.throwIfAborted();
  const requested = path.resolve(projectPathOrManifest);
  const stat = await fs.lstat(requested);
  if (!stat.isFile() && !stat.isDirectory()) throw new Error("Rust/Go scan requires a regular manifest or project directory, not a link/special file");
  const root = await fs.realpath(stat.isDirectory() ? requested : path.dirname(requested));
  if (options.expectedRootPath !== undefined && root !== options.expectedRootPath) throw new Error("Canonical source root changed before collection");
  const explicit = stat.isFile() ? path.basename(requested) : null;
  const { sourceFiles, sourceCoverage, truncatedSourcePaths, cargoTargets, cargoSourceProfiles } = await collectProject(root, explicit, limits, options.signal);
  const present = new Set(sourceCoverage.manifestsPresent || Object.keys(sourceFiles));
  const manifests = explicit ? [explicit] : ["Cargo.lock", present.has("go.mod") ? "go.mod" : "go.sum"].filter(file => present.has(file));
  const dependencies = [], unresolved = [], parserReasons = [];
  const completelyRead = file => Object.hasOwn(sourceFiles, file) && !sourceCoverage.reasons.includes(`Source file exceeds read limit: ${file}`);
  let goInventory = null, cargoArtifactsEligible = [], goArtifactsEligible = [];
  for (const manifest of manifests) {
    if (!["Cargo.lock", "go.sum", "go.mod"].includes(manifest)) { parserReasons.push(`Unsupported dependency manifest: ${manifest}`); continue; }
    if (!completelyRead(manifest)) { parserReasons.push(`Dependency manifest was not completely read: ${manifest}`); continue; }
    let parsed;
    if (manifest === "Cargo.lock") {
      parsed = parseCargoLock(sourceFiles[manifest]);
      if (!parsed.reasons.length) cargoArtifactsEligible.push(...parsed.dependencies);
    }
    else if (manifest === "go.sum") {
      parsed = parseGoSum(sourceFiles[manifest]);
      parsed.dependencies = parsed.dependencies.map(dep => ({ ...dep, candidateScope: "checksum-inventory" }));
      goInventory = { mode: "checksum-inventory", checksumCandidates: parsed.dependencies, requirements: [], unmatchedChecksumCandidates: [] };
      if (parsed.mappingComplete && !present.has("go.work")) goArtifactsEligible.push(...parsed.dependencies);
    } else {
      parsed = parseGoMod(sourceFiles[manifest]);
      const sums = completelyRead("go.sum") ? parseGoSum(sourceFiles["go.sum"]) : { dependencies: [], unresolved: [], reasons: [], mappingComplete: false };
      const checksums = new Map(sums.dependencies.map(dep => [`${dep.name}@${dep.version}`, dep]));
      parsed.dependencies = parsed.dependencies.map(dep => ({ ...dep, checksumRecordPresent: checksums.has(`${dep.name}@${dep.version}`), archiveChecksumPresent: Boolean(checksums.get(`${dep.name}@${dep.version}`)?.archiveChecksumPresent), archiveChecksum: checksums.get(`${dep.name}@${dep.version}`)?.archiveChecksum || null, goModChecksum: checksums.get(`${dep.name}@${dep.version}`)?.goModChecksum || null }));
      if (present.has("go.sum") && !completelyRead("go.sum")) parserReasons.push("Sibling go.sum was not completely read; checksum association is incomplete");
      unresolved.push(...sums.unresolved);
      const requirements = new Set(parsed.requirements.map(dep => `${dep.name}@${dep.version}`));
      goInventory = { mode: "declared-minimum-requirements", module: parsed.module, requirements: parsed.requirements,
        replacements: parsed.replacements, exclusions: parsed.exclusions, checksumCandidates: sums.dependencies,
        unmatchedChecksumCandidates: sums.dependencies.filter(dep => !requirements.has(`${dep.name}@${dep.version}`)),
        checksumAssociationComplete: completelyRead("go.sum") && !sums.unresolved.length };
      if (present.has("go.work")) {
        unresolved.push(...parsed.dependencies.map(dep => ({ ...dep, reason: "Local go.work is present; effective workspace requirements and replacements were not resolved" })));
        parsed.dependencies = [];
        parserReasons.push("Local go.work was not resolved; go.mod requirement identities were not queried");
      }
      if (parsed.mappingComplete && sums.mappingComplete && !present.has("go.work")) goArtifactsEligible.push(...parsed.dependencies);
    }
    dependencies.push(...parsed.dependencies); unresolved.push(...parsed.unresolved); parserReasons.push(...parsed.reasons);
  }
  if (!manifests.length) parserReasons.push("No Cargo.lock, go.mod or go.sum dependency inventory found");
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
  let artifactInspection = null;
  if (options.verifyArtifacts) {
    const inspections = [], artifactDeadline = Date.now() + limits.timeoutMs;
    const hasGoManifest = manifests.some(file => file === "go.mod" || file === "go.sum");
    const totalArtifacts = options.artifactOptions?.maxArtifacts ?? 5;
    const totalSourceFiles = options.artifactOptions?.maxSourceFiles ?? 200;
    const totalSourceBytes = options.artifactOptions?.maxSourceBytes ?? 8 * 1024 * 1024;
    for (const [key, value, cap] of [["maxArtifacts", totalArtifacts, 5], ["maxSourceFiles", totalSourceFiles, 200], ["maxSourceBytes", totalSourceBytes, 8 * 1024 * 1024]]) {
      if (!Number.isSafeInteger(value) || value < 1 || value > cap) throw new Error(`${key} must be an integer from 1 to ${cap}`);
    }
    const baseOptions = { ...options.artifactOptions, signal: options.signal };
    if (manifests.includes("Cargo.lock") || !hasGoManifest) inspections.push({ kind: "cargo", result: await require("./cargo-artifacts").verifyCargoArtifacts(cargoArtifactsEligible, {
      ...baseOptions, timeoutMs: Math.min(options.artifactOptions?.timeoutMs ?? limits.timeoutMs, limits.timeoutMs)
    }) });
    if (hasGoManifest) {
      const used = inspections.reduce((sum, item) => sum + item.result.coverage.selected, 0);
      const usedFiles = inspections.reduce((sum, item) => sum + item.result.coverage.sourceFiles, 0);
      const usedBytes = inspections.reduce((sum, item) => sum + item.result.coverage.sourceBytes, 0);
      const left = artifactDeadline - Date.now();
      let inspected;
      if (used >= totalArtifacts || usedFiles >= totalSourceFiles || usedBytes >= totalSourceBytes || left <= 0) {
        inspected = { sourceFiles: {}, artifacts: [], findings: [], coverage: { requested: true, complete: false, candidates: goArtifactsEligible.length,
          selected: 0, verified: 0, sourceFiles: 0, sourceBytes: 0, omitted: goArtifactsEligible.length, reasons: ["Shared Cargo/Go artifact budget reached before Go inspection"], goChecksumsVerified: false, nativeBehaviorModeled: false } };
      } else inspected = await require("./go-artifacts").verifyGoArtifacts(goArtifactsEligible, { ...baseOptions,
        maxArtifacts: totalArtifacts - used, maxSourceFiles: totalSourceFiles - usedFiles, maxSourceBytes: totalSourceBytes - usedBytes,
        timeoutMs: Math.min(options.artifactOptions?.timeoutMs ?? limits.timeoutMs, left, limits.timeoutMs)
      });
      inspections.push({ kind: "go", result: inspected });
    }
    artifactInspection = inspections.length === 1 ? inspections[0].result : {
      sourceFiles: Object.assign(Object.create(null), ...inspections.map(item => item.result.sourceFiles)),
      artifacts: inspections.flatMap(item => item.result.artifacts), findings: inspections.flatMap(item => item.result.findings),
      coverage: { requested: true, complete: inspections.every(item => item.result.coverage.complete),
        ...Object.fromEntries(["candidates", "selected", "verified", "sourceFiles", "sourceBytes", "omitted"].map(key => [key, inspections.reduce((sum, item) => sum + item.result.coverage[key], 0)])),
        reasons: inspections.flatMap(item => item.result.coverage.reasons), goChecksumsVerified: inspections.find(item => item.kind === "go")?.result.coverage.goChecksumsVerified || false,
        checksumAuthority: "Exact Cargo.lock SHA-256 and go.sum h1 assertions; no publisher authentication", nativeBehaviorModeled: false,
        perEcosystem: Object.fromEntries(inspections.map(item => [item.kind, item.result.coverage])) }
    };
    // Namespace each accepted artifact tree without overwriting a local file.
    const namespaces = {};
    for (const { kind, result: inspection } of inspections) {
      const artifactEntries = Object.entries(inspection.sourceFiles), prefixLength = kind.length + 1;
      let namespace = kind, attempt = 0;
      while (artifactEntries.some(([file]) => Object.hasOwn(sourceFiles, namespace + "/" + file.slice(prefixLength)))) namespace = `${kind}-artifacts-${++attempt}`;
      for (const [file, content] of artifactEntries) sourceFiles[namespace + "/" + file.slice(prefixLength)] = content;
      if(kind==="cargo")for(const artifact of inspection.artifacts) {
        for(const file of cargoSources.nativeBuildSources(artifact.sourceCoverage?.cargoBuildReferences,artifactEntries.map(([file])=>file),`cargo/${artifact.name}@${artifact.version}/`))
          cargoTargets.add(namespace+"/"+file.slice(prefixLength));
        for(const file of cargoSources.nativeBuildSources(artifact.sourceCoverage?.cargoSourceRoles,artifactEntries.map(([file])=>file),`cargo/${artifact.name}@${artifact.version}/`))
          cargoTargets.add(namespace+"/"+file.slice(prefixLength));
        for(const [file,profile] of cargoRoles.capturedSourceProfiles(artifact.sourceCoverage?.cargoSourceRoles,`cargo/${artifact.name}@${artifact.version}/`))
          cargoSourceProfiles.set(namespace+"/"+file.slice(prefixLength),profile);
      }
      namespaces[kind] = namespace;
    }
    sourceCoverage.artifactNamespace = inspections.length === 1 ? namespaces[inspections[0].kind] : null;
    sourceCoverage.artifactNamespaces = namespaces;
    sourceCoverage.artifactSourceFiles = artifactInspection.coverage.sourceFiles;
    sourceCoverage.artifactSourceBytes = artifactInspection.coverage.sourceBytes;
    sourceCoverage.localScannedFiles = sourceCoverage.scannedFiles;
    sourceCoverage.localScannedBytes = sourceCoverage.scannedBytes;
    sourceCoverage.scannedFiles += artifactInspection.coverage.sourceFiles;
    sourceCoverage.scannedBytes += artifactInspection.coverage.sourceBytes;
    sourceCoverage.skippedFiles += artifactInspection.artifacts.reduce((sum, artifact) => sum + (artifact.sourceCoverage?.skippedFiles || 0), 0);
    sourceCoverage.dependencySourcesInspected = artifactInspection.artifacts.some(artifact => artifact.sourceStatus === "completed" || artifact.sourceStatus === "partial");
    sourceCoverage.reasons.push(...artifactInspection.coverage.reasons.map(reason => `Dependency artifacts: ${reason}`));
    if (!artifactInspection.coverage.complete || unresolved.length) { sourceCoverage.complete = false; artifactInspection.coverage.complete = false; }
    if (unresolved.length) artifactInspection.coverage.reasons.push("Unresolved dependency identities remain outside verified artifacts");
  }
  const goSourceSignals = require("./go-source-signals").inspectGoSources(sourceFiles, truncatedSourcePaths,cargoTargets);
  sourceCoverage.goSourceSignals = goSourceSignals.coverage;
  const rustSourceSignals = require("./rust-source-signals").inspectRustSources(sourceFiles, truncatedSourcePaths,cargoSourceProfiles);
  sourceCoverage.rustSourceSignals = rustSourceSignals.coverage;
  const evidence = { packageName: path.basename(root), ecosystem: "Rust/Go", sourceFiles, sourceCoverage };
  const report = auditEvidence(evidence,{textOnlySourceFiles:cargoTargets});
  for (const match of rustSourceSignals.matches) {
    const fileText=match.sourceKind==="stdlib-file-text",environmentValue=match.sourceKind==="stdlib-environment-value";
    if(match.sinkKind){
      const sink=match.sinkKind;
      const category=sink==="stdout"?(fileText?"rust-file-stdout":"rust-environment-stdout"):sink==="file-write-request"?"rust-source-file-write-request":"rust-source-command-argument-launch-request";
      const description=sink==="stdout"?"standard-library stdout formatting":sink==="file-write-request"?"a standard-library file-write request":"an explicit Command argument carried to a launch request";
      report.findings.push({severity:"medium",category,file:match.file,line:match.line,index:match.index,
        sourceOriginKind:match.sourceKind,sinkKind:sink,
        ...(fileText?{pathnameSha256:match.pathnameSha256}:{}),
        ...(environmentValue?{environmentNameSha256:match.environmentNameSha256}:{}),
        ...(match.destinationPathnameSha256?{destinationPathnameSha256:match.destinationPathnameSha256}:{}),
        ...(match.launchKind?{launchKind:match.launchKind,programIdentityResolved:match.programIdentityResolved,...(match.programSha256?{programSha256:match.programSha256}:{})}:{}),
        ...(match.declaredSourceRole?{declaredSourceRole:match.declaredSourceRole,sourceSHA256:match.sourceSHA256,manifestSHA256:match.manifestSHA256}:{}),
        snippet:(fileText?"Standard-library file text":environmentValue?"One standard-library environment value":"Whole environment snapshot")+" linked through supported typed control/call flow to "+description,
        rationale:"The supported bounded whole-file Rust subset conditionally links a source value to "+description+" under ordinary standard-library bindings. All supported syntactic arms and local bodies are type/ownership checked; only feasible abstract entrypoint paths emit facts. This does not establish valid compilation, build/feature selection, actual invocation, physical file identity, IO success, executable resolution, shell interpretation, network delivery, sensitivity or malicious intent. String clear/overwrite kills the output relationship without certifying memory erasure. Native behavior and the full dependency graph remain unmodeled."+(match.declaredSourceRole?" Exact original manifest/source hashes bind the declared source-role candidate; declaration does not certify selection or execution.":"")});
      continue;
    }
    const entrypoint=match.declaredSourceRole==="cargo-proc-macro-function"?"the declared function-like procedural macro":"main";
    const roleRationale=match.declaredSourceRole==="cargo-build-main"?" The exact captured source and fully read Cargo manifest bind this flow to a declared build-script main candidate. Cargo captures build-script stdout; terminal delivery, selected builds, compilation and execution remain unverified.":match.declaredSourceRole==="cargo-proc-macro-function"?" The exact captured source and fully read Cargo manifest bind this flow to a declared function-like procedural macro candidate. Consumer macro invocation, selected builds, compilation and execution remain unverified.":"";
    report.findings.push({severity:"medium",category:fileText?"rust-file-stdout":"rust-environment-stdout",file:match.file,
      line:match.line,index:match.index,
      ...(match.declaredSourceRole?{declaredSourceRole:match.declaredSourceRole,sourceSHA256:match.sourceSHA256,manifestSHA256:match.manifestSHA256}:{}),
      ...(fileText?{sourceOriginKind:"stdlib-file-text",pathnameSha256:match.pathnameSha256}:{}),
      snippet:fileText?"Standard-library file text linked through supported immutable values to stdout in "+entrypoint+"; literal pathname SHA-256 "+match.pathnameSha256:"Whole environment snapshot collected into a standard-library Vec and linked to debug-formatted stdout in "+entrypoint,
      rationale:(fileText?"The supported whole-file Rust subset links a literal-path read_to_string success value, after unwrap/expect and optional immutable moves, to a standard-library println argument. This conditional source fact establishes neither file existence/content/sensitivity, physical path identity, successful reading, compilation, build selection, execution, successful output nor malicious intent. Public files and diagnostic tools can legitimately use this pattern. Native behavior and the full dependency graph remain unmodeled.":"The supported whole-file Rust subset links all environment pairs to a standard-library println debug argument under ordinary std bindings. This conditional source fact may expose sensitive values if compiled and executed, but establishes neither compilation, build selection, execution, successful output nor malicious intent. Native behavior and the full dependency graph remain unmodeled.")+roleRationale});
  }
  for (const match of goSourceSignals.matches) report.findings.push({ severity: "high", category: "go-environment-http-post", file: match.file,
    line: match.line, index: match.index, snippet: "Whole os.Environ result linked through strings.Join and strings.NewReader to a literal standard-library HTTP POST in " + match.entrypoint,
    rationale: "The supported bounded source subset links the whole environment to an HTTP POST body under ordinary Go standard-library bindings. This is a conditional source fact, not proof of valid compilation, build selection, execution, network delivery or malicious intent. Other files, native behavior and the full dependency graph remain unmodeled." });
  if (artifactInspection) {
    report.findings.push(...artifactInspection.findings);
    if (!artifactInspection.coverage.complete) report.findings.push({severity:"medium",category:"incomplete-dependency-scan",file:manifests.join(", ") || "DEPENDENCY_INVENTORY",
      snippet:artifactInspection.coverage.reasons.join("; ").slice(0,600),rationale:"Requested dependency artifact checks were incomplete. Unsupported sources, missing archive checksums and unresolved identities are not cleared by selected verified artifacts."});
  }
  // package.json is irrelevant to these explicitly parsed ecosystems. Preserve
  // other engine findings, including text-level injection and scan gaps.
  report.findings = report.findings.filter(f => f.category !== "missing-package-json");
  report.findings.push(...buildFindings(sourceFiles,truncatedSourcePaths), {
    severity: "medium", category: "unsupported-behavior", file: "RUST_GO_BEHAVIOR",
    snippet: options.verifyArtifacts ? "Rust/Go execution and full dependency graph remain unmodeled; selected dependency artifact text was requested" : "Rust/Go behavior and third-party source artifacts were not analyzed",
    rationale: "This experimental scan inspects bounded text and dependency inventory, with optional checks of selected Cargo/Go artifact bytes. It does not model Rust/Go execution, native code, dependency build-script behavior, publisher identity or the complete dependency graph and cannot authorize installation."
  });
  if (!dependencyCoverage.complete) report.findings.push({ severity: "medium", category: "incomplete-dependency-scan", file: manifests.join(", ") || "DEPENDENCY_INVENTORY", snippet: [...dependencyCoverage.reasons, ...unresolved.map(dep => dep.reason)].join("; ").slice(0, 600), rationale: "Dependency coverage is incomplete. Findings identify inventory candidates, not a resolved or reachable build graph." });
  for (const result of results) {
    for (const vulnerability of result.vulnerabilities) report.findings.push({ severity: "high", category: "known-vulnerability", file: result.manifest, snippet: `${result.name}@${result.version}: ${vulnerability.id}`.slice(0, 600), rationale: result.ecosystem === "Go" ? (result.candidateScope === "minimum-requirement" ? "OSV reports a vulnerability for this go.mod minimum-version requirement candidate. Minimal version selection may choose a higher version; the selected graph and symbol reachability were not established." : "OSV reports a vulnerability for this go.sum inventory candidate. It may be stale or go.mod-only; selected-version and symbol reachability were not established.") : "OSV reports a vulnerability for this exact crates.io package/version in Cargo.lock. Feature and symbol reachability were not established." });
  }
  report.verdict = decideVerdict(report.findings, normalizeEvidence(evidence));
  const grading = gradeEvidence(report.findings, normalizeEvidence(evidence));
  Object.assign(report, { grade: grading.grade, score: grading.score, parameters: grading.parameters, riskBands: computeRiskBands(report.findings), summary: report.verdict === "block" ? "Rust/Go inventory or local text contains blocking findings; inspect the cited scope and evidence." : "Rust/Go inventory and text review completed with mandatory behavioral and coverage limitations." });
  const result = { schemaVersion: 1, scanType: "rust-go", report, decision: report.verdict === "block" ? "block" : "review", sourceFiles, sourceCoverage, dependencyCoverage, dependencies: results, ...(goInventory ? { goInventory } : {}), ...(artifactInspection ? { artifactCoverage: artifactInspection.coverage, artifacts: artifactInspection.artifacts } : {}), installationApproval: false };
  if (options.jevReview) result.jevReview = await require("./jev-review").reviewWithJev({ sourceFiles, sourceCoverage }, report, { ...options.jevOptions, dryRun: options.jevReview === "preview", signal: options.signal });
  return result;
}

module.exports = { scanRustGo, parseCargoLock, parseGoSum, parseGoMod, LIMITS };

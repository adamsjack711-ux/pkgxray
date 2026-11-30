"use strict";

// Opt-in acquisition of checksum-pinned public crates only. Never invokes
// Cargo, a compiler, a project script or target code. Registry/package-authored
// checksums bind bytes; they do not authenticate a publisher or establish safety.
const crypto = require("node:crypto");
const fs = require("node:fs/promises");
const constants = require("node:fs").constants;
const https = require("node:https");
const os = require("node:os");
const path = require("node:path");
const { TextDecoder } = require("node:util");
const { createUpstreamPolicy } = require("./network-policy");
const { runCapture } = require("./bounded-process");
const { manifestIdentity } = require("./cargo-toml-identity");
const cargoRoles = require("./cargo-source-roles");
const cargoSources = require("./cargo-source-references");
const CRATES_SOURCES = new Set(["registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/"]);
const LIMITS = Object.freeze({ maxArtifacts: 5, maxArchiveBytes: 8 * 1024 * 1024, maxExpandedBytes: 32 * 1024 * 1024,
  maxEntries: 2000, maxPathDepth: 32, maxSourceFiles: 200, maxSourceFileBytes: 256 * 1024, maxSourceBytes: 8 * 1024 * 1024, timeoutMs: 15000 });
const TEXT = /\.(?:rs|toml|lock|md|rst|txt|json|ya?ml|py|sh|bash|zsh|ps1|rb|go|[cm]?[jt]sx?)$/i;
const NATIVE = /\.(?:so(?:\.\d+)*|node|dll|dylib|exe|wasm|a|o|lib|pyc|pyd)$/i;
const utf8 = new TextDecoder("utf-8", { fatal: true });
function limitsFor(options) {
  return Object.fromEntries(Object.entries(LIMITS).map(([key, cap]) => {
    const value = options[key] ?? cap;
    if (!Number.isSafeInteger(value) || value < 1 || value > cap) throw new Error(`${key} must be an integer from 1 to ${cap}`);
    return [key, value];
  }));
}
function validIdentity(dep) {
  return dep?.ecosystem === "crates.io" && CRATES_SOURCES.has(dep.source) &&
    typeof dep.name === "string" && /^[A-Za-z][A-Za-z0-9_-]{0,63}$/.test(dep.name) &&
    typeof dep.version === "string" && dep.version.length <= 128 && /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(dep.version);
}
function downloadUrl(dep) { return `https://crates.io/api/v1/crates/${encodeURIComponent(dep.name)}/${encodeURIComponent(dep.version)}/download`; }
function validateDownload(value, dep, lookup) {
  if (!validIdentity(dep)) throw new Error("Artifact identity is not a supported crates.io registry pin");
  const url = new URL(value), name = dep.name, version = dep.version;
  const expected = url.origin === "https://crates.io" ? [`/api/v1/crates/${name}/${version}/download`]
    : url.origin === "https://static.crates.io" ? [`/crates/${name}/${name}-${version}.crate`, `/crates/${name}/${version}/download`] : [];
  let decoded;
  try { decoded = decodeURIComponent(url.pathname); } catch { throw new Error("Invalid crate artifact URL encoding"); }
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash || !expected.includes(decoded)) throw new Error("Crate artifact URL violates pinned origin/path policy");
  return createUpstreamPolicy(url.origin, lookup ? { lookup } : {})(url);
}
function remaining(deadline, signal) {
  signal?.throwIfAborted();
  const milliseconds = deadline - Date.now();
  if (milliseconds <= 0) throw new Error("Artifact verification deadline reached");
  return milliseconds;
}
async function digestFile(file, maxBytes, deadline, signal) {
  const handle = await fs.open(file, constants.O_RDONLY | (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0));
  try {
    const before = await handle.stat();
    if (!before.isFile() || before.size > maxBytes) throw new Error("Crate archive exceeds the byte limit");
    const hash = crypto.createHash("sha256"), buffer = Buffer.alloc(64 * 1024);
    let size = 0;
    while (true) {
      remaining(deadline,signal);
      const { bytesRead } = await handle.read(buffer,0,buffer.length,size);
      if (!bytesRead) break;
      size += bytesRead;
      if (size > maxBytes) throw new Error("Crate archive exceeds the byte limit");
      hash.update(buffer.subarray(0,bytesRead));
    }
    const after = await handle.stat();
    if (size !== before.size || before.size !== after.size || before.mtimeMs !== after.mtimeMs || before.ctimeMs !== after.ctimeMs) throw new Error("Crate archive changed during verification");
    return { sha256:hash.digest("hex"),size };
  } finally { await handle.close(); }
}
async function tarCapture(args,options) {
  if (process.platform !== "win32") return runCapture("tar",args,options);
  // Avoid a project-prepended PATH on Windows too. The existing POSIX helper
  // already pins /usr/bin/tar and sanitizes loader/tar environment options.
  const root = process.env.SystemRoot;
  if (typeof root !== "string" || !/^[A-Za-z]:[\\/]/.test(root)) throw new Error("Trusted Windows tar path is unavailable");
  const executable = path.win32.join(root,"System32","tar.exe");
  if (!(await fs.lstat(executable)).isFile()) throw new Error("Trusted Windows tar path is unavailable");
  return runCapture(executable,args,{...options,spawnOptions:{...options.spawnOptions,
    env:{SystemRoot:root,WINDIR:root,PATH:path.win32.join(root,"System32"),LANG:"C",LC_ALL:"C"}}});
}

function assertPortableMemberPath(value, maxDepth = LIMITS.maxPathDepth) {
  if (!Number.isSafeInteger(maxDepth) || maxDepth < 1 || maxDepth > LIMITS.maxPathDepth) throw new Error("Invalid crate member depth limit");
  if (typeof value !== "string" || !value || value.length > 1024 || /[\\:\x00-\x1f\x7f-\x9f<>"|?*]/.test(value)) {
    throw new Error("Crate member path is outside the portable path subset");
  }
  const name = value.endsWith("/") ? value.slice(0,-1) : value;
  const parts = name.split("/");
  // The fixed package root is stripped; bound the path materialized beneath it.
  if (parts.length - 1 > maxDepth) throw new Error("Crate member path exceeds the depth limit");
  if (parts.some(part=>!part || part === "." || part === ".." || /[. ]$/.test(part) ||
    /^(?:con|prn|aux|nul|clock\$|conin\$|conout\$|com[0-9\u00b9\u00b2\u00b3]|lpt[0-9\u00b9\u00b2\u00b3])(?:\.|$)/i.test(part))) throw new Error("Crate member path is outside the portable path subset");
  return name;
}
async function unpack(archive, destination, dep, limits, deadline, signal) {
  const quarantine = require("./quarantine");
  const listing = await tarCapture(["-tvzf",archive],{timeoutMs:remaining(deadline,signal),maxLines:limits.maxEntries,spawnOptions:{signal}});
  const lines = quarantine.splitTarListing(listing);
  // The generic listing parser trims trailing whitespace. Refuse it here so
  // a trailing-space member cannot acquire a different Windows path meaning.
  if (lines.some(line=>/[\s\x00-\x1f\x7f-\x9f]$/.test(line))) throw new Error("Crate member path is outside the portable path subset");
  quarantine.validateTarListing(lines,limits.maxExpandedBytes,limits.maxEntries);
  const prefix = `${dep.name}-${dep.version}`, seen = new Set(), namespace = new Map(), aliases = new Map();
  let manifest = false;
  for (const line of lines) {
    const entry = quarantine.parseTarListingLine(line);
    const name = assertPortableMemberPath(entry.path, limits.maxPathDepth);
    if (name !== prefix && !name.startsWith(prefix+"/")) throw new Error("Crate archive root does not match pinned package identity");
    const key = name.normalize("NFC").toLowerCase();
    if (seen.has(key)) throw new Error("Crate archive contains ambiguous duplicate member paths");
    seen.add(key);
    if (!Number.isSafeInteger(entry.size) || (entry.typeChar === "d" && entry.size !== 0) || (name === prefix && entry.typeChar !== "d")) {
      throw new Error("Crate archive materialized namespace contains aliases or file/parent conflicts");
    }
    const relative = name === prefix ? "" : name.slice(prefix.length + 1), parts = relative ? relative.split("/") : [];
    for (let index = 0; index < parts.length; index++) {
      const member = parts.slice(0, index + 1).join("/"), directory = index < parts.length - 1 || entry.typeChar === "d";
      const folded = member.normalize("NFC").toLowerCase(), spelling = aliases.get(folded), prior = namespace.get(member);
      if ((spelling !== undefined && spelling !== member) || (prior !== undefined && prior !== directory)) {
        throw new Error("Crate archive materialized namespace contains aliases or file/parent conflicts");
      }
      if (prior === undefined) {
        // Count implicit parents before tar can create them. Later explicit
        // declarations of the same directory consume no second namespace slot.
        if (namespace.size >= limits.maxEntries) throw new Error("Crate archive materialized namespace exceeds the entry limit");
        namespace.set(member, directory); aliases.set(folded, member);
      }
    }
    if (relative === "Cargo.toml" && entry.typeChar === "-") manifest = true;
  }
  if (!manifest) throw new Error("Crate archive lacks a root Cargo.toml");
  await fs.mkdir(destination,{mode:0o700});
  await tarCapture(["-xzf",archive,"-C",destination,"--strip-components","1","--no-same-owner","--no-same-permissions"],
    {timeoutMs:remaining(deadline,signal),maxLines:limits.maxEntries,spawnOptions:{signal}});
  await quarantine.normalizeTreePermissions(destination,{timeoutMs:remaining(deadline,signal),signal});
  await quarantine.validateExtractedTree(destination);
}
async function readText(file, cap, deadline, signal) {
  remaining(deadline,signal);
  const initial=await fs.lstat(file);
  if(!initial.isFile()||initial.nlink!==1||await fs.realpath(file)!==file)throw new Error("Source is not a canonical single-link file");
  const handle = await fs.open(file,constants.O_RDONLY | (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0));
  try {
    const before = await handle.stat();
    const visible=await fs.lstat(file);
    if (!before.isFile() || before.nlink!==1 || !visible.isFile() || visible.nlink!==1 ||
      initial.dev!==before.dev||initial.ino!==before.ino||visible.dev!==before.dev||visible.ino!==before.ino||
      initial.size!==before.size||initial.mtimeMs!==before.mtimeMs||initial.ctimeMs!==before.ctimeMs||await fs.realpath(file)!==file) throw new Error("Source changed before inspection");
    if(before.size>cap){const error=new Error("Source file exceeds the read budget");error.sourceByteBudget=true;throw error;}
    const buffer = Buffer.alloc(before.size+1);
    let count = 0;
    while (count < buffer.length) { remaining(deadline,signal); const read = await handle.read(buffer,count,buffer.length-count,count); if (!read.bytesRead) break; count += read.bytesRead; }
    const after = await handle.stat(), current = await fs.lstat(file);
    if (count !== before.size || after.nlink!==1 || !current.isFile() || current.nlink!==1 || before.size !== after.size || before.mtimeMs !== after.mtimeMs || before.ctimeMs !== after.ctimeMs || current.dev !== before.dev || current.ino !== before.ino ||
      current.size!==after.size||current.mtimeMs!==after.mtimeMs||current.ctimeMs!==after.ctimeMs||await fs.realpath(file) !== file) throw new Error("Source changed during inspection");
    const bytes = buffer.subarray(0,count);
    if (bytes.includes(0)) throw new Error("Binary source is not inspected as text");
    return { content:utf8.decode(bytes),bytes:count,sha256:crypto.createHash("sha256").update(bytes).digest("hex") };
  } finally { await handle.close(); }
}
async function collect(root,dep,limits,budget,deadline,signal,manifest) {
  const paths = [], directories = [root], reasons = new Set();
  const inventoryFiles=new Set(),reads=new Map(),opaque=new Set();
  let entries = 0;
  for (let index = 0; index < directories.length; index++) {
    remaining(deadline,signal);
    for await (const entry of await fs.opendir(directories[index])) {
      if (++entries > limits.maxEntries) throw new Error("Extracted crate inventory exceeds the entry limit");
      const file = path.join(directories[index],entry.name), relative = path.relative(root,file).split(path.sep).join("/");
      if(cargoSources.sensitivePath(relative)){reasons.add("Sensitive artifact paths were excluded from source inventory");continue;}
      if (entry.isDirectory()) directories.push(file);
      else if (entry.isFile()) {
        inventoryFiles.add(relative);
        if (TEXT.test(relative) || /(?:^|\/)(?:README|LICENSE|Makefile)$/.test(relative)) paths.push({file,relative});
        else if (NATIVE.test(relative) || (await fs.lstat(file)).mode & 0o111) opaque.add(relative);
      } else throw new Error("Crate extraction contains a link or special file");
    }
  }
  // Only the already fully read, identity-verified root manifest authorizes
  // admission. A later budget-limited copy never supplies configuration.
  const cargoBuildReferences=cargoSources.createBuildReferences(manifest.content,{files:inventoryFiles,scope:"artifact"});
  const cargoSourceRoles=cargoRoles.createSourceRoleReferences(manifest.content,{buildReferences:cargoBuildReferences,files:inventoryFiles,scope:"artifact",manifestRead:manifest});
  const targets=new Set([...cargoBuildReferences.references,...cargoSourceRoles.references].filter(ref=>ref.status==="pending").map(ref=>ref.target));
  const queued=new Set(paths.map(item=>item.relative));
  for(const target of targets)if(!queued.has(target)){paths.push({file:path.join(root,target),relative:target});queued.add(target);}
  for(const relative of opaque)if(!targets.has(relative))reasons.add(`Unsupported binary/executable artifact: ${relative}`);
  const priority = file => file === "Cargo.toml" ? 0 : targets.has(file) ? 1 : file === "build.rs" ? 2 : /^(?:src\/(?:lib|main)\.rs|README)/.test(file) ? 3 : 4;
  paths.sort((a,b)=>priority(a.relative)-priority(b.relative)||a.relative.localeCompare(b.relative));
  const sourceFiles = Object.create(null);
  let scannedFiles = 0, scannedBytes = 0, skippedFiles = 0;
  for (const item of paths) {
    remaining(deadline,signal);
    if (budget.files >= limits.maxSourceFiles || budget.bytes >= limits.maxSourceBytes) { skippedFiles++;reads.set(item.relative,{status:"budget"});reasons.add("Aggregate crate source budget exhausted");continue; }
    try {
      const source = await readText(item.file,Math.min(limits.maxSourceFileBytes,limits.maxSourceBytes-budget.bytes),deadline,signal);
      sourceFiles[`cargo/${dep.name}@${dep.version}/${item.relative}`] = source.content;
      reads.set(item.relative,{status:"collected",bytes:source.bytes,sha256:source.sha256});
      budget.files++; budget.bytes += source.bytes; scannedFiles++; scannedBytes += source.bytes;
    } catch (error) {
      signal?.throwIfAborted();
      if (Date.now() >= deadline) throw error;
      skippedFiles++;reads.set(item.relative,{status:error.sourceByteBudget?"budget":"unreadable"});reasons.add(`Source could not be fully inspected: ${item.relative}`);
    }
  }
  cargoSources.finishBuildReferences(cargoBuildReferences,reads,{artifact:true});
  cargoRoles.finishSourceRoleReferences(cargoSourceRoles,reads,sourceFiles,`cargo/${dep.name}@${dep.version}/`);
  if(!cargoBuildReferences.complete)reasons.add("Cargo artifact build source references were not completely collected");
  if(cargoSourceRoles.references.some(ref=>ref.status!=="collected"))reasons.add("Cargo artifact declared source roles were not completely bound to original captured bytes");
  return { sourceFiles,sourceCoverage:{complete:reasons.size === 0,scannedFiles,scannedBytes,skippedFiles,inventoryEntries:entries,reasons:[...reasons],cargoBuildReferences,cargoSourceRoles,behavioralScope:"cargo-artifact-supported-text",nativeBehaviorModeled:false} };
}

async function verifyCargoArtifacts(dependencies,options = {}) {
  const limits = limitsFor(options), signal = options.signal, deadline = Date.now()+limits.timeoutMs;
  if (!Array.isArray(dependencies)) throw new Error("Cargo artifact verification requires dependency candidates");
  signal?.throwIfAborted();
  const candidates = dependencies.filter(dep=>dep?.ecosystem === "crates.io"), selected = candidates.slice(0,limits.maxArtifacts);
  const sourceFiles = Object.create(null), artifacts = [], budget = {files:0,bytes:0};
  const reasons = new Set(), findings = [];
  if (candidates.length > selected.length) reasons.add("Cargo artifact count limit reached; remaining candidates were not downloaded");
  if (!candidates.length) reasons.add("No supported crates.io artifact candidates were available");
  let verified = 0;
  for (const dep of selected) {
    signal?.throwIfAborted();
    const row = {name:dep.name,version:dep.version,manifest:"Cargo.lock",status:"review",checksumStatus:"not-verified",sourceStatus:"not-inspected",publisherAuthenticated:false};
    artifacts.push(row);
    if (!validIdentity(dep) || !/^[a-f0-9]{64}$/i.test(dep.checksum || "")) { row.reason = "Unsupported crate identity or missing valid Cargo.lock SHA-256"; reasons.add(row.reason); continue; }
    row.expectedSha256 = dep.checksum.toLowerCase();
    let workspace;
    try {
      const timeoutMs = remaining(deadline,signal);
      workspace = await fs.mkdtemp(path.join(os.tmpdir(),"pkgxray-cargo-artifact-")); await fs.chmod(workspace,0o700); workspace = await fs.realpath(workspace);
      const archive = path.join(workspace,"artifact.crate"), destination = path.join(workspace,"source");
      const transport = {get:(url,requestOptions,receive)=>https.get(url,{...requestOptions,signal},receive)};
      await (options.downloadFile || require("./http-client").downloadFile)(downloadUrl(dep),archive,{
        validate:value=>validateDownload(value,dep),timeoutMs,maxBytes:limits.maxArchiveBytes,maxRedirects:2,
        headers:{"user-agent":`pkgxray/${require("../package.json").version} (https://pkgxray.ca; static crate inspection)`},transport
      });
      const digest = await digestFile(archive,limits.maxArchiveBytes,deadline,signal);
      row.sha256 = digest.sha256; row.archiveBytes = digest.size;
      if (digest.sha256 !== row.expectedSha256) {
        row.checksumStatus = "mismatch"; row.reason = "Downloaded crate bytes do not match the Cargo.lock SHA-256";
        reasons.add(row.reason);
        findings.push({severity:"high",category:"artifact-integrity-mismatch",file:"Cargo.lock",snippet:`${dep.name}@${dep.version}`,
          rationale:"The acquired .crate archive does not match the exact checksum asserted by Cargo.lock. Source was not extracted or sent for advisory review."});
        continue;
      }
      row.checksumStatus = "verified"; verified++;
      await unpack(archive,destination,dep,limits,deadline,signal);
      const manifest = await readText(path.join(destination,"Cargo.toml"),limits.maxSourceFileBytes,deadline,signal);
      if (!manifestIdentity(manifest.content,dep)) throw new Error("Crate Cargo.toml identity does not match the pinned package");
      row.identityStatus = "matched";
      const previousBudget = {...budget};
      let collected;
      try { collected = await collect(destination,dep,limits,budget,deadline,signal,manifest); }
      catch (error) { Object.assign(budget,previousBudget); throw error; }
      Object.assign(sourceFiles,collected.sourceFiles);
      row.sourceCoverage = collected.sourceCoverage; row.sourceStatus = collected.sourceCoverage.complete ? "completed" : "partial";
      row.status = "verified";
      for (const reason of collected.sourceCoverage.reasons) reasons.add(reason);
    } catch (error) {
      signal?.throwIfAborted();
      const known = new Set(["Artifact verification deadline reached","Crate archive exceeds the byte limit","Crate archive changed during verification",
        "Crate archive root does not match pinned package identity","Crate archive contains ambiguous duplicate member paths","Crate archive lacks a root Cargo.toml",
        "Crate Cargo.toml identity does not match the pinned package","Extracted crate inventory exceeds the entry limit",
        "Crate member path exceeds the depth limit","Crate archive materialized namespace exceeds the entry limit",
        "Crate archive materialized namespace contains aliases or file/parent conflicts"]);
      row.reason = known.has(error.message) ? error.message : "Crate download, archive validation or source inspection did not complete safely";
      reasons.add(row.reason);
    } finally { if (workspace) await fs.rm(workspace,{recursive:true,force:true}); }
  }
  if (dependencies.some(dep=>dep?.ecosystem !== "crates.io")) reasons.add("Only crates.io artifacts are supported; Go h1/checksum inventory and other sources were not verified");
  return {sourceFiles,findings,artifacts,coverage:{requested:true,complete:reasons.size === 0 && artifacts.length === candidates.length && artifacts.every(a=>a.status === "verified" && a.sourceStatus === "completed"),
    candidates:candidates.length,selected:selected.length,verified,sourceFiles:budget.files,sourceBytes:budget.bytes,omitted:candidates.length-selected.length,reasons:[...reasons],
    checksumAuthority:"Cargo.lock asserted SHA-256; no publisher authentication",goChecksumsVerified:false,nativeBehaviorModeled:false,limits}};
}
module.exports = {verifyCargoArtifacts,validateDownload,manifestIdentity,assertPortableMemberPath,LIMITS};

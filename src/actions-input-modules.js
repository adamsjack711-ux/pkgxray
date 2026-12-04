"use strict";
// Private literal-module/config acquisition. Candidates remain text-only for the
// generic auditor; only the contextual evaluator may follow a collected edge.
const fs = require("node:fs/promises"), path = require("node:path");
const { constants } = require("node:fs");
const { decodeOriginalSourceUtf8 } = require("./original-source-utf8");
const { getVerifiedGitDirectoryEntries } = require("./git-object-proof");
const { sensitivePath } = require("./cargo-source-references");
const { discoverActionInputImports } = require("./actions-input-flows");
const LIMITS = Object.freeze({ maxReferences: 512, maxDepth: 8, maxPackageBytes: 256 * 1024, maxAstNodes: 200000 });
function fail(code) { const error = new Error(`ACTIONS_INPUT_${code}`); error.code = error.message; throw error; }
function remaining(deadline, signal) { signal?.throwIfAborted(); if (Date.now() >= deadline) fail("TIMEOUT"); }
function safeSegment(part) { return /^[A-Za-z0-9._@-]+$/.test(part) && part.length <= 255 && part.toLowerCase()!=="node_modules" && !sensitivePath(part) && !part.endsWith(".") && !/^(?:\.git|con(?:\..*)?|prn(?:\..*)?|aux(?:\..*)?|nul(?:\..*)?|com[0-9](?:\..*)?|lpt[0-9](?:\..*)?)$/i.test(part); }
// Reject non-existent intermediate components BEFORE lexical '..' reduction.
// This does not turn missing/../target into an alias for an existing target.
async function literalTarget(root, from, request, deadline, signal) {
  if (typeof request !== "string" || request.length > 1024 || (!request.startsWith("./") && !request.startsWith("../"))) return null;
  const parts = path.posix.dirname(from) === "." ? [] : path.posix.dirname(from).split("/"), words = request.split("/");
  if (!parts.every(safeSegment) || words.some(part=>part!=="."&&part!==".."&&!safeSegment(part))) return null;
  for (let n = 0; n < words.length; n++) {
    remaining(deadline, signal); const part = words[n];
    if (part === ".") continue;
    if (part === "..") { if (!parts.length) return null; parts.pop(); }
    else { if (!part || !safeSegment(part)) return null; parts.push(part); }
    if (n < words.length - 1) {
      const directory = path.join(root, ...parts); let stat;
      try { stat = await fs.lstat(directory); } catch { return null; }
      if (!stat.isDirectory() || await fs.realpath(directory) !== directory) return null;
    }
  }
  return parts.join("/") || null;
}
async function safeStat(root, relative, deadline, signal) {
  remaining(deadline, signal); const parts = relative.split("/");
  if (!parts.every(safeSegment)) return null;
  for (let n = 1; n <= parts.length; n++) {
    const absolute = path.join(root, ...parts.slice(0, n)); let stat;
    try { stat = await fs.lstat(absolute); } catch (error) { if (["ENOENT","EACCES","EPERM","ENOTDIR","ELOOP"].includes(error.code)) return null; throw error; }
    let canonical; try { canonical=await fs.realpath(absolute); } catch { return {unsafe:true}; }
    if (canonical !== absolute || (n < parts.length && !stat.isDirectory()) || (n === parts.length && !stat.isFile() && !stat.isDirectory())) return { unsafe: true };
    if (n === parts.length) return stat;
  }
  return null;
}
async function readWhole(root, file, cap, deadline, signal) {
  try { return await readWholeStable(root,file,cap,deadline,signal); } catch(error) { if (["ENOENT","EACCES","EPERM","ENOTDIR","ELOOP","EINVAL","EIO","EBADF"].includes(error.code)) return null;throw error; }
}
async function readWholeStable(root, file, cap, deadline, signal) {
  const beforeName = await safeStat(root, file, deadline, signal); if (!beforeName || beforeName.unsafe || !beforeName.isFile() || beforeName.nlink !== 1 || beforeName.size > cap) return null;
  const absolute = path.join(root, file), handle = await fs.open(absolute, constants.O_RDONLY | (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0));
  try {
    const before = await handle.stat(), named = await fs.lstat(absolute);
    if (!before.isFile() || before.nlink !== 1 || before.size > cap || before.dev !== named.dev || before.ino !== named.ino || before.ino !== beforeName.ino || before.dev !== beforeName.dev || await fs.realpath(absolute) !== absolute) return null;
    const buffer = Buffer.alloc(before.size + 1); let bytes = 0;
    while (bytes < buffer.length) { remaining(deadline, signal); const read = await handle.read(buffer, bytes, Math.min(65536, buffer.length - bytes), bytes); if (!read.bytesRead) break; bytes += read.bytesRead; }
    const after = await handle.stat(), current = await fs.lstat(absolute);
    if (bytes !== before.size || after.size !== before.size || after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs || current.dev !== before.dev || current.ino !== before.ino || current.nlink !== 1 || current.size !== after.size || current.mtimeMs !== after.mtimeMs || current.ctimeMs !== after.ctimeMs || await fs.realpath(absolute) !== absolute || buffer.subarray(0, bytes).includes(0)) return null;
    try { return { text: decodeOriginalSourceUtf8(buffer.subarray(0, bytes)), bytes }; } catch { return null; }
  } finally { await handle.close(); }
}
// Top-level duplicate fields are ambiguous package scopes. JSON is data only.
function packageType(text) {
  let parsed; try { parsed = JSON.parse(text); } catch { return null; }
  if (!parsed || Array.isArray(parsed) || typeof parsed !== "object") return null;
  const keys = new Set(); let depth = 0, inString = false, escaped = false, start = 0, expectKey = false;
  for (let n = 0; n < text.length; n++) {
    const c = text[n];
    if (inString) { if (escaped) escaped = false; else if (c === "\\") escaped = true; else if (c === '"') { inString = false; if (depth === 1 && expectKey) { const key = JSON.parse(text.slice(start, n + 1)); if (keys.has(key)) return null; keys.add(key); expectKey = false; } } continue; }
    if (c === '"') { inString = true; start = n; }
    else if (c === "{" || c === "[") { depth++; if (depth === 1) expectKey = true; }
    else if (c === "}" || c === "]") depth--;
    else if (c === "," && depth === 1) expectKey = true;
  }
  if (!Object.hasOwn(parsed, "type")) return { type: "absent", main: parsed.main };
  return ["commonjs", "module"].includes(parsed.type) ? { type: parsed.type, main: parsed.main } : null;
}
function moduleCaptureMetrics(capture) {
  const largeFiles=capture.capturedLargeFiles instanceof Set?capture.capturedLargeFiles:new Set(),groups={normalReadFiles:0,normalReadBytes:0,cachedNormalModuleFiles:0,cachedNormalModuleBytes:0,cachedLargeModuleFiles:0,cachedLargeModuleBytes:0};
  for(const[file,text]of capture.moduleSources){const kind=!Object.hasOwn(capture.sourceFiles,file)?"normalRead":largeFiles.has(file)?"cachedLargeModule":"cachedNormalModule";groups[kind+"Files"]++;groups[kind+"Bytes"]+=Buffer.byteLength(text);}
  return {...groups,importMembershipScope:groups.cachedLargeModuleFiles?"includes-staged-large-roots":"normal",capturedFiles:capture.moduleSources.size,capturedBytes:[...capture.moduleSources.values()].reduce((sum,text)=>sum+Buffer.byteLength(text),0)};
}
async function collectActionInputModules(root, capture, { limits, signal, deadline, verifyBatch, discover = discoverActionInputImports } = {}) {
  const sources = capture.sourceFiles, modules = capture.moduleSources, complete = capture.completeSourceFiles, references = [], formats = [], gaps = [], configs = new Map();
  let discoveryAstNodes = 0,discoverySyntaxErrors=0;const discoveryParseNotAttempted={size:0,budget:0};
  const largeFiles=capture.largeInputFlowFiles instanceof Set?capture.largeInputFlowFiles:new Set(),largeMode=capture.inspectLargeInputFlows===true;
  const preformats=new Map();
  let count = Object.keys(sources).length, selectedBytes=Object.values(sources).reduce((sum,text)=>sum+Buffer.byteLength(text),0), bytes = Object.entries(sources).reduce((sum,[file,text])=>sum+(largeMode&&largeFiles.has(file)?0:Buffer.byteLength(text)),0), latestIdentity;
  const verify = async () => { remaining(deadline, signal); if (verifyBatch) latestIdentity = await verifyBatch(); remaining(deadline, signal); };
  await verify();
  async function captureFile(file, config = false) {
    if (Object.hasOwn(sources, file)) {
      // Independently resolved imports/configs retain their role even when a
      // weaker context edge already captured these exact bytes. Reuse the
      // snapshot without charging its file/byte budget or reading it again.
      if (modules.has(file) && modules.get(file) !== sources[file]) fail("SOURCE_COLLISION");
      if (!modules.has(file)) { modules.set(file, sources[file]); await verify(); }
      return sources[file];
    }
    if (modules.has(file)) return modules.get(file);
    if (count >= limits.maxFiles || bytes >= limits.maxTotalBytes || (largeMode&&selectedBytes>=8*1024*1024)) { gaps.push({ file, kind: "source-budget" }); return null; }
    const record = await readWhole(root, file, Math.min(limits.maxFileBytes, limits.maxTotalBytes - bytes, config ? LIMITS.maxPackageBytes : limits.maxFileBytes,largeMode?8*1024*1024-selectedBytes:limits.maxTotalBytes), deadline, signal);
    if (!record) { gaps.push({ file, kind: "source-unavailable" }); return null; }
    modules.set(file, record.text); complete.add(file); count++; bytes += record.bytes;selectedBytes+=record.bytes;
    await verify(); // Before JSON/AST parsing this newly acquired batch.
    return record.text;
  }
  async function config(file) {
    if (configs.has(file)) return configs.get(file);
    const stat = await safeStat(root, file, deadline, signal);
    const directory = path.posix.dirname(file) === "." ? "" : path.posix.dirname(file);
    if (verifyBatch) {
      const namespace = getVerifiedGitDirectoryEntries(latestIdentity, directory);
      if (!namespace) { gaps.push({ file, kind: "package-namespace-unresolved" }); configs.set(file, null); return null; }
      const expected = namespace.entries.find(entry => entry.name === "package.json");
      if (!expected && stat) fail("PACKAGE_NAMESPACE_MISMATCH");
      if (expected && expected.mode === "40000") { gaps.push({ file, kind: "package-context-unresolved" }); configs.set(file, null); return null; }
      if (expected && !stat) { gaps.push({ file, kind: "source-unavailable" }); configs.set(file, null); return null; }
    }
    if (!stat) { configs.set(file, { absent: true }); return configs.get(file); }
    if (stat.unsafe || !stat.isFile()) { gaps.push({ file, kind: "package-context-unresolved" }); configs.set(file, null); return null; }
    const text = await captureFile(file, true); if (text === null) { configs.set(file, null); return null; }
    const value = packageType(text); if (!value) gaps.push({ file, kind: "package-context-unresolved" });
    configs.set(file, value); return value;
  }
  async function format(file, discovered) {
    if (path.posix.extname(file) && !/\.[cm]?js$/.test(file)) { gaps.push({file,kind:"unsupported-runtime-extension"});return {file,format:"unknown",reason:"unsupported-runtime-extension"}; }
    if (file.endsWith(".cjs")) return { file, format: "cjs", reason: "explicit-extension" };
    if (file.endsWith(".mjs")) return { file, format: "esm", reason: "explicit-extension" };
    let directory = path.posix.dirname(file);
    for (let depth = 0; depth <= 32; depth++) {
      const selected = await config(directory === "." ? "package.json" : `${directory}/package.json`);
      if (selected === null) return { file, format: "unknown", reason: "package-context-unresolved" };
      if (!selected.absent) {
        const kind = selected.type === "commonjs" ? "cjs" : selected.type === "module" ? "esm" : discovered?.cjsCompatible ? "cjs" : "unknown";
        return { file, format: kind, reason: kind === "unknown" ? "ambiguous-module-syntax" : "package-boundary" };
      }
      if (directory === ".") break; directory = path.posix.dirname(directory);
    }
    gaps.push({ file, kind: "outside-root-package-context" }); return { file, format: "unknown", reason: "outside-root-package-context" };
  }
  async function candidate(file) {
    const stat = await safeStat(root, file, deadline, signal);
    if (verifyBatch) {
      const directory=path.posix.dirname(file)==="."?"":path.posix.dirname(file), namespace=getVerifiedGitDirectoryEntries(latestIdentity,directory);
      if (!namespace) { gaps.push({file,kind:"module-namespace-unresolved"});return {unsupported:true}; }
      const expected=namespace.entries.find(entry=>entry.name===path.posix.basename(file));
      if (!expected && stat) fail("MODULE_NAMESPACE_MISMATCH");
      if (expected && !stat) { gaps.push({file,kind:"source-unavailable"});return {unsupported:true}; }
      if (expected && stat && !stat.unsafe && ((expected.mode==="40000")!==stat.isDirectory())) fail("MODULE_NAMESPACE_MISMATCH");
    }
    if (!stat) return { missing: true };
    if (stat.unsafe) return { unsupported: true };
    if (!stat.isFile()) return { directory: true };
    if (/\.(?:json|node)$/i.test(file) || (path.posix.extname(file) && !/\.[cm]?js$/.test(file))) return { unsupported: true };
    return { file };
  }
  async function loadFile(target, kind) {
    const first = await candidate(target); if (first.file || first.unsupported) return first;
    if (kind === "esm") return first;
    for (const extension of [".js", ".json", ".node"]) { const result = await candidate(target + extension); if (result.file || result.unsupported) return result; }
    return first;
  }
  async function index(target) {
    for (const extension of [".js", ".json", ".node"]) { const result = await candidate(`${target}/index${extension}`); if (result.file || result.unsupported) return result; }
    return { missing: true };
  }
  async function resolve(from, request, kind) {
    const target = await literalTarget(root, from, request, deadline, signal); if (!target) return null;
    const direct = await loadFile(target, kind); if (direct.file) return direct.file; if (direct.unsupported || kind === "esm" || !direct.directory) return null;
    const info = await config(`${target}/package.json`); if (info === null) return null;
    if (!info.absent && info.main !== undefined && info.main !== "") {
      if (typeof info.main !== "string") return null;
      const main = await literalTarget(root, `${target}/package.json`, info.main.startsWith(".") ? info.main : `./${info.main}`, deadline, signal); if (!main) return null;
      const loaded = await loadFile(main, "cjs"); if (loaded.file) return loaded.file; if (loaded.unsupported) return null;
      const nested = await index(main); if (nested.file) return nested.file; if (nested.unsupported) return null;
    }
    return (await index(target)).file || null;
  }
  const roots = capture.runtimeReferences.filter(ref => ["javascript", "composite-node"].includes(ref.kind) && ref.status === "collected" && Object.hasOwn(sources, ref.target)).map(ref => ref.target);
  if(largeMode)for(const file of [...new Set(roots)].sort())preformats.set(file,await format(file,null));
  let queue = [...new Set(roots)].map(file => ({ file, depth: 0 })), seen = new Set();
  while (queue.length) {
    remaining(deadline, signal); const batch = queue; queue = []; const selected = Object.create(null);
    for (const { file } of batch) if (!seen.has(file)) { seen.add(file); selected[file] = Object.hasOwn(sources, file) ? sources[file] : modules.get(file); }
    if (!Object.keys(selected).length) continue;
    await verify(); const available = LIMITS.maxAstNodes - discoveryAstNodes; if (available <= 0) { gaps.push({kind:"ast-budget"}); break; }
    const result = await discover(selected, { signal, deadline, limits:{maxNodes:available},largeRootFiles:largeMode?Object.keys(selected).filter(file=>largeFiles.has(file)):[] });
    if (result.status !== "completed") { gaps.push({ kind: `discovery-${result.status}` }); break; }
    discoveryAstNodes += result.result.nodes; gaps.push(...result.result.gaps);discoverySyntaxErrors+=result.result.syntaxErrors||0;for(const key of ["size","budget"])discoveryParseNotAttempted[key]+=result.result.parseNotAttempted?.[key]||0;
    for (const item of result.result.formats) {
      formats.push(await format(item.file, item));
    }
    for (const ref of result.result.imports) {
      if (references.length >= LIMITS.maxReferences) { gaps.push({ kind: "reference-budget" }); break; }
      const depth = batch.find(item => item.file === ref.from)?.depth || 0;
      if (depth >= LIMITS.maxDepth) { references.push({ ...ref, status: "unresolved", reason: "module-depth" }); gaps.push({ file: ref.from, kind: "module-depth" }); continue; }
      const target = await resolve(ref.from, ref.request, ref.kind);
      if (!target) { references.push({ ...ref, status: "unresolved", reason: "module-unresolved" }); gaps.push({ file: ref.from, kind: "module-unresolved" }); continue; }
      const text = await captureFile(target);
      if (text === null) { references.push({ ...ref, status: "unresolved", reason: "source-unavailable" }); continue; }
      references.push({ ...ref, target, status: "collected" }); if (!seen.has(target)) queue.push({ file: target, depth: depth + 1 });
    }
  }
  if(largeMode)for(const[file,value]of preformats)if(!formats.some(row=>row.file===file))formats.push(value);
  await verify();
  return { ...moduleCaptureMetrics(capture),discoveryParseNotAttempted,discoverySyntaxErrors,moduleReferences: references, moduleFormats: formats, gaps, verifiedActionGitResult: latestIdentity, discoveryAstNodes };

}
module.exports = { collectActionInputModules, moduleCaptureMetrics, LIMITS };

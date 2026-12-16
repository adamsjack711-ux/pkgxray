'use strict';
// Private evaluation infrastructure. Never invokes a detector or target code.
const fs = require('node:fs/promises');
const rawfs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const LIMITS = Object.freeze({ archiveBytes: 8 * 1024 * 1024, expandedBytes: 32 * 1024 * 1024, entries: 2000, listingBytes: 1024 * 1024, files: 200, fileBytes: 256 * 1024, sourceBytes: 8 * 1024 * 1024, timeoutMs: 15000 });
const TEXT = /\.(?:rs|toml|lock|md|rst|txt|json|ya?ml|py|sh|bash|zsh|ps1|rb|go|[cm]?[jt]sx?)$/i;
const NATIVE = /\.(?:so(?:\.\d+)*|node|dll|dylib|exe|wasm|a|o|lib|pyc|pyd)$/i;
const SHA = /^[a-f0-9]{64}$/;
const validSha = value => typeof value === 'string' && SHA.test(value);
const digest = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
function fail(code) { const error = new Error(code); error.code = code; throw error; }
function checkTime(deadline, signal) { signal?.throwIfAborted(); const left = deadline - Date.now(); if (left <= 0) fail('PREP_DEADLINE'); return left; }
function same(a, b) { return a.dev === b.dev && a.ino === b.ino && a.size === b.size && a.mtimeMs === b.mtimeMs && a.ctimeMs === b.ctimeMs; }
async function privateDirectory(directory) {
  if (!path.isAbsolute(directory) || await fs.realpath(directory) !== directory) fail('PREP_PRIVATE_DIRECTORY');
  const st = await fs.lstat(directory); if (!st.isDirectory() || (st.mode & 0o777) !== 0o700) fail('PREP_PRIVATE_DIRECTORY');
}
async function readStable(file, cap, deadline, signal) {
  checkTime(deadline, signal);
  if (!path.isAbsolute(file)) fail('PREP_FILE');
  const before = await fs.lstat(file);
  if (!before.isFile() || before.nlink !== 1 || await fs.realpath(file) !== file || before.size > cap) fail('PREP_FILE');
  const handle = await fs.open(file, rawfs.constants.O_RDONLY | rawfs.constants.O_NOFOLLOW | rawfs.constants.O_NONBLOCK);
  try {
    const opened = await handle.stat(); if (!same(before, opened) || opened.nlink !== 1 || !opened.isFile()) fail('PREP_CHANGED');
    const bytes = Buffer.alloc(opened.size + 1); let count = 0;
    while (count < bytes.length) { checkTime(deadline, signal); const got = await handle.read(bytes, count, Math.min(65536, bytes.length - count), count); if (!got.bytesRead) break; count += got.bytesRead; }
    const after = await handle.stat(), visible = await fs.lstat(file);
    if (count !== opened.size || !same(opened, after) || !same(after, visible) || after.nlink !== 1 || visible.nlink !== 1 || !visible.isFile() || await fs.realpath(file) !== file) fail('PREP_CHANGED');
    checkTime(deadline, signal); return bytes.subarray(0, count);
  } finally { await handle.close(); }
}
async function readPrivate(file, cap, deadline, signal) {
  await privateDirectory(path.dirname(file));
  const st = await fs.lstat(file); if ((st.mode & 0o777) !== 0o600) fail('PREP_PRIVATE_FILE');
  return readStable(file, cap, deadline, signal);
}
function shape(value, keys) { return value && Object.getPrototypeOf(value) === Object.prototype && Object.keys(value).every(key => keys.includes(key)); }
function validateContract(c) {
  if (!shape(c, ['schemaVersion', 'kind', 'archivePath', 'archiveSha256', 'name', 'version', 'outputPath', 'workspaceParent', 'selectionReceiptSha256', 'candidateFreezeSha256', 'expectedWholeFilePins']) || c.schemaVersion !== 1 || c.kind !== 'approved-source-preparation-only' || !validSha(c.archiveSha256) || !validSha(c.selectionReceiptSha256) || !validSha(c.candidateFreezeSha256) || (typeof c.name !== 'string' || !/^[A-Za-z][A-Za-z0-9_-]{0,63}$/.test(c.name)) || typeof c.version !== 'string' || c.version.length > 128 || !/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(c.version)) fail('PREP_CONTRACT');
  for (const key of ['archivePath', 'outputPath', 'workspaceParent']) if (typeof c[key] !== 'string' || !path.isAbsolute(c[key]) || path.normalize(c[key]) !== c[key]) fail('PREP_CONTRACT');
  if (c.expectedWholeFilePins !== undefined) {
    if (!Array.isArray(c.expectedWholeFilePins) || c.expectedWholeFilePins.length > LIMITS.files) fail('PREP_CONTRACT');
    const seen = new Set();
    for (const pin of c.expectedWholeFilePins) {
      if (!shape(pin, ['relativePath', 'sha256']) || typeof pin.relativePath !== 'string' || !validSha(pin.sha256)) fail('PREP_CONTRACT');
      const normalized = require('../src/cargo-artifacts').assertPortableMemberPath(pin.relativePath);
      if (normalized !== pin.relativePath || normalized.split('/').length > 32 || normalized.toLowerCase().split('/').includes('.git') || seen.has(normalized.toLowerCase())) fail('PREP_CONTRACT'); seen.add(normalized.toLowerCase());
    }
  }
  return c;
}
function validateListing(listing, name, version) {
  if (typeof listing !== 'string' || Buffer.byteLength(listing) > LIMITS.listingBytes) fail('PREP_LISTING');
  const q = require('../src/quarantine'), portable = require('../src/cargo-artifacts').assertPortableMemberPath;
  const lines = q.splitTarListing(listing); q.validateTarListing(lines, LIMITS.expandedBytes, LIMITS.entries);
  const prefix = name + '-' + version, actual = new Map(), folded = new Map();
  for (const line of lines) {
    if (/[\s\x00-\x1f\x7f-\x9f]$/.test(line)) fail('PREP_LISTING');
    const item = q.parseTarListingLine(line), full = portable(item.path);
    if (full !== prefix && !full.startsWith(prefix + '/')) fail('PREP_ROOT');
    if (full.split('/').length > 33 || !Number.isSafeInteger(item.size) || item.size < 0 || (item.typeChar === 'd' && item.size !== 0)) fail('PREP_LISTING');
    const fold = full.normalize('NFC').toLowerCase(); if (folded.has(fold)) fail('PREP_DUPLICATE'); folded.set(fold, full);
    if (full === prefix) { if (item.typeChar !== 'd') fail('PREP_ROOT'); continue; }
    const relativePath = full.slice(prefix.length + 1);
    actual.set(relativePath, { relativePath, type: item.typeChar === 'd' ? 'directory' : 'file', bytes: item.size });
  }
  if (actual.get('Cargo.toml')?.type !== 'file') fail('PREP_MANIFEST');
  const inventory = new Map(actual);
  for (const entry of actual.values()) {
    const parts = entry.relativePath.split('/');
    for (let i = 1; i < parts.length; i++) {
      const dir = parts.slice(0, i).join('/'), fold = (prefix + '/' + dir).normalize('NFC').toLowerCase();
      if (folded.has(fold) && folded.get(fold) !== prefix + '/' + dir) fail('PREP_DUPLICATE');
      if (actual.has(dir) && actual.get(dir).type !== 'directory') fail('PREP_ANCESTOR');
      if (!inventory.has(dir)) inventory.set(dir, { relativePath: dir, type: 'directory', bytes: 0 });
      folded.set(fold, prefix + '/' + dir);
    }
  }
  if (inventory.size > LIMITS.entries) fail('PREP_INVENTORY_BUDGET');
  return [...inventory.values()].sort((a, b) => a.relativePath < b.relativePath ? -1 : a.relativePath > b.relativePath ? 1 : 0);
}
async function reconcile(root, expected, deadline, signal) {
  const pending = [root], found = new Map(); let expanded = 0;
  while (pending.length) {
    checkTime(deadline, signal); const directory = pending.pop();
    for await (const entry of await fs.opendir(directory)) {
      checkTime(deadline, signal); const full = path.join(directory, entry.name), relativePath = path.relative(root, full).split(path.sep).join('/');
      if (found.size >= LIMITS.entries) fail('PREP_INVENTORY_BUDGET');
      const st = await fs.lstat(full); if (await fs.realpath(full) !== full || (!st.isDirectory() && (!st.isFile() || st.nlink !== 1))) fail('PREP_MATERIALIZED');
      const value = { relativePath, type: st.isDirectory() ? 'directory' : 'file', bytes: st.isFile() ? st.size : 0 };
      if (st.isDirectory()) pending.push(full); else if ((expanded += st.size) > LIMITS.expandedBytes) fail('PREP_INVENTORY_BUDGET');
      found.set(relativePath, value);
    }
  }
  if (found.size !== expected.length || expected.some(item => { const got = found.get(item.relativePath); return !got || got.type !== item.type || got.bytes !== item.bytes; })) fail('PREP_INVENTORY_MISMATCH');
}
async function childPrepare(job) {
  if (process.platform === 'win32') fail('PREP_POSIX_REQUIRED');
  const deadline = job.deadline, { signal } = new AbortController(), archive = path.join(job.workspace, 'artifact.crate'), root = path.join(job.workspace, 'source');
  const c = validateContract(job.contract), { runCapture } = require('../src/bounded-process'), q = require('../src/quarantine');
  const before = await readPrivate(archive, LIMITS.archiveBytes, deadline, signal); if (digest(before) !== c.archiveSha256) fail('PREP_ARCHIVE_HASH');
  const listing = await runCapture('tar', ['-tvzf', archive], { timeoutMs: checkTime(deadline, signal), maxBytes: LIMITS.listingBytes, maxLines: LIMITS.entries });
  const inventory = validateListing(listing, c.name, c.version);
  await fs.mkdir(root, { mode: 0o700 });
  await runCapture('tar', ['-xzf', archive, '-C', root, '--strip-components', '1', '--no-same-owner', '--no-same-permissions'], { timeoutMs: checkTime(deadline, signal), maxBytes: LIMITS.listingBytes, maxLines: LIMITS.entries });
  await q.normalizeTreePermissions(root, { timeoutMs: checkTime(deadline, signal) });
  await reconcile(root, inventory, deadline, signal); await q.validateExtractedTree(root);
  const sources = [], omissions = [], { sensitivePath } = require('../src/cargo-source-references'); let sourceBytes = 0, attemptedFiles = 0, attemptedBytes = 0;
  const selected = inventory.filter(e => e.type === 'file').sort((a, b) => a.relativePath === 'Cargo.toml' ? -1 : b.relativePath === 'Cargo.toml' ? 1 : a.relativePath < b.relativePath ? -1 : 1);
  for (const entry of selected) {
    checkTime(deadline, signal); const file = entry.relativePath; let reason;
    if (sensitivePath(file)) reason = 'sensitive-path';
    else if (NATIVE.test(file)) reason = 'native';
    else if (!TEXT.test(file) && !/(?:^|\/)(?:README|LICENSE|Makefile)$/.test(file)) reason = 'non-text-selection';
    else if (entry.bytes > LIMITS.fileBytes) reason = 'file-byte-budget';
    else if (attemptedFiles >= LIMITS.files || entry.bytes > LIMITS.sourceBytes - attemptedBytes) reason = 'aggregate-budget';
    if (reason) { omissions.push({ relativePath: file, status: reason }); continue; }
    attemptedFiles++; attemptedBytes += entry.bytes;
    const bytes = await readStable(path.join(root, file), LIMITS.fileBytes, deadline, signal);
    if (bytes.includes(0)) { omissions.push({ relativePath: file, status: 'binary' }); continue; }
    let text; try { text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes); } catch { omissions.push({ relativePath: file, status: 'invalid-utf8' }); continue; }
    if (!Buffer.from(text, 'utf8').equals(bytes)) fail('PREP_TEXT_ROUNDTRIP');
    sources.push({ relativePath: file, rawSha256: digest(bytes), bytes: bytes.length, utf8BomPresent: bytes.subarray(0, 3).equals(Buffer.from([239, 187, 191])), text }); sourceBytes += bytes.length;
  }
  for (const pin of c.expectedWholeFilePins || []) if (!sources.some(s => s.relativePath === pin.relativePath && s.rawSha256 === pin.sha256)) fail('PREP_WHOLE_FILE_PIN');
  const manifest = sources.find(s => s.relativePath === 'Cargo.toml');
  const identity = require('../src/cargo-toml-identity').manifestIdentity(manifest?.text, c) ? 'matched' : 'unresolved';
  const after = await readPrivate(archive, LIMITS.archiveBytes, deadline, signal); if (digest(after) !== c.archiveSha256 || !after.equals(before)) fail('PREP_ARCHIVE_CHANGED');
  await reconcile(root, inventory, deadline, signal);
  const payload = { schemaVersion: 1, kind: 'private-original-cargo-source-preparation', provenance: { candidateRevision: job.candidateRevision, candidateBuildId: job.candidateBuildId, archiveSha256: c.archiveSha256, archiveBytes: after.length, name: c.name, version: c.version, exactArchiveRoot: c.name + '-' + c.version, selectionReceiptSha256: c.selectionReceiptSha256, candidateFreezeSha256: c.candidateFreezeSha256, preparationContractSha256: job.contractSha256, scope: 'exact-pinned-archive-bounded-original-text', archiveHashAuthority: 'caller-contract-pin-only; does not attest publisher or historical human-audit bytes', manifestIdentity: identity, wholeFilePinsVerified: (c.expectedWholeFilePins || []).length }, limits: LIMITS, inventory, sources, omissions, limitations: ['Bounded selected original UTF-8 only; omissions and unmodeled content remain unknown.', ...(identity === 'unresolved' ? ['Root manifest identity unresolved; original bytes and BOM are retained without normalization.'] : [])], labelsPending: true, analysisPerformed: false, sourceAdjudicationPerformed: false, modelRequests: 0, targetCodeExecuted: false, compilerInvoked: false };
  checkTime(deadline, signal); await fs.writeFile(path.join(job.workspace, 'payload.json'), JSON.stringify(payload, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
  process.stdout.write(JSON.stringify({ prepared: true, files: sources.length, sourceBytes, omittedFiles: omissions.length, inventoryEntries: inventory.length, manifestIdentityResolved: identity === 'matched' }) + '\n');
}
async function runChild(args, env, deadline) {
  checkTime(deadline);
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, args, { env, detached: true, stdio: ['ignore', 'pipe', 'pipe'] }); let output = '', stderr = '', bytes = 0, failure;
    const stop = () => { if (!failure) failure = 'PREP_CHILD'; try { process.kill(-child.pid, 'SIGKILL'); } catch {} };
    const timer = setTimeout(() => { failure = 'PREP_DEADLINE'; stop(); }, Math.max(1, deadline - Date.now()));
    child.stdout.on('data', chunk => { bytes += chunk.length; if (bytes > 4096) stop(); else output += chunk.toString(); });
    child.stderr.on('data', chunk => { if ((bytes += chunk.length) > 4096) stop(); else stderr += chunk.toString(); });
    child.on('error', () => { failure = 'PREP_CHILD'; stop(); });
    child.on('close', code => { clearTimeout(timer); if (failure || code !== 0) reject(Object.assign(new Error('PREP_CHILD'), { code: failure || (/^PREP_[A-Z_]+\n$/.test(stderr) ? stderr.trim() : 'PREP_CHILD') })); else { try { resolve(validateChildResult(JSON.parse(output))); } catch { reject(Object.assign(new Error('PREP_CHILD'), { code: 'PREP_CHILD' })); } } });
  });
}
async function removeScratch(workspace) {
  // Archive directory modes may lack owner write. Restore only directory
  // permissions through Node before unlinking our disposable tree; never
  // follow a materialized link or invoke another permission subprocess.
  const pending = [workspace];
  while (pending.length) {
    const directory = pending.pop(), st = await fs.lstat(directory);
    if (!st.isDirectory() || await fs.realpath(directory) !== directory) continue;
    await fs.chmod(directory, 0o700);
    for await (const entry of await fs.opendir(directory)) if (entry.isDirectory()) pending.push(path.join(directory, entry.name));
  }
  await fs.rm(workspace, { recursive: true, force: true });
}
async function loadPinnedMetadata({ contractPath, contractSha256, candidateFreezePath, candidateFreezeSha256 }, deadline) {
  if (!validSha(contractSha256) || !validSha(candidateFreezeSha256)) fail('PREP_CONTRACT_PIN');
  const contractBytes = await readPrivate(contractPath, 65536, deadline), freeze = await readPrivate(candidateFreezePath, 65536, deadline);
  if (digest(contractBytes) !== contractSha256 || digest(freeze) !== candidateFreezeSha256) fail('PREP_CONTRACT_PIN');
  let contract; try { contract = validateContract(JSON.parse(contractBytes.toString('utf8'))); } catch { fail('PREP_CONTRACT'); }
  let frozen; try { frozen = JSON.parse(freeze.toString('utf8')); } catch { fail('PREP_FREEZE'); }
  if (!frozen || frozen.schemaVersion !== 1 || frozen.kind !== 'frozen-cargo-source-evaluation-candidate' || (typeof frozen.candidateRevision !== 'string' || !/^[a-f0-9]{40}$/.test(frozen.candidateRevision)) || !validSha(frozen.candidateBuildId) || frozen.selectionReceiptSha256 !== contract.selectionReceiptSha256 || !Array.isArray(frozen.cases) || !frozen.cases.some(item => item.archivePath === contract.archivePath && item.archiveSha256 === contract.archiveSha256 && item.sourceBodiesOpened === false && item.labelsPending === true) || contract.candidateFreezeSha256 !== candidateFreezeSha256) fail('PREP_FREEZE');
  return { contract, frozen };
}
function validateChildResult(result) {
  const keys = ['prepared', 'files', 'sourceBytes', 'omittedFiles', 'inventoryEntries', 'manifestIdentityResolved'];
  if (!shape(result, keys) || Object.keys(result).length !== keys.length || result.prepared !== true || typeof result.manifestIdentityResolved !== 'boolean') fail('PREP_CHILD_RESULT');
  for (const [key, cap] of [['files', LIMITS.files], ['sourceBytes', LIMITS.sourceBytes], ['omittedFiles', LIMITS.entries], ['inventoryEntries', LIMITS.entries]]) if (!Number.isSafeInteger(result[key]) || result[key] < 0 || result[key] > cap) fail('PREP_CHILD_RESULT');
  return { prepared: true, files: result.files, sourceBytes: result.sourceBytes, omittedFiles: result.omittedFiles, inventoryEntries: result.inventoryEntries, manifestIdentityResolved: result.manifestIdentityResolved };
}
async function internalChild(jobPath) {
  if (process.platform === 'win32') fail('PREP_POSIX_REQUIRED');
  const nonce = globalThis[Symbol.for('pkgxray.labelled-cargo-preparation.guard')];
  if (!validSha(nonce)) fail('PREP_INTERNAL_CHILD');
  if (typeof jobPath !== 'string' || path.basename(jobPath) !== 'job.json' || !/^pkgxray-cargo-artifact-[A-Za-z0-9]+$/.test(path.basename(path.dirname(jobPath)))) fail('PREP_INTERNAL_CHILD');
  const bytes = await readPrivate(jobPath, 65536, Date.now() + LIMITS.timeoutMs); let job;
  try { job = JSON.parse(bytes.toString('utf8')); } catch { fail('PREP_INTERNAL_CHILD'); }
  const keys = ['schemaVersion', 'nonce', 'deadline', 'workspace', 'contractPath', 'contractSha256', 'candidateFreezePath', 'candidateFreezeSha256'];
  if (!shape(job, keys) || Object.keys(job).length !== keys.length || job.schemaVersion !== 1 || job.nonce !== nonce || job.workspace !== path.dirname(jobPath) || !Number.isSafeInteger(job.deadline) || job.deadline <= Date.now() || job.deadline > Date.now() + LIMITS.timeoutMs || process.execArgv.length !== 2 || process.execArgv[0] !== '--require' || process.execArgv[1] !== path.join(job.workspace, 'guard.cjs')) fail('PREP_INTERNAL_CHILD');
  const { contract, frozen } = await loadPinnedMetadata(job, job.deadline);
  await privateDirectory(contract.workspaceParent); await privateDirectory(path.dirname(contract.outputPath));
  if (path.dirname(job.workspace) !== contract.workspaceParent) fail('PREP_INTERNAL_CHILD');
  await privateDirectory(path.dirname(contract.archivePath));
  const original = await fs.lstat(contract.archivePath);
  if (!original.isFile() || original.nlink !== 1 || (original.mode & 0o777) !== 0o600 || original.size > LIMITS.archiveBytes || await fs.realpath(contract.archivePath) !== contract.archivePath) fail('PREP_PRIVATE_FILE');
  return childPrepare({ contract, contractSha256: job.contractSha256, deadline: job.deadline, workspace: job.workspace, candidateRevision: frozen.candidateRevision, candidateBuildId: frozen.candidateBuildId });
}
async function prepareLabelledCargoInput({ contractPath, contractSha256, candidateFreezePath, candidateFreezeSha256 } = {}) {
  if (process.platform === 'win32') fail('PREP_POSIX_REQUIRED');
  if (!validSha(contractSha256) || !validSha(candidateFreezeSha256)) fail('PREP_CONTRACT_PIN');
  const deadline = Date.now() + LIMITS.timeoutMs; let workspace;
  try {
    const { contract, frozen } = await loadPinnedMetadata({ contractPath, contractSha256, candidateFreezePath, candidateFreezeSha256 }, deadline);
    await privateDirectory(contract.workspaceParent); await privateDirectory(path.dirname(contract.outputPath));
    try { await fs.lstat(contract.outputPath); fail('PREP_OUTPUT_EXISTS'); } catch (error) { if (error.code !== 'ENOENT') throw error; }
    const archiveIdentity = await fs.lstat(contract.archivePath);
    const archive = await readPrivate(contract.archivePath, LIMITS.archiveBytes, deadline); if (digest(archive) !== contract.archiveSha256) fail('PREP_ARCHIVE_HASH');
    workspace = await fs.mkdtemp(path.join(contract.workspaceParent, 'pkgxray-cargo-artifact-')); await fs.chmod(workspace, 0o700); workspace = await fs.realpath(workspace);
    for (const dir of ['home', 'tmp', 'xdg']) await fs.mkdir(path.join(workspace, dir), { mode: 0o700 });
    await fs.writeFile(path.join(workspace, 'artifact.crate'), archive, { flag: 'wx', mode: 0o600 });
    const nonce = crypto.randomBytes(32).toString('hex');
    const job = { schemaVersion: 1, nonce, deadline, workspace, contractPath, contractSha256, candidateFreezePath, candidateFreezeSha256 };
    await fs.writeFile(path.join(workspace, 'job.json'), JSON.stringify(job), { flag: 'wx', mode: 0o600 });
    const tarLogPath = path.join(workspace, 'tools.log'), deniedPath = path.join(workspace, 'denied.log'), guard = path.join(workspace, 'guard.cjs');
    await fs.writeFile(tarLogPath, '', { flag: 'wx', mode: 0o600 });
    await fs.writeFile(guard, require('./packed-cargo-library-smoke').guardSource({ tempRoot: contract.workspaceParent, archiveBytes: archive.length, archiveSha256: contract.archiveSha256, tarLogPath, deniedPath }) + `\nObject.defineProperty(globalThis,Symbol.for('pkgxray.labelled-cargo-preparation.guard'),{value:${JSON.stringify(nonce)}});\n`, { flag: 'wx', mode: 0o600 });
    const result = await runChild(['--require', guard, __filename, '--child', path.join(workspace, 'job.json')], { PATH: '/usr/bin:/bin', LANG: 'C', LC_ALL: 'C', HOME: path.join(workspace, 'home'), TMPDIR: path.join(workspace, 'tmp'), XDG_CONFIG_HOME: path.join(workspace, 'xdg'), XDG_CACHE_HOME: path.join(workspace, 'xdg') }, deadline);
    checkTime(deadline);
    if (await fs.readFile(tarLogPath, 'utf8') !== 'list\nextract\npermissions\n') fail('PREP_TOOL_BOUNDARY');
    try { await fs.lstat(deniedPath); fail('PREP_TOOL_BOUNDARY'); } catch (error) { if (error.code !== 'ENOENT') throw error; }
    const originalAfter = await readPrivate(contract.archivePath, LIMITS.archiveBytes, deadline); if (!originalAfter.equals(archive) || !same(archiveIdentity, await fs.lstat(contract.archivePath))) fail('PREP_ARCHIVE_CHANGED');
    const payload = await readPrivate(path.join(workspace, 'payload.json'), 64 * 1024 * 1024, deadline); const payloadSha256 = digest(payload);
    await removeScratch(workspace); workspace = undefined; checkTime(deadline);
    let outputHandle, outputIdentity;
    try {
      outputHandle = await fs.open(contract.outputPath, 'wx', 0o600); outputIdentity = await outputHandle.stat();
      await outputHandle.writeFile(payload); await outputHandle.sync(); checkTime(deadline);
      const written = await outputHandle.stat(), visible = await fs.lstat(contract.outputPath);
      if (!written.isFile() || written.nlink !== 1 || (written.mode & 0o777) !== 0o600 || written.size !== payload.length || !same(written, visible) || await fs.realpath(contract.outputPath) !== contract.outputPath) fail('PREP_OUTPUT');
    } catch (error) {
      if (outputIdentity) { const visible = await fs.lstat(contract.outputPath).catch(() => null); if (visible?.dev === outputIdentity.dev && visible?.ino === outputIdentity.ino) await fs.unlink(contract.outputPath); }
      throw error;
    } finally { await outputHandle?.close(); }
    return { schemaVersion: 1, prepared: true, files: result.files, sourceBytes: result.sourceBytes, omittedFiles: result.omittedFiles, inventoryEntries: result.inventoryEntries, manifestIdentityResolved: result.manifestIdentityResolved, payloadSha256, labelsPending: true, analysisPerformed: false };
  } catch (error) {
    fail(/^PREP_[A-Z_]+$/.test(error.code || '') ? error.code : 'PREP_FAILED');
  } finally { if (workspace) { try { await removeScratch(workspace); } catch { fail('PREP_CLEANUP'); } } }
}
module.exports = { prepareLabelledCargoInput, validateContract, validateListing, reconcile, readStable, runChild, validateChildResult, LIMITS };
if (require.main === module) {
  const args = process.argv.slice(2);
  if (args[0] === '--child' && args.length === 2) {
    internalChild(args[1]).catch(error => { process.stderr.write(/^PREP_[A-Z_]+$/.test(error.code || '') ? error.code + '\n' : 'PREP_CHILD\n'); process.exitCode = 1; });
  } else {
    const keys = { '--contract': 'contractPath', '--contract-sha256': 'contractSha256', '--candidate-freeze': 'candidateFreezePath', '--candidate-freeze-sha256': 'candidateFreezeSha256' }, options = {}; let valid = args.length === 8;
    for (let i = 0; i < args.length; i += 2) { const key = keys[args[i]]; if (!key || Object.hasOwn(options, key)) valid = false; else options[key] = args[i + 1]; }
    Promise.resolve().then(() => { if (!valid) fail('PREP_ARGUMENTS'); return prepareLabelledCargoInput(options); }).then(result => process.stdout.write(JSON.stringify(result) + '\n')).catch(error => { process.stderr.write(/^PREP_[A-Z_]+$/.test(error.code || '') ? error.code + '\n' : 'PREP_FAILED\n'); process.exitCode = 1; });
  }
}

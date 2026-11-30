'use strict';
// Offline private byte preparation only. Never interprets workflow behavior.
const fs = require('node:fs/promises'), { constants } = require('node:fs'), path = require('node:path'), crypto = require('node:crypto');
const git = require('../src/git-object-proof');
const LIMITS = Object.freeze({ maxCases: 8, maxFiles: 32, maxSourceFileBytes: 256 * 1024, maxSourceBytes: 8 * 1024 * 1024, maxResponseBytes: 512 * 1024, maxProofBytes: 6 * 1024 * 1024, maxMetadataBytes: 256 * 1024, maxInputBytes: 32 * 1024 * 1024, maxPayloadBytes: 64 * 1024 * 1024, maxJsonDepth: 32, maxJsonKeys: 20000, timeoutMs: 15000 });
const sha = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const hashPin = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const oid = value => typeof value === 'string' && /^[a-f0-9]{40}$/.test(value) && !/^0+$/.test(value);
const plain = value => value && Object.getPrototypeOf(value) === Object.prototype;
const exact = (value, keys) => plain(value) && Object.keys(value).length === keys.length && Object.keys(value).every(key => keys.includes(key));
const absolute = value => typeof value === 'string' && path.isAbsolute(value) && path.normalize(value) === value;
function fail(code) { throw Object.assign(new Error(code), { code }); }
function remaining(deadline) { if (Date.now() >= deadline) fail('GIT_PREP_DEADLINE'); }
function identical(a, b) { return a.dev === b.dev && a.ino === b.ino && a.size === b.size && a.mtimeMs === b.mtimeMs && a.ctimeMs === b.ctimeMs; }
async function privateDirectory(directory) { if (!absolute(directory) || await fs.realpath(directory) !== directory) fail('GIT_PREP_PRIVATE_PATH'); const stat = await fs.lstat(directory); if (!stat.isDirectory() || (stat.mode & 0o777) !== 0o700) fail('GIT_PREP_PRIVATE_PATH'); }
async function readPrivate(file, cap, deadline) {
  remaining(deadline); if (!absolute(file)) fail('GIT_PREP_PRIVATE_PATH'); await privateDirectory(path.dirname(file));
  const named = await fs.lstat(file); if (!named.isFile() || named.nlink !== 1 || (named.mode & 0o777) !== 0o600 || named.size > cap || await fs.realpath(file) !== file) fail('GIT_PREP_PRIVATE_FILE');
  const handle = await fs.open(file, constants.O_RDONLY | (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0));
  try {
    const before = await handle.stat(); if (!identical(named, before) || !before.isFile() || before.nlink !== 1 || (before.mode & 0o777) !== 0o600) fail('GIT_PREP_CHANGED');
    const buffer = Buffer.alloc(before.size + 1); let bytes = 0;
    while (bytes < buffer.length) { remaining(deadline); const read = await handle.read(buffer, bytes, Math.min(65536, buffer.length - bytes), bytes); if (!read.bytesRead) break; bytes += read.bytesRead; }
    const after = await handle.stat(), visible = await fs.lstat(file);
    if (bytes !== before.size || !identical(before, after) || !identical(after, visible) || !visible.isFile() || visible.nlink !== 1 || after.nlink !== 1 || (visible.mode & 0o777) !== 0o600 || await fs.realpath(file) !== file) fail('GIT_PREP_CHANGED');
    remaining(deadline); return { bytes: buffer.subarray(0, bytes), identity: after };
  } finally { await handle.close(); }
}
function parseJson(bytes) {
  let text; try { text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes); } catch { fail('GIT_PREP_JSON'); }
  const stack = []; let string = false, escaped = false, start = 0, keys = 0;
  for (let n = 0; n < text.length; n++) {
    const c = text[n];
    if (string) { if (escaped) escaped = false; else if (c === '\\') escaped = true; else if (c === '"') { string = false; let next = n + 1; while (/\s/.test(text[next] || '!')) next++; if (text[next] === ':' && stack.at(-1)?.type === '{') { let key; try { key = JSON.parse(text.slice(start, n + 1)); } catch { fail('GIT_PREP_JSON'); } if (++keys > LIMITS.maxJsonKeys || stack.at(-1).keys.has(key)) fail('GIT_PREP_JSON'); stack.at(-1).keys.add(key); } } continue; }
    if (c === '"') { string = true; start = n; }
    else if (c === '{' || c === '[') { stack.push({ type: c, keys: new Set() }); if (stack.length > LIMITS.maxJsonDepth) fail('GIT_PREP_JSON_BUDGET'); }
    else if (c === '}' || c === ']') stack.pop();
  }
  try { return JSON.parse(text); } catch { fail('GIT_PREP_JSON'); }
}
function workflowPath(value) {
  if (typeof value !== 'string' || value.length > 1024 || !/^\.github\/workflows\/[A-Za-z0-9._@-]+\.ya?ml$/i.test(value) || !value.startsWith('.github/workflows/')) return false;
  const leaf = value.slice('.github/workflows/'.length); return leaf.length <= 255 && !/^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i.test(leaf);
}
function validateContract(c) {
  if (!exact(c, ['schemaVersion', 'kind', 'candidateFreezeSha256', 'selectionReceiptSha256', 'outputPath', 'cases']) || c.schemaVersion !== 1 || c.kind !== 'approved-git-workflow-source-preparation-only' || !hashPin(c.candidateFreezeSha256) || !hashPin(c.selectionReceiptSha256) || !absolute(c.outputPath) || !Array.isArray(c.cases) || !c.cases.length || c.cases.length > LIMITS.maxCases) fail('GIT_PREP_CONTRACT');
  const ids = new Set(), inputs = new Set(); let files = 0;
  for (const item of c.cases) {
    if (!exact(item, ['caseId', 'expectedRevision', 'proofPath', 'proofSha256', 'selectedFiles']) || typeof item.caseId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(item.caseId) || ids.has(item.caseId.toLowerCase()) || !oid(item.expectedRevision) || !absolute(item.proofPath) || !hashPin(item.proofSha256) || !Array.isArray(item.selectedFiles) || !item.selectedFiles.length) fail('GIT_PREP_CONTRACT');
    ids.add(item.caseId.toLowerCase()); inputs.add(item.proofPath); const paths = new Set();
    for (const file of item.selectedFiles) {
      if (++files > LIMITS.maxFiles || !exact(file, ['path', 'blobOid', 'responsePath', 'responseSha256']) || !workflowPath(file.path) || paths.has(file.path.toLowerCase()) || !oid(file.blobOid) || !absolute(file.responsePath) || !hashPin(file.responseSha256)) fail('GIT_PREP_SELECTION');
      paths.add(file.path.toLowerCase()); inputs.add(file.responsePath);
    }
  }
  if (inputs.has(c.outputPath)) fail('GIT_PREP_OUTPUT_ALIAS'); return c;
}
function validateFreeze(freeze, c) {
  if (!plain(freeze) || freeze.schemaVersion !== 1 || freeze.kind !== 'frozen-git-workflow-source-evaluation-candidate' || !oid(freeze.candidateRevision) || !hashPin(freeze.candidateBuildId) || freeze.selectionReceiptSha256 !== c.selectionReceiptSha256 || !Array.isArray(freeze.cases) || freeze.cases.length !== c.cases.length) fail('GIT_PREP_FREEZE');
  for (let n = 0; n < c.cases.length; n++) {
    const a = c.cases[n], b = freeze.cases[n];
    if (!plain(b) || b.caseId !== a.caseId || b.expectedRevision !== a.expectedRevision || b.proofSha256 !== a.proofSha256 || !Array.isArray(b.selectedFiles) || b.selectedFiles.length !== a.selectedFiles.length || b.selectedFiles.some((file, k) => !plain(file) || file.path !== a.selectedFiles[k].path || file.blobOid !== a.selectedFiles[k].blobOid)) fail('GIT_PREP_FREEZE');
  }
}
function decodeBlobResponse(value, expectedOid) {
  const keys = ['sha', 'size', 'encoding', 'content', 'node_id', 'url'];
  if (!plain(value) || Object.keys(value).some(key => !keys.includes(key)) || value.sha !== expectedOid || value.encoding !== 'base64' || !Number.isSafeInteger(value.size) || value.size < 0 || value.size > LIMITS.maxSourceFileBytes || typeof value.content !== 'string' || value.content.length > LIMITS.maxResponseBytes || (Object.hasOwn(value, 'node_id') && (typeof value.node_id !== 'string' || value.node_id.length > 1024)) || (Object.hasOwn(value, 'url') && (typeof value.url !== 'string' || !/^https:\/\/api\.github\.com\/repos\/[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+\/git\/blobs\/[a-f0-9]{40}$/.test(value.url) || !value.url.endsWith('/' + expectedOid)))) fail('GIT_PREP_BLOB_SCHEMA');
  const content = value.content.replace(/\r?\n/g, '');
  if (content.length % 4 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(content)) fail('GIT_PREP_BASE64');
  const bytes = Buffer.from(content, 'base64'); if (bytes.length !== value.size || bytes.length > LIMITS.maxSourceFileBytes || bytes.toString('base64') !== content) fail('GIT_PREP_BLOB_SIZE');
  const actual = crypto.createHash('sha1').update(`blob ${bytes.length}\0`).update(bytes).digest('hex'); if (actual !== expectedOid) fail('GIT_PREP_BLOB_OID'); return bytes;
}
function originalText(bytes) {
  if (bytes.includes(0)) fail('GIT_PREP_BINARY'); let text;
  try { text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes); } catch { fail('GIT_PREP_UTF8'); }
  if (!Buffer.from(text, 'utf8').equals(bytes)) fail('GIT_PREP_ROUNDTRIP'); return text;
}
function encodePayload(payload) { const bytes = Buffer.from(JSON.stringify(payload, null, 2) + '\n'); if (bytes.length > LIMITS.maxPayloadBytes) fail('GIT_PREP_PAYLOAD_BUDGET'); return bytes; }
function snapshotOptions(options) {
  const keys = ['contractPath', 'contractSha256', 'candidateFreezePath', 'candidateFreezeSha256'];
  if (!plain(options) || Reflect.ownKeys(options).length !== keys.length) fail('GIT_PREP_ARGUMENTS');
  const copy = {};
  for (const key of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(options, key);
    if (!descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value') || typeof descriptor.value !== 'string') fail('GIT_PREP_ARGUMENTS');
    copy[key] = descriptor.value;
  }
  if (!hashPin(copy.contractSha256) || !hashPin(copy.candidateFreezeSha256)) fail('GIT_PREP_ARGUMENTS');
  return Object.freeze(copy);
}
function privateFile(stat) { return stat.isFile() && stat.nlink === 1 && (stat.mode & 0o777) === 0o600; }
async function outputIdentity(handle, file, size, deadline) {
  remaining(deadline); await privateDirectory(path.dirname(file));
  const stat = await handle.stat(), named = await fs.lstat(file);
  if (!privateFile(stat) || !privateFile(named) || !identical(stat, named) || (size !== undefined && stat.size !== size) || await fs.realpath(file) !== file) fail('GIT_PREP_OUTPUT');
  return stat;
}
async function verifyRetainedOutput(handle, file, expected, deadline) {
  const before = await outputIdentity(handle, file, expected.length, deadline);
  const buffer = Buffer.alloc(65536), digest = crypto.createHash('sha256'); let offset = 0;
  while (offset < expected.length) {
    remaining(deadline);
    const { bytesRead } = await handle.read(buffer, 0, Math.min(buffer.length, expected.length - offset), offset);
    if (!bytesRead || !buffer.subarray(0, bytesRead).equals(expected.subarray(offset, offset + bytesRead))) fail('GIT_PREP_OUTPUT');
    digest.update(buffer.subarray(0, bytesRead)); offset += bytesRead;
  }
  const after = await outputIdentity(handle, file, expected.length, deadline);
  if (!identical(before, after)) fail('GIT_PREP_OUTPUT');
  return { identity: after, sha256: digest.digest('hex') };
}
async function prepareGitWorkflowInput(options = {}) {
  options = snapshotOptions(options);
  const deadline = Date.now() + LIMITS.timeoutMs, snapshots = new Map(); let inputBytes = 0;
  async function load(file, expected, cap) {
    if (snapshots.has(file)) { const saved = snapshots.get(file); if (sha(saved.bytes) !== expected || saved.bytes.length > cap) fail('GIT_PREP_PIN'); return saved.bytes; }
    const read = await readPrivate(file, cap, deadline); if ((inputBytes += read.bytes.length) > LIMITS.maxInputBytes) fail('GIT_PREP_INPUT_BUDGET'); if (sha(read.bytes) !== expected) fail('GIT_PREP_PIN'); snapshots.set(file, { ...read, cap }); return read.bytes;
  }
  let output, handle, createdIdentity;
  try {
    const cb = await load(options.contractPath, options.contractSha256, LIMITS.maxMetadataBytes), fb = await load(options.candidateFreezePath, options.candidateFreezeSha256, LIMITS.maxMetadataBytes), c = validateContract(parseJson(cb)), freeze = parseJson(fb);
    if (c.candidateFreezeSha256 !== options.candidateFreezeSha256) fail('GIT_PREP_FREEZE'); validateFreeze(freeze, c); output = c.outputPath;
    if ([options.contractPath, options.candidateFreezePath].includes(output)) fail('GIT_PREP_OUTPUT_ALIAS'); await privateDirectory(path.dirname(output));
    try { await fs.lstat(output); fail('GIT_PREP_OUTPUT_EXISTS'); } catch (error) { if (error.code !== 'ENOENT') throw error; }
    const cases = []; let sourceBytes = 0, fileCount = 0;
    for (const item of c.cases) {
      remaining(deadline); const proof = parseJson(await load(item.proofPath, item.proofSha256, LIMITS.maxProofBytes)); let prepared;
      try { prepared = git.prepareGitObjectProof({ expectedRevision: item.expectedRevision, proof }).proof; } catch { fail('GIT_PREP_GIT_PROOF'); }
      const selectedSources = Object.create(null), raw = [];
      for (const file of item.selectedFiles) {
        remaining(deadline); const response = await load(file.responsePath, file.responseSha256, LIMITS.maxResponseBytes), bytes = decodeBlobResponse(parseJson(response), file.blobOid);
        if ((sourceBytes += bytes.length) > LIMITS.maxSourceBytes) fail('GIT_PREP_SOURCE_BUDGET'); fileCount++; selectedSources[file.path] = bytes; raw.push({ file, bytes, responseBytes: response.length });
      }
      remaining(deadline); let verified; try { verified = git.verifyGitObjectProof({ expectedRevision: item.expectedRevision, proof: prepared, selectedSources }); } catch { fail('GIT_PREP_GIT_SOURCE'); }
      const sources = raw.map(({ file, bytes, responseBytes }) => { const text = originalText(bytes); return { path: file.path, blobOid: file.blobOid, rawSha256: sha(bytes), bytes: bytes.length, responseSha256: file.responseSha256, responseBytes, text, utf8BomPresent: bytes.subarray(0, 3).equals(Buffer.from([239, 187, 191])), lineCount: text.split('\n').length }; });
      cases.push({ caseId: item.caseId, expectedRevision: item.expectedRevision, rootTreeOid: verified.rootTreeOid, proofSha256: item.proofSha256, selectedPathCount: verified.selectedPathCount, treeInventoryComplete: verified.treeInventoryComplete, wholeRepositoryVerified: false, repositoryAuthenticated: false, publisherAuthenticated: false, archiveVerified: false, sources });
    }
    const payload = { schemaVersion: 1, kind: 'private-original-git-workflow-source-preparation', provenance: { contractSha256: options.contractSha256, candidateFreezeSha256: options.candidateFreezeSha256, selectionReceiptSha256: c.selectionReceiptSha256, candidateRevision: freeze.candidateRevision, candidateBuildId: freeze.candidateBuildId, candidateCodeVerified: false, scope: 'exact-selected-git-workflow-blob-bytes', archiveVerified: false, archiveSha256: null, repositoryAuthenticated: false, publisherAuthenticated: false, wholeRepositoryVerified: false }, cases, limits: LIMITS, lineCitationConvention: 'One-based LF-delimited lines; CR and BOM preserved; terminal empty line included.', labelsPending: true, sourceAdjudicationPerformed: false, scannerInvoked: false, modelRequests: 0, targetCodeExecuted: false, compilerInvoked: false, limitations: ['Selected Git object consistency only, not endpoint/publisher/original-archive authentication or SHA-1 collision resistance.', 'No workflow syntax, behavior, runtime selection or execution was interpreted.', 'Candidate freeze metadata is pinned; candidate checkout was not loaded or independently verified by this helper.', 'Source exposure/adjudication and later evaluation require separate receipts and fresh independent context.'] };
    remaining(deadline); const encoded = encodePayload(payload);
    for (const [file, saved] of snapshots) { const current = await readPrivate(file, saved.cap, deadline); if (!identical(saved.identity, current.identity) || !current.bytes.equals(saved.bytes)) fail('GIT_PREP_CHANGED'); }
    remaining(deadline); await privateDirectory(path.dirname(output)); handle = await fs.open(output, 'wx+', 0o600);
    createdIdentity = await handle.stat(); await outputIdentity(handle, output, 0, deadline);
    await handle.writeFile(encoded); await handle.sync();
    const retained = await verifyRetainedOutput(handle, output, encoded, deadline);
    // Closing is part of release, inside the same categorical failure/cleanup
    // boundary. A finally-close must not replace an error with a raw OS path.
    await handle.close(); handle = undefined;
    remaining(deadline); await privateDirectory(path.dirname(output));
    const visible = await fs.lstat(output);
    if (!privateFile(visible) || !identical(retained.identity, visible) || await fs.realpath(output) !== output) fail('GIT_PREP_OUTPUT');
    remaining(deadline);
    return { schemaVersion: 1, prepared: true, cases: cases.length, selectedFiles: fileCount, sourceBytes, payloadSha256: retained.sha256, labelsPending: true, scannerInvoked: false, archiveVerified: false };
  } catch (error) {
    if (handle) { try { await handle.close(); } catch {} handle = undefined; }
    let cleanupFailed = false;
    if (createdIdentity) {
      let current;
      try { current = await fs.lstat(output); } catch (cleanupError) { if (cleanupError.code !== 'ENOENT') cleanupFailed = true; }
      if (current?.dev === createdIdentity.dev && current?.ino === createdIdentity.ino) {
        try { await fs.unlink(output); } catch { cleanupFailed = true; }
      }
    }
    fail(cleanupFailed ? 'GIT_PREP_CLEANUP' : /^GIT_PREP_[A-Z0-9_]+$/.test(error.code || '') ? error.code : 'GIT_PREP_FAILED');
  }
}
module.exports = { prepareGitWorkflowInput, validateContract, validateFreeze, workflowPath, parseJson, decodeBlobResponse, originalText, readPrivate, encodePayload, LIMITS };
if (require.main === module) {
  Promise.resolve().then(() => { const args = process.argv.slice(2), keys = { '--contract': 'contractPath', '--contract-sha256': 'contractSha256', '--candidate-freeze': 'candidateFreezePath', '--candidate-freeze-sha256': 'candidateFreezeSha256' }, options = {}; if (args.length !== 8) fail('GIT_PREP_ARGUMENTS'); for (let n = 0; n < args.length; n += 2) { const key = keys[args[n]]; if (!key || Object.hasOwn(options, key)) fail('GIT_PREP_ARGUMENTS'); options[key] = args[n + 1]; } return prepareGitWorkflowInput(options); }).then(result => process.stdout.write(JSON.stringify(result) + '\n')).catch(error => { process.stderr.write(/^GIT_PREP_[A-Z0-9_]+$/.test(error.code || '') ? error.code + '\n' : 'GIT_PREP_FAILED\n'); process.exitCode = 1; });
}

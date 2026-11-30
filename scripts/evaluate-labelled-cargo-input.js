'use strict';
// Private frozen evaluation infrastructure. Labels are hash-only opaque bytes.
const fs = require('node:fs/promises'), path = require('node:path'), crypto = require('node:crypto'), assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { readStable } = require('./prepare-labelled-cargo-input');
const LIMITS = Object.freeze({ cases: 32, metadataBytes: 1024 * 1024, preparedBytes: 64 * 1024 * 1024, resultBytes: 64 * 1024 * 1024, comparisonBytes: 16 * 1024 * 1024, archiveBytes: 8 * 1024 * 1024, timeoutMs: 15000, pipeBytes: 16384 });
const hash = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const sha = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const revision = value => typeof value === 'string' && /^[a-f0-9]{40}$/.test(value);
const plain = value => value && Object.getPrototypeOf(value) === Object.prototype;
const exact = (value, keys) => plain(value) && Object.keys(value).length === keys.length && Object.keys(value).every(key => keys.includes(key));
function fail(code) { throw Object.assign(new Error(code), { code }); }
function category(error) { return /^EVAL_[A-Z_]+$/.test(error?.code || '') ? error.code : 'EVAL_FAILED'; }
function left(deadline) { const n = deadline - Date.now(); if (n <= 0) fail('EVAL_DEADLINE'); return n; }
function absolute(file) { return typeof file === 'string' && path.isAbsolute(file) && path.normalize(file) === file; }
async function privateDir(directory) { if (!absolute(directory) || await fs.realpath(directory) !== directory) fail('EVAL_PRIVATE_PATH'); const st = await fs.lstat(directory); if (!st.isDirectory() || (st.mode & 0o777) !== 0o700) fail('EVAL_PRIVATE_PATH'); }
async function privateRead(file, cap, deadline) { if (!absolute(file)) fail('EVAL_PRIVATE_PATH'); await privateDir(path.dirname(file)); const st = await fs.lstat(file); if ((st.mode & 0o777) !== 0o600) fail('EVAL_PRIVATE_FILE'); try { return await readStable(file, cap, deadline); } catch { fail('EVAL_INPUT_READ'); } }
function parse(bytes) { try { return JSON.parse(bytes.toString('utf8')); } catch { fail('EVAL_METADATA'); } }
async function exclusive(file, bytes) { await privateDir(path.dirname(file)); const handle = await fs.open(file, 'wx', 0o600); let identity; try { identity = await handle.stat(); await handle.writeFile(bytes); await handle.sync(); const after = await handle.stat(), visible = await fs.lstat(file); if (!after.isFile() || after.nlink !== 1 || after.size !== bytes.length || visible.dev !== after.dev || visible.ino !== after.ino || (after.mode & 0o777) !== 0o600 || await fs.realpath(file) !== file) fail('EVAL_OUTPUT'); } catch (error) { if (identity) { const visible = await fs.lstat(file).catch(() => null); if (visible?.dev === identity.dev && visible?.ino === identity.ino) await fs.unlink(file); } throw error; } finally { await handle.close(); } }
async function save(file, value) { const bytes = Buffer.from(JSON.stringify(value, null, 2) + '\n'); await exclusive(file, bytes); return hash(bytes); }
async function absent(file) { try { await fs.lstat(file); fail('EVAL_OUTPUT_EXISTS'); } catch (error) { if (error.code !== 'ENOENT') throw error; } }
function validateContract(c) {
  const keys = ['schemaVersion', 'kind', 'candidateFreezeSha256', 'selectionReceiptSha256', 'candidateRevision', 'candidateBuildId', 'labelFilePath', 'labelFileSha256', 'workspaceParent', 'receiptPath', 'cases'];
  if (!exact(c, keys) || c.schemaVersion !== 1 || c.kind !== 'approved-frozen-cargo-sdk-evaluation-only' || !sha(c.candidateFreezeSha256) || !sha(c.selectionReceiptSha256) || !sha(c.labelFileSha256) || !revision(c.candidateRevision) || !sha(c.candidateBuildId) || !Array.isArray(c.cases) || !c.cases.length || c.cases.length > LIMITS.cases) fail('EVAL_CONTRACT');
  for (const file of [c.labelFilePath, c.workspaceParent, c.receiptPath]) if (!absolute(file)) fail('EVAL_CONTRACT');
  const ids = new Set(), paths = new Set([c.receiptPath]);
  for (const item of c.cases) {
    if (!exact(item, ['caseId', 'name', 'version', 'archivePath', 'archiveSha256', 'archiveBytes', 'preparedPayloadPath', 'preparedPayloadSha256', 'resultPath']) || typeof item.caseId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(item.caseId) || ids.has(item.caseId) || typeof item.name !== 'string' || !/^[A-Za-z][A-Za-z0-9_-]{0,63}$/.test(item.name) || typeof item.version !== 'string' || item.version.length > 128 || !/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(item.version) || !sha(item.archiveSha256) || !sha(item.preparedPayloadSha256) || !Number.isSafeInteger(item.archiveBytes) || item.archiveBytes < 1 || item.archiveBytes > LIMITS.archiveBytes) fail('EVAL_CONTRACT');
    for (const file of [item.archivePath, item.preparedPayloadPath, item.resultPath]) if (!absolute(file)) fail('EVAL_CONTRACT');
    if (paths.has(item.resultPath)) fail('EVAL_CONTRACT'); ids.add(item.caseId); paths.add(item.resultPath);
  }
  const inputs = new Set([c.labelFilePath, ...c.cases.flatMap(item => [item.archivePath, item.preparedPayloadPath])]);
  if ([...paths].some(file => inputs.has(file))) fail('EVAL_CONTRACT');
  return c;
}
async function metadata(options, deadline) {
  if (!exact(options, ['contractPath', 'contractSha256', 'candidateFreezePath', 'candidateFreezeSha256', 'candidateRoot'])) fail('EVAL_ARGUMENTS');
  if (!sha(options.contractSha256) || !sha(options.candidateFreezeSha256)) fail('EVAL_PIN');
  const cb = await privateRead(options.contractPath, LIMITS.metadataBytes, deadline), fb = await privateRead(options.candidateFreezePath, LIMITS.metadataBytes, deadline);
  if (hash(cb) !== options.contractSha256 || hash(fb) !== options.candidateFreezeSha256) fail('EVAL_PIN');
  const contract = validateContract(parse(cb)), freeze = parse(fb);
  if (!plain(freeze) || freeze.schemaVersion !== 1 || freeze.kind !== 'frozen-cargo-source-evaluation-candidate' || contract.candidateFreezeSha256 !== options.candidateFreezeSha256 || freeze.candidateRevision !== contract.candidateRevision || freeze.candidateBuildId !== contract.candidateBuildId || freeze.selectionReceiptSha256 !== contract.selectionReceiptSha256 || !absolute(options.candidateRoot) || freeze.candidateRoot !== options.candidateRoot || await fs.realpath(options.candidateRoot) !== options.candidateRoot || !Array.isArray(freeze.cases) || freeze.cases.length !== contract.cases.length) fail('EVAL_FREEZE');
  for (let i = 0; i < contract.cases.length; i++) { const a = contract.cases[i], b = freeze.cases[i]; if (!plain(b) || a.caseId !== b.caseId || a.archivePath !== b.archivePath || a.archiveSha256 !== b.archiveSha256 || a.archiveBytes !== b.archiveBytes) fail('EVAL_FREEZE'); }
  await privateDir(contract.workspaceParent); await privateDir(path.dirname(contract.receiptPath));
  for (const item of contract.cases) await privateDir(path.dirname(item.resultPath));
  for (const file of [contract.workspaceParent, contract.receiptPath, ...contract.cases.map(item => item.resultPath)]) if (file === options.candidateRoot || file.startsWith(options.candidateRoot + path.sep)) fail('EVAL_CANDIDATE_PATH');
  return { contract, freeze };
}
function minimal(workspace) { return { PATH: '/usr/bin:/bin', LANG: 'C', LC_ALL: 'C', HOME: path.join(workspace, 'home'), TMPDIR: path.join(workspace, 'tmp'), XDG_CONFIG_HOME: path.join(workspace, 'xdg'), XDG_CACHE_HOME: path.join(workspace, 'xdg') }; }
async function setupDirs(workspace) { for (const name of ['home', 'tmp', 'xdg']) await fs.mkdir(path.join(workspace, name), { mode: 0o700 }); }
async function provenance(root, c, workspace, deadline) {
  const { runCapture } = require('../src/bounded-process');
  const flags = ['--no-optional-locks', '-c', 'core.hooksPath=/dev/null', '-c', 'core.fsmonitor=false', '-c', 'core.untrackedCache=false', '-C', root];
  const env = { ...minimal(workspace), GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null', GIT_TERMINAL_PROMPT: '0', GIT_OPTIONAL_LOCKS: '0' };
  let head, status;
  try { head = await runCapture('/usr/bin/git', [...flags, 'rev-parse', '--verify', 'HEAD'], { timeoutMs: left(deadline), maxBytes: 65536, spawnOptions: { env } }); status = await runCapture('/usr/bin/git', [...flags, 'status', '--porcelain', '--untracked-files=all'], { timeoutMs: left(deadline), maxBytes: 65536, spawnOptions: { env } }); } catch { fail('EVAL_CANDIDATE_GIT'); }
  if (head.trim() !== c.candidateRevision || status !== '') fail('EVAL_CANDIDATE_GIT');
  const artifact = require(path.join(root, 'src/artifact'));
  if (artifact.computeBuildId(root) !== c.candidateBuildId) fail('EVAL_CANDIDATE_BUILD');
}
function count(n, cap = 2000) { return Number.isSafeInteger(n) && n >= 0 && n <= cap; }
const RESULT_KEYS = ['status', 'error', 'sdkInvoked', 'sdkReturned', 'originalArchiveVerified', 'identityMatched', 'originalSourceFilesCaptured', 'overlapFiles', 'missingPreparedFiles', 'unannotatedFiles', 'preparedOmissions', 'rustMatched', 'rustAnalyzed', 'rustAbstained', 'rustBudget', 'verdict', 'rawResultReady'];
function workerResult(value) {
  if (!exact(value, RESULT_KEYS) || !['result', 'error'].includes(value.status) || !(value.error === null || (typeof value.error === 'string' && /^EVAL_[A-Z_]+$/.test(value.error))) || !['block', 'review', 'safe', 'unknown'].includes(value.verdict)) fail('EVAL_WORKER_RESULT');
  for (const key of ['sdkInvoked', 'sdkReturned', 'originalArchiveVerified', 'identityMatched', 'rawResultReady']) if (typeof value[key] !== 'boolean') fail('EVAL_WORKER_RESULT');
  for (const key of RESULT_KEYS.filter(key => !['status', 'error', 'sdkInvoked', 'sdkReturned', 'originalArchiveVerified', 'identityMatched', 'verdict', 'rawResultReady'].includes(key))) if (!(value[key] === null || count(value[key]))) fail('EVAL_WORKER_RESULT');
  return Object.fromEntries(RESULT_KEYS.map(key => [key, value[key]]));
}
function blank() { return { status: 'error', error: null, sdkInvoked: false, sdkReturned: false, originalArchiveVerified: false, identityMatched: false, originalSourceFilesCaptured: 0, overlapFiles: 0, missingPreparedFiles: 0, unannotatedFiles: 0, preparedOmissions: 0, rustMatched: null, rustAnalyzed: null, rustAbstained: null, rustBudget: null, verdict: 'unknown', rawResultReady: false }; }
function actualMetrics(result, item) {
  const artifact = result.artifacts?.find(a => a.name === item.name && a.version === item.version), prefix = `cargo/${item.name}@${item.version}/`;
  let captured = 0;
  for (const [file, text] of Object.entries(result.sourceFiles || {})) if (file.startsWith(prefix)) { const relative = file.slice(prefix.length); if (require('../src/cargo-artifacts').assertPortableMemberPath(relative) !== relative || typeof text !== 'string') fail('EVAL_SOURCE_SCHEMA'); captured++; }
  const metrics = { verdict: ['block', 'review', 'safe'].includes(result.report?.verdict) ? result.report.verdict : 'unknown', originalArchiveVerified: artifact?.checksumStatus === 'verified' && artifact.sha256 === item.archiveSha256, identityMatched: artifact?.identityStatus === 'matched', originalSourceFilesCaptured: captured };
  const statuses = result.sourceCoverage?.rustSourceSignals?.statusCounts;
  for (const [field, key] of [['rustMatched', 'matched'], ['rustAnalyzed', 'analyzed'], ['rustAbstained', 'abstained'], ['rustBudget', 'budget']]) metrics[field] = count(statuses?.[key]) ? statuses[key] : null;
  return metrics;
}
function serializeResult(result) { const bytes = Buffer.from(JSON.stringify(result, null, 2) + '\n'); if (bytes.length > LIMITS.resultBytes) fail('EVAL_RESULT_CAP'); return bytes; }
async function sourcePayload(item, c, deadline) {
  const bytes = await privateRead(item.preparedPayloadPath, LIMITS.preparedBytes, deadline); if (hash(bytes) !== item.preparedPayloadSha256) fail('EVAL_PREPARED_PIN');
  const payload = parse(bytes), p = payload.provenance;
  if (!plain(payload) || payload.kind !== 'private-original-cargo-source-preparation' || payload.schemaVersion !== 1 || !plain(p) || p.archiveSha256 !== item.archiveSha256 || p.archiveBytes !== item.archiveBytes || p.name !== item.name || p.version !== item.version || p.candidateFreezeSha256 !== c.candidateFreezeSha256 || p.candidateRevision !== c.candidateRevision || p.candidateBuildId !== c.candidateBuildId || p.selectionReceiptSha256 !== c.selectionReceiptSha256 || !Array.isArray(payload.sources) || payload.sources.length > 200 || !Array.isArray(payload.omissions) || payload.omissions.length > 2000 || payload.labelsPending !== true || payload.analysisPerformed !== false) fail('EVAL_PREPARED_SCHEMA');
  const portable = require('../src/cargo-artifacts').assertPortableMemberPath, sources = new Map(), omitted = [], seen = new Set();
  let total = 0;
  for (const entry of payload.sources) {
    if (!exact(entry, ['relativePath', 'rawSha256', 'bytes', 'text', 'utf8BomPresent']) || typeof entry.relativePath !== 'string' || portable(entry.relativePath) !== entry.relativePath || !sha(entry.rawSha256) || typeof entry.text !== 'string' || !count(entry.bytes, 256 * 1024) || Buffer.byteLength(entry.text) !== entry.bytes || hash(Buffer.from(entry.text, 'utf8')) !== entry.rawSha256 || (total += entry.bytes) > 8 * 1024 * 1024 || typeof entry.utf8BomPresent !== 'boolean' || entry.utf8BomPresent !== entry.text.startsWith('\ufeff') || Buffer.from(entry.text, 'utf8').toString('utf8') !== entry.text || seen.has(entry.relativePath.normalize('NFC').toLowerCase())) fail('EVAL_PREPARED_SCHEMA');
    seen.add(entry.relativePath.normalize('NFC').toLowerCase()); sources.set(entry.relativePath, entry);
  }
  for (const entry of payload.omissions) { if (!plain(entry) || typeof entry.relativePath !== 'string' || portable(entry.relativePath) !== entry.relativePath || typeof entry.status !== 'string' || !/^[a-z-]{1,40}$/.test(entry.status) || seen.has(entry.relativePath.normalize('NFC').toLowerCase())) fail('EVAL_PREPARED_SCHEMA'); seen.add(entry.relativePath.normalize('NFC').toLowerCase()); omitted.push({ relativePath: entry.relativePath, status: entry.status }); }
  return { sources, omitted };
}
async function worker(jobPath) {
  if (process.platform === 'win32') fail('EVAL_POSIX_REQUIRED');
  const nonce = globalThis[Symbol.for('pkgxray.labelled-cargo-evaluation.guard')]; if (!sha(nonce)) fail('EVAL_INTERNAL');
  const job = parse(await privateRead(jobPath, LIMITS.metadataBytes, Date.now() + LIMITS.timeoutMs));
  if (!exact(job, ['schemaVersion', 'nonce', 'deadline', 'workspace', 'caseIndex', 'options']) || job.schemaVersion !== 1 || job.nonce !== nonce || path.basename(jobPath) !== 'job.json' || job.workspace !== path.dirname(jobPath) || !/^pkgxray-cargo-evaluation-[A-Za-z0-9]+$/.test(path.basename(job.workspace)) || !Number.isSafeInteger(job.deadline) || job.deadline <= Date.now() || job.deadline > Date.now() + LIMITS.timeoutMs || !Number.isSafeInteger(job.caseIndex) || process.execArgv.length !== 2 || process.execArgv[0] !== '--require' || process.execArgv[1] !== path.join(job.workspace, 'guard.cjs')) fail('EVAL_INTERNAL');
  const { contract: c } = await metadata(job.options, job.deadline); if (path.dirname(job.workspace) !== c.workspaceParent || job.caseIndex < 0 || job.caseIndex >= c.cases.length) fail('EVAL_INTERNAL');
  const item = c.cases[job.caseIndex], row = blank();
  try {
    const prepared = await sourcePayload(item, c, job.deadline); row.preparedOmissions = prepared.omitted.length;
    const archivePath = path.join(job.workspace, 'sealed.crate'), archive = await privateRead(archivePath, LIMITS.archiveBytes, job.deadline); if (archive.length !== item.archiveBytes || hash(archive) !== item.archiveSha256) fail('EVAL_ARCHIVE_PIN');
    const project = path.join(job.workspace, 'project'); await fs.mkdir(project, { mode: 0o700 });
    const lock = path.join(project, 'Cargo.lock'); await exclusive(lock, Buffer.from(`version=3\n[[package]]\nname="${item.name}"\nversion="${item.version}"\nsource="registry+https://github.com/rust-lang/crates.io-index"\nchecksum="${item.archiveSha256}"\n`));
    let copies = 0;
    const downloadFile = async (url, destination, options) => {
      if (++copies !== 1 || String(url) !== `https://crates.io/api/v1/crates/${item.name}/${item.version}/download` || options.maxBytes !== LIMITS.archiveBytes || path.dirname(path.dirname(destination)) !== path.join(job.workspace, 'tmp') || !/^pkgxray-cargo-artifact-[A-Za-z0-9]+$/.test(path.basename(path.dirname(destination))) || path.basename(destination) !== 'artifact.crate') fail('EVAL_COPY_BOUNDARY');
      options.validate(url); const bytes = await privateRead(archivePath, LIMITS.archiveBytes, job.deadline); if (hash(bytes) !== item.archiveSha256) fail('EVAL_ARCHIVE_PIN'); await exclusive(destination, bytes);
    };
    const { scanLocalSurface } = require(path.join(job.options.candidateRoot, 'src/surface-scans'));
    row.sdkInvoked = true;
    const result = await scanLocalSurface('rust-go', lock, { verifyArtifacts: true, vulnerabilityCheck: false, artifactOptions: { downloadFile } }); row.sdkReturned = true;
    const raw = serializeResult(result);
    await exclusive(path.join(job.workspace, 'raw-result.json'), raw); await save(path.join(job.workspace, 'raw-ready.json'), { sha256: hash(raw), bytes: raw.length }); row.rawResultReady = true;
    row.verdict = ['block', 'review', 'safe'].includes(result.report?.verdict) ? result.report.verdict : 'unknown';
    const artifact = result.artifacts?.find(a => a.name === item.name && a.version === item.version);
    row.originalArchiveVerified = artifact?.checksumStatus === 'verified' && artifact.sha256 === item.archiveSha256;
    row.identityMatched = artifact?.identityStatus === 'matched';
    const prefix = `cargo/${item.name}@${item.version}/`, originals = new Map();
    for (const [file, text] of Object.entries(result.sourceFiles || {})) if (file.startsWith(prefix)) { const relative = file.slice(prefix.length); if (require('../src/cargo-artifacts').assertPortableMemberPath(relative) !== relative || typeof text !== 'string') fail('EVAL_SOURCE_SCHEMA'); originals.set(relative, text); }
    row.originalSourceFilesCaptured = originals.size;
    const statuses = result.sourceCoverage?.rustSourceSignals?.statusCounts;
    for (const [field, key] of [['rustMatched', 'matched'], ['rustAnalyzed', 'analyzed'], ['rustAbstained', 'abstained'], ['rustBudget', 'budget']]) row[field] = count(statuses?.[key]) ? statuses[key] : null;
    const missing = [], unannotated = [], mismatches = [];
    for (const [file, entry] of prepared.sources) { if (!originals.has(file)) missing.push(file); else { row.overlapFiles++; if (originals.get(file) !== entry.text || hash(Buffer.from(originals.get(file), 'utf8')) !== entry.rawSha256) mismatches.push(file); } }
    for (const file of originals.keys()) if (!prepared.sources.has(file)) unannotated.push(file);
    row.missingPreparedFiles = missing.length; row.unannotatedFiles = unannotated.length;
    const comparison = Buffer.from(JSON.stringify({ missingPreparedFiles: missing, unannotatedFiles: unannotated, mismatchingFiles: mismatches, preparedOmissions: prepared.omitted }) + '\n'); if (comparison.length > LIMITS.comparisonBytes) fail('EVAL_COMPARISON_CAP'); await exclusive(path.join(job.workspace, 'source-comparison.json'), comparison);
    if (mismatches.length) fail('EVAL_SOURCE_TEXT_MISMATCH');
    if (result.allowed !== false || result.installationApproval !== false || result.assessment?.installationAuthorized !== false || Object.hasOwn(result, 'jevReview')) fail('EVAL_POLICY');
    const { authorizationFor } = require(path.join(job.options.candidateRoot, 'src/approval-policy')); try { assert.deepEqual(result.assessment.authorization, authorizationFor(result.report, { sourceCoverage: result.sourceCoverage })); } catch { fail('EVAL_POLICY'); }
    const after = await privateRead(archivePath, LIMITS.archiveBytes, job.deadline); if (!after.equals(archive)) fail('EVAL_ARCHIVE_CHANGED');
    if ((await privateRead(path.join(job.workspace, 'denied.log'), LIMITS.pipeBytes, job.deadline)).length) fail('EVAL_BOUNDARY_ATTEMPT');
    const tools = await fs.readFile(path.join(job.workspace, 'tools.log'), 'utf8'); if (row.originalSourceFilesCaptured > 0 && tools !== 'list\nextract\npermissions\n') fail('EVAL_TOOL_BOUNDARY');
    row.status = 'result';
  } catch (error) { row.error = category(error); }
  process.stdout.write(JSON.stringify(workerResult(row)) + '\n');
}
async function runWorker(args, env, deadline) {
  left(deadline); return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, args, { env, detached: true, stdio: ['ignore', 'pipe', 'pipe'] }); let output = '', stderr = '', bytes = 0, failure;
    const stop = code => { failure ||= code; try { process.kill(-child.pid, 'SIGKILL'); } catch {} };
    const timer = setTimeout(() => stop('EVAL_DEADLINE'), Math.max(1, deadline - Date.now()));
    child.stdout.on('data', b => { if ((bytes += b.length) > LIMITS.pipeBytes) stop('EVAL_PIPE_CAP'); else output += b.toString(); });
    child.stderr.on('data', b => { if ((bytes += b.length) > LIMITS.pipeBytes) stop('EVAL_PIPE_CAP'); else stderr += b.toString(); });
    child.on('error', () => stop('EVAL_CHILD'));
    child.on('close', code => { clearTimeout(timer); if (failure || code !== 0) reject(Object.assign(new Error('EVAL_CHILD'), { code: failure || (/^EVAL_[A-Z_]+\n$/.test(stderr) ? stderr.trim() : 'EVAL_CHILD') })); else { try { resolve(workerResult(JSON.parse(output))); } catch { reject(Object.assign(new Error('EVAL_WORKER_RESULT'), { code: 'EVAL_WORKER_RESULT' })); } } });
  });
}
async function cleanup(workspace) { const pending = [workspace]; while (pending.length) { const dir = pending.pop(), st = await fs.lstat(dir); if (!st.isDirectory() || await fs.realpath(dir) !== dir) continue; await fs.chmod(dir, 0o700); for await (const entry of await fs.opendir(dir)) if (entry.isDirectory()) pending.push(path.join(dir, entry.name)); } await fs.rm(workspace, { recursive: true, force: true }); }
async function boundaryCounts(workspace) {
  let deniedAttemptCount = null, trustedTarCommands = null, trustedPermissionCommands = null;
  try { const text = (await privateRead(path.join(workspace, 'denied.log'), LIMITS.pipeBytes, Date.now() + 1000)).toString('utf8'); if (!/^(?:denied\n)*$/.test(text)) fail('EVAL_BOUNDARY_LOG'); deniedAttemptCount = text ? text.split('\n').length - 1 : 0; } catch {}
  try { const text = (await privateRead(path.join(workspace, 'tools.log'), 128, Date.now() + 1000)).toString('utf8'); if (!['', 'list\n', 'list\nextract\n', 'list\nextract\npermissions\n'].includes(text)) fail('EVAL_BOUNDARY_LOG'); const entries = text.split('\n'); trustedTarCommands = entries.filter(v => ['list', 'extract'].includes(v)).length; trustedPermissionCommands = entries.filter(v => v === 'permissions').length; } catch {}
  return { deniedAttemptCount, trustedTarCommands, trustedPermissionCommands };
}
function aggregate(rows, receiptSha256, globalError = null, runIntegrityVerified = globalError === null) {
  const total = status => rows.filter(row => row.status === status).length;
  const sum = key => rows.every(row => count(row[key], LIMITS.pipeBytes)) ? rows.reduce((n, row) => n + row[key], 0) : null;
  const verdicts = predicate => Object.fromEntries(['block', 'review', 'safe', 'unknown'].map(verdict => [verdict, rows.filter(row => predicate(row) && row.verdict === verdict).length]));
  return { schemaVersion: 1, selected: rows.length, results: total('result'), errors: total('error'), notRun: total('notrun'), validResults: rows.filter(row => row.evaluationValid === true).length, runIntegrityVerified, globalError,
    sdkInvoked: rows.filter(row => row.sdkInvoked === true).length, sdkReturned: rows.filter(row => row.sdkReturned === true).length, sdkInvocationUnknown: rows.filter(row => row.sdkInvoked === null).length, sdkReturnUnknown: rows.filter(row => row.sdkReturned === null).length,
    originalArchiveVerified: rows.filter(row => row.originalArchiveVerified === true).length, identityMatched: rows.filter(row => row.identityMatched === true).length, originalBodyCaptured: rows.filter(row => row.originalSourceFilesCaptured > 0).length,
    returnedReportVerdicts: verdicts(row => row.sdkReturned === true), validEvaluationVerdicts: verdicts(row => row.evaluationValid === true), deniedAttemptCount: sum('deniedAttemptCount'), boundaryCountsUnknownCases: rows.filter(r => [r.deniedAttemptCount, r.trustedTarCommands, r.trustedPermissionCommands].some(n => !count(n, LIMITS.pipeBytes))).length,
    trustedTarCommands: sum('trustedTarCommands'), trustedPermissionCommands: sum('trustedPermissionCommands'), labelsUnsealed: false, accuracyComputed: false, receiptSha256 };
}
async function evaluateLabelledCargoInput(options = {}) {
  if (process.platform === 'win32') fail('EVAL_POSIX_REQUIRED');
  const start = Date.now(), { contract: c } = await metadata(options, start + LIMITS.timeoutMs); let workspace;
  const deadline = start + (c.cases.length + 2) * LIMITS.timeoutMs, rows = c.cases.map(item => ({ caseId: item.caseId, status: 'notrun', error: null, sdkInvoked: false, sdkReturned: false, originalArchiveVerified: false, identityMatched: false, originalSourceFilesCaptured: 0, verdict: 'unknown', resultSha256: null, deniedAttemptCount: null, trustedTarCommands: null, trustedPermissionCommands: null })); let globalError = null, candidateBeforeVerified = false, candidateAfterVerified = false, labelBeforeVerified = false, labelAfterVerified = false;
  try {
    for (const item of c.cases) await absent(item.resultPath); await absent(c.receiptPath);
    workspace = await fs.mkdtemp(path.join(c.workspaceParent, 'pkgxray-cargo-eval-session-')); await fs.chmod(workspace, 0o700); await setupDirs(workspace);
    // Hash raw label bytes only. Never decode or parse them, even after cases finish.
    const label = await privateRead(c.labelFilePath, LIMITS.metadataBytes, deadline); if (hash(label) !== c.labelFileSha256) fail('EVAL_LABEL_PIN'); labelBeforeVerified = true;
    await provenance(options.candidateRoot, c, workspace, Math.min(deadline, Date.now() + LIMITS.timeoutMs)); candidateBeforeVerified = true;
    for (let index = 0; index < c.cases.length; index++) {
      const item = c.cases[index]; let caseRoot;
      try {
        const caseDeadline = Math.min(deadline, Date.now() + LIMITS.timeoutMs), originalIdentity = await fs.lstat(item.archivePath), archive = await privateRead(item.archivePath, LIMITS.archiveBytes, caseDeadline);
        if (archive.length !== item.archiveBytes || hash(archive) !== item.archiveSha256) fail('EVAL_ARCHIVE_PIN');
        caseRoot = await fs.mkdtemp(path.join(c.workspaceParent, 'pkgxray-cargo-evaluation-')); await fs.chmod(caseRoot, 0o700); await setupDirs(caseRoot);
        await exclusive(path.join(caseRoot, 'sealed.crate'), archive);
        const nonce = crypto.randomBytes(32).toString('hex'), job = { schemaVersion: 1, nonce, deadline: caseDeadline, workspace: caseRoot, caseIndex: index, options: { contractPath: options.contractPath, contractSha256: options.contractSha256, candidateFreezePath: options.candidateFreezePath, candidateFreezeSha256: options.candidateFreezeSha256, candidateRoot: options.candidateRoot } };
        await save(path.join(caseRoot, 'job.json'), job); await exclusive(path.join(caseRoot, 'tools.log'), Buffer.alloc(0)); await exclusive(path.join(caseRoot, 'denied.log'), Buffer.alloc(0));
        const guard = path.join(caseRoot, 'guard.cjs'); await exclusive(guard, Buffer.from(require('./packed-cargo-library-smoke').guardSource({ tempRoot: path.join(caseRoot, 'tmp'), archiveBytes: archive.length, archiveSha256: item.archiveSha256, tarLogPath: path.join(caseRoot, 'tools.log'), deniedPath: path.join(caseRoot, 'denied.log') }) + `\nObject.defineProperty(globalThis,Symbol.for('pkgxray.labelled-cargo-evaluation.guard'),{value:${JSON.stringify(nonce)}});\n`));
        let result;
        try { result = await runWorker(['--require', guard, __filename, '--worker', path.join(caseRoot, 'job.json')], minimal(caseRoot), caseDeadline); rows[index] = { caseId: item.caseId, ...result, resultSha256: null, deniedAttemptCount: null, trustedTarCommands: null, trustedPermissionCommands: null }; }
        catch (error) { rows[index] = { ...rows[index], status: 'error', error: category(error), sdkInvoked: null, sdkReturned: null, originalArchiveVerified: null, identityMatched: null, originalSourceFilesCaptured: null, overlapFiles: null, missingPreparedFiles: null, unannotatedFiles: null, preparedOmissions: null, rustMatched: null, rustAnalyzed: null, rustAbstained: null, rustBudget: null }; }
        try { const seal = parse(await privateRead(path.join(caseRoot, 'raw-ready.json'), 4096, deadline)), raw = await privateRead(path.join(caseRoot, 'raw-result.json'), LIMITS.resultBytes, deadline); if (!exact(seal, ['sha256', 'bytes']) || !sha(seal.sha256) || seal.bytes !== raw.length || hash(raw) !== seal.sha256) fail('EVAL_RESULT_PIN'); const actual = parse(raw); await exclusive(item.resultPath, raw); rows[index].resultSha256 = seal.sha256; rows[index].sdkInvoked = true; rows[index].sdkReturned = true; Object.assign(rows[index], actualMetrics(actual, item)); } catch (error) { if (result?.rawResultReady) { rows[index].status = 'error'; rows[index].error = category(error); } }
        const after = await privateRead(item.archivePath, LIMITS.archiveBytes, deadline), finalIdentity = await fs.lstat(item.archivePath); if (!after.equals(archive) || originalIdentity.dev !== finalIdentity.dev || originalIdentity.ino !== finalIdentity.ino || originalIdentity.size !== finalIdentity.size || originalIdentity.mtimeMs !== finalIdentity.mtimeMs || originalIdentity.ctimeMs !== finalIdentity.ctimeMs) { rows[index].status = 'error'; rows[index].error = 'EVAL_ARCHIVE_CHANGED'; }
        try { rows[index].sourceComparison = parse(await privateRead(path.join(caseRoot, 'source-comparison.json'), LIMITS.comparisonBytes, deadline)); rows[index].sourceComparisonStatus = 'captured'; } catch { rows[index].sourceComparison = null; rows[index].sourceComparisonStatus = 'not-produced-or-unavailable'; if (rows[index].status === 'result') { rows[index].status = 'error'; rows[index].error = 'EVAL_COMPARISON_READ'; } }
      } catch (error) { rows[index] = { ...rows[index], status: 'error', error: category(error) }; }
      finally {
        rows[index].validationErrors = rows[index].error ? [rows[index].error] : [];
        if (caseRoot) {
          Object.assign(rows[index], await boundaryCounts(caseRoot));
          let boundaryError;
          if (rows[index].deniedAttemptCount > 0) boundaryError = 'EVAL_BOUNDARY_ATTEMPT';
          else if (rows[index].status === 'result' && [rows[index].deniedAttemptCount, rows[index].trustedTarCommands, rows[index].trustedPermissionCommands].some(n => n === null)) boundaryError = 'EVAL_BOUNDARY_UNKNOWN';
          if (boundaryError) { rows[index].status = 'error'; rows[index].error = boundaryError; if (!rows[index].validationErrors.includes(boundaryError)) rows[index].validationErrors.push(boundaryError); }
          try { await cleanup(caseRoot); } catch { rows[index].status = 'error'; rows[index].error = 'EVAL_CLEANUP'; rows[index].validationErrors.push('EVAL_CLEANUP'); }
        }
      }
    }
    await provenance(options.candidateRoot, c, workspace, Math.min(deadline, Date.now() + LIMITS.timeoutMs)); candidateAfterVerified = true;
    if (hash(await privateRead(c.labelFilePath, LIMITS.metadataBytes, deadline)) !== c.labelFileSha256) fail('EVAL_LABEL_CHANGED'); labelAfterVerified = true;
  } catch (error) { globalError = category(error); }
  finally { if (workspace) {
    if (!candidateAfterVerified) { try { await provenance(options.candidateRoot, c, workspace, Math.min(deadline, Date.now() + LIMITS.timeoutMs)); candidateAfterVerified = true; } catch (error) { globalError ||= category(error); } }
    if (!labelAfterVerified) { try { if (hash(await privateRead(c.labelFilePath, LIMITS.metadataBytes, deadline)) !== c.labelFileSha256) fail('EVAL_LABEL_CHANGED'); labelAfterVerified = true; } catch (error) { globalError ||= category(error); } }
    try { await cleanup(workspace); } catch { globalError ||= 'EVAL_CLEANUP'; }
  } }
  const runIntegrityVerified = globalError === null && candidateBeforeVerified && candidateAfterVerified && labelBeforeVerified && labelAfterVerified;
  for (const row of rows) { row.invalidatedByGlobalError = !runIntegrityVerified; row.evaluationValid = runIntegrityVerified && row.status === 'result' && row.sdkReturned === true && sha(row.resultSha256) && row.deniedAttemptCount === 0; }
  const receipt = { schemaVersion: 1, kind: 'private-frozen-cargo-sdk-evaluation', contractSha256: options.contractSha256, candidateFreezeSha256: options.candidateFreezeSha256, candidateRevision: c.candidateRevision, candidateBuildId: c.candidateBuildId, labelFileSha256: c.labelFileSha256, labelAccessScope: 'raw-hash-only', labelTextDecoded: false, labelSemanticsParsed: false, labelsUnsealed: false, labelBeforeVerified, labelAfterVerified, candidateBeforeVerified, candidateAfterVerified, runIntegrityVerified, globalError, rows, denominator: rows.length, limits: LIMITS, modelRequests: 0, targetCodeExecuted: false, compilerInvoked: false, accuracyComputed: false, scoresChanged: false };
  const receiptSha256 = await save(c.receiptPath, receipt); return aggregate(rows, receiptSha256, globalError, runIntegrityVerified);
}
module.exports = { evaluateLabelledCargoInput, validateContract, workerResult, aggregate, runWorker, serializeResult, boundaryCounts, LIMITS };
if (require.main === module) {
  const args = process.argv.slice(2);
  const promise = args[0] === '--worker' && args.length === 2 ? worker(args[1]) : Promise.resolve().then(() => {
    const keys = { '--contract': 'contractPath', '--contract-sha256': 'contractSha256', '--candidate-freeze': 'candidateFreezePath', '--candidate-freeze-sha256': 'candidateFreezeSha256', '--candidate-root': 'candidateRoot' }, options = {};
    if (args.length !== 10) fail('EVAL_ARGUMENTS'); for (let i = 0; i < args.length; i += 2) { const key = keys[args[i]]; if (!key || Object.hasOwn(options, key)) fail('EVAL_ARGUMENTS'); options[key] = args[i + 1]; } return evaluateLabelledCargoInput(options).then(result => process.stdout.write(JSON.stringify(result) + '\n'));
  });
  promise.catch(error => { process.stderr.write(category(error) + '\n'); process.exitCode = 1; });
}

'use strict';
const test = require('node:test'), assert = require('node:assert/strict'), fs = require('node:fs/promises'), os = require('node:os'), path = require('node:path'), crypto = require('node:crypto'), { spawnSync } = require('node:child_process');
const { gitProofFixture } = require('./helpers/git-proof-fixture');
const prep = require('../scripts/prepare-git-workflow-input');
const hash = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const blobOid = bytes => crypto.createHash('sha1').update(`blob ${bytes.length}\0`).update(bytes).digest('hex');
const json = object => Buffer.from(JSON.stringify(object));
const sourcePath = '.github/workflows/inert.yml';
const privateTest = process.platform === 'win32' ? test.skip : test;
async function fixture(t, source = Buffer.from('name: INERT_PRIVATE_SENTINEL\non: push\n')) {
  const directory = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'git-prep-inert-'))); await fs.chmod(directory, 0o700); t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const write = async (name, bytes) => { const file = path.join(directory, name); await fs.writeFile(file, bytes, { mode: 0o600 }); return file; };
  const git = gitProofFixture({ [sourcePath]: source });
  const proofBytes = json(git.proof), proofPath = await write('proof.json', proofBytes);
  const response = { sha: blobOid(source), size: source.length, encoding: 'base64', content: source.toString('base64').match(/.{1,60}/g)?.join('\n') || '' };
  const responsePath = await write('response.json', json(response));
  const selected = { path: sourcePath, blobOid: response.sha, responsePath, responseSha256: hash(json(response)) };
  const item = { caseId: 'inert-1', expectedRevision: git.expectedRevision, proofPath, proofSha256: hash(proofBytes), selectedFiles: [selected] };
  const freeze = { schemaVersion: 1, kind: 'frozen-git-workflow-source-evaluation-candidate', candidateRevision: '1'.repeat(40), candidateBuildId: '2'.repeat(64), selectionReceiptSha256: '3'.repeat(64), sourceExtractionAuthorizedByThisFreeze: false, cases: [{ caseId: item.caseId, expectedRevision: item.expectedRevision, proofSha256: item.proofSha256, selectedFiles: [{ path: sourcePath, blobOid: response.sha }] }] };
  const candidateFreezePath = path.join(directory, 'freeze.json'), contractPath = path.join(directory, 'contract.json');
  const contract = { schemaVersion: 1, kind: 'approved-git-workflow-source-preparation-only', candidateFreezeSha256: '', selectionReceiptSha256: freeze.selectionReceiptSha256, outputPath: path.join(directory, 'payload.json'), cases: [item] };
  async function seal() { const fb = json(freeze); await write('freeze.json', fb); contract.candidateFreezeSha256 = hash(fb); const cb = json(contract); await write('contract.json', cb); return { contractPath, contractSha256: hash(cb), candidateFreezePath, candidateFreezeSha256: hash(fb) }; }
  return { directory, source, git, response, selected, item, contract, freeze, write, seal };
}
async function noOutput(f) { await assert.rejects(fs.lstat(f.contract.outputPath), { code: 'ENOENT' }); }
privateTest('offline preparation verifies selected original bytes and emits fixed private metadata only', async t => {
  const f = await fixture(t); const summary = await prep.prepareGitWorkflowInput(await f.seal());
  assert.deepEqual(Object.keys(summary), ['schemaVersion','prepared','cases','selectedFiles','sourceBytes','payloadSha256','labelsPending','scannerInvoked','archiveVerified']);
  assert.equal(summary.prepared, true); assert.equal(summary.sourceBytes, f.source.length); assert.equal(summary.archiveVerified, false);
  assert.ok(!JSON.stringify(summary).includes('INERT_PRIVATE_SENTINEL')); assert.ok(!JSON.stringify(summary).includes(f.directory));
  const raw = await fs.readFile(f.contract.outputPath), payload = JSON.parse(raw); assert.equal(hash(raw), summary.payloadSha256);
  assert.equal(payload.cases[0].sources[0].text, f.source.toString()); assert.equal(payload.cases[0].sources[0].rawSha256, hash(f.source));
  assert.equal(payload.cases[0].rootTreeOid, f.git.rootTreeOid); assert.equal(payload.cases[0].selectedPathCount, 1);
  assert.equal(payload.provenance.candidateCodeVerified, false); assert.equal(payload.sourceAdjudicationPerformed, false); assert.equal(payload.modelRequests, 0); assert.equal(payload.scannerInvoked, false);
  assert.equal((await fs.stat(f.contract.outputPath)).mode & 0o777, 0o600); assert.equal((await fs.stat(f.contract.outputPath)).nlink, 1);
});
privateTest('BOM, CRLF, final empty line and raw SHA roundtrip without normalization', async t => {
  const source = Buffer.from('\ufeffname: inert\r\non: push\r\n'); const f = await fixture(t, source);
  await prep.prepareGitWorkflowInput(await f.seal()); const s = JSON.parse(await fs.readFile(f.contract.outputPath)).cases[0].sources[0];
  assert.equal(s.utf8BomPresent, true); assert.equal(s.lineCount, 3); assert.deepEqual(Buffer.from(s.text), source); assert.equal(s.rawSha256, hash(source));
});
privateTest('raw response hash mismatch holds before source preparation', async t => { const f = await fixture(t); f.selected.responseSha256 = '4'.repeat(64); await assert.rejects(prep.prepareGitWorkflowInput(await f.seal()), { code: 'GIT_PREP_PIN' }); await noOutput(f); });
privateTest('blob OID metadata and Git content hash are each mandatory', async t => {
  for (const kind of ['sha', 'content']) { const f = await fixture(t); if (kind === 'sha') f.response.sha = '4'.repeat(40); else f.response.content = Buffer.from('different inert bytes').toString('base64');
    if (kind === 'content') f.response.size = Buffer.from('different inert bytes').length;
    await fs.writeFile(f.selected.responsePath, json(f.response)); f.selected.responseSha256 = hash(json(f.response));
    await assert.rejects(prep.prepareGitWorkflowInput(await f.seal()), { code: kind === 'sha' ? 'GIT_PREP_BLOB_SCHEMA' : 'GIT_PREP_BLOB_OID' }); await noOutput(f);
  }
});
privateTest('valid blob identity is insufficient without matching selected path in raw tree proof', async t => {
  const f = await fixture(t); f.selected.path = '.github/workflows/other.yml'; f.freeze.cases[0].selectedFiles[0].path = f.selected.path;
  await assert.rejects(prep.prepareGitWorkflowInput(await f.seal()), { code: 'GIT_PREP_GIT_SOURCE' }); await noOutput(f);
});
privateTest('commit pin and raw tree proof mutation fail before release', async t => {
  for (const mode of ['revision', 'tree']) { const f = await fixture(t); if (mode === 'revision') { f.item.expectedRevision = '4'.repeat(40); f.freeze.cases[0].expectedRevision = f.item.expectedRevision; }
    else { f.git.proof.trees[0].base64 = Buffer.from('not a tree').toString('base64'); const bytes = json(f.git.proof); await fs.writeFile(f.item.proofPath, bytes); f.item.proofSha256 = hash(bytes); f.freeze.cases[0].proofSha256 = hash(bytes); }
    await assert.rejects(prep.prepareGitWorkflowInput(await f.seal()), { code: 'GIT_PREP_GIT_PROOF' }); await noOutput(f);
  }
});
privateTest('distinct exact freeze binding cannot be replaced by Cargo freeze or reordered selection', async t => {
  for (const mutate of [f => { f.freeze.kind = 'frozen-cargo-source-evaluation-candidate'; }, f => { f.freeze.cases[0].caseId = 'other'; }, f => { f.freeze.cases[0].selectedFiles[0].blobOid = '4'.repeat(40); }]) { const f = await fixture(t); mutate(f); await assert.rejects(prep.prepareGitWorkflowInput(await f.seal()), { code: 'GIT_PREP_FREEZE' }); await noOutput(f); }
});
privateTest('invalid UTF8 and binary bytes remain unprepared, not safety annotations', async t => {
  for (const source of [Buffer.from([0xff]), Buffer.from([0, 65])]) { const f = await fixture(t, source); await assert.rejects(prep.prepareGitWorkflowInput(await f.seal()), { code: source[0] === 0 ? 'GIT_PREP_BINARY' : 'GIT_PREP_UTF8' }); await noOutput(f); }
});
test('metadata duplicate keys, escaped duplicates, depth and malformed JSON are rejected', () => {
  for (const text of ['{"x":1,"x":2}', '{"x":1,"\\u0078":2}', '{"nested":{"x":1,"x":2}}', '{', '[}', '\ufeff{}']) assert.throws(() => prep.parseJson(Buffer.from(text)), /^Error: GIT_PREP_JSON/);
  assert.throws(() => prep.parseJson(Buffer.from('['.repeat(33) + '0' + ']'.repeat(33))), { code: 'GIT_PREP_JSON_BUDGET' });
  const nested = { nested: [{ x: 'literal } : \"' }] }; assert.deepEqual(prep.parseJson(json(nested)), nested);
});
test('strict blob response schema rejects truncation, aliases, callbacks, URLs and noncanonical base64', () => {
  const bytes = Buffer.from('inert'), base = { sha: blobOid(bytes), size: bytes.length, encoding: 'base64', content: bytes.toString('base64') };
  for (const value of [{ ...base, truncated: true }, { ...base, callback: 'anything' }, { ...base, encoding: 'utf8' }, { ...base, size: 6 }, { ...base, content: 'aW5lcnQ= ' }, { ...base, content: 'aW5lcnR=' }, { ...base, url: 'https://example.invalid/private' }]) assert.throws(() => prep.decodeBlobResponse(value, base.sha));
  assert.deepEqual(prep.decodeBlobResponse({ ...base, content: 'aW5l\r\ncnQ=\n' }, base.sha), bytes);
});
test('selected paths and schema budgets exclude traversal, nested files and callbacks', () => {
  for (const file of ['../inert.yml','.github/workflows/../inert.yml','.github/workflows/nested/inert.yml','.github/workflows/inert.yml/','.GITHUB/workflows/inert.yml','.github/workflows/CON.yml','.github/workflows/a\\b.yml']) assert.equal(prep.workflowPath(file), false);
  assert.equal(prep.workflowPath(sourcePath), true);
  assert.throws(() => prep.validateContract({ callback: 'x' }), { code: 'GIT_PREP_CONTRACT' });
  assert.throws(() => prep.encodePayload({ text: 'x'.repeat(prep.LIMITS.maxPayloadBytes) }), { code: 'GIT_PREP_PAYLOAD_BUDGET' });
});
privateTest('private parent/file modes, symlinks and hardlinks rejected', async t => {
  for (const mode of ['directory','file','symlink','hardlink']) { const f = await fixture(t); const args = await f.seal();
    if (mode === 'directory') await fs.chmod(f.directory, 0o755);
    if (mode === 'file') await fs.chmod(f.selected.responsePath, 0o644);
    if (mode === 'symlink') { const target = await f.write('target.json', json(f.response)); await fs.unlink(f.selected.responsePath); await fs.symlink(target, f.selected.responsePath); }
    if (mode === 'hardlink') await fs.link(f.selected.responsePath, path.join(f.directory, 'second-link.json'));
    await assert.rejects(prep.prepareGitWorkflowInput(args), /^Error: GIT_PREP_PRIVATE_/); await noOutput(f);
  }
});
privateTest('exclusive output preserves existing receipt and rejects input alias', async t => {
  const f = await fixture(t); await fs.writeFile(f.contract.outputPath, 'existing', { mode: 0o600 }); await assert.rejects(prep.prepareGitWorkflowInput(await f.seal()), { code: 'GIT_PREP_OUTPUT_EXISTS' }); assert.equal(await fs.readFile(f.contract.outputPath, 'utf8'), 'existing');
  f.contract.outputPath = f.selected.responsePath; await assert.rejects(prep.prepareGitWorkflowInput(await f.seal()), { code: 'GIT_PREP_OUTPUT_ALIAS' }); assert.deepEqual(JSON.parse(await fs.readFile(f.selected.responsePath)), f.response);
});
privateTest('input mutation during stable FD read is detected', async t => {
  const f = await fixture(t); const args = await f.seal(), original = fs.open; let changed = false;
  fs.open = async function(file, ...rest) { const handle = await original.call(this, file, ...rest); if (file === f.selected.responsePath && !changed) { const read = handle.read.bind(handle); handle.read = async (...words) => { const value = await read(...words); if (!changed) { changed = true; await fs.appendFile(file, ' '); } return value; }; } return handle; };
  try { await assert.rejects(prep.prepareGitWorkflowInput(args), { code: 'GIT_PREP_CHANGED' }); } finally { fs.open = original; } await noOutput(f);
});
privateTest('failed owned output is removed while categorical errors omit private paths', async t => {
  const f = await fixture(t); const args = await f.seal(), original = fs.open;
  fs.open = async function(file, ...rest) { const handle = await original.call(this, file, ...rest); if (file === f.contract.outputPath) handle.sync = async () => { throw new Error('INERT_PRIVATE_SENTINEL ' + file); }; return handle; };
  try { await assert.rejects(prep.prepareGitWorkflowInput(args), error => error.message === 'GIT_PREP_FAILED' && !error.message.includes(f.directory)); } finally { fs.open = original; } await noOutput(f);
});
privateTest('CLI stdout has only fixed aggregate and errors only categorical code', async t => {
  const f = await fixture(t); const args = await f.seal(), cli = path.resolve(__dirname, '../scripts/prepare-git-workflow-input.js');
  const flags = ['--contract',args.contractPath,'--contract-sha256',args.contractSha256,'--candidate-freeze',args.candidateFreezePath,'--candidate-freeze-sha256',args.candidateFreezeSha256];
  const result = spawnSync(process.execPath, [cli, ...flags], { encoding: 'utf8' }); assert.equal(result.status, 0, result.stderr); assert.equal(result.stderr, ''); assert.equal(JSON.parse(result.stdout).prepared, true); assert.ok(!result.stdout.includes('INERT_PRIVATE_SENTINEL')); assert.ok(!result.stdout.includes(f.directory));
  const bad = spawnSync(process.execPath, [cli, '--child', f.selected.responsePath], { encoding: 'utf8' }); assert.equal(bad.status, 1); assert.equal(bad.stdout, ''); assert.equal(bad.stderr, 'GIT_PREP_ARGUMENTS\n');
});
privateTest('multiple cases and workflows retain exact separate commit and path binding', async t => {
  const f = await fixture(t); const morePath = '.github/workflows/second.yaml', source = Buffer.from('name: second inert\n'), proof = gitProofFixture({ [sourcePath]: f.source, [morePath]: source });
  const pb = json(proof.proof), proofPath = await f.write('proof-more.json', pb), body = { sha: blobOid(source), size: source.length, encoding: 'base64', content: source.toString('base64') }, responsePath = await f.write('response-more.json', json(body));
  f.item.expectedRevision = proof.expectedRevision; f.item.proofPath = proofPath; f.item.proofSha256 = hash(pb);
  f.item.selectedFiles.push({ path: morePath, blobOid: body.sha, responsePath, responseSha256: hash(json(body)) });
  f.freeze.cases[0] = { caseId: f.item.caseId, expectedRevision: proof.expectedRevision, proofSha256: hash(pb), selectedFiles: f.item.selectedFiles.map(({ path: p, blobOid: b }) => ({ path: p, blobOid: b })) };
  const second = structuredClone(f.item); second.caseId = 'inert-2'; second.selectedFiles = [second.selectedFiles[1]]; f.contract.cases.push(second);
  f.freeze.cases.push({ ...structuredClone(f.freeze.cases[0]), caseId: second.caseId, selectedFiles: [{ path: morePath, blobOid: body.sha }] });
  const result = await prep.prepareGitWorkflowInput(await f.seal()); assert.equal(result.cases, 2); assert.equal(result.selectedFiles, 3);
  const payload = JSON.parse(await fs.readFile(f.contract.outputPath)); assert.deepEqual(payload.cases.map(c => c.sources.map(s => s.path)), [[sourcePath,morePath],[morePath]]);
});
privateTest('case/path aliases, case count and selected file ceilings are prospective fixed guards', async t => {
  for (const mode of ['case-alias','path-alias','cases','files','module']) {
    const f = await fixture(t);
    if (mode === 'case-alias') f.contract.cases.push({ ...f.item, caseId: 'INERT-1' });
    if (mode === 'path-alias') f.item.selectedFiles.push({ ...f.selected, path: '.github/workflows/INERT.yml' });
    if (mode === 'cases') f.contract.cases = Array.from({ length: 9 }, (_, i) => ({ ...f.item, caseId: 'inert-' + i }));
    if (mode === 'files') f.item.selectedFiles = Array.from({ length: 33 }, (_, i) => ({ ...f.selected, path: '.github/workflows/file' + i + '.yml' }));
    if (mode === 'module') f.contract.module = '/untrusted/selector';
    await assert.rejects(prep.prepareGitWorkflowInput(await f.seal()), /^Error: GIT_PREP_(CONTRACT|SELECTION)$/); await noOutput(f);
  }
});
privateTest('response, source size and metadata read caps fail without partial payload', async t => {
  const f = await fixture(t); await fs.writeFile(f.selected.responsePath, Buffer.alloc(prep.LIMITS.maxResponseBytes + 1, 32)); f.selected.responseSha256 = hash(await fs.readFile(f.selected.responsePath));
  await assert.rejects(prep.prepareGitWorkflowInput(await f.seal()), { code: 'GIT_PREP_PRIVATE_FILE' }); await noOutput(f);
  assert.throws(() => prep.decodeBlobResponse({ ...f.response, size: prep.LIMITS.maxSourceFileBytes + 1 }, f.response.sha), { code: 'GIT_PREP_BLOB_SCHEMA' });
  await assert.rejects(prep.readPrivate(f.item.proofPath, 1, Date.now() + 15000), { code: 'GIT_PREP_PRIVATE_FILE' });
});
privateTest('shared deadline fails categorically before output without extending limits', async t => {
  const f = await fixture(t), args = await f.seal(), original = Date.now; let calls = 0; const now = original(); Date.now = () => now + (calls++ ? 16000 : 0);
  try { await assert.rejects(prep.prepareGitWorkflowInput(args), { code: 'GIT_PREP_DEADLINE' }); } finally { Date.now = original; } await noOutput(f);
});
privateTest('helper imports and execution remain offline with scanner and subprocess entrypoints denied', async t => {
  const f = await fixture(t), args = await f.seal();
  const preload = await f.write('offline-preload.cjs', Buffer.from("const M=require('node:module'),old=M._load; M._load=function(id,...a){if(/^(?:node:)?(?:http|https|net|tls|child_process)$/.test(id)||/actions-scan|surface-scans|auditor|jev|rust-go-scan/.test(id)) throw new Error('forbidden entrypoint'); return old.call(this,id,...a);};"));
  const result = spawnSync(process.execPath, ['--require',preload,path.resolve(__dirname,'../scripts/prepare-git-workflow-input.js'),'--contract',args.contractPath,'--contract-sha256',args.contractSha256,'--candidate-freeze',args.candidateFreezePath,'--candidate-freeze-sha256',args.candidateFreezeSha256], { encoding:'utf8' });
  assert.equal(result.status, 0, result.stderr); assert.equal(JSON.parse(result.stdout).prepared, true);
});
privateTest('API snapshots the exact external pin/path tuple before asynchronous reads', async t => {
  for (const allFields of [false, true]) {
    const f = await fixture(t), args = await f.seal(), original = { ...args };
    const pending = prep.prepareGitWorkflowInput(args);
    args.contractSha256 = 'f'.repeat(64);
    if (allFields) { args.contractPath = path.join(f.directory, 'missing-contract'); args.candidateFreezePath = path.join(f.directory, 'missing-freeze'); args.candidateFreezeSha256 = 'e'.repeat(64); }
    const summary = await pending, retained = await fs.readFile(f.contract.outputPath), payload = JSON.parse(retained);
    assert.equal(summary.payloadSha256, hash(retained)); assert.equal(payload.provenance.contractSha256, original.contractSha256);
    assert.equal(payload.provenance.candidateFreezeSha256, original.candidateFreezeSha256);
  }
  const f = await fixture(t), args = await f.seal(); let getterCalls = 0;
  Object.defineProperty(args, 'candidateFreezeSha256', { enumerable: true, get() { getterCalls++; return 'a'.repeat(64); } });
  await assert.rejects(prep.prepareGitWorkflowInput(args), { code: 'GIT_PREP_ARGUMENTS' }); assert.equal(getterCalls, 0); await noOutput(f);
});
privateTest('retained output bytes are verified after sync, not merely their length or in-memory digest', async t => {
  const f = await fixture(t), args = await f.seal(), open = fs.open;
  fs.open = async function(file, ...words) {
    const handle = await open.call(this, file, ...words);
    if (file === f.contract.outputPath) { const sync = handle.sync.bind(handle); handle.sync = async () => { await sync(); const bytes = await fs.readFile(file); bytes[0] = '['.charCodeAt(0); await fs.writeFile(file, bytes); }; }
    return handle;
  };
  try { await assert.rejects(prep.prepareGitWorkflowInput(args), { code: 'GIT_PREP_OUTPUT' }); } finally { fs.open = open; }
  await noOutput(f);
});
privateTest('output close failure remains categorical and removes only the operation-owned output', async t => {
  const f = await fixture(t), args = await f.seal(), open = fs.open; let closeAttempts = 0;
  fs.open = async function(file, ...words) {
    const handle = await open.call(this, file, ...words);
    if (file === f.contract.outputPath) { const close = handle.close.bind(handle); handle.close = async () => { closeAttempts++; await close(); throw Object.assign(new Error('INERT_PRIVATE_SENTINEL ' + file), { code: 'EIO' }); }; }
    return handle;
  };
  try { await assert.rejects(prep.prepareGitWorkflowInput(args), error => error.code === 'GIT_PREP_FAILED' && error.message === 'GIT_PREP_FAILED'); } finally { fs.open = open; }
  assert.ok(closeAttempts > 0); await noOutput(f);
});
privateTest('post-read close-time output mutation is not released under a stale retained hash', async t => {
  const f = await fixture(t), args = await f.seal(), open = fs.open; let changed = false;
  fs.open = async function(file, ...words) {
    const handle = await open.call(this, file, ...words);
    if (file === f.contract.outputPath) { const close = handle.close.bind(handle); handle.close = async () => { await close(); if (!changed) { changed = true; const bytes = await fs.readFile(file); bytes[0] = '['.charCodeAt(0); await fs.writeFile(file, bytes); await fs.utimes(file, new Date(), new Date(Date.now() + 5000)); } }; }
    return handle;
  };
  try { await assert.rejects(prep.prepareGitWorkflowInput(args), { code: 'GIT_PREP_OUTPUT' }); } finally { fs.open = open; }
  assert.equal(changed, true); await noOutput(f);
});
privateTest('close failure never deletes a replacement receipt with a different identity', async t => {
  const f = await fixture(t), args = await f.seal(), open = fs.open, replacement = await f.write('replacement.json', Buffer.from('inert replacement receipt'));
  let replaced = false;
  fs.open = async function(file, ...words) {
    const handle = await open.call(this, file, ...words);
    if (file === f.contract.outputPath) { const close = handle.close.bind(handle); handle.close = async () => { await close(); if (!replaced) { replaced = true; await fs.rename(replacement, file); } throw Object.assign(new Error('inert close error'), { code: 'EIO' }); }; }
    return handle;
  };
  try { await assert.rejects(prep.prepareGitWorkflowInput(args), { code: 'GIT_PREP_FAILED' }); } finally { fs.open = open; }
  assert.equal(await fs.readFile(f.contract.outputPath, 'utf8'), 'inert replacement receipt');
});
privateTest('owned-output cleanup failure is categorical and does not claim successful preparation', async t => {
  const f = await fixture(t), args = await f.seal(), open = fs.open, unlink = fs.unlink;
  fs.open = async function(file, ...words) { const handle = await open.call(this, file, ...words); if (file === f.contract.outputPath) handle.sync = async () => { throw new Error('inert write release failure'); }; return handle; };
  fs.unlink = async function(file, ...words) { if (file === f.contract.outputPath) throw Object.assign(new Error('INERT_PRIVATE_SENTINEL ' + file), { code: 'EACCES' }); return unlink.call(this, file, ...words); };
  try { await assert.rejects(prep.prepareGitWorkflowInput(args), error => error.code === 'GIT_PREP_CLEANUP' && error.message === 'GIT_PREP_CLEANUP'); } finally { fs.open = open; fs.unlink = unlink; }
  assert.equal((await fs.stat(f.contract.outputPath)).mode & 0o777, 0o600);
});

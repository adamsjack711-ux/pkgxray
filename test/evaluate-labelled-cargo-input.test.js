'use strict';
const test = require('node:test'), assert = require('node:assert/strict'), fs = require('node:fs/promises'), path = require('node:path'), os = require('node:os'), crypto = require('node:crypto');
const execFile = require('node:util').promisify(require('node:child_process').execFile);
const { evaluateLabelledCargoInput: evaluate, validateContract, workerResult, aggregate, runWorker, LIMITS } = require('../scripts/evaluate-labelled-cargo-input');
const hash = bytes => crypto.createHash('sha256').update(bytes).digest('hex'), posix = process.platform !== 'win32';
let candidateRoot, candidateRevision, candidateBuildId, candidateParent;
const repo = path.resolve(__dirname, '..');
test.before(async () => { if (!posix) return; candidateParent = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'pkgxray-eval-candidate-test-'))); candidateRoot = path.join(candidateParent, 'candidate'); await execFile('/usr/bin/git', ['-c', 'core.hooksPath=/dev/null', '-c', 'core.fsmonitor=false', '-C', repo, 'worktree', 'add', '--detach', candidateRoot, 'HEAD']); candidateRevision = (await execFile('/usr/bin/git', ['-C', candidateRoot, 'rev-parse', 'HEAD'])).stdout.trim(); candidateBuildId = require(path.join(candidateRoot, 'src/artifact')).BUILD_ID; });
test.after(async () => { if (!posix) return; await execFile('/usr/bin/git', ['-C', repo, 'worktree', 'remove', '--force', candidateRoot]); await fs.rm(candidateParent, { recursive: true, force: true }); });
function archive(files) {
  const chunks = [];
  for (const [name, value] of Object.entries(files)) { const body = Buffer.from(value), h = Buffer.alloc(512); h.write(name); h.write('0000600\0', 100); h.write('0000000\0', 108); h.write('0000000\0', 116); h.write(body.length.toString(8).padStart(11, '0') + '\0', 124); h.write('00000000000\0', 136); h.fill(32, 148, 156); h.write('0', 156); h.write('ustar\0', 257); h.write('00', 263); h.write('inert', 265); h.write('inert', 297); h.write(h.reduce((n, b) => n + b, 0).toString(8).padStart(6, '0') + '\0 ', 148); chunks.push(h, body, Buffer.alloc((512 - body.length % 512) % 512)); }
  return require('node:zlib').gzipSync(Buffer.concat([...chunks, Buffer.alloc(1024)]));
}
async function fixture(t, bodies = ['fn main() {}\n'], manifestText) {
  const directory = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'pkgxray-eval-fixture-'))); await fs.chmod(directory, 0o700); t.after(() => fs.rm(directory, { recursive: true, force: true }));
  const manifest = manifestText ?? '[package]\nname="inert"\nversion="1.2.3"\n', labelFilePath = path.join(directory, 'sealed-labels.bin'); await fs.writeFile(labelFilePath, 'OPAQUE_NON_JSON_PRIVATE_LABEL_BYTES', { mode: 0o600 });
  const cases = [];
  for (let i = 0; i < bodies.length; i++) { const bytes = archive({ 'inert-1.2.3/Cargo.toml': manifest, 'inert-1.2.3/build.rs': bodies[i] }), archivePath = path.join(directory, `opaque${i}.bin`); await fs.writeFile(archivePath, bytes, { mode: 0o600 }); cases.push({ caseId: `inert-${i}`, name: 'inert', version: '1.2.3', archivePath, archiveSha256: hash(bytes), archiveBytes: bytes.length, preparedPayloadPath: path.join(directory, `prepared${i}.json`), preparedPayloadSha256: '', resultPath: path.join(directory, `result${i}.json`) }); }
  const freeze = { schemaVersion: 1, kind: 'frozen-cargo-source-evaluation-candidate', candidateRoot, candidateRevision, candidateBuildId, selectionReceiptSha256: 'c'.repeat(64), cases: cases.map(c => ({ caseId: c.caseId, archivePath: c.archivePath, archiveSha256: c.archiveSha256, archiveBytes: c.archiveBytes })) };
  const candidateFreezePath = path.join(directory, 'freeze.json'), fb = Buffer.from(JSON.stringify(freeze)); await fs.writeFile(candidateFreezePath, fb, { mode: 0o600 });
  for (const [i, c] of cases.entries()) { const sources = [{ relativePath: 'Cargo.toml', text: manifest }, { relativePath: 'build.rs', text: bodies[i] }].map(s => ({ ...s, bytes: Buffer.byteLength(s.text), rawSha256: hash(Buffer.from(s.text)), utf8BomPresent: s.text.startsWith('\ufeff') })); const payload = { schemaVersion: 1, kind: 'private-original-cargo-source-preparation', provenance: { archiveSha256: c.archiveSha256, archiveBytes: c.archiveBytes, name: c.name, version: c.version, candidateFreezeSha256: hash(fb), candidateRevision, candidateBuildId, selectionReceiptSha256: 'c'.repeat(64) }, sources, omissions: [], labelsPending: true, analysisPerformed: false }; const b = Buffer.from(JSON.stringify(payload)); await fs.writeFile(c.preparedPayloadPath, b, { mode: 0o600 }); c.preparedPayloadSha256 = hash(b); }
  const contract = { schemaVersion: 1, kind: 'approved-frozen-cargo-sdk-evaluation-only', candidateFreezeSha256: hash(fb), selectionReceiptSha256: 'c'.repeat(64), candidateRevision, candidateBuildId, labelFilePath, labelFileSha256: hash(Buffer.from('OPAQUE_NON_JSON_PRIVATE_LABEL_BYTES')), workspaceParent: directory, receiptPath: path.join(directory, 'receipt.json'), cases };
  const contractPath = path.join(directory, 'contract.json'); async function options() { const b = Buffer.from(JSON.stringify(contract)); await fs.writeFile(contractPath, b, { mode: 0o600 }); return { contractPath, contractSha256: hash(b), candidateFreezePath, candidateFreezeSha256: hash(fb), candidateRoot }; }
  return { directory, contract, cases, freeze, options };
}
test('actual clean frozen SDK scans an inert original artifact, privately preserves full result and never parses opaque labels', { skip: !posix }, async t => {
  const f = await fixture(t, ['fn main(){let s=::std::fs::read_to_string("inert.txt").unwrap();::std::println!("{}",s);}\n']);
  const result = await evaluate(await f.options()), receipt = JSON.parse(await fs.readFile(f.contract.receiptPath));
  assert.equal(result.results, 1, JSON.stringify(receipt)); assert.equal(result.sdkInvoked, 1); assert.equal(result.sdkReturned, 1); assert.equal(result.originalBodyCaptured, 1); assert.equal(result.originalArchiveVerified, 1); assert.equal(result.identityMatched, 1); assert.equal(result.labelsUnsealed, false); assert.equal(result.accuracyComputed, false);
  const raw = JSON.parse(await fs.readFile(f.cases[0].resultPath)); assert.equal(raw.installationApproval, false); assert.equal(raw.assessment.installationAuthorized, false); assert.equal(Object.hasOwn(raw, 'jevReview'), false); assert.equal(raw.sourceFiles['cargo/inert@1.2.3/build.rs'].includes('read_to_string'), true); assert.equal(receipt.rows[0].overlapFiles, 2); assert.equal(receipt.globalError, null);
  assert.equal(JSON.stringify(result).includes('inert.txt'), false); assert.equal(JSON.stringify(result).includes('PRIVATE_LABEL'), false); assert.equal((await fs.stat(f.cases[0].resultPath)).mode & 0o777, 0o600); assert.equal((await fs.readdir(f.directory)).some(n => n.startsWith('pkgxray-cargo-eval')), false);
});
test('all frozen cases remain in denominator when one pin fails before SDK and another returns an actual result', { skip: !posix }, async t => {
  const f = await fixture(t, ['fn main(){}', 'fn main(){}']); await fs.appendFile(f.cases[0].archivePath, 'changed');
  const result = await evaluate(await f.options()), receipt = JSON.parse(await fs.readFile(f.contract.receiptPath));
  assert.equal(result.selected, 2); assert.equal(result.errors, 1); assert.equal(result.results, 1); assert.equal(result.sdkInvoked, 1); assert.equal(result.sdkReturned, 1); assert.deepEqual(receipt.rows.map(r => r.caseId), ['inert-0', 'inert-1']); assert.equal(receipt.rows[0].error, 'EVAL_ARCHIVE_PIN'); assert.equal(receipt.labelBeforeVerified, true); assert.equal(receipt.labelAfterVerified, true); assert.equal(receipt.candidateBeforeVerified, true); assert.equal(receipt.candidateAfterVerified, true);
  await assert.rejects(fs.lstat(f.cases[0].resultPath), { code: 'ENOENT' });
});
test('BOM text mismatch retains full returned SDK report and comparison error without source normalization', { skip: !posix }, async t => {
  const f = await fixture(t, ['\ufefffn main(){}']); const result = await evaluate(await f.options()), receipt = JSON.parse(await fs.readFile(f.contract.receiptPath));
  assert.equal(result.errors, 1); assert.equal(result.sdkReturned, 1); assert.equal(receipt.rows[0].error, 'EVAL_SOURCE_TEXT_MISMATCH'); assert.ok(receipt.rows[0].resultSha256); assert.deepEqual(receipt.rows[0].sourceComparison.mismatchingFiles, ['build.rs']); const actual = JSON.parse(await fs.readFile(f.cases[0].resultPath)); assert.equal(actual.sourceFiles['cargo/inert@1.2.3/build.rs'].startsWith('\ufeff'), false);
});
test('unsupported Rust remains a returned bounded report with source captured and abstention visible', { skip: !posix }, async t => {
  const f = await fixture(t, ['fn main(){unknown_foreign();}']); const result = await evaluate(await f.options()), receipt = JSON.parse(await fs.readFile(f.contract.receiptPath)); assert.equal(result.results, 1); assert.equal(result.originalBodyCaptured, 1); assert.ok(receipt.rows[0].rustAbstained >= 1); assert.equal(receipt.rows[0].status, 'result');
});
test('prepared omissions and actual unannotated files are retained explicitly', { skip: !posix }, async t => {
  const f = await fixture(t), item = f.cases[0], payload = JSON.parse(await fs.readFile(item.preparedPayloadPath)); payload.sources = payload.sources.filter(s => s.relativePath !== 'build.rs'); payload.omissions = [{ relativePath: 'build.rs', status: 'non-text-selection' }]; const bytes = Buffer.from(JSON.stringify(payload)); await fs.writeFile(item.preparedPayloadPath, bytes); item.preparedPayloadSha256 = hash(bytes);
  const result = await evaluate(await f.options()), receipt = JSON.parse(await fs.readFile(f.contract.receiptPath)); assert.equal(result.results, 1); assert.equal(receipt.rows[0].unannotatedFiles, 1); assert.equal(receipt.rows[0].preparedOmissions, 1); assert.deepEqual(receipt.rows[0].sourceComparison.unannotatedFiles, ['build.rs']); assert.deepEqual(receipt.rows[0].sourceComparison.preparedOmissions, payload.omissions);
});
test('label pin failure leaves every selected case not run and pre-existing result paths are preserved', { skip: !posix }, async t => {
  const f = await fixture(t, ['fn main(){}', 'fn main(){}']); f.contract.labelFileSha256 = '0'.repeat(64); const result = await evaluate(await f.options()), receipt = JSON.parse(await fs.readFile(f.contract.receiptPath)); assert.equal(result.notRun, 2); assert.equal(result.sdkInvoked, 0); assert.equal(receipt.globalError, 'EVAL_LABEL_PIN');
  const g = await fixture(t); await fs.writeFile(g.cases[0].resultPath, 'existing', { mode: 0o600 }); const held = await evaluate(await g.options()); assert.equal(held.notRun, 1); assert.equal(await fs.readFile(g.cases[0].resultPath, 'utf8'), 'existing');
});
test('prepared metadata paths and bytes are checked as data before actual SDK invocation', { skip: !posix }, async t => {
  for (const mutation of [p => { p.sources[1].relativePath = '../outside.rs'; }, p => { p.sources[1].text = 'different'; }, p => { p.provenance.archiveSha256 = '0'.repeat(64); }]) {
    const f = await fixture(t), item = f.cases[0], payload = JSON.parse(await fs.readFile(item.preparedPayloadPath)); mutation(payload); const bytes = Buffer.from(JSON.stringify(payload)); await fs.writeFile(item.preparedPayloadPath, bytes); item.preparedPayloadSha256 = hash(bytes); const result = await evaluate(await f.options()); assert.equal(result.errors, 1); assert.equal(result.sdkInvoked, 0); await assert.rejects(fs.lstat(item.resultPath), { code: 'ENOENT' });
  }
});
test('fixed worker scalar projection rejects poisoned source/path fields and aggregate has no per-case source or labels', () => {
  const good = { status: 'result', error: null, sdkInvoked: true, sdkReturned: true, originalArchiveVerified: true, identityMatched: true, originalSourceFilesCaptured: 2, overlapFiles: 2, missingPreparedFiles: 0, unannotatedFiles: 0, preparedOmissions: 0, rustMatched: 0, rustAnalyzed: 1, rustAbstained: 0, rustBudget: 0, verdict: 'review', rawResultReady: true };
  assert.deepEqual(workerResult(good), good);
  for (const poisoned of [{ ...good, source: 'PRIVATE_SOURCE' }, { ...good, verdict: 'PRIVATE_SOURCE' }, { ...good, overlapFiles: 'PRIVATE_PATH' }]) assert.throws(() => workerResult(poisoned));
  const result = aggregate([{ ...good, caseId: 'PRIVATE_ID', text: 'PRIVATE_SOURCE', label: 'PRIVATE_LABEL' }], 'a'.repeat(64)); assert.equal(JSON.stringify(result).includes('PRIVATE'), false); assert.equal(result.returnedReportVerdicts.review, 1); assert.equal(result.accuracyComputed, false);
});
test('internal worker cannot run from raw job JSON without trusted nonce preload', { skip: !posix }, async t => {
  const f = await fixture(t), job = path.join(f.directory, 'job.json'); await fs.writeFile(job, JSON.stringify({ options: await f.options(), deadline: Number.MAX_SAFE_INTEGER }), { mode: 0o600 });
  await assert.rejects(execFile(process.execPath, [require.resolve('../scripts/evaluate-labelled-cargo-input'), '--worker', job]), e => { assert.equal(e.stdout, ''); assert.equal(e.stderr, 'EVAL_INTERNAL\n'); return true; }); await assert.rejects(fs.lstat(f.cases[0].resultPath), { code: 'ENOENT' });
});
test('own detached process-group watchdog stops a trusted inert descendant and poisoned worker output is rejected', { skip: !posix }, async t => {
  const f = await fixture(t), driver = path.join(f.directory, 'timeout.cjs'), marker = path.join(f.directory, 'heartbeat'); const descendant = `const fs=require('node:fs');setInterval(()=>fs.appendFileSync(${JSON.stringify(marker)},'x'),10);`;
  await fs.writeFile(driver, `require('node:child_process').spawn(process.execPath,['-e',${JSON.stringify(descendant)}],{stdio:'inherit'});setInterval(()=>{},1000);`, { mode: 0o600 }); await assert.rejects(runWorker([driver], { PATH: '/usr/bin:/bin' }, Date.now() + 350), e => e.code === 'EVAL_DEADLINE'); const before = await fs.readFile(marker, 'utf8'); await new Promise(resolve => setTimeout(resolve, 80)); assert.equal(await fs.readFile(marker, 'utf8'), before);
  await fs.writeFile(driver, 'process.stdout.write(JSON.stringify({text:"PRIVATE_SOURCE"}));'); await assert.rejects(runWorker([driver], { PATH: '/usr/bin:/bin' }, Date.now() + 2000), e => e.code === 'EVAL_WORKER_RESULT' && !e.message.includes('PRIVATE'));
});
test('a Cargo.lock-only SDK report is retained without claiming original body analysis or matched identity', { skip: !posix }, async t => {
  const f = await fixture(t, ['fn main(){}'], '[package]\nname="different"\nversion="1.2.3"\n'); const result = await evaluate(await f.options()), receipt = JSON.parse(await fs.readFile(f.contract.receiptPath));
  assert.equal(result.results, 1); assert.equal(result.sdkReturned, 1); assert.equal(result.originalArchiveVerified, 1); assert.equal(result.identityMatched, 0); assert.equal(result.originalBodyCaptured, 0); assert.equal(receipt.rows[0].originalSourceFilesCaptured, 0); assert.equal(receipt.rows[0].missingPreparedFiles, 2); const actual = JSON.parse(await fs.readFile(f.cases[0].resultPath)); assert.deepEqual(Object.keys(actual.sourceFiles), ['Cargo.lock']);
});
test('raw SDK result cap never supplies a fabricated or truncated report', () => {
  const { serializeResult } = require('../scripts/evaluate-labelled-cargo-input'); assert.equal(JSON.parse(serializeResult({ report: { verdict: 'review' } })).report.verdict, 'review'); assert.throws(() => serializeResult({ sourceFiles: { inert: 'x'.repeat(LIMITS.resultBytes) } }), e => e.code === 'EVAL_RESULT_CAP');
});
test('caught network attempts in a trusted inert candidate wrapper invalidate the case while preserving actual SDK result', { skip: !posix }, async t => {
  const f = await fixture(t, ['\ufefffn main(){}']), wrapped = path.join(f.directory, 'trusted-candidate'); await execFile('/usr/bin/git', ['-c', 'core.hooksPath=/dev/null', '-C', repo, 'worktree', 'add', '--detach', wrapped, 'HEAD']); t.after(() => execFile('/usr/bin/git', ['-C', repo, 'worktree', 'remove', '--force', wrapped]));
  const file = path.join(wrapped, 'src/surface-scans.js'), original = await fs.readFile(file, 'utf8'); await fs.writeFile(file, original.replace('async function scanLocalSurface(surface, targetPath, options = {}) {', 'async function scanLocalSurface(surface, targetPath, options = {}) { try { require("node:https").get("https://not-contacted.invalid/"); } catch {}'));
  await execFile('/usr/bin/git', ['-c', 'core.hooksPath=/dev/null', '-c', 'commit.gpgSign=false', '-c', 'user.name=Inert fixture', '-c', 'user.email=inert@example.invalid', '-C', wrapped, 'commit', '-am', 'Add trusted inert boundary probe']);
  const rev = (await execFile('/usr/bin/git', ['-C', wrapped, 'rev-parse', 'HEAD'])).stdout.trim(), build = require(path.join(wrapped, 'src/artifact')).BUILD_ID;
  f.freeze.candidateRoot = wrapped; f.freeze.candidateRevision = rev; f.freeze.candidateBuildId = build; const freezePath = path.join(f.directory, 'freeze.json'), fb = Buffer.from(JSON.stringify(f.freeze)); await fs.writeFile(freezePath, fb);
  f.contract.candidateRevision = rev; f.contract.candidateBuildId = build; f.contract.candidateFreezeSha256 = hash(fb);
  for (const item of f.cases) { const p = JSON.parse(await fs.readFile(item.preparedPayloadPath)); p.provenance.candidateRevision = rev; p.provenance.candidateBuildId = build; p.provenance.candidateFreezeSha256 = hash(fb); const bytes = Buffer.from(JSON.stringify(p)); await fs.writeFile(item.preparedPayloadPath, bytes); item.preparedPayloadSha256 = hash(bytes); }
  const cb = Buffer.from(JSON.stringify(f.contract)), contractPath = path.join(f.directory, 'contract.json'); await fs.writeFile(contractPath, cb, { mode: 0o600 });
  const result = await evaluate({ contractPath, contractSha256: hash(cb), candidateFreezePath: freezePath, candidateFreezeSha256: hash(fb), candidateRoot: wrapped }), receipt = JSON.parse(await fs.readFile(f.contract.receiptPath)); assert.equal(result.errors, 1); assert.equal(result.sdkReturned, 1); assert.equal(receipt.rows[0].error, 'EVAL_BOUNDARY_ATTEMPT'); assert.equal(receipt.rows[0].deniedAttemptCount, 1); assert.equal(receipt.rows[0].trustedTarCommands, 2); assert.equal(receipt.rows[0].trustedPermissionCommands, 1); assert.ok(receipt.rows[0].validationErrors.includes('EVAL_SOURCE_TEXT_MISMATCH')); assert.ok(receipt.rows[0].resultSha256); assert.equal(JSON.parse(await fs.readFile(f.cases[0].resultPath)).report.verdict, 'review');
});
test('post-evaluation label seal change invalidates run without rewriting actual returned reports or verdicts', { skip: !posix }, async t => {
  const f = await fixture(t); let changed = false, mutation;
  const timer = setInterval(() => { if (changed) return; fs.readdir(f.directory).then(entries => { if (!changed && entries.some(name => name.startsWith('pkgxray-cargo-evaluation-'))) { changed = true; mutation = fs.writeFile(f.contract.labelFilePath, 'CHANGED_OPAQUE_LABEL_BYTES'); } }).catch(() => {}); }, 5);
  let result; try { result = await evaluate(await f.options()); } finally { clearInterval(timer); if (mutation) await mutation; }
  assert.equal(changed, true); assert.equal(result.runIntegrityVerified, false); assert.equal(result.globalError, 'EVAL_LABEL_CHANGED'); assert.equal(result.results, 1); assert.equal(result.validResults, 0); assert.equal(result.returnedReportVerdicts.review, 1); assert.equal(result.validEvaluationVerdicts.review, 0);
  const receipt = JSON.parse(await fs.readFile(f.contract.receiptPath)); assert.equal(receipt.rows[0].status, 'result'); assert.equal(receipt.rows[0].evaluationValid, false); assert.equal(receipt.rows[0].invalidatedByGlobalError, true); assert.ok(receipt.rows[0].resultSha256); assert.equal(receipt.labelSemanticsParsed, false); assert.equal(receipt.labelsUnsealed, false);
});
test('pure contract schema rejects callback/module/options injection and unknown runtime counts stay unknown', () => {
  const c = { schemaVersion: 1, kind: 'approved-frozen-cargo-sdk-evaluation-only', candidateFreezeSha256: 'a'.repeat(64), selectionReceiptSha256: 'b'.repeat(64), candidateRevision: 'c'.repeat(40), candidateBuildId: 'd'.repeat(64), labelFilePath: path.resolve('labels'), labelFileSha256: 'e'.repeat(64), workspaceParent: path.resolve('private'), receiptPath: path.resolve('receipt'), cases: [{ caseId: 'inert', name: 'inert', version: '1.2.3', archivePath: path.resolve('archive'), archiveSha256: 'f'.repeat(64), archiveBytes: 10, preparedPayloadPath: path.resolve('prepared'), preparedPayloadSha256: '0'.repeat(64), resultPath: path.resolve('result') }] };
  assert.equal(validateContract(c), c);
  for (const bad of [{ ...c, callback: 'target' }, { ...c, cases: [{ ...c.cases[0], module: 'target' }] }, { ...c, cases: [c.cases[0], c.cases[0]] }, { ...c, cases: [{ ...c.cases[0], resultPath: c.labelFilePath }] }]) assert.throws(() => validateContract(bad));
  const result = aggregate([{ status: 'error', sdkInvoked: null, sdkReturned: null, verdict: 'unknown', deniedAttemptCount: null, trustedTarCommands: null, trustedPermissionCommands: null }], 'a'.repeat(64), null, true); assert.equal(result.sdkInvocationUnknown, 1); assert.equal(result.sdkReturnUnknown, 1); assert.equal(result.boundaryCountsUnknownCases, 1); assert.equal(result.deniedAttemptCount, null); assert.equal(result.trustedTarCommands, null); assert.equal(result.trustedPermissionCommands, null); assert.equal(result.validResults, 0);
});

async function linkedFixture(f) {
  const prepFreeze = { ...f.freeze, cases: f.cases.map(c => ({ archivePath: c.archivePath, archiveSha256: c.archiveSha256, sourceBodiesOpened: false, labelsPending: true })) };
  const freezePath = path.join(f.directory, 'preparation-freeze.json'), pb = Buffer.from(JSON.stringify(prepFreeze)); await fs.writeFile(freezePath, pb, { mode: 0o600 });
  const contracts = [];
  for (const item of f.cases) {
    const c = { schemaVersion: 1, kind: 'approved-source-preparation-only', archivePath: item.archivePath, archiveSha256: item.archiveSha256, name: item.name, version: item.version, outputPath: item.preparedPayloadPath, workspaceParent: f.directory, selectionReceiptSha256: f.contract.selectionReceiptSha256, candidateFreezeSha256: hash(pb) };
    const file = path.join(f.directory, item.caseId + '-preparation-contract.json'), bytes = Buffer.from(JSON.stringify(c)); await fs.writeFile(file, bytes, { mode: 0o600 }); contracts.push({ caseId: item.caseId, path: file, sha256: hash(bytes) });
    const payload = JSON.parse(await fs.readFile(item.preparedPayloadPath)); payload.provenance.candidateFreezeSha256 = hash(pb); const raw = Buffer.from(JSON.stringify(payload)); await fs.writeFile(item.preparedPayloadPath, raw); item.preparedPayloadSha256 = hash(raw);
  }
  f.contract.preparation = { freezePath, freezeSha256: hash(pb), contracts };
  f.freeze.preparationFreeze = { path: freezePath, sha256: hash(pb) };
  f.freeze.cases = f.cases.map(c => ({ ...c }));
  const fb = Buffer.from(JSON.stringify(f.freeze)), candidateFreezePath = path.join(f.directory, 'freeze.json'); await fs.writeFile(candidateFreezePath, fb); f.contract.candidateFreezeSha256 = hash(fb);
  f.options = async () => { const bytes = Buffer.from(JSON.stringify(f.contract)), contractPath = path.join(f.directory, 'contract.json'); await fs.writeFile(contractPath, bytes, { mode: 0o600 }); return { contractPath, contractSha256: hash(bytes), candidateFreezePath, candidateFreezeSha256: hash(fb), candidateRoot }; };
  return { prepFreeze, contracts, freezePath };
}
test('explicit dual-freeze link preserves original preparation provenance and legacy path remains separate', { skip: !posix }, async t => {
  const f = await fixture(t); await linkedFixture(f); const result = await evaluate(await f.options()); assert.equal(result.validResults, 1); assert.equal(result.sdkReturned, 1);
  const receipt = JSON.parse(await fs.readFile(f.contract.receiptPath)); assert.equal(receipt.rows[0].retentionComplete, true); assert.equal(receipt.rows[0].rawRetentionStatus, 'retained'); assert.equal(receipt.rows[0].workspacePreserved, false);
});
test('dual-freeze mismatches fail closed before SDK and missing link never silently falls back', { skip: !posix }, async t => {
  const { preparationMetadata } = require('../scripts/evaluate-labelled-cargo-input');
  const f = await fixture(t); const { prepFreeze, freezePath, contracts } = await linkedFixture(f);
  for (const field of ['candidateRevision', 'candidateBuildId', 'selectionReceiptSha256', 'candidateRoot']) {
    const bad = { ...prepFreeze, [field]: 'wrong' }, bytes = Buffer.from(JSON.stringify(bad)); await fs.writeFile(freezePath, bytes); const c = { ...f.contract, preparation: { ...f.contract.preparation, freezeSha256: hash(bytes) } }, freeze = { ...f.freeze, preparationFreeze: { path: freezePath, sha256: hash(bytes) } };
    await assert.rejects(preparationMetadata(c, freeze, Date.now() + 2000), e => e.code === 'EVAL_PREPARATION_LINK');
  }
  await fs.writeFile(freezePath, JSON.stringify(prepFreeze));
  for (const field of ['name', 'version', 'archiveSha256', 'archivePath', 'archiveBytes', 'preparedPayloadPath', 'preparedPayloadSha256']) {
    const c = { ...f.contract, cases: [{ ...f.cases[0], [field]: field === 'archiveBytes' ? 999 : 'wrong' }] };
    // archiveBytes is checked by the SDK freeze comparison in metadata, before any worker.
    if (field === 'archiveBytes') { const bytes = Buffer.from(JSON.stringify(c)), contractPath = path.join(f.directory, 'bad-contract.json'); await fs.writeFile(contractPath, bytes, { mode: 0o600 }); const options = await f.options(); await assert.rejects(evaluate({ ...options, contractPath, contractSha256: hash(bytes) }), e => e.code === 'EVAL_FREEZE'); }
    else await assert.rejects(preparationMetadata(c, f.freeze, Date.now() + 2000));
  }
  const without = { ...f.contract }; delete without.preparation; await assert.rejects(preparationMetadata(without, f.freeze, Date.now() + 2000), e => e.code === 'EVAL_PREPARATION_LINK');
  const badPin = { ...f.contract, preparation: { ...f.contract.preparation, contracts: [{ ...contracts[0], sha256: '0'.repeat(64) }] } }; await assert.rejects(preparationMetadata(badPin, f.freeze, Date.now() + 2000), e => e.code === 'EVAL_PREPARATION_PIN');
  await assert.rejects(fs.lstat(f.cases[0].resultPath), { code: 'ENOENT' });
});
test('actual payload must retain its original preparation-freeze digest, not the derived SDK freeze', { skip: !posix }, async t => {
  const f = await fixture(t); await linkedFixture(f); const item = f.cases[0], payload = JSON.parse(await fs.readFile(item.preparedPayloadPath)); payload.provenance.candidateFreezeSha256 = f.contract.candidateFreezeSha256; const bytes = Buffer.from(JSON.stringify(payload)); await fs.writeFile(item.preparedPayloadPath, bytes); item.preparedPayloadSha256 = hash(bytes);
  f.freeze.cases[0].preparedPayloadSha256 = item.preparedPayloadSha256;
  const fb = Buffer.from(JSON.stringify(f.freeze)), candidateFreezePath = path.join(f.directory, 'freeze.json'); await fs.writeFile(candidateFreezePath, fb); f.contract.candidateFreezeSha256 = hash(fb); const cb = Buffer.from(JSON.stringify(f.contract)), contractPath = path.join(f.directory, 'contract.json'); await fs.writeFile(contractPath, cb, { mode: 0o600 });
  const result = await evaluate({ contractPath, contractSha256: hash(cb), candidateFreezePath, candidateFreezeSha256: hash(fb), candidateRoot }); assert.equal(result.sdkInvoked, 0); assert.equal(result.errors, 1);
});
test('post-reap raw retention works after execution deadline and teardown uncertainty preserves evidence', { skip: !posix }, async t => {
  const { retainCase } = require('../scripts/evaluate-labelled-cargo-input'); const f = await fixture(t), item = f.cases[0];
  const raw = Buffer.from(JSON.stringify({ report: { verdict: 'review' }, sourceFiles: {} })), root = path.join(f.directory, 'owned-case'); await fs.mkdir(root, { mode: 0o700 });
  await fs.writeFile(path.join(root, 'raw-result.json'), raw, { mode: 0o600 }); await fs.writeFile(path.join(root, 'raw-ready.json'), JSON.stringify({ sha256: hash(raw), bytes: raw.length }), { mode: 0o600 });
  const capture = { stdout: Buffer.from('partial counters'), stderr: Buffer.from('deadline'), directChildClosed: true, processGroupGone: true, code: null, signal: 'SIGKILL' }, row = { status: 'error', error: 'EVAL_DEADLINE', sdkInvoked: null, sdkReturned: null };
  await retainCase(root, item, row, capture, Date.now() + 30000); assert.equal(row.rawRetentionStatus, 'retained'); assert.equal(row.sdkReturned, true); assert.equal(row.verdict, 'review'); assert.deepEqual(await fs.readFile(item.resultPath), raw);
  const g = await fixture(t), uncertain = { ...capture, processGroupGone: false }; await assert.rejects(retainCase(root, g.cases[0], {}, uncertain, Date.now() + 30000), e => e.code === 'EVAL_TEARDOWN'); assert.deepEqual(await fs.readFile(path.join(root, 'raw-result.json')), raw); assert.equal(await fs.readFile(g.cases[0].resultPath + '.worker-stderr', 'utf8'), 'deadline');
});
test('cleanup failure preserves owned workspace and invalidates the row without discarding returned report', { skip: !posix }, async t => {
  const f = await fixture(t), original = fs.rm;
  const mocked = t.mock.method(fs, 'rm', async (file, options) => { if (path.basename(file).startsWith('pkgxray-cargo-evaluation-')) throw Object.assign(new Error('owned inert cleanup failure'), { code: 'EACCES' }); return original(file, options); });
  let result; try { result = await evaluate(await f.options()); } finally { mocked.mock.restore(); }
  const receipt = JSON.parse(await fs.readFile(f.contract.receiptPath)), row = receipt.rows[0]; assert.equal(result.validResults, 0); assert.equal(result.sdkReturned, 1); assert.equal(row.error, 'EVAL_CLEANUP'); assert.equal(row.workspacePreserved, true); assert.equal((await fs.stat(row.preservedWorkspace)).isDirectory(), true); assert.ok(row.resultSha256); assert.equal(JSON.parse(await fs.readFile(f.cases[0].resultPath)).report.verdict, 'review');
});
test('actual timed-out inert worker retains capped pipes and completed raw result under a fresh retention window', { skip: !posix }, async t => {
  const { retainCase } = require('../scripts/evaluate-labelled-cargo-input'), f = await fixture(t), item = f.cases[0], root = path.join(f.directory, 'timeout-owned'); await fs.mkdir(root, { mode: 0o700 });
  const raw = JSON.stringify({ report: { verdict: 'review' }, sourceFiles: {} }), driver = path.join(root, 'inert.cjs');
  await fs.writeFile(driver, `const fs=require('node:fs');fs.writeFileSync(${JSON.stringify(path.join(root, 'raw-result.json'))},${JSON.stringify(raw)},{mode:0o600});fs.writeFileSync(${JSON.stringify(path.join(root, 'raw-ready.json'))},${JSON.stringify(JSON.stringify({ sha256: hash(Buffer.from(raw)), bytes: Buffer.byteLength(raw) }))},{mode:0o600});process.stdout.write('inert-progress');setInterval(()=>{},1000);`, { mode: 0o600 });
  let failure; try { await runWorker([driver], { PATH: '/usr/bin:/bin' }, Date.now() + 350); } catch (error) { failure = error; }
  assert.equal(failure.code, 'EVAL_DEADLINE'); assert.equal(failure.workerCapture.processGroupGone, true); assert.equal(failure.workerCapture.stdout.toString(), 'inert-progress');
  const row = { status: 'error', error: failure.code, sdkReturned: null }; await retainCase(root, item, row, failure.workerCapture, Date.now() + 30000); assert.equal(row.sdkReturned, true); assert.equal(row.rawRetentionStatus, 'retained'); assert.equal(row.verdict, 'review'); assert.equal(await fs.readFile(item.resultPath, 'utf8'), raw);
});
test('failed raw-output publication preserves complete scratch report and marks retention invalid', { skip: !posix }, async t => {
  const f = await fixture(t), original = fs.open;
  const mocked = t.mock.method(fs, 'open', async (file, ...args) => { if (file === f.cases[0].resultPath) throw Object.assign(new Error('inert publication failure'), { code: 'EACCES' }); return original(file, ...args); });
  let result; try { result = await evaluate(await f.options()); } finally { mocked.mock.restore(); }
  const receipt = JSON.parse(await fs.readFile(f.contract.receiptPath)), row = receipt.rows[0]; assert.equal(result.validResults, 0); assert.equal(result.sdkReturned, 1); assert.equal(row.workspacePreserved, true); assert.equal(row.retentionComplete, false); assert.equal(row.rawRetentionStatus, 'failed-or-unknown'); assert.equal(JSON.parse(await fs.readFile(path.join(row.preservedWorkspace, 'raw-result.json'))).report.verdict, 'review'); assert.equal((await fs.stat(path.join(row.preservedWorkspace, 'raw-ready.json'))).isFile(), true); await assert.rejects(fs.lstat(f.cases[0].resultPath), { code: 'ENOENT' });
});
test('a closed worker with an ignored-stdio descendant actively kills its owned group or reports fatal teardown uncertainty', { skip: !posix }, async t => {
  const f = await fixture(t), driver = path.join(f.directory, 'closed-owner.cjs'), marker = path.join(f.directory, 'owned-pids.json');
  const row = { status: 'result', error: null, sdkInvoked: false, sdkReturned: false, originalArchiveVerified: false, identityMatched: false, originalSourceFilesCaptured: 0, overlapFiles: 0, missingPreparedFiles: 0, unannotatedFiles: 0, preparedOmissions: 0, rustMatched: null, rustAnalyzed: null, rustAbstained: null, rustBudget: null, verdict: 'unknown', rawResultReady: false };
  await fs.writeFile(driver, `const child=require('node:child_process').spawn(process.execPath,['-e','setInterval(()=>{},1000)'],{stdio:'ignore'});child.unref();require('node:fs').writeFileSync(${JSON.stringify(marker)},JSON.stringify({owner:process.pid,descendant:child.pid}));process.stdout.write(${JSON.stringify(JSON.stringify(row))});`, { mode: 0o600 });
  const original = process.kill, signals = [], mocked = t.mock.method(process, 'kill', (pid, signal) => { signals.push({ pid, signal }); return original(pid, signal); }); let result, failure;
  try { result = await runWorker([driver], { PATH: '/usr/bin:/bin' }, Date.now() + 2000); } catch (error) { failure = error; } finally { mocked.mock.restore(); }
  const pids = JSON.parse(await fs.readFile(marker));
  try {
    assert.ok(signals.some(s => s.pid === -pids.owner && s.signal === 'SIGKILL'));
    if (failure) { assert.equal(failure.code, 'EVAL_TEARDOWN'); assert.equal(failure.workerCapture.processGroupGone, false); }
    else { assert.equal(result.workerCapture.processGroupGone, true); assert.throws(() => process.kill(pids.descendant, 0), e => e.code === 'ESRCH'); }
    // Some hosts leave a killed orphan as a zombie until PID1 reaps it: this is
    // an honest fatal-unknown terminal, never a successful teardown claim.
    try { process.kill(pids.descendant, 0); const state = (await execFile('/bin/ps', ['-o', 'stat=', '-p', String(pids.descendant)])).stdout.trim(); assert.ok(failure && state.startsWith('Z'), state); } catch (error) { if (error.code !== 'ESRCH' && error.code !== 1) throw error; }
  } finally { try { process.kill(pids.descendant, 'SIGKILL'); } catch {} }
});

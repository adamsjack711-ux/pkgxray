'use strict';
const test = require('node:test'), assert = require('node:assert/strict');
const fs = require('node:fs/promises'), os = require('node:os'), path = require('node:path'), crypto = require('node:crypto');
const { summarize, validateSelection, validateAcquisitions, parseArgs, readPinned } = require('../scripts/summarize-labelled-corpus');
const h = char => char.repeat(64), revision = 'a'.repeat(40);
function fixture() {
  const git = char => ({ kind: 'git', repository: 'example/action', revision: char.repeat(40) });
  const crate = name => ({ kind: 'crate', name, version: '1.0.0', archiveSha256: h('c') });
  const row = (id, surface, familyId, partition, label, labelScope, sourceIdentity) => ({ id, surface, familyId, partition, label, labelScope, sourceIdentity, exposure: partition === 'reserved' ? 'metadata-only' : 'previously-observed', primaryEvidenceSha256: h('e') });
  const selection = { schemaVersion: 1, cohortId: 'inert-corpus', cases: [
    row('direct', 'actions', 'dev-action', 'development', 'malicious', 'direct-source', git('a')),
    row('carrier', 'rust-go', 'dev-carrier', 'development', 'malicious', 'dependency-carrier', crate('carrier')),
    row('missing', 'rust-go', 'dev-missing', 'development', 'malicious', 'metadata-only', { kind: 'crate', name: 'missing', version: null, archiveSha256: null }),
    row('reserved', 'actions', 'reserved-action', 'reserved', 'malicious', 'direct-source', git('b')),
    row('control', 'rust-go', 'control-family', 'control', 'unlabelled', 'unlabelled-control', { ...crate('control'), archiveSha256: h('d') })
  ] };
  const pins = { selectionSha256: h('1'), acquisitionSha256: h('2'), baselineSha256: h('3'), runContractSha256: h('4') };
  const acquisitions = { schemaVersion: 1, selectionSha256: pins.selectionSha256, cases: selection.cases.map((item, index) => ({ id: item.id, status: item.id === 'missing' ? 'unavailable' : item.id === 'reserved' ? 'sealed' : 'available', reason: item.id === 'missing' ? 'version-unresolved' : item.id === 'reserved' ? 'reserved-sealed' : 'none', sourceIdentity: item.sourceIdentity, ...(!['missing', 'reserved'].includes(item.id) ? { snapshotSha256: String(index + 5).repeat(64) } : {}), verificationReceiptSha256: h('f') })) };
  const scan = (id, verdict) => { const selected = selection.cases.find(row => row.id === id), acquired = acquisitions.cases.find(row => row.id === id); return { id, surface: selected.surface, expectedLabel: selected.label, expectedSourceSha256: acquired.snapshotSha256, observedSourceSha256: acquired.snapshotSha256, pinStatus: 'matched', status: 'scanned', verdict, installationAuthorized: false, coverage: { complete: false, scannedFiles: 4, skippedFiles: 0, truncatedFiles: 0, limitationCount: 2 } }; };
  const report = { mode: 'offline-snapshot-scan', sourceRevision: revision, scannerBuildId: h('a'), startedAt: '2026-01-02T00:00:00Z', sourceContentReturned: false, packageCodeExecuted: false, networkRequested: false, jevRequested: false, artifactVerificationRequested: false, rows: [scan('direct', 'review'), scan('carrier', 'block'), scan('control', 'block')] };
  const contract = { schemaVersion: 1, kind: 'development-baseline', selectionSha256: pins.selectionSha256, sourceRevision: revision, scannerBuildId: h('a'), sourceClean: true, frozenAt: '2026-01-01T00:00:00Z', provenanceReceiptSha256: h('b') };
  return { selection, acquisitions, report, contract, pins, scan };
}
test('labelled summary preserves selected/not-run counts and separates source, carrier and unlabelled outcomes', () => {
  const f = fixture(), { publicReport: result, privateRows } = summarize(f.selection, f.acquisitions, f.report, f.contract, f.pins);
  assert.equal(result.summary.selected, 5); assert.equal(result.summary.scanned, 3); assert.equal(result.summary.notRun, 2);
  assert.deepEqual(result.summary.verdicts, { safe: 0, review: 1, block: 2 });
  assert.equal(result.byLabelScope['direct-source'].verdicts.block, 0);
  assert.equal(result.byLabelScope['dependency-carrier'].verdicts.block, 1);
  assert.equal(result.byLabelScope['unlabelled-control'].verdicts.block, 1);
  assert.equal(result.accuracyMetrics, null); assert.equal(result.independentHoldoutClaimed, false);
  assert.equal(privateRows.length, 5); assert.ok(!Object.hasOwn(result, 'privateRows')); assert.ok(!JSON.stringify(result).includes('example/action'));
});
test('reserved results require a pre-existing frozen candidate and remain separate from development', () => {
  const f = fixture(), reserved = f.acquisitions.cases.find(row => row.id === 'reserved');
  reserved.status = 'available'; reserved.reason = 'none'; reserved.snapshotSha256 = h('b');
  f.report.rows = [f.scan('reserved', 'review')];
  assert.throws(() => summarize(f.selection, f.acquisitions, f.report, f.contract, f.pins), /reserved-result-before-candidate-freeze/);
  f.contract.kind = 'candidate-freeze';
  const result = summarize(f.selection, f.acquisitions, f.report, f.contract, f.pins).publicReport;
  assert.equal(result.byPartition.reserved.scanned, 1); assert.equal(result.byPartition.development.scanned, 0);
  f.contract.frozenAt = '2026-01-03T00:00:00Z';
  assert.throws(() => summarize(f.selection, f.acquisitions, f.report, f.contract, f.pins), /baseline-contract-mismatch/);
});
test('duplicate cases, family leakage and identical origins/snapshots across partitions are rejected', () => {
  const f = fixture(); f.selection.cases.push(f.selection.cases[0]); assert.throws(() => validateSelection(f.selection));
  const g = fixture(); g.selection.cases[3].familyId = g.selection.cases[0].familyId; assert.throws(() => validateSelection(g.selection), /family-crosses-partitions/);
  const k = fixture(); k.selection.cases[3].sourceIdentity = k.selection.cases[0].sourceIdentity; assert.throws(() => validateSelection(k.selection), /origin-crosses-partitions/);
  const j = fixture(); const reserved = j.acquisitions.cases[3]; reserved.status = 'available'; reserved.reason = 'none'; reserved.snapshotSha256 = j.acquisitions.cases[0].snapshotSha256;
  assert.throws(() => validateAcquisitions(j.acquisitions, j.selection, j.pins.selectionSha256), /snapshot-crosses-partitions/);
});
test('source substitution, unverified originals, missing rows and mismatched scan pins fail closed', () => {
  const f = fixture(); f.acquisitions.cases[0].sourceIdentity = { ...f.acquisitions.cases[0].sourceIdentity, revision: 'c'.repeat(40) };
  assert.throws(() => summarize(f.selection, f.acquisitions, f.report, f.contract, f.pins), /origin-substitution/);
  const g = fixture(); g.acquisitions.cases[2].status = 'available'; g.acquisitions.cases[2].reason = 'none'; g.acquisitions.cases[2].snapshotSha256 = h('0'); assert.throws(() => validateAcquisitions(g.acquisitions, g.selection, g.pins.selectionSha256), /unattested-available-source/);
  const k = fixture(); k.acquisitions.cases.pop(); assert.throws(() => validateAcquisitions(k.acquisitions, k.selection, k.pins.selectionSha256), /acquisition-selection-mismatch/);
  const j = fixture(); j.report.rows[0].observedSourceSha256 = h('0'); assert.throws(() => summarize(j.selection, j.acquisitions, j.report, j.contract, j.pins), /unbound-scanned-source/);
});
test('raw null provenance remains visible and unsafe evaluation receipts cannot become valid baselines', () => {
  const f = fixture(); f.report.sourceRevision = null;
  const result = summarize(f.selection, f.acquisitions, f.report, f.contract, f.pins).publicReport;
  assert.equal(result.rawReportSourceRevision, null); assert.equal(result.provenanceSource, 'separately-pinned-preflight');
  f.report.packageCodeExecuted = true; assert.throws(() => summarize(f.selection, f.acquisitions, f.report, f.contract, f.pins), /baseline-contract-mismatch/);
});
test('acquisition-only report never invents scans and preserves unresolved originals', () => {
  const f = fixture(), result = summarize(f.selection, f.acquisitions, null, null, f.pins).publicReport;
  assert.equal(result.summary.selected, 5); assert.equal(result.summary.scanned, 0); assert.equal(result.summary.notRun, 5);
  assert.equal(result.phase, 'acquisition-status-only'); assert.equal(result.scannerBuildId, null);
});
test('identity and provenance fields require primitive strings instead of regex-coerced arrays', () => {
  for (const field of ['repository', 'revision']) {
    const f = fixture(); f.selection.cases[0].sourceIdentity[field] = [f.selection.cases[0].sourceIdentity[field]];
    assert.throws(() => validateSelection(f.selection), /invalid-origin-identity/);
  }
  const g = fixture(); g.selection.cases[1].sourceIdentity.name = ['carrier']; assert.throws(() => validateSelection(g.selection), /invalid-origin-identity/);
  const k = fixture(); k.contract.sourceRevision = [revision]; k.report.sourceRevision = null;
  assert.throws(() => summarize(k.selection, k.acquisitions, k.report, k.contract, k.pins), /invalid-run-contract/);
});
test('reserved acquisition causes remain visible and imprecise counter sums become unknown', () => {
  const f = fixture(); f.acquisitions.cases[3].status = 'unavailable'; f.acquisitions.cases[3].reason = 'source-unavailable';
  const result = summarize(f.selection, f.acquisitions, null, null, f.pins);
  assert.equal(result.privateRows.find(row => row.id === 'reserved').reason, 'source-unavailable');
  f.report.rows[0].coverage.scannedFiles = Number.MAX_SAFE_INTEGER;
  f.report.rows[1].coverage.scannedFiles = 1;
  assert.equal(summarize(f.selection, f.acquisitions, f.report, f.contract, f.pins).publicReport.summary.coverageCounters.scannedFiles, null);
});
test('metadata reads require external exact hashes, private regular files and bounded no-clobber CLI inputs', async t => {
  const root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'pkgxray-labelled-meta-'))); t.after(() => fs.rm(root, { recursive: true, force: true }));
  const file = path.join(root, 'metadata.json'), bytes = Buffer.from('{"inert":true}\n'); await fs.writeFile(file, bytes, { mode: 0o600 });
  const digest = crypto.createHash('sha256').update(bytes).digest('hex');
  if (process.platform === 'win32') {
    await assert.rejects(readPinned(file, digest), /private-metadata-read-failed/);
  } else {
    assert.deepEqual(await readPinned(file, digest), { inert: true });
    await assert.rejects(readPinned(file, h('0')), /metadata-pin-mismatch/);
  }
  await fs.chmod(file, 0o644); await assert.rejects(readPinned(file, digest), /private-metadata-read-failed/);
  const basic = ['--selection', file, '--selection-sha256', digest, '--acquisitions', file, '--acquisitions-sha256', digest];
  assert.ok(parseArgs(basic)); assert.throws(() => parseArgs([...basic, '--baseline', file]), /evaluation-inputs-incomplete/);
  assert.throws(() => parseArgs([...basic, '--selection', file]), /invalid-arguments/);
});
test('actual metadata CLI runs with network and subprocess APIs denied and separates public/private output', async t => {
  const root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'pkgxray-labelled-cli-'))); t.after(() => fs.rm(root, { recursive: true, force: true }));
  const f = fixture();
  const selectionPin = crypto.createHash('sha256').update(JSON.stringify(f.selection)).digest('hex');
  f.acquisitions.selectionSha256 = selectionPin; f.contract.selectionSha256 = selectionPin;
  const args = [], pairs = [['selection', 'selection-sha256', f.selection], ['acquisitions', 'acquisitions-sha256', f.acquisitions], ['baseline', 'baseline-sha256', f.report], ['run-contract', 'run-contract-sha256', f.contract]];
  for (const [flag, pinFlag, value] of pairs) {
    const file = path.join(root, flag + '.json'), bytes = Buffer.from(JSON.stringify(value));
    await fs.writeFile(file, bytes, { mode: 0o600 }); args.push('--' + flag, file, '--' + pinFlag, crypto.createHash('sha256').update(bytes).digest('hex'));
  }
  const guard = path.join(root, 'deny-effects.cjs');
  await fs.writeFile(guard, `const deny=()=>process.exit(97);globalThis.fetch=deny;for(const [name,keys] of [['node:http',['request','get']],['node:https',['request','get']],['node:dns',['lookup','resolve']],['node:child_process',['spawn','exec','execFile','execFileSync','spawnSync','fork']]])for(const key of keys)require(name)[key]=deny;require('node:net').Socket.prototype.connect=deny;`);
  const script = path.resolve(__dirname, '../scripts/summarize-labelled-corpus.js'), full = path.join(root, 'private.json');
  const { spawnSync } = require('node:child_process');
  const child = spawnSync(process.execPath, ['--require', guard, script, ...args, '--private-output', full], { encoding: 'utf8', timeout: 5000, env: { PATH: '/usr/bin:/bin', HOME: root } });
  if (process.platform === 'win32') {
    assert.equal(child.status, 1, child.stderr);
    assert.deepEqual(JSON.parse(child.stderr), { error: 'private-output-directory-required' });
    assert.equal(child.stdout, '');
    await assert.rejects(fs.access(full));
    return; // The owned 0700/0600 operator output profile is POSIX.
  }
  assert.equal(child.status, 0, child.stderr); const report = JSON.parse(child.stdout);
  assert.equal(report.summary.selected, 5); assert.ok(!child.stdout.includes('example/action')); assert.equal(Object.hasOwn(report, 'privateRows'), false);
  assert.equal(JSON.parse(await fs.readFile(full, 'utf8')).privateRows.length, 5); assert.equal((await fs.stat(full)).mode & 0o777, 0o600);
  const collision = path.join(root, 'collision.json');
  const denied = spawnSync(process.execPath, [script, ...args, '--private-output', collision, '--output', collision], { encoding: 'utf8', timeout: 5000 });
  assert.equal(denied.status, 1); assert.match(denied.stderr, /public-private-output-collision/); await assert.rejects(fs.access(collision));
});

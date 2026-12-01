'use strict';
// Assertion/transport harness contracts only: no Rust SDK scan or compiler runs.
const test = require('node:test'), assert = require('node:assert/strict');
const crypto = require('node:crypto'), fs = require('node:fs/promises'), os = require('node:os'), path = require('node:path');
const helper = require('../scripts/packed-rust-build-script-smoke');
const { authorizationFor } = require('../src/approval-policy');
const { guardDecision, DEFAULTS } = require('../src/config');
const { mcpSmokeMode, mcpSmoke } = require('../scripts/validate-scanner-package');
const hash = text => crypto.createHash('sha256').update(text).digest('hex');
const decision = (report, coverage) => guardDecision(report, { policy: 'allow-review', config: DEFAULTS, sourceCoverage: coverage });
function rawResult() {
  // Build the real private ledger shape through the collector's pure role primitive.
  // The source-analysis fact below is contract data; no Rust analysis executes.
  const { createSourceRoleReferences, finishSourceRoleReferences } = require('../src/cargo-source-roles');
  const roles = createSourceRoleReferences(helper.MANIFEST, { manifestRead: { sha256: hash(helper.MANIFEST) },
    buildReferences: { references: [{ status: 'pending', target: 'build.rs' }] } });
  finishSourceRoleReferences(roles, new Map(Object.entries(helper.ORIGINALS).map(([file, text]) =>
    [file, { status: 'collected', sha256: hash(text), bytes: Buffer.byteLength(text) }])), helper.ORIGINALS);
  roles.references[0].flowStatus = 'linked';
  const result = { report: { verdict: 'review', findings: [{ category: 'rust-source-command-argument-launch-request', severity: 'medium',
    declaredSourceRole: 'cargo-build-main', sourceSHA256: hash(helper.SOURCE), manifestSHA256: hash(helper.MANIFEST), sourceOriginKind: 'stdlib-environment-value', environmentNameSha256: hash(helper.ARGUMENT_NAME),
    launchKind: 'status', programIdentityResolved: false, snippet: 'One standard-library environment value' },
    { category: 'incomplete-dependency-scan', severity: 'medium' }, { category: 'unsupported-behavior', severity: 'medium' }] },
    sourceFiles: { ...helper.ORIGINALS }, sourceCoverage: { complete: true, scannedFiles: 2, skippedFiles: 0, truncatedFiles: 0,
      scannedBytes: Buffer.byteLength(helper.SOURCE) + Buffer.byteLength(helper.MANIFEST),
      rustSourceSignals: { complete: false, controlFlow: { statusCounts: { matched: 1 } }, nativeBehaviorModeled: false, graphResolved: false }, cargoSourceRoles: roles },
    allowed: false, installationApproval: false, assessment: { installationAuthorized: false } };
  result.assessment.authorization = authorizationFor(result.report, { sourceCoverage: result.sourceCoverage });
  return result;
}
function publicResult(preview = false) {
  const { sourceFiles, ...result } = rawResult();
  result.sourceCoverage.cargoSourceRoles = require('../src/cargo-source-roles').publicCargoSourceRoles(result.sourceCoverage.cargoSourceRoles);
  result.report.findings[0].snippet = '<redacted>';
  result.sourceEvidence = { contentReturned: false, fileCount: 2 };
  if (preview) result.jevReview = { status: 'preview', advisoryOnly: true, contentReturned: false,
    excerptReferences: [{ file: 'build.rs', startOffset: 0, endOffset: helper.SOURCE.length, sha256: hash(helper.SOURCE) }] };
  return result;
}
test('inert fixture retains exact std aliases, OsString helper and unresolved program source without execution', async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'pkgxray-rust-harness-fixture-')); t.after(() => fs.rm(root, { recursive: true, force: true }));
  const fixture = await helper.createRustSourceFixture(path.join(root, 'selected'));
  assert.equal(await fs.readFile(path.join(fixture.selected, 'build.rs'), 'utf8'), helper.SOURCE);
  assert.equal(await fs.readFile(path.join(fixture.selected, 'Cargo.toml'), 'utf8'), helper.MANIFEST);
  assert.match(helper.SOURCE, /env as config/); assert.match(helper.SOURCE, /Command as Launch/);
  assert.match(helper.SOURCE, /relay\(value: OsString\)->OsString/); assert.match(helper.SOURCE, /Launch::new\(program\)\.arg\(item\)\.status\(\)/);
});
test('raw Rust assertions require private collected linked references and reject projected or incomplete shapes', () => {
  const raw = rawResult();
  assert.equal(Object.hasOwn(raw.sourceCoverage.cargoSourceRoles, 'flowCounts'), false);
  assert.equal(helper.assertRawRustSource(raw, authorizationFor), true);
  assert.throws(() => helper.assertRawRustSource(publicResult(), authorizationFor));
  assert.throws(() => helper.assertPublicRustSource(raw, authorizationFor, decision));
  for (const mutate of [row => delete row.sourceCoverage.cargoSourceRoles.references,
    row => row.sourceCoverage.cargoSourceRoles.references = [], row => row.sourceCoverage.cargoSourceRoles.references.push({}),
    row => row.sourceCoverage.cargoSourceRoles.references[0].flowStatus = 'no-link',
    row => row.sourceCoverage.cargoSourceRoles.references[0].status = 'partial',
    row => row.sourceCoverage.cargoSourceRoles.references[0].target = 'other.rs',
    row => row.sourceCoverage.cargoSourceRoles.references[0].role = 'cargo-proc-macro-function',
    row => row.sourceCoverage.cargoSourceRoles.references[0].capturedSHA256 = hash('different source'),
    row => row.sourceCoverage.cargoSourceRoles.references[0].capturedBytes++,
    row => row.sourceCoverage.cargoSourceRoles.references[0].manifestSHA256 = hash('different manifest'),
    row => row.sourceCoverage.cargoSourceRoles.manifestTextSHA256 = hash('different manifest')]) {
    const changed = rawResult(); mutate(changed); assert.throws(() => helper.assertRawRustSource(changed, authorizationFor));
  }
});
test('complete source capture remains distinct from partial behavior and both actual mandatory holds', () => {
  for (const make of [rawResult, publicResult]) {
    const row = make();
    assert.equal(row.sourceCoverage.complete, true); assert.equal(row.sourceCoverage.rustSourceSignals.complete, false);
    assert.deepEqual(row.assessment.authorization.mandatoryHoldReasons, ['incomplete-dependency-scan', 'unsupported-behavior']);
    for (const mutate of [x => x.sourceCoverage.complete = false, x => x.sourceCoverage.scannedFiles = 1,
      x => x.sourceCoverage.skippedFiles = 1, x => x.sourceCoverage.truncatedFiles = 1,
      x => x.sourceCoverage.rustSourceSignals.complete = true,
      x => { x.report.findings = x.report.findings.filter(f => f.category !== 'unsupported-behavior'); },
      x => { x.report.findings = x.report.findings.filter(f => f.category !== 'incomplete-dependency-scan'); },
      x => { x.report.findings.find(f => f.category === 'unsupported-behavior').category = 'incomplete-source-scan'; }]) {
      const changed = make(); mutate(changed);
      changed.assessment.authorization = authorizationFor(changed.report, { sourceCoverage: changed.sourceCoverage });
      assert.throws(() => helper.assertRustSourceState(changed, authorizationFor));
    }
  }
});
test('public Rust assertions reject missing semantics, resolved-program overclaims, stale policy and source leakage', () => {
  assert.equal(helper.assertPublicRustSource(publicResult(), authorizationFor, decision), true);
  assert.equal(helper.assertPublicRustSource(publicResult(true), authorizationFor, decision), true);
  for (const mutate of [
    row => row.report.findings = [], row => row.report.findings[0].sourceOriginKind = 'stdlib-whole-environment',
    row => row.report.findings[0].environmentNameSha256 = hash(helper.PROGRAM_NAME), row => row.report.findings[0].programIdentityResolved = true,
    row => row.report.findings[0].sourceSHA256 = hash('wrong source'), row => row.report.findings[0].manifestSHA256 = hash('wrong manifest'),
    row => row.report.findings[0].programSha256 = hash('invented-program'), row => row.report.findings[0].declaredSourceRole = 'cargo-proc-macro-function',
    row => row.sourceCoverage.rustSourceSignals.controlFlow.statusCounts.matched = 0,
    row => row.sourceCoverage.rustSourceSignals.nativeBehaviorModeled = true, row => row.sourceCoverage.rustSourceSignals.graphResolved = true,
    row => row.sourceCoverage.cargoSourceRoles.flowCounts.linked = 0, row => row.sourceCoverage.cargoSourceRoles.references = [],
    row => row.assessment.authorization.explicitOverride = true, row => row.assessment.authorization.mandatoryHoldReasons = [],
    row => row.allowed = true, row => row.assessment.installationAuthorized = true, row => row.installationApproval = true,
    row => row.sourceEvidence.contentReturned = true, row => row.sourceFiles = {}, row => row.extra = helper.MARKER,
    row => row.extra = helper.PROGRAM_NAME, row => row.extra = helper.ARGUMENT_NAME,
    row => row.jevReview.advisoryOnly = false, row => row.jevReview.excerptReferences[0].startOffset = -1,
    row => row.jevReview.excerptReferences[0].sha256 = '0'.repeat(64), row => row.jevReview.excerptReferences[0].file = 'invented.rs'
  ]) { const row = publicResult(true); mutate(row); assert.throws(() => helper.assertPublicRustSource(row, authorizationFor, decision)); }
  assert.throws(() => helper.assertPublicRustSource(publicResult(), authorizationFor, () => 'allow'));
});
test('SDK preview assertion requires full unchanged report, coverage, original bytes and exact original excerpts', () => {
  const plain = rawResult();
  const preview = structuredClone(plain); preview.jevReview = { status: 'preview', advisoryOnly: true, request: { state: { excerpts: [{ file: 'build.rs', text: helper.SOURCE }] } } };
  assert.equal(helper.assertSdkPreviewInvariant(plain, preview), true);
  for (const mutate of [row => row.report.findings[0].severity = 'high', row => row.report.extra = 'changed without verdict change',
    row => row.sourceCoverage.extra = 'changed', row => row.assessment.authorization.explicitOverride = true,
    row => row.sourceFiles['build.rs'] = helper.SOURCE + '// rewritten', row => row.jevReview.request.state.excerpts[0].text = 'rewritten',
    row => row.jevReview.request.state.excerpts[0].file = 'unknown.rs', row => row.jevReview.advisoryOnly = false]) {
    const changed = structuredClone(preview); mutate(changed); assert.throws(() => helper.assertSdkPreviewInvariant(plain, changed));
  }
});
test('Rust MCP preview rejects unrelated coverage-gap drift even with unchanged selected facts and authority', () => {
  const plain = publicResult(), preview = publicResult(true);
  assert.equal(helper.assertRustMcpCoverageInvariant(plain, preview), true);
  preview.sourceCoverage.unmodeledGapCount = 1;
  assert.deepEqual(preview.assessment.authorization, plain.assessment.authorization);
  assert.equal(helper.assertPublicRustSource(plain, authorizationFor, decision), true);
  assert.equal(helper.assertPublicRustSource(preview, authorizationFor, decision), true);
  assert.throws(() => helper.assertRustMcpCoverageInvariant(plain, preview), { code: 'packed-rust-build-script' });
  assert.throws(() => helper.assertRustMcpCoverageInvariant({}, {}), { code: 'packed-rust-build-script' });
});
test('sixth Rust MCP mode rejects wrong surfaces and any credential variables before child creation', async () => {
  assert.equal(mcpSmokeMode('rust-go', { mode: 'rust-build-script' }), 'rust-build-script');
  for (const surface of ['actions', 'skills', 'unknown']) assert.throws(() => mcpSmokeMode(surface, { mode: 'rust-build-script' }), { code: 'mcp-mode' });
  for (const env of [{}, { PKGXRAY_JEV_REVIEW: '0', TYPESAFE_API_KEY: '' }, { PKGXRAY_JEV_REVIEW: '0', PKGXRAY_JEV_KEY_FILE: '/inert/never-read' }]) {
    await assert.rejects(mcpSmoke('inert-never-spawned', [], env, '/inert', 'inert', 100, 'rust-go', [], 0, { mode: 'rust-build-script' }), { code: 'mcp-mode-env' });
  }
});
test('sixth keyless Rust MCP timeout closes the owned group including inherited descendant pipes', async t => {
  if (process.platform === 'win32') return t.skip();
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'pkgxray-rust-mcp-close-')); t.after(() => fs.rm(root, { recursive: true, force: true }));
  const cp = require('node:child_process'), original = cp.ChildProcess.prototype.spawn; let child, closed = false;
  cp.ChildProcess.prototype.spawn = function (...args) { const result = original.apply(this, args); child = this; child.once('close', () => { closed = true; }); return result; };
  const start = Date.now();
  try {
    const script = "require('node:child_process').spawn(process.execPath,['-e','setTimeout(()=>{},500)'],{stdio:['ignore',1,2]});setInterval(()=>{},1000);";
    await assert.rejects(mcpSmoke(path.resolve(__dirname, '../bin/mcp-server.js'), ['-e', script, '--'],
      { PATH: '/usr/bin:/bin', PKGXRAY_JEV_REVIEW: '0' }, root, 'inert-rust', 100, 'rust-go', [], 0, { mode: 'rust-build-script' }), { code: 'mcp-timeout' });
    assert.equal(closed, true); assert.equal(child.signalCode, 'SIGKILL'); assert.ok(Date.now() - start < 450);
    assert.throws(() => process.kill(child.pid, 0), { code: 'ESRCH' });
  } finally { cp.ChildProcess.prototype.spawn = original; if (child?.pid) try { process.kill(-child.pid, 'SIGKILL'); } catch {} }
});

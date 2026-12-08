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
function rawResult(source = helper.SOURCE, negative = false) {
  const originals = { 'Cargo.toml': helper.MANIFEST, 'build.rs': source };
  // Build the real private ledger shape through the collector's pure role primitive.
  // The source-analysis fact below is contract data; no Rust analysis executes.
  const { createSourceRoleReferences, finishSourceRoleReferences } = require('../src/cargo-source-roles');
  const roles = createSourceRoleReferences(helper.MANIFEST, { manifestRead: { sha256: hash(helper.MANIFEST) },
    buildReferences: { references: [{ status: 'pending', target: 'build.rs' }] } });
  finishSourceRoleReferences(roles, new Map(Object.entries(originals).map(([file, text]) =>
    [file, { status: 'collected', sha256: hash(text), bytes: Buffer.byteLength(text) }])), originals);
  roles.references[0].flowStatus = negative ? 'abstained' : 'linked';
  const common = { severity: 'medium', declaredSourceRole: 'cargo-build-main', sourceSHA256: hash(source), manifestSHA256: hash(helper.MANIFEST), sourceOriginKind: 'stdlib-environment-value', snippet: 'One standard-library environment value' };
  const command = (name, launchKind) => ({ ...common, category: 'rust-source-command-argument-launch-request', sinkKind: 'command-argument-launch-request', environmentNameSha256: hash(name), launchKind, programIdentityResolved: false });
  const facts = negative ? [] : [command(helper.ARGUMENT_NAME, 'status'), command(helper.RESULT_ARGUMENT_NAME, 'output'),
    { ...common, category: 'rust-source-file-write-request', sinkKind: 'file-write-request', environmentNameSha256: hash(helper.RESULT_ARGUMENT_NAME), destinationPathnameSha256: hash(helper.DESTINATION) }];
  const result = { report: { verdict: 'review', findings: [...facts,
    { category: 'incomplete-dependency-scan', severity: 'medium' }, { category: 'unsupported-behavior', severity: 'medium' }] },
    sourceFiles: originals, sourceCoverage: { complete: true, scannedFiles: 2, skippedFiles: 0, truncatedFiles: 0,
      scannedBytes: Buffer.byteLength(source) + Buffer.byteLength(helper.MANIFEST),
      rustSourceSignals: { complete: false, statusCounts: { [negative ? 'abstained' : 'matched']: 1 }, controlFlow: { statusCounts: { [negative ? 'abstained' : 'matched']: 1 } }, nativeBehaviorModeled: false, graphResolved: false }, cargoSourceRoles: roles },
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
  assert.match(helper.SOURCE, /config::var\(/); assert.match(helper.SOURCE, /borrow_text\(value: &str\)->String/);
  assert.match(helper.SOURCE, /pending\.is_ok\(\)/); assert.match(helper.SOURCE, /error\.is_err\(\)/);
  assert.match(helper.SOURCE, /Launch::new\(&text_program\)\.arg\(\"inert-fixed-argument\"\)\.spawn\(\)/);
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
test('both argument facts and the separate content-write fact are mandatory without program/control/destination taint', () => {
  for (const make of [rawResult, publicResult]) for (const mutate of [
    row => row.report.findings.splice(1, 1), row => row.report.findings.splice(2, 1),
    row => row.report.findings.push({ ...row.report.findings[1] }),
    row => row.report.findings[1].environmentNameSha256 = hash(helper.RESULT_PROGRAM_NAME),
    row => row.report.findings[1].environmentNameSha256 = hash(helper.CONTROL_NAME),
    row => row.report.findings[1].environmentNameSha256 = hash(helper.ERROR_ARGUMENT_NAME),
    row => row.report.findings[1].launchKind = 'spawn',
    row => row.report.findings[2].environmentNameSha256 = hash(helper.DESTINATION_NAME),
    row => row.report.findings[2].destinationPathnameSha256 = hash(helper.RESULT_ARGUMENT_NAME),
    row => row.report.findings[2].programIdentityResolved = false,
    row => row.report.findings[2].sinkKind = 'command-argument-launch-request',
    row => row.report.findings[2].sourceOriginKind = 'stdlib-whole-environment'
  ]) { const changed = make(); mutate(changed); assert.throws(() => helper.assertRustSourceState(changed, authorizationFor)); }
});
test('negative whole-unit abstentions bind actual source/role and reject fabricated payload or authorization', () => {
  for (const source of Object.values(helper.NEGATIVE_SOURCES)) {
    assert.equal(helper.assertNegativeRustSource(rawResult(source, true), source, authorizationFor), true);
    for (const mutate of [
      row => row.report.findings.push(rawResult().report.findings[0]),
      row => row.sourceCoverage.cargoSourceRoles.references[0].flowStatus = 'linked',
      row => row.sourceCoverage.cargoSourceRoles.references[0].capturedSHA256 = hash('other'),
      row => row.sourceCoverage.rustSourceSignals.controlFlow.statusCounts.abstained = 0,
      row => row.sourceFiles['build.rs'] = source + '// changed',
      row => row.sourceCoverage.complete = false, row => row.installationApproval = true
    ]) { const changed = rawResult(source, true); mutate(changed); assert.throws(() => helper.assertNegativeRustSource(changed, source, authorizationFor)); }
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
  for (const marker of helper.PRIVATE_MARKERS) {
    const row = publicResult(); row.extra = marker; assert.throws(() => helper.assertPublicRustSource(row, authorizationFor, decision));
  }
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
function parseLinuxProcessStat(raw, expectedPid) {
  // comm may contain spaces and parentheses; fields after the final ") " start with state.
  const end = raw.lastIndexOf(') ');
  assert.ok(end > 0 && raw.startsWith(`${expectedPid} (`), 'valid proc PID and comm envelope');
  const fields = raw.slice(end + 2).trim().split(/\s+/);
  assert.ok(fields.length >= 3 && /^[A-Za-z]$/.test(fields[0]), 'valid proc process state');
  const ppid = Number(fields[1]), pgid = Number(fields[2]);
  assert.ok(Number.isSafeInteger(ppid) && ppid >= 0 && Number.isSafeInteger(pgid) && pgid >= 0, 'valid proc parent and group');
  return { pid: expectedPid, ppid, pgid, state: fields[0] };
}
test('Linux process stat parsing preserves comm parentheses and rejects malformed identities', () => {
  assert.deepEqual(parseLinuxProcessStat('123 (owned (child) name)) Z 1 122 0 0\n', 123), { pid: 123, ppid: 1, pgid: 122, state: 'Z' });
  assert.throws(() => parseLinuxProcessStat('124 (child) S 1 122', 123));
  assert.throws(() => parseLinuxProcessStat('123 (child) S invalid 122', 123));
  assert.deepEqual(parseLinuxProcessStat('123 (kernel thread) S 0 0', 123), { pid: 123, ppid: 0, pgid: 0, state: 'S' });
  assert.throws(() => parseLinuxProcessStat('123 (child) S 1 -1', 123));
  assert.throws(() => parseLinuxProcessStat('123 (child) S 1 invalid', 123));
});
async function teardownProcessSnapshot(execFile) {
  if (process.platform === 'linux') {
    const deadline = Date.now() + 3000, rows = [];
    for (const name of await fs.readdir('/proc')) {
      assert.ok(Date.now() < deadline, 'bounded proc process observation');
      if (!/^[1-9][0-9]*$/.test(name)) continue;
      try {
        const raw = await fs.readFile(`/proc/${name}/stat`, 'utf8');
        assert.ok(Buffer.byteLength(raw) <= 65536, 'bounded proc stat record');
        rows.push(parseLinuxProcessStat(raw, Number(name)));
      } catch (error) {
        // A process may exit between enumeration and read; permission/parser errors are failures.
        if (!['ENOENT', 'ESRCH'].includes(error.code)) throw error;
      }
    }
    return rows;
  }
  const { stdout } = await execFile('/bin/ps', ['-eo', 'pid=,ppid=,pgid=,stat='], { timeout: 3000, maxBuffer: 1024 * 1024 });
  return stdout.trim().split('\n').filter(Boolean).map(line => {
    const [pid, ppid, pgid, state] = line.trim().split(/\s+/); return { pid: Number(pid), ppid: Number(ppid), pgid: Number(pgid), state };
  });
}
test('sixth keyless Rust MCP timeout terminates an acknowledged long-lived descendant group', { timeout: 20000 }, async t => {
  if (process.platform === 'win32') return t.skip();
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'pkgxray-rust-mcp-close-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const cp = require('node:child_process'), execFile = require('node:util').promisify(cp.execFile);
  const original = cp.ChildProcess.prototype.spawn;
  const nonce = crypto.randomBytes(16).toString('hex'), ready = path.join(root, 'descendant-ready.json');
  let child, closed = false, acknowledged, expectedTimeout, terminationVerified = false;
  cp.ChildProcess.prototype.spawn = function (...args) {
    const result = original.apply(this, args); child = this; child.once('close', () => { closed = true; }); return result;
  };
  try {
    const descendant = `const fs=require('node:fs');fs.writeFileSync(${JSON.stringify(ready + '.pending')},JSON.stringify({nonce:${JSON.stringify(nonce)},direct:process.ppid,descendant:process.pid}),{flag:'wx',mode:0o600});fs.renameSync(${JSON.stringify(ready + '.pending')},${JSON.stringify(ready)});setInterval(()=>{},1000);`;
    const script = `require('node:child_process').spawn(process.execPath,['-e',${JSON.stringify(descendant)}],{stdio:['ignore',1,2]});setInterval(()=>{},1000);`;
    try {
      expectedTimeout = assert.rejects(mcpSmoke(path.resolve(__dirname, '../bin/mcp-server.js'), ['-e', script, '--'],
        { PATH: '/usr/bin:/bin', PKGXRAY_JEV_REVIEW: '0' }, root, 'inert-rust', 5000, 'rust-go', [], 0, { mode: 'rust-build-script' }), { code: 'mcp-timeout' });
      // Attach a handler now; a startup failure must not become an unhandled rejection during readiness polling.
      expectedTimeout.catch(() => {});
    } finally { cp.ChildProcess.prototype.spawn = original; }
    const readyDeadline = Date.now() + 4000;
    while (Date.now() < readyDeadline) {
      try { acknowledged = JSON.parse(await fs.readFile(ready, 'utf8')); break; }
      catch (error) { if (error.code !== 'ENOENT') throw error; }
      await new Promise(resolve => setTimeout(resolve, 10));
    }
    assert.ok(acknowledged, 'the actual descendant must acknowledge startup before timeout');
    assert.equal(acknowledged.nonce, nonce); assert.equal(acknowledged.direct, child.pid);
    assert.equal(closed, false); assert.equal(child.signalCode, null);
    assert.ok(Number.isSafeInteger(acknowledged.descendant) && acknowledged.descendant > 1 && acknowledged.descendant !== child.pid);
    assert.doesNotThrow(() => process.kill(acknowledged.descendant, 0), 'acknowledged descendant is alive before owned teardown');
    await expectedTimeout;
    assert.equal(closed, true); assert.equal(child.signalCode, 'SIGKILL');
    assert.throws(() => process.kill(child.pid, 0), { code: 'ESRCH' });
    const processes = await teardownProcessSnapshot(execFile);
    const group = processes.filter(row => row.pgid === child.pid);
    const remaining = processes.find(row => row.pid === acknowledged.descendant);
    if (remaining) {
      assert.equal(remaining.pgid, child.pid);
      assert.ok(remaining.state.startsWith('Z'), 'a retained orphan PID must be a killed zombie, never a live descendant');
      assert.ok(group.every(row => row.pid === acknowledged.descendant && row.state.startsWith('Z')));
      t.diagnostic('Owned descendant killed; orphan zombie still awaits host PID1 reaping. Group absence is not claimed.');
    } else {
      assert.throws(() => process.kill(acknowledged.descendant, 0), { code: 'ESRCH' });
      assert.equal(group.length, 0);
      assert.throws(() => process.kill(-child.pid, 0), { code: 'ESRCH' });
      t.diagnostic('Acknowledged descendant and owned process group are absent after teardown.');
    }
    terminationVerified = true;
  } finally {
    cp.ChildProcess.prototype.spawn = original;
    if (!terminationVerified && child?.pid) try { process.kill(-child.pid, 'SIGKILL'); } catch (error) { if (error.code !== 'ESRCH') throw error; }
    if (expectedTimeout) await expectedTimeout.catch(() => {});
  }
});

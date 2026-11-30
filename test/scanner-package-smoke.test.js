'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const os = require('node:os');
const { EventEmitter } = require('node:events');
const { PassThrough } = require('node:stream');
const { parseArgs, runSmoke, runBoundedCommand, verifyRuntimeModules, assertRedacted, assertPreviewInvariant, assertWorkflowSecretMcp, assertWorkflowSecretMcpEnvironment, mcpSmokeMode, offlineGuardSource, MODULES } = require('../scripts/validate-scanner-package');
test('inherited worker boundary still logs caught attempts after SDK offline initialization', async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'pkgxray-pack-guard-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const guard = path.join(root, 'guard.cjs'), denied = path.join(root, 'denied.log');
  const worker = path.join(root, 'worker.cjs'), driver = path.join(root, 'driver.cjs');
  await fs.writeFile(guard, offlineGuardSource(denied));
  await fs.writeFile(worker, `require(${JSON.stringify(path.resolve(__dirname, '../src/vsix/offline.js'))}).denyExternalEffects();\n(async()=>{for(const call of [()=>fetch('https://example.invalid/inert'),()=>require('node:child_process').execFileSync('inert-never-run'),()=>require('node:dns').promises.lookup('example.invalid')]){try{await call()}catch{}}})().catch(()=>{process.exitCode=1});\n`);
  await fs.writeFile(driver, `const {Worker}=require('node:worker_threads');new Worker(${JSON.stringify(worker)}).on('error',()=>{process.exitCode=1}).on('exit',code=>{process.exitCode=code});\n`);
  const result = await runBoundedCommand(process.execPath, ['--require', guard, driver], { cwd: root, env: { PATH: process.env.PATH, HOME: root, TMPDIR: root }, timeoutMs: 10000 });
  assert.equal(result.code, 0);
  assert.equal(await fs.readFile(denied, 'utf8'), 'denied\ndenied\ndenied\n');
});
test('dry plan requires explicit run and argument parser rejects ambiguous input', async () => {
  assert.deepEqual(parseArgs([]), { run: false });
  assert.equal((await runSmoke()).mode, 'plan');
  assert.equal(parseArgs(['--run']).run, true);
  for (const args of [['--run', '--run'], ['--unknown'], ['--output'], ['--output', 'result.json']]) assert.throws(() => parseArgs(args));
});
test('all expanded-surface runtime modules must be regular shipped files', async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'pkgxray-pack-test-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  assert.ok(MODULES.includes('src/cargo-toml-identity.js'));
  assert.ok(MODULES.includes('src/cargo-source-references.js'));
  assert.ok(MODULES.includes('src/go-artifacts.js'));
  assert.ok(MODULES.includes('src/go-source-signals.js'));
  assert.ok(MODULES.includes('src/rust-source-signals.js'));
  assert.ok(MODULES.includes('src/shell-stage-signals.js'));
  assert.ok(MODULES.includes('src/git-object-proof.js'));
  assert.ok(MODULES.includes('src/actions-artifact.js'));
  assert.ok(MODULES.includes('src/actions-large-entrypoints.js'));
  assert.ok(MODULES.includes('src/actions-composite-scripts.js'));
  await assert.rejects(verifyRuntimeModules(root), { code: 'missing-runtime-module' });
  for (const module of MODULES) { await fs.mkdir(path.dirname(path.join(root, module)), { recursive: true }); await fs.writeFile(path.join(root, module), ''); }
  assert.deepEqual(await verifyRuntimeModules(root), MODULES);
  await fs.unlink(path.join(root, MODULES[0])); await fs.symlink(path.join(root, MODULES[1]), path.join(root, MODULES[0]));
  await assert.rejects(verifyRuntimeModules(root), { code: 'invalid-runtime-module' });
});
function fakeChild() { const child = new EventEmitter(); child.stdout = new PassThrough(); child.stderr = new PassThrough(); child.killed = false; child.kill = () => { child.killed = true; }; return child; }
test('bounded subprocess terminates stalled children without returning their output', async () => {
  const child = fakeChild();
  const result = runBoundedCommand('trusted-node', [], { spawnImpl: () => child, timeoutMs: 10 });
  child.stderr.write('private-error-marker');
  await assert.rejects(result, error => error.code === 'subprocess-timeout' && !error.message.includes('private-error-marker'));
  assert.equal(child.killed, true);
});
test('output cap kills child and does not include captured source in errors', async () => {
  const child = fakeChild();
  const result = runBoundedCommand('trusted-node', [], { spawnImpl: () => child, maxBytes: 8 });
  child.stdout.write('private-source-marker');
  await assert.rejects(result, { code: 'subprocess-output-limit' }); assert.equal(child.killed, true);
});
test('normal bounded command returns status and isolates stdout from stderr', async () => {
  const child = fakeChild();
  const result = runBoundedCommand('trusted-node', [], { spawnImpl: () => child });
  child.stdout.write('{}'); child.stderr.write('diagnostic'); child.emit('close', 3, null);
  assert.deepEqual(await result, { code: 3, signal: null, stdout: '{}', stderr: 'diagnostic' });
});
test('redaction assertion checks raw MCP envelope, nested fields and coverage claim', () => {
  const good = { result: { structuredContent: { sourceEvidence: { contentReturned: false }, report: { verdict: 'review' } }, content: [{ text: 'safe summary' }] } };
  assert.equal(assertRedacted(good, 'private-marker').report.verdict, 'review');
  assertRedacted({ ...good, redacted: { snippet: '<redacted>', sourceText: '<redacted>', excerpt: '<redacted>', content: '<redacted>' } }, 'private-marker');
  for (const key of ['snippet', 'sourceText', 'excerpt', 'content']) {
    for (const value of ['raw source', '<redacted> plus raw source', ' <redacted>']) assert.throws(() => assertRedacted({ ...good, extra: { [key]: value } }, 'private-marker'));
  }
  for (const bad of [ {}, { result: { structuredContent: { sourceEvidence: { contentReturned: true } } } }, { ...good, extra: 'private-marker' }, { ...good, extra: { nested: { snippet: 'hidden' } } } ]) assert.throws(() => assertRedacted(bad, 'private-marker'));
});
test('packed preview checks reject static changes and installation authority even at an unchanged verdict', () => {
  const base = { report: { verdict: 'review', findings: [{ category: 'inert', severity: 'medium' }] },
    assessment: { authorization: { mandatoryHoldReasons: ['incomplete-source-scan'], explicitOverride: false }, installationAuthorized: false },
    allowed: false, installationApproval: false };
  const preview = { ...structuredClone(base), jevReview: { status: 'preview' } };
  assert.doesNotThrow(() => assertPreviewInvariant(base, preview));
  for (const mutate of [
    row => row.report.findings.pop(), row => row.assessment.authorization.explicitOverride = true,
    row => row.assessment.installationAuthorized = true, row => row.allowed = true,
    row => row.installationApproval = true, row => delete row.assessment.authorization,
    row => row.jevReview.status = 'completed'
  ]) { const changed = structuredClone(preview); mutate(changed); assert.throws(() => assertPreviewInvariant(base, changed), { code: 'mcp-jev-static-authority' }); }
});

test('packed MCP fixture modes reject invalid and mismatched harness options', () => {
  assert.equal(mcpSmokeMode('skills'), 'skills'); assert.equal(mcpSmokeMode('actions'), 'shell-stage');
  assert.equal(mcpSmokeMode('actions', {mode:'workflow-secret'}), 'workflow-secret');
  for (const [surface, options] of [['unknown', {}], ['actions', {mode:'skills'}], ['skills', {mode:'workflow-secret'}], ['actions', {mode:'untrusted'}], ['actions', {mode:'workflow-secret', proof:{}}], ['actions', null], ['actions', []]]) assert.throws(() => mcpSmokeMode(surface, options), {code:'mcp-mode'});
});
test('workflow secret MCP assertions require fresh policy, medium fact, exact coverage and no install authority', () => {
  const { authorizationFor } = require('../src/approval-policy');
  const base = { sourceCoverage:{complete:false,workflowSecretFlows:{matchedChains:1,secretAvailabilityResolved:false,runtimeBindingsVerified:false,executionObserved:false}}, report:{verdict:'review',findings:[{category:'actions-secret-context-request-template',severity:'medium'}]}, allowed:false,installationApproval:false,assessment:{installationAuthorized:false} };
  base.assessment.authorization = authorizationFor(base.report,{sourceCoverage:base.sourceCoverage});
  assert.doesNotThrow(() => assertWorkflowSecretMcp(base, authorizationFor));
  for (const mutate of [row=>row.sourceCoverage.workflowSecretFlows.matchedChains=0,row=>row.sourceCoverage.workflowSecretFlows.secretAvailabilityResolved=true,row=>row.sourceCoverage.workflowSecretFlows.runtimeBindingsVerified=true,row=>row.sourceCoverage.workflowSecretFlows.executionObserved=true,row=>row.report.findings[0].severity='high',row=>row.report.findings=[],row=>row.allowed=true,row=>row.installationApproval=true,row=>row.assessment.installationAuthorized=true,row=>row.assessment.authorization.explicitOverride=true]) {
    const changed=structuredClone(base);mutate(changed);assert.throws(()=>assertWorkflowSecretMcp(changed,authorizationFor),{code:'mcp-workflow-secret'});
  }
});

test('workflow secret MCP child requires absent key and key-file environment before spawning', () => {
  assert.equal(assertWorkflowSecretMcpEnvironment({PKGXRAY_JEV_REVIEW:'0'}), true);
  for (const env of [{}, {PKGXRAY_JEV_REVIEW:'1'}, {PKGXRAY_JEV_REVIEW:'0',TYPESAFE_API_KEY:'test-only'}, {PKGXRAY_JEV_REVIEW:'0',TYPESAFE_API_KEY:''}, {PKGXRAY_JEV_REVIEW:'0',PKGXRAY_JEV_KEY_FILE:'/inert/never-read'}, Object.assign(Object.create({TYPESAFE_API_KEY:'inherited-test-only'}),{PKGXRAY_JEV_REVIEW:'0'})]) assert.throws(() => assertWorkflowSecretMcpEnvironment(env), {code:'mcp-mode-env'});
});

test('workflow source boundary MCP mode requires keyless env and actions surface', async () => {
  const { mcpSmoke } = require('../scripts/validate-scanner-package');
  assert.equal(mcpSmokeMode('actions', { mode: 'workflow-source-boundary' }), 'workflow-source-boundary');
  assert.throws(() => mcpSmokeMode('skills', { mode: 'workflow-source-boundary' }), { code: 'mcp-mode' });
  for (const env of [{ PKGXRAY_JEV_REVIEW: '0', TYPESAFE_API_KEY: '' }, { PKGXRAY_JEV_REVIEW: '0', PKGXRAY_JEV_KEY_FILE: '/inert/never-read' }]) {
    await assert.rejects(mcpSmoke('inert-never-spawned', [], env, '/inert', 'inert', 100, 'actions', [], 0,
      { mode: 'workflow-source-boundary' }), { code: 'mcp-mode-env' });
  }
});

test('workflow source boundary public assertions require exclusion, retained normal source and fresh holds', () => {
  const { assertPublicSourceBoundary, NORMAL, LINKED, normalText } = require('../scripts/packed-actions-source-boundary-smoke');
  const { authorizationFor } = require('../src/approval-policy');
  const base = { sourceCoverage: { complete: false, scannedFiles: 1, skippedFiles: 1, workflowFiles: [NORMAL], reasons: [`${LINKED}: linked or non-regular workflow was omitted`] },
    sourceEvidence: { contentReturned: false, fileCount: 1 }, report: { verdict: 'review', findings: [] },
    allowed: false, installationApproval: false, assessment: { installationAuthorized: false } };
  base.assessment.authorization = authorizationFor(base.report, { sourceCoverage: base.sourceCoverage });
  assert.equal(assertPublicSourceBoundary(base, authorizationFor), true);
  const preview = structuredClone(base);
  preview.jevReview = { status: 'preview', advisoryOnly: true, contentReturned: false,
    excerptReferences: [{ file: NORMAL, sha256: require('node:crypto').createHash('sha256').update(normalText).digest('hex') }] };
  assert.equal(assertPublicSourceBoundary(preview, authorizationFor), true);
  for (const mutate of [row => row.sourceCoverage.scannedFiles = 2, row => row.sourceCoverage.skippedFiles = 0,
    row => row.sourceCoverage.workflowFiles = [LINKED], row => row.sourceCoverage.reasons = [],
    row => row.sourceEvidence.fileCount = 2, row => row.sourceEvidence.contentReturned = true,
    row => row.assessment.authorization.explicitOverride = true, row => row.assessment.authorization.mandatoryHoldReasons = [],
    row => row.allowed = true, row => row.installationApproval = true, row => row.assessment.installationAuthorized = true,
    row => row.jevReview.excerptReferences[0].file = LINKED, row => row.jevReview.excerptReferences[0].sha256 = '0'.repeat(64),
    row => row.jevReview.status = 'completed', row => row.sourceFiles = {},
    row => row.extra = require('../scripts/packed-actions-source-boundary-smoke').OUTSIDE_MARKER]) {
    const changed = structuredClone(preview); mutate(changed);
    assert.throws(() => assertPublicSourceBoundary(changed, authorizationFor), { code: 'workflow-source-boundary' });
  }
});

test('workflow source SDK fixture excludes owned external hardlink before opening and keeps original preview', async t => {
  const helper = require('../scripts/packed-actions-source-boundary-smoke');
  const root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'pkgxray-source-boundary-test-')));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const fixture = await helper.createSourceBoundaryFixture(path.join(root, 'owned'));
  const result = await helper.runSourceBoundarySdk({ candidate: path.resolve(__dirname, '..'), selected: fixture.selected });
  assert.equal(result.hardlinkedWorkflowOmitted, true);
  assert.equal(result.linkedOpenAttempts, 0);
  assert.equal(result.normalWorkflowCaptured, true);
  assert.equal(result.originalOnlyPreview, true);
  assert.equal(result.modelRequests, 0);
});

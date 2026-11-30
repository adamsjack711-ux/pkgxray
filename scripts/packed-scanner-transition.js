'use strict';
// Maintainer-only compatibility probe. Both package roots must be trusted,
// separately checksum-verified scanner artifacts, never inspected source.
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const crypto = require('node:crypto');

function compareStages(before, updated, restored) {
  for (const stage of [before, updated, restored]) {
    assert.equal(stage.schemaVersion, 1);
    assert.match(stage.buildId, /^[a-f0-9]{64}$/);
    assert.equal(stage.rows.length, 5);
    for (const row of stage.rows) {
      assert.equal(row.originalBytesVerified, true);
      assert.equal(row.actualPolicyVerified, true);
      assert.equal(row.originalOnlyPreview, true);
      assert.equal(row.installationAuthorized, false);
      assert.equal(row.authorization.behavioralCoverage, 'partial');
      assert.equal(row.authorization.explicitOverride, false);
      assert.ok(Array.isArray(row.authorization.mandatoryHoldReasons) && row.authorization.mandatoryHoldReasons.length > 0);
      assert.ok(['review', 'block'].includes(row.report.verdict));
    }
  }
  assert.notEqual(before.buildId, updated.buildId, 'update must exercise a different runtime');
  assert.equal(restored.buildId, before.buildId);
  assert.deepEqual(restored.rows, before.rows, 'restored complete reports and authorization must match');
  assert.deepEqual(updated.rows.map(row => row.id), before.rows.map(row => row.id));
  return { previousBuildId: before.buildId, candidateBuildId: updated.buildId,
    cases: before.rows.map((row, index) => ({ id: row.id, previousVerdict: row.report.verdict,
      candidateVerdict: updated.rows[index].report.verdict,
      staticReportChanged: JSON.stringify(row.report) !== JSON.stringify(updated.rows[index].report),
      rollbackFullReportAndAuthorizationMatched: true, installationAuthorized: false })) };
}

// Serialized into a trusted child. Audited fixtures remain text data throughout.
async function transitionStage({ candidate, root, expectedBuild, fixtures }) {
  const assert = require('node:assert/strict');
  const fs = require('node:fs/promises');
  const path = require('node:path');
  const { scanLocalSurface } = require(path.join(candidate, 'src/surface-scans'));
  const { authorizationFor } = require(path.join(candidate, 'src/approval-policy'));
  const buildId = require(path.join(candidate, 'src/artifact')).BUILD_ID;
  assert.equal(buildId, expectedBuild);
  const rows = [];
  for (const fixture of fixtures) {
    const target = path.join(root, fixture.id);
    const original = Object.fromEntries(await Promise.all(Object.keys(fixture.files).map(async file =>
      [file, await fs.readFile(path.join(target, file), 'utf8')])));
    const plain = await scanLocalSurface(fixture.surface, target, { vulnerabilityCheck: false });
    const preview = await scanLocalSurface(fixture.surface, target, { vulnerabilityCheck: false,
      jevReview: 'preview', jevOptions: { apiKey: '', request: () => assert.fail('unexpected model request') } });
    for (const result of [plain, preview]) {
      assert.deepEqual(Object.keys(result.sourceFiles).sort(), Object.keys(original).sort());
      for (const [file, text] of Object.entries(original)) assert.equal(result.sourceFiles[file], text);
      assert.equal(result.allowed, false); assert.equal(result.installationApproval, false);
      assert.equal(result.assessment.installationAuthorized, false);
      assert.deepEqual(result.assessment.authorization, authorizationFor(result.report, { sourceCoverage: result.sourceCoverage }));
      assert.equal(result.report.verdict, fixture.verdict);
      for (const category of fixture.requiredCategories) assert.ok(result.report.findings.some(f => f.category === category));
    }
    assert.deepEqual(preview.report, plain.report);
    assert.deepEqual(preview.assessment.authorization, plain.assessment.authorization);
    assert.equal(preview.jevReview.status, 'preview');
    const excerpts = preview.jevReview.request.state.excerpts;
    assert.ok(excerpts.length > 0);
    for (const excerpt of excerpts) assert.equal(excerpt.text, original[excerpt.file]);
    rows.push({ id: fixture.id, report: plain.report, authorization: plain.assessment.authorization,
      originalBytesVerified: true, actualPolicyVerified: true, originalOnlyPreview: true, installationAuthorized: false });
  }
  return { schemaVersion: 1, buildId, rows };
}

async function runScannerTransition({ previousRoot, candidateRoot, previousBuildId, candidateBuildId, temp, command }) {
  for (const root of [previousRoot, candidateRoot]) assert.equal(await fs.realpath(root), root);
  for (const build of [previousBuildId, candidateBuildId]) assert.match(build, /^[a-f0-9]{64}$/);
  assert.notEqual(previousBuildId, candidateBuildId);
  const root = path.join(temp, 'transition-fixtures'); await fs.mkdir(root, { mode: 0o700 });
  const manifest = name => `[package]\nname="${name}"\nversion="0.0.0"\n`;
  const read = '::std::fs::read_to_string("inert-transition-input.txt").unwrap()';
  const fixtures = [
    { id: 'actions-pinned', surface: 'actions', verdict: 'review', requiredCategories: [], files: {
      'action.yml': 'name: inert transition\nruns:\n  using: node20\n  main: index.js\n', 'index.js': 'module.exports = 1;\n' } },
    { id: 'actions-interpolation', surface: 'actions', verdict: 'block', requiredCategories: ['actions-script-injection'], files: {
      '.github/workflows/ci.yml': 'on: pull_request\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo "${{ github.event.pull_request.title }}"\n' } },
    ...[
      ['cargo-stdout', 'rust-file-stdout', `fn main() { let data = ${read}; ::std::println!("{}", data); }`],
      ['cargo-write', 'rust-source-file-write-request', `fn main() { let data = ${read}; ::std::fs::write("inert-transition-output.txt", data).unwrap(); }`],
      ['cargo-command', 'rust-source-command-argument-launch-request', `fn main() { let data = ${read}; let mut builder = ::std::process::Command::new("inert-transition-tool"); builder.arg(data); builder.status().unwrap(); }`]
    ].map(([id, category, source]) => ({ id, surface: 'rust-go', verdict: 'review', requiredCategories: [category],
      files: { 'Cargo.toml': manifest(id), 'build.rs': source + '\n' } }))
  ];
  const hashes = new Map();
  for (const fixture of fixtures) for (const [file, text] of Object.entries(fixture.files)) {
    const target = path.join(root, fixture.id, file); await fs.mkdir(path.dirname(target), { recursive: true, mode: 0o700 });
    await fs.writeFile(target, text, { flag: 'wx', mode: 0o600 }); hashes.set(target, crypto.createHash('sha256').update(text).digest('hex'));
  }
  const stages = [];
  for (const [stage, candidate, expectedBuild] of [['before', previousRoot, previousBuildId], ['updated', candidateRoot, candidateBuildId], ['restored', previousRoot, previousBuildId]]) {
    const driver = path.join(temp, `transition-${stage}.cjs`);
    await fs.writeFile(driver, `(${transitionStage.toString()})(${JSON.stringify({ candidate, root, expectedBuild, fixtures })}).then(r=>process.stdout.write(JSON.stringify(r))).catch(error=>{const frame=error.stack?.split('\\n').find(line=>line.includes('transition-'));const line=Number(frame?.match(/:(\\d+):\\d+\\)?$/)?.[1]);process.stderr.write(JSON.stringify({error:'transition-stage-failed',line:Number.isSafeInteger(line)?line:null}));process.exitCode=1;});\n`, { flag: 'wx', mode: 0o600 });
    // command is the caller's trusted deny-all network/process child boundary.
    const run = await command(driver);
    if (run.code !== 0) { const failure = new Error('transition child failed'); failure.code = 'TRANSITION_STAGE_FAILED'; failure.stage = stage; let detail; try { detail = JSON.parse(run.stderr); } catch {} if (detail?.error === 'transition-stage-failed' && Number.isSafeInteger(detail.line) && detail.line > 0) failure.driverLine = detail.line; throw failure; } stages.push(JSON.parse(run.stdout));
    for (const [file, hash] of hashes) assert.equal(crypto.createHash('sha256').update(await fs.readFile(file)).digest('hex'), hash);
  }
  return { schemaVersion: 1, kind: 'packed-scanner-update-rollback', ...compareStages(...stages),
    originalFixtureFilesUnchanged: hashes.size, liveJev: false, targetCodeExecuted: false, published: false,
    limitations: ['Five inert SDK compatibility cases on this host only; no ecosystem accuracy or other-platform claim.',
      'Caller must separately verify both trusted scanner archives and enforce the deny-all child boundary.',
      'This exercises runtime replacement and restoration; no production service or published version was changed.'] };
}
module.exports = { runScannerTransition, compareStages };

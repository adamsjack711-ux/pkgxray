'use strict';
// Trusted inert fixture/helper; source text is never compiled or executed.
const fs = require('node:fs/promises');
const path = require('node:path');
const crypto = require('node:crypto');
const MARKER = 'inert-packed-rust-forms-marker-4c19';
const ARGUMENT_NAME = 'INERT_PACKED_ARGUMENT_4C19';
const PROGRAM_NAME = 'INERT_PACKED_PROGRAM_4C19';
const MANIFEST = '[package]\nname="inert-packed-rust-forms"\nversion="0.0.0"\n';
const SOURCE = `#![allow(unused)]\n/// ${MARKER}\nuse ::std::{env as config,ffi::OsString,process::{Command as Launch}};\nfn relay(value: OsString)->OsString { value }\nfn main(){\n let program=config::var_os("${PROGRAM_NAME}").expect("inert option");\n let item=relay(config::var_os("${ARGUMENT_NAME}").unwrap());\n Launch::new(program).arg(item).status();\n}\n`;
const ORIGINALS = Object.freeze({ 'Cargo.toml': MANIFEST, 'build.rs': SOURCE });
const hash = text => crypto.createHash('sha256').update(text).digest('hex');
function fail() { throw Object.assign(Error('packed-rust-build-script'), { code: 'packed-rust-build-script' }); }
function assertRustSourceState(result, authorizationFor) {
  const findings = result?.report?.findings?.filter(row => row.category === 'rust-source-command-argument-launch-request');
  const fact = findings?.[0], coverage = result?.sourceCoverage, authorization = result?.assessment?.authorization;
  if (result?.report?.verdict !== 'review' || !Array.isArray(findings) || findings.length !== 1 || fact.severity !== 'medium' ||
      fact.declaredSourceRole !== 'cargo-build-main' || fact.sourceSHA256 !== hash(SOURCE) || fact.manifestSHA256 !== hash(MANIFEST) || fact.sourceOriginKind !== 'stdlib-environment-value' ||
      fact.environmentNameSha256 !== hash(ARGUMENT_NAME) || fact.launchKind !== 'status' ||
      fact.programIdentityResolved !== false || Object.hasOwn(fact, 'programSha256') ||
      coverage?.complete !== true || coverage.scannedFiles !== 2 || coverage.skippedFiles !== 0 || coverage.truncatedFiles !== 0 ||
      coverage.scannedBytes !== Buffer.byteLength(SOURCE) + Buffer.byteLength(MANIFEST) || coverage.rustSourceSignals?.complete !== false ||
      coverage.rustSourceSignals?.controlFlow?.statusCounts?.matched !== 1 ||
      coverage.rustSourceSignals.nativeBehaviorModeled !== false || coverage.rustSourceSignals.graphResolved !== false ||
      result.allowed !== false ||
      result.installationApproval !== false || result.assessment?.installationAuthorized !== false ||
      authorization?.explicitOverride !== false || authorization.behavioralCoverage !== 'partial' ||
      JSON.stringify(authorization.mandatoryHoldReasons) !== JSON.stringify(['incomplete-dependency-scan', 'unsupported-behavior']) ||
      JSON.stringify(authorization) !== JSON.stringify(authorizationFor(result.report, { sourceCoverage: coverage }))) fail();
  return true;
}
function assertRawRustSource(result, authorizationFor) {
  assertRustSourceState(result, authorizationFor);
  const roles = result.sourceCoverage.cargoSourceRoles, refs = roles?.references;
  if (!Array.isArray(refs) || refs.length !== 1 || roles.manifestSHA256 !== hash(MANIFEST) ||
      roles.manifestTextSHA256 !== hash(MANIFEST) || roles.nativeBehaviorModeled !== false || roles.graphResolved !== false) fail();
  const ref = refs[0];
  if (ref.role !== 'cargo-build-main' || ref.target !== 'build.rs' || ref.status !== 'collected' || ref.flowStatus !== 'linked' ||
      ref.capturedSHA256 !== hash(SOURCE) || ref.capturedBytes !== Buffer.byteLength(SOURCE) || ref.manifestSHA256 !== hash(MANIFEST)) fail();
  return true;
}
function assertOriginalSource(result) {
  if (!result?.sourceFiles || JSON.stringify(Object.keys(result.sourceFiles).sort()) !== JSON.stringify(Object.keys(ORIGINALS).sort())) fail();
  for (const [file, text] of Object.entries(ORIGINALS)) if (result.sourceFiles[file] !== text) fail();
  return true;
}
function assertPublicRustSource(result, authorizationFor, actualDecision) {
  assertRustSourceState(result, authorizationFor);
  if (typeof actualDecision !== 'function' || actualDecision(result.report, result.sourceCoverage) !== 'review') fail();
  const roles = result.sourceCoverage.cargoSourceRoles;
  if (roles?.referenceCount !== 1 || roles.statusCounts?.collected !== 1 || roles.roleCounts?.['cargo-build-main'] !== 1 ||
      roles.flowCounts?.linked !== 1 || roles.nativeBehaviorModeled !== false || roles.graphResolved !== false || roles.buildSelectionVerified !== false) fail();
  const wire = JSON.stringify(result);
  if (Object.hasOwn(result, 'sourceFiles') || result.sourceEvidence?.contentReturned !== false || result.sourceEvidence.fileCount !== 2 ||
      [MARKER, ARGUMENT_NAME, PROGRAM_NAME].some(value => wire.includes(value)) || Object.hasOwn(result.sourceCoverage.cargoSourceRoles, 'references')) fail();
  if (result.jevReview) {
    if (result.jevReview.status !== 'preview' || result.jevReview.advisoryOnly !== true || result.jevReview.contentReturned !== false) fail();
    const refs = result.jevReview.excerptReferences;
    if (!Array.isArray(refs) || !refs.some(row => row.file === 'build.rs')) fail();
    for (const ref of refs) {
      const source = ORIGINALS[ref.file];
      if (typeof source !== 'string' || !Number.isInteger(ref.startOffset) || !Number.isInteger(ref.endOffset) ||
          ref.startOffset < 0 || ref.endOffset > source.length || ref.endOffset <= ref.startOffset ||
          hash(source.slice(ref.startOffset, ref.endOffset)) !== ref.sha256) fail();
    }
  }
  return true;
}
function assertRustMcpCoverageInvariant(plain, preview) {
  if (!plain?.sourceCoverage || !preview?.sourceCoverage ||
      !require('node:util').isDeepStrictEqual(preview.sourceCoverage, plain.sourceCoverage)) fail();
  return true;
}
function assertSdkPreviewInvariant(plain, preview) {
  const assert = require('node:assert/strict');
  assertOriginalSource(plain); assertOriginalSource(preview);
  assert.deepEqual(preview.report, plain.report);
  assert.deepEqual(preview.sourceCoverage, plain.sourceCoverage);
  assert.deepEqual(preview.assessment.authorization, plain.assessment.authorization);
  assert.equal(preview.jevReview.status, 'preview'); assert.equal(preview.jevReview.advisoryOnly, true);
  const excerpts = preview.jevReview.request.state.excerpts;
  assert.ok(excerpts.some(row => row.file === 'build.rs' && row.text === SOURCE));
  for (const excerpt of excerpts) assert.equal(excerpt.text, ORIGINALS[excerpt.file]);
  return true;
}
async function createRustSourceFixture(root) {
  await fs.mkdir(root, { mode: 0o700 });
  for (const [file, text] of Object.entries(ORIGINALS)) await fs.writeFile(path.join(root, file), text, { flag: 'wx', mode: 0o600 });
  return { selected: root, markers: [MARKER, ARGUMENT_NAME, PROGRAM_NAME] };
}
async function runRustSourceSdk({ candidate, selected }) {
  const assert = require('node:assert/strict');
  assert.equal(process.env.PKGXRAY_JEV_REVIEW, '0');
  for (const name of ['TYPESAFE_API_KEY', 'PKGXRAY_JEV_KEY_FILE']) assert.equal(name in process.env, false);
  const { scanLocalSurface, publicSurfaceResult } = require(path.join(candidate, 'src/surface-scans'));
  const { authorizationFor } = require(path.join(candidate, 'src/approval-policy'));
  const { guardDecision, DEFAULTS } = require(path.join(candidate, 'src/config'));
  let requests = 0;
  const options = { vulnerabilityCheck: false, jevOptions: { apiKey: '', request: () => { requests++; assert.fail('packed-rust-model-request'); } } };
  const plain = await scanLocalSurface('rust-go', selected, options);
  const preview = await scanLocalSurface('rust-go', selected, { ...options, jevReview: 'preview' });
  for (const result of [plain, preview]) {
    assertRawRustSource(result, authorizationFor); assertOriginalSource(result);
    assertPublicRustSource(publicSurfaceResult(result), authorizationFor, (report, coverage) => guardDecision(report, { policy: 'allow-review', config: DEFAULTS, sourceCoverage: coverage }));
    assert.equal(guardDecision(result.report, { policy: 'allow-review', config: DEFAULTS, sourceCoverage: result.sourceCoverage }), 'review');
  }
  assertSdkPreviewInvariant(plain, preview);
  assert.equal(requests, 0);
  for (const [file, text] of Object.entries(ORIGINALS)) assert.equal(await fs.readFile(path.join(selected, file), 'utf8'), text);
  return { id: 'rust-std-osstring-dynamic-program', passed: true, sourceFiles: 2, stdAliasesMatched: true,
    osStringHelperMatched: true, dynamicProgramIdentityResolved: false, exactArgumentOriginMatched: true,
    originalSourceUnchanged: true, originalOnlyPreview: true, advisoryOnly: true, fullStaticReportUnchanged: true,
    sourceCoverageUnchanged: true, freshAuthorizationVerified: true, allowReviewDecision: 'review',
    installationAuthorized: false, explicitOverride: false, sourceCaptureComplete: true, behavioralCoveragePartial: true, mandatoryHoldReasons: ['incomplete-dependency-scan', 'unsupported-behavior'],
    publicSourceAndMarkersRedacted: true, credentialEnvironmentAbsent: true, modelRequests: requests,
    targetCodeExecution: false, liveJev: false };
}
module.exports = { MARKER, ARGUMENT_NAME, PROGRAM_NAME, MANIFEST, SOURCE, ORIGINALS, assertRustSourceState,
  assertRawRustSource, assertOriginalSource, assertPublicRustSource, assertRustMcpCoverageInvariant, assertSdkPreviewInvariant, createRustSourceFixture, runRustSourceSdk };

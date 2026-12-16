'use strict';
// Trusted inert fixtures only. This helper is not shipped scanner runtime.
const fs = require('node:fs/promises');
const path = require('node:path');
const crypto = require('node:crypto');
const NORMAL = '.github/workflows/normal.yml';
const LINKED = '.github/workflows/linked.yml';
const NORMAL_MARKER = 'inert-normal-workflow-boundary-7204';
const OUTSIDE_MARKER = 'inert-outside-workflow-boundary-63e8';
const normalText = `# ${NORMAL_MARKER}\non: push\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo inert\n`;
function fail() { throw Object.assign(new Error('workflow-source-boundary'), { code: 'workflow-source-boundary' }); }
function assertPublicSourceBoundary(result, authorizationFor) {
  const coverage = result?.sourceCoverage, policy = result?.assessment?.authorization;
  if (result?.report?.verdict !== 'review' || result.allowed !== false || result.installationApproval !== false ||
      result.assessment?.installationAuthorized !== false || coverage?.complete !== false || coverage.scannedFiles !== 1 ||
      coverage.skippedFiles !== 1 || coverage.workflowFiles?.length !== 1 || coverage.workflowFiles[0] !== NORMAL ||
      !coverage.reasons?.some(reason => reason === `${LINKED}: linked or non-regular workflow was omitted`) ||
      result.sourceEvidence?.contentReturned !== false || result.sourceEvidence.fileCount !== 1 ||
      policy?.explicitOverride !== false || policy.behavioralCoverage !== 'partial' ||
      !policy.mandatoryHoldReasons?.includes('incomplete-source-scan') ||
      JSON.stringify(policy) !== JSON.stringify(authorizationFor(result.report, { sourceCoverage: coverage }))) fail();
  if (result.jevReview) {
    const refs = result.jevReview.excerptReferences;
    const normalHash = crypto.createHash('sha256').update(normalText).digest('hex');
    if (result.jevReview.status !== 'preview' || result.jevReview.advisoryOnly !== true || result.jevReview.contentReturned !== false ||
        !Array.isArray(refs) || refs.length !== 1 || refs[0].file !== NORMAL || refs[0].sha256 !== normalHash) fail();
  }
  if (JSON.stringify(result).includes(OUTSIDE_MARKER) || JSON.stringify(result).includes(NORMAL_MARKER) || Object.hasOwn(result, 'sourceFiles')) fail();
  return true;
}
async function createSourceBoundaryFixture(container) {
  await fs.mkdir(container, { mode: 0o700 });
  const selected = path.join(container, 'selected'), directory = path.join(selected, '.github/workflows');
  await fs.mkdir(directory, { recursive: true, mode: 0o700 });
  const outside = path.join(container, 'owned-outside.yml');
  await fs.writeFile(outside, `# ${OUTSIDE_MARKER}\n${normalText}`, { flag: 'wx', mode: 0o600 });
  await fs.link(outside, path.join(selected, LINKED));
  await fs.writeFile(path.join(selected, NORMAL), normalText, { flag: 'wx', mode: 0o600 });
  if ((await fs.lstat(outside)).nlink !== 2) fail();
  return { selected, outsideMarker: OUTSIDE_MARKER, normalMarker: NORMAL_MARKER };
}
async function runSourceBoundarySdk({ candidate, selected }) {
  const assert = require('node:assert/strict');
  const { scanLocalSurface, publicSurfaceResult } = require(path.join(candidate, 'src/surface-scans'));
  const { authorizationFor } = require(path.join(candidate, 'src/approval-policy'));
  const linked = path.join(selected, LINKED), originalOpen = fs.open;
  let linkedOpenAttempts = 0, modelRequests = 0;
  fs.open = async function (file, ...args) {
    if (file === linked) linkedOpenAttempts++;
    return originalOpen.call(this, file, ...args);
  };
  let plain, preview;
  try {
    plain = await scanLocalSurface('actions', selected);
    preview = await scanLocalSurface('actions', selected, { jevReview: 'preview', jevOptions: {
      apiKey: '', request: () => { modelRequests++; throw Error('unexpected-model-request'); }
    } });
  } finally { fs.open = originalOpen; }
  for (const result of [plain, preview]) {
    assert.deepEqual(Object.keys(result.sourceFiles), [NORMAL]);
    assert.equal(result.sourceFiles[NORMAL], normalText);
    assert.equal(JSON.stringify(result.sourceFiles).includes(OUTSIDE_MARKER), false);
    assertPublicSourceBoundary(publicSurfaceResult(result), authorizationFor);
  }
  assert.deepEqual(preview.report, plain.report);
  assert.deepEqual(preview.assessment.authorization, plain.assessment.authorization);
  const excerpts = preview.jevReview.request.state.excerpts;
  assert.equal(excerpts.length, 1);
  assert.equal(excerpts[0].file, NORMAL);
  assert.equal(excerpts[0].text, normalText);
  assert.equal(JSON.stringify(preview.jevReview.request).includes(OUTSIDE_MARKER), false);
  assert.equal(linkedOpenAttempts, 0);
  assert.equal(modelRequests, 0);
  assert.equal(await fs.readFile(path.join(selected, NORMAL), 'utf8'), normalText);
  assert.equal((await fs.lstat(linked)).nlink, 2);
  return { scope: 'packed-owned-workflow-source-boundary', hardlinkedWorkflowOmitted: true, linkedOpenAttempts,
    outsideMarkerAbsent: true, normalWorkflowCaptured: true, sourceFiles: 1, skippedFiles: 1,
    keylessPreview: true, originalOnlyPreview: true, fullStaticReportUnchanged: true, freshAuthorizationVerified: true,
    installationAuthorized: false, explicitOverride: false, mandatoryCoverageHold: true, modelRequests,
    targetCodeExecuted: false, liveJev: false };
}
module.exports = { createSourceBoundaryFixture, runSourceBoundarySdk, assertPublicSourceBoundary, NORMAL, LINKED, NORMAL_MARKER, OUTSIDE_MARKER, normalText };

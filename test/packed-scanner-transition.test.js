'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { compareStages } = require('../scripts/packed-scanner-transition');
function stages() {
  const previous = { schemaVersion: 1, buildId: 'a'.repeat(64), rows: Array.from({ length: 5 }, (_, index) => ({
    id: `case-${index}`, report: { verdict: 'review', findings: [{ category: 'coverage-hold', severity: 'medium' }] },
    authorization: { behavioralCoverage: 'partial', explicitOverride: false, mandatoryHoldReasons: ['incomplete-source-scan'] },
    originalBytesVerified: true, actualPolicyVerified: true, originalOnlyPreview: true, installationAuthorized: false
  })) };
  const updated = structuredClone(previous); updated.buildId = 'b'.repeat(64);
  return [previous, updated, structuredClone(previous)];
}
test('rollback compares complete reports and policy even when verdicts match', () => {
  for (const change of [
    stage => stage.rows[0].report.findings.pop(),
    stage => stage.rows[0].authorization.mandatoryHoldReasons.pop(),
    stage => stage.rows[0].authorization.explicitOverride = true,
    stage => stage.rows.reverse()
  ]) {
    const [before, updated, restored] = stages(); change(restored);
    assert.throws(() => compareStages(before, updated, restored));
  }
});
test('a repeated runtime or successful verdict alone cannot attest an update', () => {
  const [before, updated, restored] = stages(); updated.buildId = before.buildId;
  assert.throws(() => compareStages(before, updated, restored));
  for (const change of [
    row => row.installationAuthorized = true, row => row.originalBytesVerified = false,
    row => row.actualPolicyVerified = false, row => row.originalOnlyPreview = false,
    row => row.report.verdict = 'safe'
  ]) {
    const stagesToCheck = stages(); change(stagesToCheck[1].rows[0]);
    assert.throws(() => compareStages(...stagesToCheck));
  }
});
test('candidate findings may change while the restored runtime must reproduce its own results', () => {
  const [before, updated, restored] = stages();
  updated.rows[0].report.findings.push({ category: 'additional-supported-flow', severity: 'medium' });
  const result = compareStages(before, updated, restored);
  assert.equal(result.cases[0].staticReportChanged, true);
  assert.equal(result.cases[0].rollbackFullReportAndAuthorizationMatched, true);
  assert.ok(result.cases.every(row => row.installationAuthorized === false));
});

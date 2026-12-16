"use strict";
const test = require("node:test"), assert = require("node:assert/strict");
const { publicPinnedActionArtifact } = require("../src/actions-artifact");
const { publicSurfaceResult } = require("../src/surface-scans");
test("public and cohort pinned-action projections discard proof/headers/source and cannot upgrade repository trust", () => {
  const marker = "private-artifact-projection-marker-30914";
  const metadata = { requested: true, archiveSHA256Verified: true, archiveSHA256: "a".repeat(64), archiveBytes: 100,
    archiveEntries: 2, expandedBytes: 100, rootActionSelected: true, repositoryVerified: true, publisherAuthenticated: true,
    wholeRepositoryVerified: true, input: marker, headers: { authorization: marker }, proof: { source: marker }, sourceText: marker };
  const expected = publicPinnedActionArtifact(metadata);
  assert.equal(expected.archiveSHA256Verified, true); assert.equal(expected.repositoryVerified, false);
  assert.equal(expected.publisherAuthenticated, false); assert.equal(expected.wholeRepositoryVerified, false);
  assert.ok(!JSON.stringify(expected).includes(marker));
  const result = { sourceFiles: { "index.js": marker }, sourceCoverage: { pinnedActionArtifact: metadata }, report: { verdict: "review", findings: [] } };
  const safe = publicSurfaceResult(result), cohort = require("../scripts/validate-surface-cohort").summarize(result);
  assert.deepEqual(safe.sourceCoverage.pinnedActionArtifact, expected);
  assert.deepEqual(cohort.coverage.pinnedActionArtifact, expected);
  assert.ok(!JSON.stringify(safe).includes(marker)); assert.ok(!JSON.stringify(cohort).includes(marker));
  for (const invalid of [{ ...metadata, requested: false }, { ...metadata, archiveSHA256: marker }, { ...metadata, archiveBytes: -1 }, { ...metadata, archiveEntries: 2001 }]) {
    const projected = publicPinnedActionArtifact(invalid); assert.equal(projected.archiveSHA256Verified, false); assert.equal(projected.rootActionSelected, false);
  }
});

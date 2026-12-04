"use strict";
const test = require("node:test"), assert = require("node:assert/strict");
const fs = require("node:fs/promises"), os = require("node:os"), path = require("node:path");
const { gitProofFixture } = require("./helpers/git-proof-fixture");
const { scanGithubActions } = require("../src/actions-scan");
const { scanLocalSurface, publicSurfaceResult } = require("../src/surface-scans");
const metadata = "name: inert\ndescription: inert fixture\nruns:\n  using: node20\n  main: index.js\n";
const source = "// inert selected source private marker-420917\nmodule.exports = 1;\n";
async function fixture(t, files = { "action.yml": metadata, "index.js": source }) {
  const root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-actions-git-proof-")));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  for (const [file, bytes] of Object.entries(files)) { const target = path.join(root, file); await fs.mkdir(path.dirname(target), { recursive: true }); await fs.writeFile(target, bytes); }
  return { root, files, ...gitProofFixture(files) };
}
test("library Actions proof binds captured source bytes without changing static findings or authority", async t => {
  const f = await fixture(t), plain = await scanGithubActions(f.root);
  const pinned = await scanGithubActions(f.root, { expectedGitRevision: f.expectedRevision, gitObjectProof: f.proof,
    jevReview: "preview", jevOptions: { apiKey: "", request: () => assert.fail("preview requested transport") } });
  const integrity = pinned.sourceCoverage.gitObjectIntegrity;
  assert.equal(integrity.selectedPathsVerified, true); assert.equal(integrity.selectedPathCount, 2);
  assert.equal(integrity.treeInventoryComplete, true); assert.equal(integrity.wholeRepositoryVerified, false); assert.equal(integrity.publisherAuthenticated, false);
  assert.equal(integrity.revision, f.expectedRevision); assert.deepEqual(pinned.report, plain.report);
  assert.deepEqual(pinned.assessment.authorization, plain.assessment.authorization); assert.equal(pinned.allowed, false);
  assert.equal(pinned.jevReview.status, "preview");
  assert.ok(pinned.jevReview.request.state.excerpts.some(e => e.file === "index.js" && e.text === source));
  const publicResult = publicSurfaceResult(pinned), serialized = JSON.stringify(publicResult);
  assert.ok(!serialized.includes("marker-420917")); assert.ok(!serialized.includes(f.proof.commitBase64));
  assert.equal(publicResult.sourceCoverage.gitObjectIntegrity.selectedPathsVerified, true);
});
test("proof mismatches stop before Jev and large-source workers without returning target details", async t => {
  const f = await fixture(t);
  await fs.writeFile(path.join(f.root, "index.js"), source + "// changed after pin\n");
  let requests = 0;
  await assert.rejects(scanGithubActions(f.root, { expectedGitRevision: f.expectedRevision, gitObjectProof: f.proof,
    jevReview: "live", jevOptions: { apiKey: "test-only", request: () => { requests++; assert.fail("mismatched source reached model"); } } }), error => /^GIT_PROOF_/.test(error.code) && !error.message.includes(f.root) && !error.message.includes("index.js"));
  assert.equal(requests, 0);
  const big = "/*" + "x".repeat(300 * 1024) + "*/\nmodule.exports = 1;\n";
  await fs.writeFile(path.join(f.root, "index.js"), big);
  const workers = require("../src/actions-large-entrypoints"), original = workers.inspectLargeSources;
  workers.inspectLargeSources = () => assert.fail("mismatched source reached static worker");
  try { await assert.rejects(scanGithubActions(f.root, { inspectLargeEntrypoints: true, expectedGitRevision: f.expectedRevision, gitObjectProof: f.proof }), error => /^GIT_PROOF_/.test(error.code)); }
  finally { workers.inspectLargeSources = original; }
});
test("unprovided unselected subtrees remain incomplete and missing selected blobs fail", async t => {
  const f = await fixture(t), expanded = gitProofFixture({ ...f.files, "uncaptured/inert.txt": "inert unselected fixture" });
  expanded.proof.trees = expanded.proof.trees.filter(tree => tree.oid === expanded.rootTreeOid);
  const selected = await scanGithubActions(f.root, { expectedGitRevision: expanded.expectedRevision, gitObjectProof: expanded.proof });
  assert.equal(selected.sourceCoverage.gitObjectIntegrity.selectedPathsVerified, true);
  assert.equal(selected.sourceCoverage.gitObjectIntegrity.treeInventoryComplete, false);
  assert.equal(selected.sourceCoverage.gitObjectIntegrity.wholeRepositoryVerified, false);
  const missing = gitProofFixture({ "action.yml": metadata });
  await assert.rejects(scanGithubActions(f.root, { expectedGitRevision: missing.expectedRevision, gitObjectProof: missing.proof }), error => /^GIT_PROOF_/.test(error.code));
});
test("BOM-inclusive original sources verify exactly and stripped-byte proofs still reject", async t => {
  const f = await fixture(t, { "action.yml": metadata, "index.js": "\ufeff" + source });
  const result = await scanGithubActions(f.root, { expectedGitRevision: f.expectedRevision, gitObjectProof: f.proof });
  assert.equal(result.sourceFiles["index.js"], f.files["index.js"]);
  const raw = Buffer.from(f.files["index.js"]), captured = Buffer.from(result.sourceFiles["index.js"]);
  assert.deepEqual(captured, raw);
  const sha = value => require("node:crypto").createHash("sha256").update(value).digest("hex");
  assert.equal(sha(captured), sha(raw));
  assert.equal(result.sourceCoverage.gitObjectIntegrity.selectedPathsVerified, true);
  assert.equal(result.sourceCoverage.gitObjectIntegrity.selectedBytes, Buffer.byteLength(metadata) + raw.length);
  assert.equal(result.allowed, false);
  const stripped = gitProofFixture({ ...f.files, "index.js": source });
  await assert.rejects(scanGithubActions(f.root, { expectedGitRevision: stripped.expectedRevision, gitObjectProof: stripped.proof }), { code: "GIT_PROOF_BLOB_HASH" });
  await fs.writeFile(path.join(f.root, "index.js"), source);
  await assert.rejects(scanGithubActions(f.root, { expectedGitRevision: f.expectedRevision, gitObjectProof: f.proof }), { code: "GIT_PROOF_BLOB_HASH" });
});
test("proof arguments are explicit paired library inputs and reject unrelated surface routing", async () => {
  for (const options of [{ expectedGitRevision: "a".repeat(40) }, { gitObjectProof: {} }, { expectedGitRevision: "main", gitObjectProof: {} }])
    await assert.rejects(scanGithubActions("/nonexistent-inert-project", options), /Git/);
  for (const surface of ["skills", "rust-go", "vsix"])
    await assert.rejects(scanLocalSurface(surface, "/nonexistent-inert-project", { expectedGitRevision: "a".repeat(40), gitObjectProof: {} }), /Git/);
});
test("public and cohort integrity metadata cannot return raw proof/source fields or upgrade trust", () => {
  const marker = "private-proof-source-marker-30294";
  const poisoned = { requested: true, revision: "a".repeat(40), rootTreeOid: "b".repeat(40), selectedPathsVerified: true,
    treeInventoryComplete: true, selectedPathCount: 1, selectedBytes: 5, verifiedTreeCount: 1, missingTreeCount: 0,
    wholeRepositoryVerified: true, publisherAuthenticated: true, commitBase64: marker, trees: [{ source: marker }], paths: [marker] };
  const result = { sourceFiles: { "index.js": marker }, sourceCoverage: { gitObjectIntegrity: poisoned }, report: { verdict: "review", findings: [] } };
  const safe = publicSurfaceResult(result), integrity = safe.sourceCoverage.gitObjectIntegrity;
  assert.equal(integrity.wholeRepositoryVerified, false); assert.equal(integrity.publisherAuthenticated, false);
  assert.ok(!JSON.stringify(safe).includes(marker));
  const cohort = require("../scripts/validate-surface-cohort").summarize(result);
  assert.deepEqual(cohort.coverage.gitObjectIntegrity, integrity); assert.ok(!JSON.stringify(cohort).includes(marker));
});

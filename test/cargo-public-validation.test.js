"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const { CONTROLS, runValidation, indexPin, parseArgs } = require("../scripts/validate-cargo-public");
const checksum = "a".repeat(64);
const bodyFor = pin => JSON.stringify({ name: pin.name, vers: pin.version, cksum: checksum, yanked: false });
test("Cargo controls plan offline and require exact unique index identities", async () => {
  const report = await runValidation({}, { getIndex: () => assert.fail("network requested"), scan: () => assert.fail("scan requested") });
  assert.equal(report.summary.attempted, 0); assert.equal(report.rows.length, 5);
  assert.equal(report.summary.metrics, null);
  const pin = CONTROLS[0];
  assert.equal(indexPin(pin, bodyFor(pin)).expectedArchiveSha256, checksum);
  assert.throws(() => indexPin(pin, bodyFor(pin) + "\n" + bodyFor(pin)));
  assert.throws(() => indexPin(pin, bodyFor(CONTROLS[1])));
  assert.throws(() => parseArgs(["--output"]));
  assert.throws(() => parseArgs(["--jev-review"]));
});
test("Cargo run pins all selections first, forwards static options, redacts source and retains failures", async () => {
  let observed = 0, scans = 0;
  const paths = [];
  const report = await runValidation({ runNetwork: true }, {
    getIndex: async pin => { observed++; if (pin === CONTROLS[1]) throw new Error("PRIVATE-MARKER"); return bodyFor(pin); },
    scan: async (target, options) => {
      assert.equal(observed, 5); scans++; paths.push(target);
      assert.equal(options.vulnerabilityCheck, false); assert.equal(options.verifyArtifacts, true);
      assert.equal(options.jevReview, undefined); assert.ok(options.signal);
      const content = await fs.readFile(target, "utf8");
      const name = /^name = "([^"]+)"/m.exec(content)[1], version = /^version = "([^"]+)"/m.exec(content)[1];
      assert.ok(content.includes(checksum));
      if (name === "memchr") throw new Error("PRIVATE-MARKER");
      const verified = name !== "cfg-if";
      return { decision: "review", installationApproval: false, sourceFiles: { "secret.rs": "PRIVATE-MARKER" },
        artifacts: [{ name, version, status: verified ? "verified" : "review", checksumStatus: "verified",
          sourceStatus: verified ? "completed" : "not-inspected", expectedSha256: checksum,
          sourceCoverage: { complete: true, reasons: ["PRIVATE-MARKER"], cargoBuildReferences: {
            scope: "cargo-artifact-package-build-source", complete: false, references: [{ target: "PRIVATE-MARKER" }],
            statusCounts: { collected: 1 }, unknownRawTarget: "PRIVATE-MARKER"
          } } }],
        artifactCoverage: { complete: verified, reasons: ["PRIVATE-MARKER"] },
        report: { findings: [{ severity: "medium", category: "unsupported-behavior", snippet: "PRIVATE-MARKER", rationale: "PRIVATE-MARKER" }] } };
    }
  });
  assert.equal(scans, 4); assert.equal(report.rows.length, 5);
  assert.equal(report.summary.errors, 2); assert.equal(report.summary.verified, 2);
  assert.equal(report.summary.archiveChecksumsVerified, 3);
  assert.equal(report.summary.artifactVerificationIncomplete, 1);
  assert.equal(report.summary.metrics, null);
  assert.ok(!JSON.stringify(report).includes("PRIVATE-MARKER"));
  const referenceCoverage = report.rows.find(row => row.status === "scanned").result.artifacts[0].sourceCoverage.cargoBuildReferences;
  assert.equal(referenceCoverage.referenceCount, 1);
  assert.equal(referenceCoverage.statusCounts.collected, 1);
  assert.equal(referenceCoverage.scope, "cargo-artifact-package-build-source");
  assert.equal(referenceCoverage.nativeBehaviorModeled, false);
  assert.equal(referenceCoverage.unknownRawTarget, undefined);
  assert.equal(referenceCoverage.references, undefined);
  for (const target of paths) await assert.rejects(fs.access(target));
});

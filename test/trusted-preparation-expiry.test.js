"use strict";
// Real harmless preparation inputs; only time is advanced. This is a focused
// publication regression, not a Linux boundary or independent-user measurement.
const test = require("node:test"), assert = require("node:assert/strict");
const fs = require("node:fs"), fsp = require("node:fs/promises"), os = require("node:os"), path = require("node:path");
const { setup, treeDigest } = require("../benchmark/trusted-preparation-v1/fixtures");
const identity = require("../ci/trusted-preparation-v1/identity");
const { prepareKit } = require("../ci/trusted-preparation-v1/prepare");
const ROOT = path.resolve(__dirname, "..");

test("TPR-001 expiry during final cleanup refuses without publishing a kit", async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "pkgxray-preparation-expiry-"));
  const originalRm = fsp.rm, originalNow = Date.now;
  try {
    const fixture = setup(directory, ROOT, { fixture: "direct" }, identity.preparerBuildId(ROOT));
    const trust = JSON.parse(fs.readFileSync(path.join(fixture.source, "operator/trust.json")));
    const expiredNow = Date.parse(trust.validUntil) + 1000;
    let advanced = false, reason;
    fsp.rm = async function(file, ...args) {
      if (typeof file === "string" && file.endsWith(path.sep + "private-work")) {
        Date.now = () => expiredNow;
        advanced = true;
      }
      return originalRm.call(this, file, ...args);
    };
    try { reason = (await prepareKit({ inputRoot: fixture.source, output: fixture.output })).reason; }
    catch (error) { reason = error.reason; }
    const outputExists = fs.existsSync(fixture.output);
    t.diagnostic(JSON.stringify({ caseId: "TPR-001", advanced, actualReason: reason, outputExists }));
    assert.equal(advanced, true, "expiry injection must run after genuine preparation and verification");
    assert.equal(treeDigest(fixture.source), fixture.sourceDigest);
    assert.equal(reason, "PREP_TRUST_INVALID");
    assert.equal(outputExists, false);
  } finally {
    Date.now = originalNow;
    fsp.rm = originalRm;
    fs.rmSync(directory, { recursive: true, force: true });
  }
  assert.equal(Date.now, originalNow);
  assert.equal(fsp.rm, originalRm);
});

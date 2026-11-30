"use strict";
const test = require("node:test"), assert = require("node:assert/strict");
const fs = require("node:fs"), os = require("node:os"), path = require("node:path"), { spawnSync } = require("node:child_process");
test("frozen authored Jev coverage and upstream disclosure cases remain advisory and source-free", t => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pkgxray-jev-coverage-test-"));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const output = path.join(tmp, "result.json");
  const child = spawnSync(process.execPath, [path.resolve(__dirname, "../ci/jev-coverage-v1/check.cjs"), output], {
    encoding: "utf8", timeout: 30000,
    env: { PATH: path.dirname(process.execPath) + path.delimiter + "/usr/bin:/bin", HOME: tmp, LANG: "C", LC_ALL: "C" }
  });
  assert.equal(child.status, 0, child.stderr || child.stdout);
  const report = JSON.parse(fs.readFileSync(output, "utf8"));
  assert.equal(report.original70Passed, 70); assert.equal(report.sinkVariantsPassed, 5);
  assert.equal(report.original54Passed, 54); assert.equal(report.passed, 75); assert.equal(report.total, 75);
  assert.equal(report.skipped, 0); assert.equal(report.actualProviderRequests, 0); assert.equal(report.actualKeyFileReads, 0);
  assert.equal(report.liveQualityMeasured, false);
});

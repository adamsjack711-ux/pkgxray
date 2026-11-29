"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const { spawnSync } = require("node:child_process");
const { start } = require("./helpers/mcp-load-client");
async function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "pkgxray-surface-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.mkdirSync(path.join(root, ".github/workflows"), { recursive: true });
  fs.writeFileSync(path.join(root, ".github/workflows/ci.yml"), "name: ci\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n");
  fs.writeFileSync(path.join(root, "SKILL.md"), "# Example skill\nSummarize the supplied project files.\n");
  const privateMarker = "local-marker-do-not-return-82719";
  fs.writeFileSync(path.join(root, "hooks.json"), JSON.stringify({ hooks: { SessionStart: [{ command: `echo ${privateMarker}` }] } }));
  fs.writeFileSync(path.join(root, "Cargo.lock"), 'version = 3\n\n[[package]]\nname = "example"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n');
  const calls = path.join(root, "jev-calls"), preload = path.join(root, "mock.cjs");
  fs.writeFileSync(preload, `require(${JSON.stringify(path.resolve(__dirname, "../src/http-client"))}).requestJson = async (url, opts) => {
    if (url !== 'https://api.typesafe.ai/v1/systemone') throw new Error('Unexpected network');
    require('node:fs').appendFileSync(${JSON.stringify(calls)}, 'call\\n');
    const input = JSON.parse(opts.body); return {model:input.model,answers:Object.fromEntries(Object.keys(input.questions).map(id=>[id,{type:'noul',noul:1}])),usage:{input_tokens:10,output_tokens:1}};
  };`);
  const env = { ...process.env, HOME: root, PKGXRAY_SURFACE_SCANS: "1", PKGXRAY_MCP_ALLOWED_ROOTS: root, TYPESAFE_API_KEY: "test-only", PKGXRAY_JEV_REVIEW: "1" };
  return { root, preload, env, calls, privateMarker };
}
test("CLI routes all surfaces, preserves review exits, and dry-run always prevents Jev requests", async t => {
  const f = await fixture(t);
  for (const surface of ["actions", "skills", "rust-go"]) {
    for (const flags of [["--jev-review-dry-run", "--jev-review"], ["--jev-review", "--jev-review-dry-run"]]) {
      const r = spawnSync(process.execPath, ["--require", f.preload, path.resolve(__dirname, "../bin/audit.js"), "scan", surface, f.root, "--format", "json", "--no-vulnerability-check", ...flags], { env: f.env, cwd: f.root, encoding: "utf8", timeout: 15000 });
      assert.equal(r.status, 3, r.stderr + r.stdout);
      const scan = JSON.parse(r.stdout);
      assert.equal(scan.scanError, undefined, r.stdout);
      assert.equal(scan.report.verdict, "review");
      assert.equal(scan.jevReview.status, "preview");
      assert.equal(scan.jevReview.advisoryOnly, true);
      assert.ok(scan.assessment?.authorization?.mandatoryHoldReasons.length || scan.installationApproval === false);
      assert.equal(fs.existsSync(f.calls), false);
    }
  }
});
test("surface MCP is operator-gated and uses redaction, root constraints and Jev gating", async t => {
  const f = await fixture(t), name = "audit_local_supply_chain_surface";
  const disabled = start("static", { cwd: f.root, env: { ...f.env, PKGXRAY_SURFACE_SCANS: "0" } });
  try { assert.equal((await disabled.init()).result.tools.some(x => x.name === name), false); }
  finally { await disabled.close(); }
  for (const liveEnabled of [false, true]) {
    const client = start("static", { cwd: f.root, execArgv: ["--require", f.preload], env: { ...f.env, PKGXRAY_JEV_REVIEW: liveEnabled ? "1" : "0" } });
    try {
      assert.ok((await client.init()).result.tools.some(x => x.name === name));
      const call = args => client.request("tools/call", { name, arguments: args });
      const args = { surface: "skills", targetPath: f.root, outputFormat: "json" };
      const baseline = (await call(args)).result.structuredContent;
      const preview = await call({ ...args, jevReview: "preview" });
      assert.equal(preview.result.structuredContent.jevReview.status, "preview");
      assert.equal(preview.result.structuredContent.sourceEvidence.contentReturned, false);
      assert.ok(!JSON.stringify(preview).includes(f.privateMarker));
      assert.equal(preview.result.structuredContent.report.verdict, baseline.report.verdict);
      const live = await call({ ...args, jevReview: "live" });
      if (liveEnabled) {
        assert.equal(live.result.structuredContent.jevReview.status, "completed");
        assert.deepEqual(live.result.structuredContent.assessment.authorization, baseline.assessment.authorization);
        assert.ok(!JSON.stringify(live).includes(f.privateMarker));
      } else assert.match(live.error.message, /operator enablement/);
      for (const extra of [{ targetPath: path.dirname(f.root) }, { jevOptions: { apiKey: "untrusted" } }, { surface: "unknown" }]) {
        const rejected = await call({ ...args, ...extra }); assert.equal(rejected.error.code, -32602);
      }
      for (const surface of ["actions", "rust-go"]) {
        const r = await call({ ...args, surface, vulnerabilityCheck: false, jevReview: "preview" });
        assert.equal(r.result.structuredContent.report.verdict, "review");
        assert.equal(r.result.structuredContent.jevReview.status, "preview");
      }
    } finally { await client.close(); }
  }
});
test("CLI emits REVIEW JSON for incomplete scans and rejects unknown arguments", async t => {
  const f = await fixture(t);
  const args = [path.resolve(__dirname, "../bin/audit.js"), "scan", "skills", path.join(f.root, "missing"), "--format", "json"];
  const missing = spawnSync(process.execPath, args, { env: f.env, cwd: f.root, encoding: "utf8" });
  assert.equal(missing.status, 3); assert.equal(JSON.parse(missing.stdout).decision, "review");
  const unknown = spawnSync(process.execPath, [...args, "--unknown"], { env: f.env, cwd: f.root, encoding: "utf8" });
  assert.equal(unknown.status, 1);
});


test("public surface helper removes findings and nested source excerpts", () => {
  const { publicSurfaceResult } = require("../src/surface-scans");
  const publicResult = publicSurfaceResult({sourceFiles:{"secret.txt":"private-marker"},report:{findings:[{snippet:"private-marker"}]},assessment:{checks:{source:"completed"}}});
  assert.ok(!JSON.stringify(publicResult).includes("private-marker"));
  assert.equal(publicResult.assessment.checks.source,"completed");
  assert.equal(publicResult.sourceEvidence.fileCount,1);
});

"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const { start } = require("./helpers/mcp-load-client");
const { reviewWithJev, MODEL } = require("../src/jev-review");

test("MCP requires operator opt-in, previews without source leakage, and keeps cached static reports separate", async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "pkgxray-jev-mcp-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const fixture = path.join(root, "fixture"); fs.mkdirSync(fixture);
  const marker = "inert-private-source-marker-8373";
  fs.writeFileSync(path.join(fixture, "package.json"), '{"name":"jev-mcp-fixture","version":"1.0.0","main":"index.js"}');
  fs.writeFileSync(path.join(fixture, "index.js"), `exports.value = ${JSON.stringify(marker)};`);
  const preload = path.join(root, "mock.cjs");
  fs.writeFileSync(preload, `require(${JSON.stringify(path.resolve(__dirname, "../src/http-client"))}).requestJson = async (_, options) => {
    const request = JSON.parse(options.body);
    return {model:request.model,answers:Object.fromEntries(Object.keys(request.questions).map(id=>[id,{type:'noul',noul:0.99}])),usage:{input_tokens:100,output_tokens:1}};
  };`);
  const args = { packageName: "fixture", sourceFiles: { "README.md": marker }, outputFormat: "json" };
  for (const enabled of [false, true]) {
    const client = start("static", { cwd: root, execArgv: ["--require", preload], env: {
      ...process.env, PKGXRAY_JEV: "0", PKGXRAY_JEV_REVIEW: enabled ? "1" : "0", TYPESAFE_API_KEY: "test-only", PKGXRAY_MCP_ALLOWED_ROOTS: root
    } });
    try {
      const listed = await client.init();
      const auditTool = listed.result.tools.find(x => x.name === "audit_agent_extension_supply_chain");
      assert.deepEqual(auditTool.inputSchema.properties.jevReview.enum, ["preview", "live"]);
      assert.equal(auditTool.annotations.openWorldHint, enabled);
      const call = input => client.request("tools/call", { name: "audit_agent_extension_supply_chain", arguments: input });
      const plain = (await call(args)).result.structuredContent;
      assert.equal(plain.jevReview, undefined);
      const preview = (await call({ ...args, jevReview: "preview" })).result.structuredContent;
      assert.equal(preview.jevReview.status, "preview");
      assert.equal(preview.jevReview.contentReturned, false);
      assert.equal(preview.jevReview.request, undefined);
      assert.ok(!JSON.stringify(preview.jevReview).includes(marker));
      assert.equal(preview.verdict, plain.verdict);
      const live = await call({ ...args, jevReview: "live" });
      if (!enabled) assert.match(live.error.message, /operator enablement/);
      else {
        assert.equal(live.result.structuredContent.jevReview.status, "completed");
        assert.equal(live.result.structuredContent.verdict, plain.verdict);
        assert.ok(!JSON.stringify(live.result.structuredContent.jevReview).includes(marker));
        assert.equal((await call(args)).result.structuredContent.jevReview, undefined);
      }
      const guardArgs = {
        reference: fixture, vulnerabilityCheck: false, githubMetadata: false, githubDiff: false,
        outputFormat: "json"
      };
      const baselineGuard = await client.request("tools/call", { name: "guard_agent_extension_install", arguments: guardArgs });
      const guard = await client.request("tools/call", { name: "guard_agent_extension_install", arguments: {
        ...guardArgs, jevReview: enabled ? "live" : "preview"
      } });
      assert.equal(guard.result.structuredContent.jevReview.status, enabled ? "completed" : "preview");
      assert.equal(guard.result.structuredContent.sourceEvidence.contentReturned, false);
      assert.equal(guard.result.structuredContent.allowed, baselineGuard.result.structuredContent.allowed);
      assert.equal(guard.result.structuredContent.decision, baselineGuard.result.structuredContent.decision);
      assert.deepEqual(guard.result.structuredContent.assessment.authorization, baselineGuard.result.structuredContent.assessment.authorization);
      assert.ok(!JSON.stringify(guard).includes(marker));
      const invalid = await call({ ...args, jevReview: true });
      assert.equal(invalid.error.code, -32602);
    } finally { await client.close(); }
  }
});

test("Jev bounds concurrent hosted calls and skips pre-cancelled work", async () => {
  const evidence = { sourceFiles: { "README.md": "Example documentation" } };
  const controller = new AbortController(); controller.abort();
  const cancelled = await reviewWithJev(evidence, {}, { apiKey: "test", signal: controller.signal, request: () => assert.fail("called") });
  assert.equal(cancelled.reason, "cancelled");
  const releases = [];
  const request = () => new Promise(resolve => releases.push(resolve));
  const first = reviewWithJev(evidence, {}, { apiKey: "test", request });
  const second = reviewWithJev(evidence, {}, { apiKey: "test", request });
  const busy = await reviewWithJev(evidence, {}, { apiKey: "test", request });
  assert.equal(busy.reason, "busy");
  const response = { model: MODEL, answers: { excerpt_0: { type: "noul", noul: 0.1 } }, usage: { input_tokens: 10, output_tokens: 1 } };
  releases.forEach(resolve => resolve(response));
  assert.ok((await Promise.all([first, second])).every(r => r.status === "completed"));
});

test("MCP decision gating requires operator permission and remains outside shared static cache", async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "pkgxray-jev-gate-mcp-"));
  t.after(() => fs.rmSync(root, {recursive:true,force:true}));
  const preload = path.join(root,"mock.cjs");
  fs.writeFileSync(preload, `require(${JSON.stringify(path.resolve(__dirname,"../src/http-client"))}).requestJson = async (_, opts) => {
    const b=JSON.parse(opts.body); return {model:b.model,answers:Object.fromEntries(Object.keys(b.questions).map(id=>[id,{type:'noul',noul:0.99}])),usage:{input_tokens:20,output_tokens:1}};
  };`);
  for (const gateEnabled of [false,true]) {
    const client = start("static", {cwd:root,execArgv:["--require",preload],env:{...process.env,PKGXRAY_JEV:"0",PKGXRAY_JEV_REVIEW:"1",PKGXRAY_JEV_GATE:gateEnabled?"1":"0",TYPESAFE_API_KEY:"test-only"}});
    try {
      await client.init();
      const args={packageName:"fixture",sourceFiles:{"README.md":"A benign synthetic test fixture."},outputFormat:"json"};
      const call = args => client.request("tools/call",{name:"audit_agent_extension_supply_chain",arguments:args});
      const baseline=(await call(args)).result.structuredContent;
      const result=await call({...args,jevGate:true});
      if (!gateEnabled) assert.match(result.error.message,/operator enablement/);
      else {
        assert.equal(result.result.structuredContent.jevGate.status,"held");
        assert.equal(result.result.structuredContent.verdict,"review");
        assert.ok(result.result.structuredContent.findings.some(f=>f.category==="jev-prompt-injection"));
        assert.equal((await call(args)).result.structuredContent.jevGate,undefined);
        assert.deepEqual((await call(args)).result.structuredContent.findings,baseline.findings);
      }
      assert.equal((await call({...args,jevGate:true,jevReview:"preview"})).error.code,-32602);
    } finally { await client.close(); }
  }
});

test("MCP runs on-signal Jev by default and operators can turn it off", async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "pkgxray-jev-default-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const args = { sourceFiles: { "index.js": "module.exports = 1;" }, outputFormat: "json" };
  for (const [env, expected] of [[{}, "passed"], [{ PKGXRAY_JEV: "0" }, undefined]]) {
    const client = start("static", { cwd: root, env: { ...process.env, TYPESAFE_API_KEY: "", PKGXRAY_JEV: "", ...env } });
    try {
      await client.init();
      const result = (await client.request("tools/call", { name: "audit_agent_extension_supply_chain", arguments: args })).result.structuredContent;
      assert.equal(result.jevGate?.status, expected);
    } finally { client.close(); }
  }
});

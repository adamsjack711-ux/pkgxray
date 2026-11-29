"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { auditEvidence } = require("../src/auditor");

test("browser engine agrees with Node on calibration and adversarial corpora without Node globals", () => {
  const root = path.join(__dirname, "..");
  const context = vm.createContext({ window: {}, atob, btoa, TextEncoder, TextDecoder, URL });
  vm.runInContext(fs.readFileSync(path.join(root, "browser-extension/auditor.browser.js"), "utf8"), context);
  const fixtures = [];
  for (const cohort of ["benign", "malicious"]) {
    const dir = path.join(root, "benchmark/corpus", cohort);
    for (const file of fs.readdirSync(dir).filter(f => f.endsWith(".json"))) {
      fixtures.push({ id: file, ...JSON.parse(fs.readFileSync(path.join(dir, file), "utf8")) });
    }
  }
  for (const name of ["cases.json", "holdout.json"]) fixtures.push(...JSON.parse(fs.readFileSync(path.join(root, "benchmark/adversarial", name))).cases);
  for (const { evidence, id: file } of fixtures) {
      const browser = context.window.SupplyChainAuditor.auditEvidence(evidence);
      const node = auditEvidence(evidence);
      assert.equal(browser.verdict, node.verdict, file);
      assert.equal(browser.score, node.score, file);
      assert.equal(JSON.stringify(browser.findings), JSON.stringify(node.findings), file);
  }
});

test("browser direct HTTP facts preserve syntax controls and UTF-8 budgets without Buffer", () => {
  const context = vm.createContext({ window: {}, atob, btoa, TextEncoder, TextDecoder, URL });
  vm.runInContext(fs.readFileSync(path.join(__dirname, "../browser-extension/auditor.browser.js"), "utf8"), context);
  assert.equal(vm.runInContext("typeof Buffer", context), "undefined");
  const helper = vm.runInContext("pure['./http-call-facts']", context);
  const nodeHelper = require("../src/http-call-facts");
  const cases = require("../ci/v2-engineering-evidence-v1/network-capability-contract-v1.json").cases;
  for (const item of cases) {
    assert.equal(JSON.stringify(helper.directHttpCalls(item.source)), JSON.stringify(nodeHelper.directHttpCalls(item.source)), item.id);
  }
  for (const source of ["require('https').get('https://example.invalid');", "/*" + "é".repeat(530000) + "*/", "/*" + "\ud800".repeat(350000) + "*/"]) {
    assert.equal(JSON.stringify(helper.directHttpCalls(source)), JSON.stringify(nodeHelper.directHttpCalls(source)));
  }
  const evidence = { packageName: "inert-browser-http", sourceFiles: {
    "package.json": JSON.stringify({ name: "inert-browser-http", version: "1.0.0", license: "MIT" }),
    "index.js": "require('https').get('https://example.invalid');"
  }};
  const actual = context.window.SupplyChainAuditor.auditEvidence(evidence);
  assert.equal(actual.findings.filter(f => f.category === "network-access").length, 1);
  assert.equal(JSON.stringify(actual.findings), JSON.stringify(auditEvidence(evidence).findings));
});

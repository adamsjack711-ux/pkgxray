"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { auditEvidence } = require("../src/auditor");
const { authorizationFor } = require("../src/approval-policy");
const { reviewWithJev, MODEL } = require("../src/jev-review");
const payload = 'import base64\nexec(base64.b64decode("aW5lcnQ="))\n';
function evidence(source) {
  return {ecosystem:"PyPI",sourceFiles:{"pyproject.toml":'[project]\nname="inert-demo"\nversion="1.0.0"',"demo/module.py":source}};
}
test("Python module source signals reach the auditor without clearing behavioral holds", () => {
  const report = auditEvidence(evidence(payload));
  assert.equal(report.verdict,"block");
  assert.ok(report.findings.some(f=>f.category === "code-execution" && f.file === "demo/module.py"));
  assert.ok(report.findings.some(f=>f.category === "unsupported-behavior"));
  assert.ok(authorizationFor(report).mandatoryHoldReasons.includes("unsupported-behavior"));
});
test("Python comments, strings, shadowed builtins and unrelated operations retain REVIEW", () => {
  const benign = [
    '# import base64\n# exec(base64.b64decode("aW5lcnQ="))\n',
    'DOC = r\'exec(base64.b64decode("aW5lcnQ="))\'\n',
    'DOC = RF\'\'\'Example: exec(base64.b64decode("aW5lcnQ="))\'\'\'\n',
    'import base64\nblob = base64.b64decode("aW5lcnQ=")\nexec("VALUE = 1")\n',
    'import base64\ndef call(exec):\n    exec(base64.b64decode("aW5lcnQ="))\n',
    'import base64\nclass Example:\n    def exec(self, x): return x\nobj = Example()\nobj.exec(base64.b64decode("aW5lcnQ="))\n'
  ];
  for (const source of benign) {
    const report = auditEvidence(evidence(source));
    assert.equal(report.verdict,"review",source);
    assert.ok(!report.findings.some(f=>f.category === "code-execution"),source);
  }
});
test("browser and website bundles include the same pure Python source signals", async () => {
  const context = vm.createContext({window:{},atob,btoa,TextEncoder,TextDecoder,URL});
  vm.runInContext(fs.readFileSync(path.resolve(__dirname,"../browser-extension/auditor.browser.js"),"utf8"),context);
  const website = await import("../website/scanner/engine.mjs");
  for (const source of [payload,'DOC = \'exec(base64.b64decode("x"))\'\n']) {
    const input = evidence(source), node = auditEvidence(input);
    for (const report of [context.window.SupplyChainAuditor.auditEvidence(input),website.auditEvidence(input)]) {
      assert.equal(report.verdict,node.verdict);
      assert.equal(JSON.stringify(report.findings),JSON.stringify(node.findings));
    }
  }
});
test("Jev preview and mocked extremes cannot change Python BLOCK or mandatory holds", async () => {
  const input = evidence(payload), report = auditEvidence(input), baseline = JSON.stringify(report);
  const preview = await reviewWithJev(input,report,{dryRun:true});
  assert.equal(preview.status,"preview");
  assert.ok(preview.request.state.excerpts.some(e=>e.text.includes("base64.b64decode")));
  const authorization = authorizationFor(report);
  for (const probability of [0,1]) {
    const review = await reviewWithJev(input,report,{apiKey:"test-only",request:async(_,options)=>{
      const input = JSON.parse(options.body);
      return {model:MODEL,answers:Object.fromEntries(Object.keys(input.questions).map(id=>[id,{type:"noul",noul:probability}])),usage:{input_tokens:10,output_tokens:1}};
    }});
    assert.equal(review.status,"completed");
    assert.equal(JSON.stringify(report),baseline);
    assert.deepEqual(authorizationFor(report),authorization);
    assert.equal(report.verdict,"block");
  }
});


test("Python source-signal resource limits produce a cited mandatory hold", () => {
  const report = auditEvidence(evidence("# inert padding\n"+" ".repeat(1024*1024)+payload));
  assert.equal(report.verdict,"review");
  assert.ok(report.findings.some(f=>f.category === "unsupported-behavior" && f.file === "demo/module.py" && /limit reached/.test(f.snippet)));
  assert.ok(authorizationFor(report).mandatoryHoldReasons.includes("unsupported-behavior"));
});

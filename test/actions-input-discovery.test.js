"use strict";
const test = require("node:test"), assert = require("node:assert/strict"), fs = require("node:fs/promises"), path = require("node:path"), os = require("node:os");
const { discoverInputImports } = require("../src/actions-input-discovery");
const { discoverActionInputImports, analyzeActionInputFlows } = require("../src/actions-input-flows");
test("AST import candidates preserve literal ownership and never infer runtime execution from source text", () => {
  const result = discoverInputImports({ "main.cjs": "// require('./comment.js')\nconst text = \"require('./string.js')\"; const loaded = require('./real.js'); function dormant(){ return require('./lazy.js'); }\n", "other.mjs": "import {helper} from './helper.mjs'; export {next} from './next.mjs';" });
  assert.deepEqual(result.imports.map(ref => ref.request).sort(), ["./helper.mjs", "./lazy.js", "./next.mjs", "./real.js"]);
  assert.ok(result.imports.every(ref => ["cjs", "esm"].includes(ref.kind) && Number.isInteger(ref.line)));
  assert.equal(result.formats.find(row => row.file === "main.cjs").cjsCompatible, true); assert.equal(result.formats.find(row => row.file === "other.mjs").esmSyntax, true);
  const shadowed = discoverInputImports({ "main.js": "function fake(require){ return require('./not-real.js'); }" }); assert.deepEqual(shadowed.imports, []); assert.ok(shadowed.gaps.some(gap => gap.kind === "shadowed-loader"));
  for (const text of ["const f=function require(){require('./helper.cjs')};f();", "const C=class require{method(){require('./helper.cjs')}};"]) {
    const privateName=discoverInputImports({"main.cjs":text});assert.deepEqual(privateName.imports,[]);assert.ok(privateName.gaps.some(gap=>gap.kind==="shadowed-loader"));
  }
  const external = discoverInputImports({ "main.js": "require('@actions/core'); require(variable); import('./dynamic.mjs');" }); assert.deepEqual(external.imports, []); assert.ok(external.gaps.some(gap => gap.kind === "external-module")); assert.ok(external.gaps.some(gap => gap.kind === "dynamic-loader"));
});
test("literal request/AST limits and ambiguous wrapper syntax never claim a complete parser prefix", () => {
  const oversized = discoverInputImports({ "main.js": "x".repeat(1024 * 1024 + 1) }); assert.deepEqual(oversized.imports, []); assert.ok(oversized.gaps.some(gap => gap.kind === "source-budget"));
  const names = Array.from({ length: 513 }, (_, n) => `require('./module${n}.js');`).join("\n"), limited = discoverInputImports({ "main.js": names }); assert.deepEqual(limited.imports, []); assert.ok(limited.gaps.some(gap => gap.kind === "ast-budget"));
  for (const text of ["const require = function(){};", "const {__dirname} = {};", "await Promise.resolve();"]) { const wrapper = discoverInputImports({ "main.js": text }); assert.equal(wrapper.formats[0].cjsCompatible, false); }
});
test("isolated parser treats source as inert data and refuses forged analysis authority", async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-input-discovery-")); t.after(() => fs.rm(root, { recursive: true, force: true }));
  const sentinel = path.join(root, "never-created"), source = `require('node:fs').writeFileSync(${JSON.stringify(sentinel)},'never run'); const value=require('./helper.js');`;
  const result = await discoverActionInputImports({ "main.cjs": source }); assert.equal(result.status, "completed"); assert.equal(result.result.imports[0].request, "./helper.js"); await assert.rejects(fs.access(sentinel));
  await assert.rejects(analyzeActionInputFlows({ sources: { "main.cjs": source } }), error => error.code === "ACTIONS_INPUT_CAPTURE_CONTEXT");
});
test("worker deadline/cancellation and admission stay bounded through termination", async () => {
  const source = { "main.cjs": "const inert = '" + "x".repeat(256 * 1024) + "';" };
  assert.equal((await discoverActionInputImports(source, { deadline: Date.now() - 1 })).status, "timeout");
  const first = new AbortController(), second = new AbortController();
  const a = discoverActionInputImports(source, { signal: first.signal }), b = discoverActionInputImports(source, { signal: second.signal });
  assert.equal((await discoverActionInputImports(source)).status, "busy"); first.abort(); second.abort();
  const settled = await Promise.allSettled([a, b]); assert.ok(settled.every(result => result.status === "rejected"));
  assert.equal((await discoverActionInputImports({ "main.cjs": "const inert = 1;" })).status, "completed");
});

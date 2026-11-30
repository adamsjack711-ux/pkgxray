"use strict";
const test = require("node:test"), assert = require("node:assert/strict");
const { createCollectedActionContext: create, getCollectedActionContext: get } = require("../src/actions-input-bindings");
const { verifyGitObjectProof } = require("../src/git-object-proof");
const { gitProofFixture } = require("./helpers/git-proof-fixture");
function capture(extra = {}) {
  const result = { sourceFiles: { "action.yml": "name: inert input fixture\ninputs:\n  command-name:\n    required: true\n    default: inert-default\nruns:\n  using: node20\n  main: main.js\n", "main.js": "const value = process.env['INPUT_COMMAND-NAME'];\n" },
    metadataRoles: new Map([["action.yml", "action"]]), runtimeReferences: [{ file: "action.yml", target: "main.js", kind: "javascript", status: "collected" }], sourceContext: "action-repository", ...extra };
  if (!Object.hasOwn(result, "completeSourceFiles")) result.completeSourceFiles = new Set(Object.keys(result.sourceFiles));
  return result;
}
function localRef(input) { const file = ".github/workflows/check.yml"; input.completeSourceFiles.add(file); input.localReferences = [{ file, line: input.sourceFiles[file].split("\n").findIndex(line => line.includes("- uses: ./")) + 1, target: "action.yml", kind: "action", status: "collected" }]; }
test("collector context snapshots original sources/roles and keeps repository caller origins unknown despite defaults", () => {
  const input = capture(), token = create(input), value = get(token);
  assert.equal(Object.isFrozen(token), true); assert.equal(value.profiles.length, 1); assert.equal(value.profiles[0].inputs[0].key, "INPUT_COMMAND-NAME");
  assert.equal(value.profiles[0].inputs[0].defaultValue, "inert-default"); assert.deepEqual(value.invocations, []); assert.ok(value.gaps.includes("caller-unknown"));
  input.sourceFiles["main.js"] = "changed"; input.metadataRoles.clear(); input.runtimeReferences[0].target = "changed.js";
  assert.equal(get(token).sources["main.js"], "const value = process.env['INPUT_COMMAND-NAME'];\n"); assert.equal(get(token).profiles[0].roots[0].file, "main.js");
  assert.equal(get({}), undefined); assert.equal(get(JSON.parse(JSON.stringify(token))), undefined); assert.throws(() => { value.profiles[0].inputs[0].key = "FORGED"; }, TypeError);
});
test("normalization collisions, composite metadata and uncollected runtime references cannot create JS input profiles", () => {
  const input = capture();
  for (const metadata of [input.sourceFiles["action.yml"].replace("  command-name:", "  COMMAND-NAME:\n    default: other\n  command-name:"), input.sourceFiles["action.yml"].replace("using: node20", "using: composite")]) {
    const value = get(create(capture({ sourceFiles: { ...input.sourceFiles, "action.yml": metadata } }))); assert.equal(value.profiles.length, 0);
  }
  assert.equal(get(create(capture({ runtimeReferences: [] }))).profiles.length, 0);
  assert.equal(get(create(capture({ metadataRoles: new Map([["action.yml", "workflow"]]) }))).profiles.length, 0);
});
test("private actual Git selections bind every selected source; public claims and changed snapshots are rejected", () => {
  const input = capture(), proof = gitProofFixture(input.sourceFiles), verified = verifyGitObjectProof({ expectedRevision: proof.expectedRevision, proof: proof.proof, selectedSources: input.sourceFiles });
  const token = create({ ...input, verifiedActionGitResult: verified }); assert.equal(get(token).profiles.length, 1);
  assert.throws(() => create({ ...input, verifiedActionGitResult: { ...verified } }), error => error.code === "ACTIONS_INPUT_IDENTITY_MISMATCH");
  assert.throws(() => create({ ...input, sourceFiles: { ...input.sourceFiles, "main.js": "different bytes" }, verifiedActionGitResult: verified }), error => error.code === "ACTIONS_INPUT_IDENTITY_MISMATCH");
  verified.revision = "0".repeat(40); assert.equal(get(create({ ...input, verifiedActionGitResult: verified })).profiles.length, 1);
});
test("local action path and public integrity metadata alone never promote workflow event or secret origins", () => {
  const input = capture({ sourceContext: "workspace" }); input.sourceFiles[".github/workflows/check.yml"] = "on: pull_request_target\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ./\n        with:\n          command-name: ${{ secrets.EXAMPLE }}\n"; input.metadataRoles.set(".github/workflows/check.yml", "workflow"); localRef(input);
  const value = get(create(input)); assert.equal(value.invocations.length, 1); assert.equal(value.invocations[0].identityResolved, false); assert.deepEqual(value.invocations[0].bindings, []);
  assert.ok(value.gaps.includes("invocation-identity-unresolved"));
});
test("configuration B can request separately verified action revision A without authenticating the workflow at A", () => {
  const input = capture({ sourceContext: "workspace" }), selectedA = { ...input.sourceFiles }, proofA = gitProofFixture(selectedA);
  input.verifiedActionGitResult = verifyGitObjectProof({ expectedRevision: proofA.expectedRevision, proof: proofA.proof, selectedSources: selectedA });
  input.sourceFiles[".github/workflows/check.yml"] = `on: pull_request_target\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@${"a".repeat(40)}\n        with:\n          ref: ${proofA.expectedRevision}\n      - uses: ./\n        with:\n          command-name: \${{ secrets.EXAMPLE }}\n`;
  input.metadataRoles.set(".github/workflows/check.yml", "workflow"); localRef(input);
  const context = get(create(input)); assert.equal(context.invocations.length, 1); assert.equal(context.invocations[0].identityResolved, true); assert.equal(context.invocations[0].bindings[0].origin, "secret-context");
  assert.equal(Object.hasOwn(context.invocations[0], "workflowGitAuthenticated"), false);
  for (const ref of ["main", "0".repeat(40), "${{ github.event.pull_request.head.sha }}"]) {
    const sourceFiles = { ...input.sourceFiles, ".github/workflows/check.yml": input.sourceFiles[".github/workflows/check.yml"].replace(`ref: ${proofA.expectedRevision}`, `ref: ${ref}`) };
    const value = get(create({ ...input, sourceFiles })); assert.equal(value.invocations[0].identityResolved, false); assert.deepEqual(value.invocations[0].bindings, []);
  }
  const mutated = { ...input.sourceFiles, ".github/workflows/check.yml": input.sourceFiles[".github/workflows/check.yml"].replace("      - uses: ./", "      - run: echo unknown mutation\n      - uses: ./") };
  assert.equal(get(create({ ...input, sourceFiles: mutated })).invocations[0].identityResolved, false);
});
function resolvedCapture(metadata, withText = "        with:\n          command-name: ${{ secrets.EXAMPLE }}\n") {
  const input = capture({ sourceContext: "workspace" }); if (metadata) input.sourceFiles["action.yml"] = metadata;
  const proof = gitProofFixture(input.sourceFiles); input.verifiedActionGitResult = verifyGitObjectProof({ expectedRevision: proof.expectedRevision, proof: proof.proof, selectedSources: input.sourceFiles });
  input.sourceFiles[".github/workflows/check.yml"] = `on: pull_request_target\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@${"a".repeat(40)}\n        with:\n          ref: ${proof.expectedRevision}\n      - uses: ./\n${withText}`;
  input.metadataRoles.set(".github/workflows/check.yml", "workflow"); localRef(input); return input;
}
test("shared workflow schemas and exact collected local reference guard caller origin authority", () => {
  for (const mutate of [text => text.replace("  check:", "  'invalid job':"), text => text.replace("      - uses:", "      - id: repeated\n        uses:").replace("      - uses: ./", "      - id: repeated\n        uses: ./"), text => "permissions: invented\n" + text.replace("    runs-on:", "    permissions: {}\n    runs-on:"), text => text.replace("      - uses: ./", "      - uses: ./missing/../")]) {
    const input = resolvedCapture(); input.sourceFiles[".github/workflows/check.yml"] = mutate(input.sourceFiles[".github/workflows/check.yml"]); localRef(input);
    assert.equal(get(create(input)).invocations.some(invocation => invocation.identityResolved), false);
  }
  const input = resolvedCapture(); input.localReferences = []; assert.equal(get(create(input)).invocations[0].identityResolved, false);
});
test("metadata expression defaults cannot gain workflow secret/event origin semantics", () => {
  for (const value of ["${{ secrets.DEFAULT }}", "${{ github.event.pull_request.title }}"]) {
    const metadata = capture().sourceFiles["action.yml"].replace("inert-default", value), input = resolvedCapture(metadata, "");
    const context = get(create(input)); assert.equal(context.invocations[0].identityResolved, true); assert.equal(context.invocations[0].bindings[0].origin, "unknown"); assert.ok(context.gaps.includes("dynamic-default"));
  }
});
test("complete-read and truncation markers gate metadata/runtime/import profiles even without Git proof", () => {
  for (const file of ["action.yml", "main.js"]) {
    const input = capture(); input.completeSourceFiles.delete(file); const value = get(create(input)); assert.equal(value.profiles.length, 0); assert.ok(value.gaps.includes("incomplete-source"));
  }
  const input = capture({ truncatedSourceFiles: new Set(["main.js"]) }); assert.equal(get(create(input)).profiles.length, 0);
  const moduleInput = capture({ moduleSources: new Map([["helper.js", "const incomplete = 1;"]]) }); const moduleContext = get(create(moduleInput)); assert.equal(Object.hasOwn(moduleContext.sources, "helper.js"), false); assert.ok(moduleContext.gaps.includes("incomplete-source"));
  const verified = resolvedCapture(); verified.completeSourceFiles.delete("main.js"); assert.throws(() => create(verified), error => error.code === "ACTIONS_INPUT_INCOMPLETE_CAPTURE");
});
test("invalid known action metadata container fields cannot establish an input profile", () => {
  const input = capture();
  for (const metadata of [input.sourceFiles["action.yml"].replace("name: inert input fixture", "name:\n  invalid: map"), input.sourceFiles["action.yml"].replace("    required: true", "    description:\n      invalid: map"), input.sourceFiles["action.yml"] + "outputs:\n  answer: invalid\n", input.sourceFiles["action.yml"] + "branding:\n  icon:\n    invalid: map\n", input.sourceFiles["action.yml"] + "env:\n  INPUT_COMMAND-NAME: unknown\n"]) assert.equal(get(create(capture({ sourceFiles: { ...input.sourceFiles, "action.yml": metadata } }))).profiles.length, 0);
});
test("known invalid name containers and missing/unknown/unsupported trigger shapes cannot authorize caller origins", () => {
  const mutateCases = [text => "name:\n  invalid: map\n" + text, text => "run-name:\n  invalid: map\n" + text, text => text.replace("    runs-on:", "    name:\n      invalid: map\n    runs-on:"), text => text.replace("      - uses: actions/checkout@", "      - name:\n          invalid: map\n        uses: actions/checkout@"), text => text.replace("      - uses: ./", "      - name:\n          invalid: map\n        uses: ./"), text => text.replace("on: pull_request_target\n", ""), text => text.replace("on: pull_request_target", "on: invented_event"), text => text.replace("on: pull_request_target", "on:\n  pull_request_target: invalid"), text => text.replace("on: pull_request_target", "on:\n  pull_request_target:\n    unknown-filter: invalid")];
  for (const mutate of mutateCases) { const input = resolvedCapture(); input.sourceFiles[".github/workflows/check.yml"] = mutate(input.sourceFiles[".github/workflows/check.yml"]); localRef(input); const value = get(create(input)); assert.equal(value.invocations.some(invocation => invocation.identityResolved), false); assert.ok(value.gaps.includes("invocation-context")); }
  const input = resolvedCapture(); input.sourceFiles[".github/workflows/check.yml"] = input.sourceFiles[".github/workflows/check.yml"].replace("on: pull_request_target", "on:\n  pull_request_target:"); localRef(input); assert.equal(get(create(input)).invocations[0].identityResolved, true);
});

"use strict";
const test = require("node:test"), assert = require("node:assert/strict");
const fs = require("node:fs/promises"), os = require("node:os"), path = require("node:path");
const { inspectShellStage: inspect, inspectShellStages, publicShellStageCoverage, LIMITS } = require("../src/shell-stage-signals");
const { scanGithubActions, inspectGithubActions } = require("../src/actions-scan");
const { publicSurfaceResult } = require("../src/surface-scans");
const payload = "# inert fixture only\npass\n";
const encoded = Buffer.from(payload).toString("base64");
const pipeline = `printf '%s' '${encoded}' | base64 --decode | python3`;
const script = "#!/bin/sh\nset -eu\n" + pipeline + "\n";
const edge = { kind: "composite-script", status: "collected", target: "stage.sh", interpreter: "shell" };
test("complete literal shell envelope yields metadata without decoded source or execution claims", () => {
  for (const decoder of ["--decode", "-d"]) for (const interpreter of ["python3", "sh", "bash"]) {
    const r = inspect("stage.sh", script.replace("--decode", decoder).replace("| python3", "| " + interpreter), "shell");
    assert.equal(r.status, "matched"); assert.equal(r.matches[0].interpreter, interpreter);
    assert.equal(r.matches[0].decodedBytes, Buffer.byteLength(payload));
    assert.equal(r.matches[0].decodedSha256, require("node:crypto").createHash("sha256").update(payload).digest("hex"));
    assert.equal(r.matches[0].line, 3); assert.ok(!JSON.stringify(r).includes(encoded)); assert.ok(!JSON.stringify(r).includes(payload));
  }
  assert.equal(inspect("stage.sh", script, "direct").status, "matched");
  const mixed = "#!/bin/sh\r\n# inert\n" + pipeline + "\r\n";
  assert.equal(inspect("stage.sh", mixed, "shell").matches[0].index, mixed.indexOf(pipeline));
});
test("data-only decoding, quoted examples and unsupported shell behavior cannot manufacture the envelope", () => {
  for (const text of [
    "# " + pipeline, "printf '%s' 'quoted " + pipeline + "'", pipeline.replace("| python3", "> output.txt"),
    pipeline.replace("'%s'", "'%b'"), pipeline + " --", pipeline + "; echo inert", "if true; then\n" + pipeline + "\nfi",
    "alias base64=other\n" + pipeline, pipeline + "\nbase64() { :; }", "exit 0\n" + pipeline,
    pipeline.replace(encoded, "$STAGE"), pipeline.replace(encoded, "$(unknown)"),
    pipeline.replace("printf", "echo"), pipeline.replace("base64", "custom"),
    "cat <<'END'\n" + pipeline + "\nEND", "set +e\n" + pipeline, pipeline + "\nset -eu",
    "#!/usr/bin/python3\n" + pipeline
  ]) assert.notEqual(inspect("stage.sh", text, "shell").status, "matched", text);
  for (const bytes of [Buffer.from([0xff]), Buffer.from([0]), Buffer.from("")])
    assert.notEqual(inspect("stage.sh", pipeline.replace(encoded, bytes.toString("base64")), "shell").status, "matched");
  assert.notEqual(inspect("stage.sh", pipeline.replace(encoded, "YR=="), "shell").status, "matched");
  assert.notEqual(inspect("stage.sh", pipeline, "direct").status, "matched");
  for (const file of ["docs/stage.sh", "tests/stage.sh", "examples/stage.sh", "README.md"])
    assert.equal(inspect(file, script, "shell").status, "excluded");
});
test("only unambiguous collected shell references are inspected and budgets never certify a prefix", () => {
  assert.equal(inspectShellStages({ "stage.sh": script }).matches.length, 0);
  for (const invalid of [{ ...edge, status: "omitted" }, { ...edge, kind: "javascript" }, { ...edge, interpreter: "python" }])
    assert.equal(inspectShellStages({ "stage.sh": script }, [invalid]).matches.length, 0);
  assert.equal(inspectShellStages({ "stage.sh": script }, [edge, { ...edge, interpreter: "python" }]).matches.length, 0);
  assert.equal(inspectShellStages({ "stage.sh": script }, [edge, edge]).matches.length, 1);
  assert.equal(inspect("stage.sh", script + " ".repeat(LIMITS.maxFileBytes), "shell").status, "budget");
  const oversized = Buffer.alloc(LIMITS.maxStageBytes + 1, 32).toString("base64");
  assert.equal(inspect("stage.sh", pipeline.replace(encoded, oversized), "shell").status, "budget");
  const source = Object.fromEntries(Array.from({ length: 110 }, (_, n) => [`f${n}.sh`, script]));
  const refs = Object.keys(source).map(target => ({ ...edge, target }));
  const r = inspectShellStages(source, refs); assert.equal(r.matches.length, LIMITS.maxFiles); assert.equal(r.coverage.statusCounts.budget, 10);
  const padded = script + "#" + " ".repeat(120000);
  const total = inspectShellStages(Object.fromEntries(Object.keys(source).map(file => [file, padded])), refs);
  assert.ok(total.coverage.bytesReadForSignals <= LIMITS.maxTotalBytes); assert.ok(total.coverage.statusCounts.budget > 0);
  const bounded = inspectShellStages({ "stage.sh": script }, Array(201).fill(edge));
  assert.equal(bounded.matches.length, 0); assert.equal(bounded.coverage.referenceLimitReached, true);
  assert.equal(bounded.coverage.filesReadForSignals, 0);
  const conflictingTail = inspectShellStages({ "stage.sh": script }, [...Array(200).fill(edge), { ...edge, interpreter: "python" }]);
  assert.equal(conflictingTail.matches.length, 0);
});
test("public shell coverage contains fixed counters only", () => {
  const marker = "private-stage-content";
  const input = { complete: true, filesReadForSignals: 101, bytesReadForSignals: -1, decodedSource: marker,
    statusCounts: { matched: 1, abstained: marker, excluded: 0, budget: 0 }, limits: { marker }, decodedBehaviorModeled: true };
  const r = publicShellStageCoverage(input); assert.equal(r.complete, false); assert.equal(r.filesReadForSignals, null);
  assert.equal(r.bytesReadForSignals, null); assert.equal(r.statusCounts.abstained, null); assert.equal(r.decodedBehaviorModeled, false);
  assert.ok(!JSON.stringify(r).includes(marker));
  assert.equal(publicShellStageCoverage({ statusCounts: { matched: 101 } }).statusCounts.matched, null);
  assert.doesNotThrow(() => inspectGithubActions({ "stage.sh": script }, { localReferences: {} }));
  const publicResult = publicSurfaceResult({ sourceFiles: { "stage.sh": script }, sourceCoverage: { shellStages: input }, report: { findings: [] } });
  assert.ok(!JSON.stringify(publicResult).includes(marker)); assert.ok(!JSON.stringify(publicResult).includes(encoded));
  const cohort = require("../scripts/validate-surface-cohort").summarize({ report: { verdict: "review", findings: [] }, sourceCoverage: { shellStages: input } });
  assert.deepEqual(cohort.coverage.shellStages, r); assert.ok(!JSON.stringify(cohort).includes(marker));
});
test("collected action shell envelopes remain REVIEW and preview uploads only original synthetic source", async t => {
  const root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-shell-stage-")));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  await fs.writeFile(path.join(root, "action.yml"), 'name: inert\ndescription: inert fixture\nruns:\n  using: composite\n  steps:\n    - run: bash "$GITHUB_ACTION_PATH/stage.sh"\n      shell: bash\n');
  await fs.writeFile(path.join(root, "stage.sh"), script);
  const r = await scanGithubActions(root, { jevReview: "preview", jevOptions: { apiKey: "" } });
  const matches = r.report.findings.filter(f => f.category === "actions-encoded-interpreter-stage");
  assert.equal(matches.length, 1); assert.equal(matches[0].severity, "medium"); assert.equal(r.report.verdict, "review");
  assert.equal(r.allowed, false); assert.equal(r.sourceCoverage.shellStages.statusCounts.matched, 1);
  assert.equal(r.jevReview.status, "preview");
  const wire = JSON.stringify(r.jevReview.requests); assert.ok(wire.includes(encoded)); assert.ok(!wire.includes("# inert fixture only"));
  const safe = JSON.stringify(publicSurfaceResult(r)); assert.ok(!safe.includes(encoded)); assert.ok(!safe.includes("# inert fixture only"));
  await fs.writeFile(path.join(root, "stage.sh"), script + "#" + " ".repeat(512));
  const short = await scanGithubActions(root, { maxFileBytes: 220 });
  assert.equal(short.sourceCoverage.shellStages.statusCounts.matched, 0);
  assert.ok(short.sourceCoverage.localReferences.some(e => e.kind === "composite-script" && e.status === "omitted" && e.reason === "local source is oversized"));
  assert.equal(inspectGithubActions({ "stage.sh": script }).report.findings.some(f => f.category === "actions-encoded-interpreter-stage"), false);
});

"use strict";
const test = require("node:test"), assert = require("node:assert/strict");
const fs = require("node:fs/promises"), path = require("node:path"), os = require("node:os");
const { inspectWorkflowFlow: inspect, inspectWorkflowFlows: inspectAll, publicWorkflowFlowCoverage: project, LIMITS } = require("../src/actions-workflow-flows");
const SHA = "a".repeat(40), FILE = ".github/workflows/check.yml";
const checkout = (ref = "${{ github.event.pull_request.head.sha }}", extra = "") => `      - uses: actions/checkout@${SHA}\n        with:\n          ref: ${ref}\n${extra}`;
const script = (command = "bash ./scripts/check.sh") => `      - run: ${command}\n`;
function workflow(steps = checkout() + script(), { workflowPermissions = "permissions:\n  contents: write\n", jobFields = "", rootFields = "", event = "on: pull_request_target\n" } = {}) {
  return `${event}${workflowPermissions}${rootFields}jobs:\n  check:\n    runs-on: ubuntu-latest\n${jobFields}    steps:\n${steps}`;
}
const run = (steps, options) => inspect(FILE, workflow(steps, options));
test("event, configured permissions and next workspace script request form one conditional source graph", () => {
  const result = run(); assert.equal(result.status, "matched"); assert.equal(result.matches.length, 1);
  const fact = result.matches[0]; assert.equal(fact.configuredPermissions, "write-requested"); assert.equal(fact.permissionScope, "workflow"); assert.equal(fact.interpreter, "bash");
  assert.ok(fact.eventLine < fact.checkoutLine && fact.checkoutLine < fact.line); assert.match(fact.scriptPathSha256, /^[a-f0-9]{64}$/);
  assert.ok(!JSON.stringify(fact).includes("scripts/check.sh")); assert.ok(!JSON.stringify(fact).includes("github.event"));
  for (const event of ["'on':\n  'pull_request_target':\n", '"on": pull_request_target\n']) assert.equal(run(undefined, { event }).matches.length, 1);
  for (const command of ["sh './scripts/check.sh'", 'node "scripts/check.js"', "python3 scripts/check.py", "./scripts/check.sh"]) assert.equal(run(checkout() + script(command)).matches.length, 1);
});
test("job permission maps replace workflow requests without invented defaults or OIDC repository write", () => {
  for (const [jobFields, expected] of [["    permissions:\n      contents: read\n", "read-requested"], ["    permissions: {}\n", "none-requested"], ["    permissions:\n      id-token: write\n", "none-requested"]]) {
    const f = run(undefined, { jobFields }).matches[0]; assert.equal(f.configuredPermissions, expected); assert.equal(f.permissionScope, "job");
    if (jobFields.includes("id-token")) assert.equal(f.oidcRequested, true);
  }
  assert.equal(run(undefined, { workflowPermissions: "permissions:\n" }).matches.length, 0);
  assert.equal(run(undefined, { jobFields: "    permissions:\n" }).matches.length, 0);
  assert.equal(run(undefined, { workflowPermissions: "" }).matches[0].configuredPermissions, "unknown");
  assert.equal(run(undefined, { workflowPermissions: "permissions: read-all\n" }).matches[0].configuredPermissions, "read-requested");
  for (const permission of ["contents: ${{ inputs.level }}", "unknown-scope: write", "id-token: read", "contents: invented"]) { const result = run(undefined, { jobFields: `    permissions:\n      ${permission}\n` }); assert.equal(result.matches.length, 0); assert.ok(result.gaps.includes("permission-context")); }
});
test("checkout replacement, separate jobs and lexical workspace paths cannot retain stale PR provenance", () => {
  assert.equal(run(checkout(undefined, "          repository: other/repository\n") + script()).matches.length, 0);
  assert.equal(run(checkout("${{ github.head_ref }}") + script()).matches.length, 0);
  assert.equal(run(checkout("${{ github.event.pull_request.head.ref }}", "          repository: ${{ github.event.pull_request.head.repo.full_name }}\n") + script()).matches.length, 1);
  assert.equal(run(checkout() + checkout(SHA) + script()).matches.length, 0);
  assert.equal(run(script() + checkout()).matches.length, 0);
  assert.equal(run(checkout() + "      - uses: org/unknown@" + SHA + "\n" + script()).matches.length, 0);
  assert.equal(run(checkout() + script("echo ordinary") + script()).matches.length, 0);
  assert.equal(run(checkout() + script() + script()).matches.length, 1);
  assert.equal(run(checkout(undefined, "          path: source\n") + script("bash source/scripts/check.sh")).matches.length, 1);
  assert.equal(run(checkout(undefined, "          path: source\n") + script("bash scripts/check.sh")).matches.length, 0);
  assert.equal(run(checkout(undefined, "          path: source\n") + script("bash source-other/scripts/check.sh")).matches.length, 0);
  assert.equal(run(checkout(undefined, "          path: source\n") + checkout(SHA, "          path: other\n") + script("bash source/scripts/check.sh")).matches.length, 0);
  const otherJob = workflow(checkout()) + "  other:\n    runs-on: ubuntu-latest\n    steps:\n" + script(); assert.equal(inspect(FILE, otherJob).matches.length, 0);
});
test("guards, environment, defaults, custom runtime contexts and unknown step semantics hold relations", () => {
  for (const jobFields of ["    if: false\n", "    needs: predecessor\n", "    strategy:\n      matrix:\n        mode: inert\n", "    container: alpine\n", "    environment: release\n", "    defaults:\n      run:\n        shell: bash\n", "    env:\n      PATH: /inert\n", "    uses: org/reusable@" + SHA + "\n"]) assert.equal(run(undefined, { jobFields }).matches.length, 0);
  for (const rootFields of ["env:\n  BASH_ENV: /inert\n", "defaults:\n  run:\n    working-directory: subdir\n"]) assert.equal(run(undefined, { rootFields }).matches.length, 0);
  for (const field of ["if: false", "env:\n          PATH: /inert", "working-directory: subdir", "continue-on-error: true", "shell: custom {0}"]) assert.equal(run(checkout() + script() + `        ${field}\n`).matches.length, 0);
  for (const extra of ["          path: ../outside\n", "          path: ${{ inputs.path }}\n", "          sparse-checkout: scripts\n", "          repository: ${{ inputs.repo }}\n"]) assert.equal(run(checkout(undefined, extra) + script()).matches.length, 0);
});
test("literal logging, examples, options and shell/expression syntax cannot invent executable links", () => {
  for (const command of ["echo 'bash ./scripts/check.sh'", "printf 'node scripts/check.js'", "bash -script.sh", "python3 -script.py", "node --eval 'inert'", "bash ./scripts/check.sh && echo inert", "bash $SCRIPT", '"bash ./scripts/check.sh # ${{ github.event.pull_request.title }}"', "|\n          # ${{ github.event.pull_request.title }}\n          bash scripts/check.sh", "|\n          bash scripts/check.sh\n          echo extra"]) assert.equal(run(checkout() + script(command)).matches.length, 0, command);
  assert.equal(run(checkout() + script("bash ./scripts/check.sh # ${{ github.event.pull_request.title }}")).matches.length, 1); // YAML comment is not run text.
  assert.equal(run(checkout().replace(SHA, "v4") + script()).matches.length, 0);
  assert.equal(run(undefined, { event: "on: push\n" }).matches.length, 0);
  assert.equal(inspect("docs/workflow.yml", workflow()).status, "excluded");
  assert.equal(run(checkout() + script("|\n          # ordinary shell comment\n          bash scripts/check.sh")).matches.length, 1);
});
test("strict container and sequence identity rejects duplicates, malformed/flow YAML and prefix hiding", () => {
  const positive = workflow();
  for (const text of [positive + "permissions: read-all\n", positive.replace("    steps:", "    permissions: {}\n    permissions: write-all\n    steps:"), positive.replace("      - uses:", "      - uses:"), positive.replace("        with:", "        with:\n          ref: inert"), positive.replace("      - run:", "      - name: inert\n        run:") + "        run: echo duplicate\n", "---\n" + positive, positive.replace("    steps:", "    steps: &steps"), positive.replace("on: pull_request_target", "on: [pull_request_target]"), positive.replace("    runs-on:", "\truns-on:"), positive.replace("      - uses:", "      - {uses:")]) {
    // An unchanged positive is deliberately excluded from the negative matrix.
    if (text === positive) continue;
    const result = inspect(FILE, text); assert.equal(result.matches.length, 0, text); assert.ok(["abstained", "analyzed"].includes(result.status));
  }
  const sameStepDifferentOrder = workflow(`      - with:\n          ref: \${{ github.event.pull_request.head.sha }}\n        uses: actions/checkout@${SHA}\n` + script()); assert.equal(inspect(FILE, sameStepDifferentOrder).matches.length, 1);
  const blockDecoy = workflow("      - run: |\n          uses: actions/checkout@" + SHA + "\n          with:\n            ref: ${{ github.event.pull_request.head.sha }}\n" + script()); assert.equal(inspect(FILE, blockDecoy).matches.length, 0);
  const duplicateIds = workflow(checkout().replace("      - uses:", "      - id: repeated\n        uses:") + script().replace("      - run:", "      - id: repeated\n        run:")); assert.equal(inspect(FILE, duplicateIds).matches.length, 0);
  const protoJob = positive.replace("  check:", "  __proto__:"); assert.equal(inspect(FILE, protoJob).matches.length, 1);
});
test("whole-file/node/job/step/fact budgets retain abstention instead of accepting a prefix", () => {
  assert.equal(inspect(FILE, "#".repeat(LIMITS.maxFileBytes + 1)).status, "budget");
  let many = "on: pull_request_target\njobs:\n";
  for (let n = 0; n < LIMITS.maxJobs + 1; n++) many += `  job${n}:\n    runs-on: ubuntu-latest\n    steps:\n` + checkout() + script();
  const jobBudget = inspect(FILE, many); assert.equal(jobBudget.status, "budget"); assert.equal(jobBudget.matches.length, 0);
  const nodeBudget = inspect(FILE, workflow() + Array.from({ length: LIMITS.maxNodes + 1 }, (_, n) => `unknown${n}: inert\n`).join("")); assert.equal(nodeBudget.status, "budget"); assert.equal(nodeBudget.matches.length, 0);
  const steps = inspect(FILE, workflow(checkout() + script() + script().repeat(LIMITS.maxSteps))); assert.equal(steps.status, "budget"); assert.equal(steps.matches.length, 0);
  const files = Object.fromEntries(Array.from({ length: 3 }, (_, n) => [`.github/workflows/${n}.yml`, workflow((checkout() + script()).repeat(100))]));
  const totals = inspectAll(files); assert.equal(totals.matches.length, 200); assert.equal(totals.coverage.statusCounts.budget, 1);
  assert.equal(inspectAll({ [FILE]: workflow() }, { sourceContext: "action-repository" }).matches.length, 0);
  assert.equal(inspectAll({ [FILE]: workflow() }, { workflowFiles: [] }).matches.length, 0);
  const ambiguousRole = require("../src/actions-scan").inspectGithubActions({ [FILE]: workflow() }, { workflowFiles: [FILE], actionFiles: [FILE] }); assert.equal(ambiguousRole.sourceCoverage.workflowFlows.matchedChains, 0);
});
test("SDK integration keeps REVIEW facts distinct from source bytes and Jev preserves complete static authority", async t => {
  const root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-workflow-flow-"))); t.after(() => fs.rm(root, { recursive: true, force: true }));
  await fs.mkdir(path.join(root, ".github/workflows"), { recursive: true }); const source = workflow(); await fs.writeFile(path.join(root, FILE), source);
  // A base snapshot decoy must never be read or re-labelled as checkout bytes.
  await fs.mkdir(path.join(root, "scripts")); await fs.writeFile(path.join(root, "scripts/check.sh"), "inert-base-snapshot-not-PR-source");
  const { scanGithubActions } = require("../src/actions-scan"), { authorizationFor } = require("../src/approval-policy");
  const originalOpen = fs.open; let baseReads = 0;
  fs.open = async function(file, ...args) { if (file === path.join(root, "scripts/check.sh")) { baseReads++; assert.fail("base snapshot script opened as PR source"); } return originalOpen.call(this, file, ...args); };
  let ordinary, preview;
  try { ordinary = await scanGithubActions(root); preview = await scanGithubActions(root, { jevReview: "preview", jevOptions: { apiKey: "", request: () => assert.fail("transport") } }); }
  finally { fs.open = originalOpen; }
  assert.equal(baseReads, 0);
  const hits = preview.report.findings.filter(f => f.category === "actions-checkout-execution-request"); assert.equal(hits.length, 1); assert.equal(hits[0].severity, "medium"); assert.equal(preview.report.verdict, "review");
  assert.deepEqual(Object.keys(preview.sourceFiles), [FILE]); assert.equal(preview.sourceCoverage.workflowFlows.requestedSourceBytesVerified, false);
  assert.deepEqual(preview.report, ordinary.report); assert.deepEqual(preview.assessment, ordinary.assessment); assert.deepEqual(authorizationFor(preview.report, { sourceCoverage: preview.sourceCoverage }), authorizationFor(ordinary.report, { sourceCoverage: ordinary.sourceCoverage }));
  assert.ok(preview.jevReview.request.state.excerpts.some(excerpt => excerpt.file === FILE && excerpt.text === source)); assert.equal(JSON.stringify(preview.jevReview).includes("inert-base-snapshot-not-PR-source"), false);
});
test("fixed public/cohort projection discards poisoned bindings, source and authority claims", () => {
  const coverage = inspectAll({ [FILE]: workflow() }).coverage, poisoned = { ...coverage, source: "private-marker", jobs: [{ name: "private-marker" }], matches: [{ path: "private-marker" }], actualGrantsResolved: true, requestedSourceBytesVerified: true, conditionsResolved: true, executionObserved: true };
  const projected = project(poisoned); assert.equal(JSON.stringify(projected).includes("private-marker"), false); assert.equal(projected.actualGrantsResolved, false); assert.equal(project({ ...coverage, matchedChains: Infinity }).matchedChains, null);
  const value = { sourceCoverage: { workflowFlows: poisoned }, report: { findings: [], verdict: "review" } };
  assert.deepEqual(require("../src/surface-scans").publicSurfaceResult(value).sourceCoverage.workflowFlows, projected);
  assert.deepEqual(require("../scripts/validate-surface-cohort").summarize(value).coverage.workflowFlows, projected);
});

test("invalid literal-block indentation and unsupported global/schema containers cannot produce request facts", () => {
  const invalidBodies = ["|\n           # initial content fixes indent eleven\n          bash scripts/check.sh", "|\n             \n          bash scripts/check.sh"];
  for (const body of invalidBodies) { const result = run(checkout() + script(body)); assert.equal(result.matches.length, 0); assert.equal(result.status, "abstained"); assert.ok(result.gaps.includes("yaml-subset")); }
  assert.equal(run(checkout() + script("|\n          \n          # ordinary body at fixed indent\n          bash scripts/check.sh")).matches.length, 1);
  for (const name of ["'invalid job'", "'1job'"]) { const result = inspect(FILE, workflow().replace("  check:", `  ${name}:`)); assert.equal(result.matches.length, 0); assert.ok(result.gaps.includes("job-context")); }
  for (const workflowPermissions of ["permissions: invented\n", "permissions:\n"]) { const result = run(undefined, { workflowPermissions, jobFields: "    permissions: {}\n" }); assert.equal(result.matches.length, 0); assert.ok(result.gaps.includes("permission-context")); }
});

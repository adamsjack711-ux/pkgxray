"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const root = path.resolve(__dirname, "..");
const workflow = file => fs.readFileSync(path.join(root, ".github/workflows", file), "utf8");
function job(text, name) {
  const match = new RegExp(`^  ${name}:\\n([\\s\\S]*?)(?=^  [a-z][a-z-]*:|$(?![\\s\\S]))`, "m").exec(text);
  assert.ok(match, `missing job ${name}`); return match[1];
}
function nodeStep(text, name) {
  const start = text.indexOf(`      - name: ${name}\n`); assert.notEqual(start, -1);
  const end = text.indexOf("      - ", start + 10);
  const step = text.slice(start, end === -1 ? undefined : end);
  const body = /          node <<'NODE'\n([\s\S]*?)\n          NODE/.exec(step);
  assert.ok(body, "expected exact quoted Node body");
  return body[1].split("\n").map(line => line.replace(/^          /, "")).join("\n");
}
const outputNames = ["archive-sha256", "publish_allowed", "package-version", "source-revision", "source-build-id", "validation_complete"];

test("PR release validation has an independent entrypoint and only shared code owns the gates", () => {
  const release = workflow("release.yml"), pr = workflow("release-pr.yml"), shared = workflow("release-validation.yml");
  assert.doesNotMatch(release, /^  pull_request:|pr-release-required|name: pkgxray PR release required/m);
  assert.match(pr, /^on:\n  pull_request:\n\npermissions:/m);
  assert.doesNotMatch(pr, /^  (release|workflow_dispatch|workflow_call):/m);
  assert.match(shared, /^on:\n  workflow_call:/m);
  assert.doesNotMatch(shared, /^  (pull_request|release|workflow_dispatch|push):/m);
  assert.deepEqual([...shared.matchAll(/^  ([a-z][a-z-]*):$/gm)].map(x => x[1]).filter(x => x !== "workflow_call"), ["validate", "verify-transfer"]);
  for (const text of [release, pr]) {
    const caller = job(text, "validate");
    assert.match(caller, /uses: \.\/\.github\/workflows\/release-validation\.yml/);
    assert.doesNotMatch(caller, /secrets:|steps:|runs-on:|ref:|artifact/);
    assert.doesNotMatch(text.replace(/^ *#.*$/gm, ""), /npm pack|benchmark\/run\.js|website\/check-home/);
  }
  assert.match(job(release, "validate"), /dry_run: \$\{\{ github.event_name != 'workflow_dispatch' \|\| inputs.dry_run \}\}/);
  assert.match(job(pr, "validate"), /dry_run: true/);
  assert.doesNotMatch(shared + pr, /secrets:|secrets\.|NPM_TOKEN|NODE_AUTH_TOKEN|id-token:|environment:|continue-on-error:/);
  assert.match(shared, /^permissions:\n  contents: read\n/m);
  assert.doesNotMatch(shared, /inputs\.(?!dry_run\b)|run-id:|github-token:|artifact-ids:|repository:/);
});

test("execute the actual shared caller guard for PR, manual and release contexts", () => {
  const script = nodeStep(workflow("release-validation.yml"), "Check supported calling workflow context");
  const base = { CALLER_REPOSITORY: "owner/repo", GITHUB_REF: "refs/heads/inert", PKGXRAY_RELEASE_DRY_RUN: "true" };
  function context(event) {
    return { ...base, GITHUB_EVENT_NAME: event, CALLER_EVENT_NAME: event,
      CALLER_WORKFLOW_REF: `owner/repo/.github/workflows/${event === "pull_request" ? "release-pr.yml" : "release.yml"}@${base.GITHUB_REF}` };
  }
  function execute(env) { return spawnSync(process.execPath, ["-e", script], { env, encoding: "utf8", timeout: 10000, maxBuffer: 16384 }); }
  for (const event of ["pull_request", "workflow_dispatch", "release"]) assert.equal(execute(context(event)).status, 0);
  for (const event of ["push", "pull_request_target", "workflow_call", ""]) assert.notEqual(execute(context(event)).status, 0);
  for (const patch of [{ CALLER_WORKFLOW_REF: "owner/repo/.github/workflows/release.yml@refs/heads/inert" },
    { CALLER_WORKFLOW_REF: "owner/repo/.github/workflows/release-pr.yml@refs/heads/other" },
    { CALLER_REPOSITORY: "other/repo" }, { GITHUB_EVENT_NAME: "release" },
    { PKGXRAY_RELEASE_DRY_RUN: "false" }, { CALLER_WORKFLOW_REF: "" }]) {
    assert.notEqual(execute({ ...context("pull_request"), ...patch }).status, 0);
  }
});

test("shared completion and identity outputs are gated on fixed same-run transfer", () => {
  const shared = workflow("release-validation.yml"), validate = job(shared, "validate"), transfer = job(shared, "verify-transfer");
  for (const name of outputNames) {
    assert.match(shared.slice(0, shared.indexOf("permissions:")), new RegExp(`value: \\$\\{\\{ jobs\\.verify-transfer\\.outputs\\.${name} \\}\\}`));
    assert.match(transfer, new RegExp(`${name}: \\$\\{\\{ steps\\.transfer\\.outputs\\.${name} \\}\\}`));
  }
  assert.match(transfer, /^    needs: validate$/m);
  assert.doesNotMatch(validate + transfer, /^    if:|continue-on-error:/m);
  assert.match(validate, /source-revision: \$\{\{ github.sha \}\}/);
  assert.match(validate, /package-version: \$\{\{ steps.identity.outputs.package-version \}\}/);
  assert.match(validate, /source-build-id: \$\{\{ steps.identity.outputs.source-build-id \}\}/);
  assert.match(transfer, /name: npm-release\n          path: release/);
  const verified = transfer.indexOf("sha256sum --check --strict"), completed = transfer.indexOf("validation_complete=true");
  assert.ok(verified !== -1 && verified < completed);
  assert.match(transfer, /EXPECTED_SHA256: \$\{\{ needs.validate.outputs.archive-sha256 \}\}/);
  for (const text of [workflow("release.yml"), shared]) assert.doesNotMatch(text, /run-id:|github-token:|artifact-ids:/);
});

test("moving validation preserves every existing gate and the same single packed artifact", () => {
  const shared = workflow("release-validation.yml"), validate = job(shared, "validate");
  const required = ["Check supported calling workflow context", "verify-release.js policy", "npm run lint", "npm test",
    "npm run test:docs", "npm run validate:website", "node --test website/check-home.mjs website/test/*.test.mjs",
    "node scripts/build-website-scanner.mjs --check", "git diff --exit-code -- website/stats",
    "node benchmark/run.js", "node benchmark/adversarial/run.js --check-baseline",
    "node benchmark/adversarial/run.js --holdout --check-baseline", "npm pack --ignore-scripts",
    "id: digest", "node scripts/verify-release.js archive .pack/package.tgz",
    "node scripts/validate-retained-scanner-package.js --run", "node scripts/check-packed-runtime.js", "actions/upload-artifact@"];
  let previous = -1;
  for (const entry of required) { const at = validate.indexOf(entry); assert.ok(at > previous, entry); previous = at; }
  assert.equal((shared.match(/npm pack\b/g) || []).length, 1);
  assert.match(validate, /EXPECTED_SOURCE_REVISION: \$\{\{ github.sha \}\}/);
  assert.match(validate, /--source-root "\$source_root" --source-revision "\$EXPECTED_SOURCE_REVISION"/);
  assert.match(validate, /path: \.pack\/package.tgz/);
});

test("publishing remains isolated behind protected matching release grant and completed transfer", () => {
  const release = workflow("release.yml"), publish = job(release, "publish");
  assert.match(publish, /^    needs: \[validate\]$/m);
  assert.match(publish, /if: github.event_name == 'release' && github.ref_type == 'tag' && github.ref_protected && needs.validate.outputs.publish_allowed == 'true' && needs.validate.outputs.validation_complete == 'true'/);
  assert.doesNotMatch(publish, /actions\/checkout@|npm (?:ci|install|run)|^    environment:/m);
  assert.match(publish, /NODE_AUTH_TOKEN: \$\{\{ secrets.NPM_TOKEN \}\}/);
  assert.match(publish, /EXPECTED_SHA256: \$\{\{ needs.validate.outputs.archive-sha256 \}\}/);
  assert.match(publish, /npm publish .*--ignore-scripts --provenance --access public/);
  assert.match(job(release, "verify"), /needs: \[validate, publish\]/);
});

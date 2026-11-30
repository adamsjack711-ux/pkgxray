"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const path = require("node:path");
const os = require("node:os");
const { spawnSync } = require("node:child_process");
const { releaseEventPolicy } = require("../scripts/verify-release");
const pkg = { version: "1.6.0" };
const protectedRelease = {
  GITHUB_EVENT_NAME: "release", GITHUB_REF_TYPE: "tag", GITHUB_REF_NAME: "v1.6.0",
  GITHUB_REF: "refs/tags/v1.6.0", GITHUB_REF_PROTECTED: "true"
};

test("manual runs reject false, missing and malformed dry-run inputs even on a protected tag", () => {
  for (const value of ["false", "", undefined, "TRUE", true]) {
    assert.throws(() => releaseEventPolicy(pkg, { ...protectedRelease,
      GITHUB_EVENT_NAME: "workflow_dispatch", PKGXRAY_RELEASE_DRY_RUN: value }), /validation-only/);
  }
  assert.deepEqual(releaseEventPolicy(pkg, { ...protectedRelease,
    GITHUB_EVENT_NAME: "workflow_dispatch", PKGXRAY_RELEASE_DRY_RUN: "true" }), { publishAllowed: false });
});

test("a release fails closed without every matching tag and protected-ref field", () => {
  for (const key of ["GITHUB_REF_TYPE", "GITHUB_REF_NAME", "GITHUB_REF", "GITHUB_REF_PROTECTED"]) {
    const missing = { ...protectedRelease }; delete missing[key];
    assert.throws(() => releaseEventPolicy(pkg, missing));
  }
  for (const value of ["false", "", "TRUE", true]) {
    assert.throws(() => releaseEventPolicy(pkg, { ...protectedRelease, GITHUB_REF_PROTECTED: value }), /protected/);
  }
  for (const patch of [
    { GITHUB_REF_TYPE: "branch", GITHUB_REF: "refs/heads/v1.6.0" },
    { GITHUB_REF_NAME: "v1.5.3", GITHUB_REF: "refs/tags/v1.5.3" },
    { GITHUB_REF: "refs/tags/v1.5.3" }
  ]) assert.throws(() => releaseEventPolicy(pkg, { ...protectedRelease, ...patch }), /tag/);
});

test("only a matching protected release tag is publish-eligible; PRs and local checks never publish", () => {
  assert.deepEqual(releaseEventPolicy(pkg, protectedRelease), { publishAllowed: true });
  for (const event of ["pull_request", "pull_request_target", "push", "workflow_call", undefined]) {
    assert.deepEqual(releaseEventPolicy(pkg, { ...protectedRelease, GITHUB_EVENT_NAME: event }), { publishAllowed: false });
  }
});

test("the real policy CLI rejects a manual publish request without emitting a job grant", async t => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-release-policy-"));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  const output = path.join(dir, "job-output");
  const env = { PATH: process.env.PATH, GITHUB_EVENT_NAME: "workflow_dispatch",
    PKGXRAY_RELEASE_DRY_RUN: "false", GITHUB_OUTPUT: output };
  const cli = spawnSync(process.execPath, [path.resolve(__dirname, "../scripts/verify-release.js"), "policy"],
    { env, encoding: "utf8", timeout: 10000, maxBuffer: 16384 });
  assert.equal(cli.status, 1); assert.match(cli.stderr, /validation-only/);
  await assert.rejects(fs.stat(output), { code: "ENOENT" });
  const validation = spawnSync(process.execPath, [path.resolve(__dirname, "../scripts/verify-release.js"), "policy"],
    { env: { ...env, PKGXRAY_RELEASE_DRY_RUN: "true" }, encoding: "utf8", timeout: 10000, maxBuffer: 16384 });
  assert.equal(validation.status, 0); assert.deepEqual(JSON.parse(validation.stdout), { publishAllowed: false });
  assert.equal(await fs.readFile(output, "utf8"), "publish_allowed=false\n");
});

function job(text, name) {
  const match = new RegExp(`^  ${name}:\\n([\\s\\S]*?)(?=^  [a-z][a-z-]*:|$(?![\\s\\S]))`, "m").exec(text);
  assert.ok(match, `missing ${name} job`); return match[1];
}

test("workflow publication requires all independent grants and keeps credentials out of validation", async () => {
  const workflow = await fs.readFile(path.resolve(__dirname, "../.github/workflows/release.yml"), "utf8");
  const validate = job(workflow, "validate"), publish = job(workflow, "publish");
  const condition = /^    if: (.*)$/m.exec(publish)[1];
  assert.match(condition, /github\.event_name == 'release'/);
  assert.match(condition, /github\.ref_type == 'tag'/);
  assert.match(condition, /github\.ref_protected/);
  assert.match(condition, /needs\.validate\.outputs\.publish_allowed == 'true'/);
  assert.equal(condition.includes("||"), false); assert.equal(condition.includes("workflow_dispatch"), false);
  assert.match(validate, /publish_allowed: \$\{\{ steps\.release-policy\.outputs\.publish_allowed \}\}/);
  assert.ok(validate.indexOf("verify-release.js policy") < validate.indexOf("npm test"));
  assert.doesNotMatch(validate, /NPM_TOKEN|NODE_AUTH_TOKEN|id-token: write/);
  assert.doesNotMatch(publish, /actions\/checkout|npm (?:ci|install|run)\b|environment:/);
  assert.match(publish, /npm publish .*--ignore-scripts --provenance/);
});

module.exports = { job };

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

test("the real policy CLI emits a release grant only for complete protected tag context", async t => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-release-grant-"));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  const output = path.join(dir, "job-output"), version = require("../package.json").version;
  const env = { PATH: process.env.PATH, GITHUB_OUTPUT: output, GITHUB_EVENT_NAME: "release",
    GITHUB_REF_TYPE: "tag", GITHUB_REF_NAME: `v${version}`, GITHUB_REF: `refs/tags/v${version}` };
  const args = [path.resolve(__dirname, "../scripts/verify-release.js"), "policy"];
  const missing = spawnSync(process.execPath, args, { env, encoding: "utf8", timeout: 10000, maxBuffer: 16384 });
  assert.equal(missing.status, 1); assert.match(missing.stderr, /protected/);
  await assert.rejects(fs.stat(output), { code: "ENOENT" });
  const valid = spawnSync(process.execPath, args, { env: { ...env, GITHUB_REF_PROTECTED: "true" },
    encoding: "utf8", timeout: 10000, maxBuffer: 16384 });
  assert.equal(valid.status, 0); assert.deepEqual(JSON.parse(valid.stdout), { publishAllowed: true });
  assert.equal(await fs.readFile(output, "utf8"), "publish_allowed=true\n");
});

function job(text, name) {
  const match = new RegExp(`^  ${name}:\\n([\\s\\S]*?)(?=^  [a-z][a-z-]*:|$(?![\\s\\S]))`, "m").exec(text);
  assert.ok(match, `missing ${name} job`); return match[1];
}

test("workflow publication requires all independent grants and keeps credentials out of validation", async () => {
  const workflow = await fs.readFile(path.resolve(__dirname, "../.github/workflows/release.yml"), "utf8");
  const shared = await fs.readFile(path.resolve(__dirname, "../.github/workflows/release-validation.yml"), "utf8");
  const validate = job(shared, "validate"), publish = job(workflow, "publish");
  assert.match(job(workflow, "validate"), /uses: \.\/\.github\/workflows\/release-validation\.yml/);
  const condition = /^    if: (.*)$/m.exec(publish)[1];
  assert.match(condition, /github\.event_name == 'release'/);
  assert.match(condition, /github\.ref_type == 'tag'/);
  assert.match(condition, /github\.ref_protected/);
  assert.match(condition, /needs\.validate\.outputs\.publish_allowed == 'true'/);
  assert.equal(condition.includes("||"), false); assert.equal(condition.includes("workflow_dispatch"), false);
  assert.match(validate, /publish_allowed: \$\{\{ steps\.release-policy\.outputs\.publish_allowed \}\}/);
  assert.ok(validate.indexOf("verify-release.js policy") < validate.indexOf("npm test"));
  assert.doesNotMatch(validate, /secrets\.|secrets:|PKGXRAY_NPM_PUBLISH_TOKEN|NPM_TOKEN|NODE_AUTH_TOKEN|id-token: write/);
  assert.doesNotMatch(publish, /actions\/checkout|npm (?:ci|install|run)\b/);
  assert.match(publish, /^    environment: npm-release$/m);
  assert.match(publish, /npm publish .*--ignore-scripts --provenance/);
});

test("the workflow tests the one packed archive before uploading and reuses its digest", async () => {
  const workflow = await fs.readFile(path.resolve(__dirname, "../.github/workflows/release.yml"), "utf8");
  const shared = await fs.readFile(path.resolve(__dirname, "../.github/workflows/release-validation.yml"), "utf8");
  const validate = job(shared, "validate"), transfer = job(shared, "verify-transfer"), publish = job(workflow, "publish");
  assert.equal((validate.match(/npm pack\b/g) || []).length, 1);
  assert.equal((validate.match(/id: digest\b/g) || []).length, 1);
  const packed = validate.indexOf("npm pack"), pinned = validate.indexOf("id: digest");
  const retained = validate.indexOf("node scripts/validate-retained-scanner-package.js --run");
  const legacyExtraction = validate.indexOf("tar -xzf");
  const uploaded = validate.indexOf("actions/upload-artifact@");
  assert.ok(packed < pinned && pinned < retained && retained < uploaded);
  assert.ok(retained < legacyExtraction && legacyExtraction < uploaded);
  assert.match(validate, /EXPECTED_SHA256: \$\{\{ steps\.digest\.outputs\.sha256 \}\}/);
  assert.match(validate, /--archive "\$\(realpath \.pack\/package\.tgz\)"/);
  assert.match(validate, /--archive-sha256 "\$EXPECTED_SHA256"/);
  assert.match(validate, /EXPECTED_SOURCE_REVISION: \$\{\{ github\.sha \}\}/);
  assert.match(validate, /--source-root "\$source_root" --source-revision "\$EXPECTED_SOURCE_REVISION"/);
  assert.doesNotMatch(validate, /source_revision="\$\(git rev-parse HEAD\)"/);
  assert.match(validate, /--source-build-id "\$source_build" --output "\$output_parent\/result\.json"/);
  assert.match(validate, /mktemp -d .*RUNNER_TEMP/);
  assert.match(validate, /chmod 600 \.pack\/package\.tgz/);
  assert.match(validate, /> "\$output_parent\/stdout\.json" 2> "\$output_parent\/stderr\.json"/);
  assert.match(validate.slice(uploaded), /path: \.pack\/package\.tgz/);
  assert.doesNotMatch(validate.slice(uploaded), /output_parent|result\.json|stdout\.json/);
  for (const downstream of [transfer, publish]) {
    assert.match(downstream, /EXPECTED_SHA256: \$\{\{ needs\.validate\.outputs\.archive-sha256 \}\}/);
    assert.match(downstream, /sha256sum --check --strict/);
  }
});

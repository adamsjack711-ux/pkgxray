"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

const coreNameExpression = "${{ github.event_name == 'pull_request' && 'pkgxray PR core required' || 'pkgxray non-PR core' }}";
const definitions = [
  { file: "pkgxray-test.yml", id: "pr-core-required", name: "pkgxray PR core required",
    needs: ["provenance-verification", "test", "test-cross-platform", "expanded-surface-packed", "sandbox-linux"] },
  { file: "release-pr.yml", id: "pr-release-required", name: "pkgxray PR release required",
    needs: ["validate"], outputs: { validation_complete: "true", publish_allowed: "false" } }
];
function job(text, id) {
  const match = new RegExp(`^  ${id}:\\n([\\s\\S]*?)(?=^  [a-z][a-z-]*:|$(?![\\s\\S]))`, "m").exec(text);
  assert.ok(match, `missing ${id}`); return match[1];
}
function workflow(d) { return fs.readFileSync(path.join(__dirname, "../.github/workflows", d.file), "utf8"); }
function shellScript(body) {
  const match = /        run: \|\n([\s\S]*)/.exec(body); assert.ok(match);
  return match[1].split("\n").map(line => line.replace(/^          /, "")).join("\n");
}
function execute(body, results, shell = false) {
  const script = shellScript(body);
  // Require the complete shell block to be exactly this quoted Node heredoc,
  // then execute its actual body on every supported platform.
  const heredoc = /^node <<'NODE'\n([\s\S]*?)\nNODE\n?$/.exec(script);
  assert.ok(heredoc, "unexpected aggregate shell wrapper");
  const command = shell ? "/bin/bash" : process.execPath;
  const args = shell ? ["-e", "-o", "pipefail", "-c", script] : ["-e", heredoc[1]];
  return spawnSync(command, args, {
    env: { PATH: path.dirname(process.execPath) + path.delimiter + process.env.PATH,
      REQUIRED_JOB_RESULTS: typeof results === "string" ? results : JSON.stringify(results) },
    encoding: "utf8", timeout: 10000, maxBuffer: 16384
  });
}

for (const d of definitions) {
  test(`${d.name}: unconditional PR trigger and exact fail-closed needs wiring`, () => {
    const text = workflow(d), body = job(text, d.id);
    assert.match(text, /^  pull_request:\n(?:\n)*(?=\S|  \S)/m); // no branch/path/type filters
    assert.equal(/^    name: (.+)$/m.exec(body)?.[1], d.id === "pr-core-required" ? coreNameExpression : d.name);
    assert.match(body, /^    if: \$\{\{ always\(\) && github.event_name == 'pull_request' \}\}$/m);
    const needs = /^    needs: \[(.*)\]$/m.exec(body)[1].split(", ");
    assert.deepEqual(needs, d.needs);
    assert.match(body, /REQUIRED_JOB_RESULTS: \$\{\{ toJSON\(needs\) \}\}/);
    assert.match(body, /^    permissions: \{\}$/m);
    assert.doesNotMatch(body, /uses:|secrets\.|continue-on-error|environment:/);
    for (const id of needs) {
      const prerequisite = job(text, id);
      assert.doesNotMatch(prerequisite, /continue-on-error:/);
      assert.doesNotMatch(prerequisite, /^    if:/m);
      if (d.id === "pr-release-required") {
        assert.match(prerequisite, /^    uses: \.\/\.github\/workflows\/release-validation\.yml$/m);
        assert.match(prerequisite, /^      dry_run: true$/m);
        assert.doesNotMatch(prerequisite, /secrets:|ref:|environment:|steps:/);
      }
    }
    // Existing fixed matrix dimensions cannot silently become conditional or empty.
    if (d.id === "pr-core-required") {
      assert.match(job(text, "test"), /node: \["18", "20", "22", "24", "26"\]/);
      assert.match(job(text, "test-cross-platform"), /os: \[windows-latest, macos-latest\]/);
      assert.match(job(text, "expanded-surface-packed"), /os: \[ubuntu-latest, macos-latest\]/);
      assert.match(job(text, "expanded-surface-packed"), /node: \["18", "22", "26"\]/);
    }
  });
  test(`${d.name}: POSIX shell integration preserves success and skipped failure`, {
    skip: process.platform === "win32" ? "Only the POSIX bash wrapper is skipped on native Windows" : false
  }, () => {
    assert.ok(fs.existsSync("/bin/bash"), "POSIX host must provide the workflow bash integration shell");
    const body = job(workflow(d), d.id);
    const good = Object.fromEntries(d.needs.map(name => [name, { result: "success", outputs: d.outputs || {} }]));
    assert.equal(execute(body, good, true).status, 0);
    assert.equal(execute(body, { ...good, [d.needs[0]]: { result: "skipped" } }, true).status, 1);
  });
  test(`${d.name}: execute actual YAML Node body portably for success and every failed/skip/missing/extra path`, () => {
    const body = job(workflow(d), d.id);
    const good = Object.fromEntries(d.needs.map(name => [name, { result: "success", outputs: d.outputs || {} }]));
    assert.equal(execute(body, good).status, 0);
    for (const name of d.needs) {
      for (const result of ["skipped", "failure", "cancelled", "pending", "", "SUCCESS", null]) {
        assert.equal(execute(body, { ...good, [name]: { result } }).status, 1, `${name}: ${result}`);
      }
      const missing = { ...good }; delete missing[name];
      assert.equal(execute(body, missing).status, 1, `missing ${name}`);
      assert.equal(execute(body, { ...good, [name]: {} }).status, 1);
    }
    for (const invalid of [null, [], {}, "{", { ...good, unexpected: { result: "success" } }]) {
      assert.equal(execute(body, invalid).status, 1);
    }
    if (d.outputs) for (const outputs of [{}, { ...d.outputs, validation_complete: "false" },
      { ...d.outputs, publish_allowed: "true" }, { validation_complete: "true" }]) {
      assert.equal(execute(body, { validate: { result: "success", outputs } }).status, 1);
    }
  });
}
test("unique gate names and expected-skipped publication jobs stay outside PR release requirements", () => {
  const workflows = fs.readdirSync(path.join(__dirname, "../.github/workflows"))
    .filter(name => name.endsWith(".yml")).map(name => fs.readFileSync(path.join(__dirname, "../.github/workflows", name), "utf8"));
  // Count all workflow/step/job name fields, including expression branches:
  // another check must not emit either exact required name in any workflow.
  const names = workflows.flatMap(text => [...text.matchAll(/^\s*name: (.+)$/gm)].map(match => match[1]));
  for (const d of definitions) assert.equal(names.filter(name => name.includes(d.name)).length, 1, `unique ${d.name}`);
  assert.equal(names.filter(name => name.includes("pkgxray non-PR core")).length, 1);
  const coreName = /^    name: (.+)$/m.exec(job(workflow(definitions[0]), "pr-core-required"))?.[1];
  assert.equal(coreName, coreNameExpression, "only PR events emit the required core name");
  assert.doesNotMatch(coreName, /push.*pkgxray PR core required/);
  const pr = workflow(definitions[1]);
  const release = fs.readFileSync(path.join(__dirname, "../.github/workflows/release.yml"), "utf8");
  assert.doesNotMatch(release, /^  pull_request:|pr-release-required|name: pkgxray PR release required/m);
  assert.doesNotMatch(job(pr, "pr-release-required"), /needs:.*\bpublish\b|needs:.*\bverify\b(?!-)/);
  assert.match(job(release, "publish"), /if: github.event_name == 'release' && github.ref_type == 'tag' && github.ref_protected/);
  assert.match(job(release, "publish"), /^    environment: npm-release$/m);
  assert.match(release, /workflow_dispatch:\n    inputs:\n      dry_run:/);
});

test("required release validation includes website interactions, engine parity and generated-file checks", () => {
  const shared = fs.readFileSync(path.join(__dirname, "../.github/workflows/release-validation.yml"), "utf8");
  const validate = job(shared, "validate");
  const step = /      - name: Documentation and website checks\n        run: \|\n([\s\S]*?)(?=      - )/.exec(validate);
  assert.ok(step, "website checks must be an unconditional validation step");
  assert.deepEqual(step[1].trim().split("\n").map(line => line.trim()), [
    "npm run test:docs", "npm run validate:website",
    "node --test website/check-home.mjs website/test/*.test.mjs",
    "node scripts/build-website-scanner.mjs --check",
    "git diff --exit-code -- website/stats"
  ]);
});

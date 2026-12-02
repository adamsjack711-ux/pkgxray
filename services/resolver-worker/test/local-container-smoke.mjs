import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";
import { execFile } from "node:child_process";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import crypto from "node:crypto";
import { fixture } from "./fixture.mjs";
import { securityScenarios } from "./security-scenarios.mjs";

const { runLocalContainer } = createRequire(import.meta.url)("../../../src/local-container-sandbox.js");
const exec = promisify(execFile);
const root = await fs.mkdtemp(path.join(process.cwd(), ".container-smoke-local-"));
const containers = async () => (await exec("docker", ["ps", "-aq", "--filter", "name=^pkgxray-sandbox-"])).stdout.trim();
const before = await containers();
const options = artifact => ({ archivePath: artifact.archive, artifactSha256: artifact.sha256,
  scannerBuildId: "b".repeat(64), policySha256: "c".repeat(64), allowExecution: true });
try {
  for (const scenario of securityScenarios) {
    const artifact = await fixture(root, scenario.name, { postinstall: "node probe.js" }, { "probe.js": scenario.code });
    const result = await runLocalContainer(options(artifact));
    scenario.check(result);
    assert.equal(result.isolation, "local-container");
    assert.equal(result.localEvidence.artifactSha256, artifact.sha256);
    console.log(`PASS local container ${scenario.name}`);
  }
  const hostCanary = path.join(root, "host-secret.txt");
  await fs.writeFile(hostCanary, "fake-host-secret", { mode: 0o600 });
  const hostSeparation = await fixture(root, "host-separation", { postinstall: "node probe.js" }, {
    "probe.js": `const fs=require('node:fs'),assert=require('node:assert/strict');
assert.throws(()=>fs.readFileSync(${JSON.stringify(hostCanary)}),error=>error.code==='ENOENT');
assert.equal(fs.existsSync('/var/run/docker.sock'),false);
assert.equal(process.env.PKGXRAY_LOCAL_TEST_SECRET,undefined);
const status=fs.readFileSync('/proc/self/status','utf8');
assert.match(status,/Seccomp:\\s+2/);assert.match(status,/NoNewPrivs:\\s+1/);
assert.match(status,/CapEff:\\s+0+\\b/);`
  });
  process.env.PKGXRAY_LOCAL_TEST_SECRET = "fake-local-test-secret";
  const separated = await runLocalContainer(options(hostSeparation));
  assert.equal(separated.executed.ran[0].exitCode, 0);
  assert.equal(separated.monitoring.syscallTrace, true);
  delete process.env.PKGXRAY_LOCAL_TEST_SECRET;
  console.log("PASS local container host files, environment and Docker socket are not exposed");

  const linked = await fixture(root, "linked", {}, { escape: { symlink: "/etc/passwd" } });
  await assert.rejects(runLocalContainer(options(linked)), /failed|scenario/);
  console.log("PASS local container archive symlink rejected");
  const deadline = await fixture(root, "client-timeout", { postinstall: "node probe.js" }, { "probe.js": "setInterval(()=>{},1000);" });
  const started = Date.now();
  await assert.rejects(runLocalContainer({ ...options(deadline), timeoutMs: 1000 }), /timed out|deadline/);
  assert.ok(Date.now() - started < 10_000, "client deadline must stop execution promptly");
  console.log("PASS local container removed after client timeout");

  const cliFixture = await fixture(root, "cli-local", { postinstall: "node probe.js" }, {
    "probe.js": "require('node:fs').writeFileSync('generated.txt','ok');"
  });
  const integrity = "sha512-" + crypto.createHash("sha512").update(await fs.readFile(cliFixture.archive)).digest("base64");
  const cli = fileURLToPath(new URL("../../../bin/audit.js", import.meta.url));
  const args = [cli, "resolve", "npm:resolver-cli-local@1.0.0", "--archive", cliFixture.archive,
    "--integrity", integrity, "--local-container", "--no-vulnerability-check", "--no-github", "--format", "json"];
  for (const authorized of [false, true]) {
    let response;
    try {
      response = await exec(process.execPath, [...args, ...(authorized ? ["--yes-run-untrusted-code"] : [])], {
        cwd: root, timeout: 90_000, maxBuffer: 2 * 1024 * 1024,
        env: { ...process.env, PKGXRAY_ALLOW_EXECUTION: "0", PKGXRAY_RESOLVER_URL: "https://must-not-be-contacted.invalid/v1/resolve" }
      });
    } catch (error) { response = error; }
    const result = JSON.parse(response.stdout);
    assert.equal(result.decision, "deny", "quiet execution cannot clear incomplete static evidence");
    assert.equal(result.automaticResolution.sandbox.backend, "local-container");
    if (authorized) {
      assert.equal(result.automaticResolution.sandbox.status, "completed");
      assert.equal(result.automaticResolution.sandbox.behavioral.monitoring.syscallTrace, true);
    } else {
      assert.equal(result.automaticResolution.code, "sandbox-execution-not-authorized");
    }
  }
  console.log("PASS CLI runs locally, requires consent and ignores hosted resolver settings");
} finally {
  delete process.env.PKGXRAY_LOCAL_TEST_SECRET;
  await fs.rm(root, { recursive: true, force: true });
  assert.equal(await containers(), before, "no disposable sandbox containers may remain after success or failure");
}

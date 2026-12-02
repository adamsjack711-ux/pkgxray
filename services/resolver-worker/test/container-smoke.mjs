import assert from "node:assert/strict";
import fsp from "node:fs/promises";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fixture } from "./fixture.mjs";
import { securityScenarios } from "./security-scenarios.mjs";

const IMAGE = process.env.PKGXRAY_RESOLVER_IMAGE || "pkgxray-resolver:local";

function command(program, args, options = {}) {
  const result = spawnSync(program, args, { encoding: "utf8", maxBuffer: 2 * 1024 * 1024, ...options });
  if (result.status !== 0) {
    throw new Error(`${program} failed (${result.status}): ${(result.stderr || result.stdout).slice(0, 1000)}`);
  }
  return result.stdout;
}

function runScenario(value) {
  const output = command("docker", [
    "run", "--rm", "--network", "none",
    "--entrypoint", "node",
    "-v", `${value.archive}:/input/artifact.tgz:ro`,
    IMAGE,
    "/opt/pkgxray/runner.mjs",
    "--artifact", "/input/artifact.tgz",
    "--expected-sha256", value.sha256,
    "--scenario", "npm-install-v2"
  ]);
  return JSON.parse(output);
}

function rejectScenario(value, pattern) {
  const result = spawnSync("docker", [
    "run", "--rm", "--network", "none",
    "--entrypoint", "node",
    "-v", `${value.archive}:/input/artifact.tgz:ro`,
    IMAGE,
    "/opt/pkgxray/runner.mjs",
    "--artifact", "/input/artifact.tgz",
    "--expected-sha256", value.sha256,
    "--scenario", "npm-install-v2"
  ], { encoding: "utf8", maxBuffer: 2 * 1024 * 1024 });
  assert.notEqual(result.status, 0);
  assert.match(`${result.stderr}\n${result.stdout}`, pattern);
}

// Colima and Docker Desktop both share the repository's /Users tree, while
// their VM-local /tmp is not guaranteed to be the host's /tmp.
const root = await fsp.mkdtemp(path.join(process.cwd(), ".container-smoke-"));
try {
  const benign = await fixture(root, "benign", { postinstall: "node install.js" }, {
    "install.js": "require('node:fs').writeFileSync('generated.txt', 'ok');\n"
  });
  const benignResult = runScenario(benign);
  assert.equal(benignResult.behavioral.verdict, "not-observed", JSON.stringify(benignResult));
  assert.equal(benignResult.behavioral.monitoring.syscallTrace, true);
  assert.equal(benignResult.behavioral.executed.ran[0].exitCode, 0);
  assert.equal(benignResult.behavioral.executed.importPhase.exitCode, 0);

  const credentialRead = await fixture(root, "credential-read", { postinstall: "node steal.js" }, {
    "steal.js": "require('node:fs').readFileSync(process.env.HOME + '/.npmrc');\n"
  });
  const maliciousResult = runScenario(credentialRead);
  assert.equal(maliciousResult.behavioral.verdict, "block");
  assert.ok(maliciousResult.behavioral.findings.some(finding => finding.category === "credential-access"));

  const networkAttempt = await fixture(root, "network-attempt", { postinstall: "node connect.js" }, {
    "connect.js": "const net=require('node:net');const s=net.connect(443,'8.8.8.8');s.on('error',()=>{});setTimeout(()=>s.destroy(),100);\n"
  });
  const networkResult = runScenario(networkAttempt);
  assert.equal(networkResult.behavioral.verdict, "review");
  assert.ok(networkResult.behavioral.findings.some(finding => finding.category === "network-attempt"));

  const outsideWrite = await fixture(root, "outside-write", { postinstall: "node write.js" }, {
    "write.js": "require('node:fs').writeFileSync('/root/pkgxray-outside-write', 'blocked evidence');\n"
  });
  const writeResult = runScenario(outsideWrite);
  assert.equal(writeResult.behavioral.verdict, "review");
  assert.ok(writeResult.behavioral.findings.some(finding => finding.category === "filesystem-write"));
  assert.notEqual(writeResult.behavioral.executed.ran[0].exitCode, 0, "unprivileged package code cannot write under /root");

  const linked = await fixture(root, "linked", {}, { "escape": { symlink: "/etc/passwd" } });
  rejectScenario(linked, /unsafe path, link, or special file/);

  const limits = await fixture(root, "limits", { postinstall: "node limits.js" }, {
    "limits.js": `const fs = require('node:fs'); const assert = require('node:assert/strict');
const limits = fs.readFileSync('/proc/self/limits', 'utf8');
for (const pattern of [/Max processes\\s+64\\s+64/, /Max open files\\s+128\\s+128/,
 /Max file size\\s+8388608\\s+8388608/, /Max core file size\\s+0\\s+0/,
 /Max cpu time\\s+12\\s+12/]) assert.match(limits, pattern);
assert.throws(() => fs.writeFileSync('large.bin', Buffer.alloc(9 * 1024 * 1024)));
assert.ok(fs.statSync('large.bin').size <= 8388608);
`
  });
  const limitedResult = runScenario(limits);
  assert.equal(limitedResult.behavioral.executed.ran[0].exitCode, 0, 'kernel resource limits must be active in package code');
  assert.equal(limitedResult.behavioral.monitoring.syscallTrace, true);

  const descriptorPressure = await fixture(root, "descriptor-pressure", { postinstall: "node pressure.js" }, {
    "pressure.js": `const fs=require('node:fs'), assert=require('node:assert/strict');
const handles=[]; let code; try { for(let i=0;i<256;i++) handles.push(fs.openSync('/dev/null','r')); }
catch(e){code=e.code;} finally { for(const fd of handles) fs.closeSync(fd); }
assert.equal(code,'EMFILE');`
  });
  assert.equal(runScenario(descriptorPressure).behavioral.executed.ran[0].exitCode, 0);

  for (const [name, code] of [
    ["output-flood", "for(let i=0;i<1024;i++) require('node:fs').writeSync(1,Buffer.alloc(4096));"],
    ["trace-flood", "const fs=require('node:fs');for(let i=0;i<200000;i++)fs.statSync('package.json');"],
    ["deadline", "setInterval(()=>{},1000);"]
  ]) {
    const value = await fixture(root, name, { postinstall: "node pressure.js" }, { "pressure.js": code });
    const behavior = runScenario(value).behavioral;
    assert.ok(behavior.executed.ran[0].exitCode !== 0 || behavior.monitoring.syscallTrace !== true,
      `${name} must not report a successfully completed, fully monitored phase`);
  }

  for (const scenario of securityScenarios.filter(item => ["network-denied", "evidence-protection"].includes(item.name))) {
    const value = await fixture(root, scenario.name, { postinstall: "node probe.js" }, { "probe.js": scenario.code });
    scenario.check(runScenario(value).behavioral);
  }
  process.stdout.write("Container smoke test passed: quiet, credential, network denial, evidence protection, hostile-archive and kernel resource-limit scenarios verified.\n");
} finally {
  await fsp.rm(root, { recursive: true, force: true });
}

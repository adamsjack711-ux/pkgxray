import assert from "node:assert/strict";
import crypto from "node:crypto";
import fsp from "node:fs/promises";
import path from "node:path";
import { spawnSync } from "node:child_process";

const IMAGE = process.env.PKGXRAY_RESOLVER_IMAGE || "pkgxray-resolver:local";

function command(program, args, options = {}) {
  const result = spawnSync(program, args, { encoding: "utf8", maxBuffer: 2 * 1024 * 1024, ...options });
  if (result.status !== 0) {
    throw new Error(`${program} failed (${result.status}): ${(result.stderr || result.stdout).slice(0, 1000)}`);
  }
  return result.stdout;
}

async function fixture(root, name, scripts, files) {
  const packageRoot = path.join(root, name, "package");
  await fsp.mkdir(packageRoot, { recursive: true });
  await fsp.writeFile(path.join(packageRoot, "package.json"), JSON.stringify({
    name: `resolver-${name}`,
    version: "1.0.0",
    main: "index.js",
    scripts
  }));
  await fsp.writeFile(path.join(packageRoot, "index.js"), "module.exports = 42;\n");
  for (const [relative, content] of Object.entries(files)) {
    const target = path.join(packageRoot, relative);
    await fsp.mkdir(path.dirname(target), { recursive: true });
    if (content && typeof content === "object" && content.symlink) await fsp.symlink(content.symlink, target);
    else await fsp.writeFile(target, content);
  }
  const archive = path.join(root, `${name}.tgz`);
  command("tar", ["-czf", archive, "-C", path.dirname(packageRoot), "package"]);
  const sha256 = crypto.createHash("sha256").update(await fsp.readFile(archive)).digest("hex");
  return { archive, sha256 };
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
    "--scenario", "npm-install-v1"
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
    "--scenario", "npm-install-v1"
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
  assert.equal(benignResult.behavioral.verdict, "not-observed");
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

  process.stdout.write("Container smoke test passed: quiet, credential, network, write and hostile-archive scenarios verified.\n");
} finally {
  await fsp.rm(root, { recursive: true, force: true });
}

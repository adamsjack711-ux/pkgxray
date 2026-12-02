"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { runLocalContainer, validateContainer, requireLocalSocket } = require("../src/local-container-sandbox");
const { parseArgs } = require("../bin/audit");

const imageId = `sha256:${"d".repeat(64)}`;
function container() {
  return { Image: imageId,
    HostConfig: { NetworkMode: "none", ReadonlyRootfs: true, Privileged: false,
      Memory: 268435456, MemorySwap: 268435456, PidsLimit: 128, NanoCpus: 1e9,
      SecurityOpt: ["no-new-privileges:true"], CapDrop: ["ALL"],
      CapAdd: ["CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID", "KILL"] },
    Mounts: [{ Type: "bind", Destination: "/input/artifact.tgz", RW: false }],
    State: { Running: false, ExitCode: 0, OOMKilled: false } };
}

async function setup(t, overrides = {}) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-local-test-"));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const archivePath = path.join(root, "artifact.tgz");
  await fs.writeFile(archivePath, "inert test archive");
  const calls = [];
  const execFile = async (_program, argv, settings) => {
    const args = argv[0] === "--config" ? argv.slice(4) : argv;
    calls.push({ args, settings });
    if (args[0] === "context") return { stdout: '"unix:///test/docker.sock"' };
    if (args[0] === "info") return { stdout: JSON.stringify({ OSType: "linux", MemoryLimit: true,
      PidsLimit: true, SwapLimit: true, CpuCfsQuota: true, SecurityOptions: ["name=seccomp,profile=builtin"] }) };
    if (args[0] === "image") return { stdout: JSON.stringify([{ Id: imageId, Os: "linux",
      Config: { Labels: { "org.pkgxray.scenario": "npm-install-v2" } } }]) };
    if (args[0] === "inspect") return { stdout: JSON.stringify([container()]) };
    if (args[0] === "start") {
      if (overrides.startError) throw overrides.startError;
      return { stdout: JSON.stringify({ schemaVersion: 1, behavioral: { verdict: "not-observed", findings: [] } }) };
    }
    if (args[0] === "rm" && overrides.cleanupError) throw new Error("daemon unavailable");
    return { stdout: "created" };
  };
  return { calls, options: { archivePath, artifactSha256: crypto.createHash("sha256").update("inert test archive").digest("hex"),
    scannerBuildId: "b".repeat(64), policySha256: "c".repeat(64), allowExecution: true,
    tempRoot: path.join(root, "jobs"), execFile } };
}

test("local container requires execution authorization before any Docker call", async () => {
  await assert.rejects(runLocalContainer({ execFile: () => assert.fail("must not execute") }), /explicit authorization/);
});

test("local execution refuses remote TCP, SSH and named-pipe endpoints", () => {
  assert.equal(requireLocalSocket("unix:///run/docker.sock"), "unix:///run/docker.sock");
  assert.equal(requireLocalSocket("npipe:////./pipe/docker_engine"), "npipe:////./pipe/docker_engine");
  for (const endpoint of ["tcp://example.com:2376", "ssh://example.com", "http://127.0.0.1:2375",
    "npipe:////server/pipe/docker_engine", "unix://remote/run/docker.sock", "unix:///run/docker.sock\n"]) {
    assert.throws(() => requireLocalSocket(endpoint), /remote Docker contexts are refused/);
  }
});

test("changed artifact is rejected before contacting Docker", async t => {
  const { options, calls } = await setup(t);
  options.artifactSha256 = "a".repeat(64);
  await assert.rejects(runLocalContainer(options), /scanned SHA-256/);
  assert.equal(calls.length, 0);
  assert.deepEqual(await fs.readdir(options.tempRoot), []);
});

test("local container pins image, exposes only the copied archive and removes itself", async t => {
  const { options, calls } = await setup(t);
  const result = await runLocalContainer(options);
  assert.equal(result.localEvidence.artifactSha256, options.artifactSha256);
  assert.equal(result.localEvidence.sandboxImage, imageId);
  const create = calls.find(call => call.args[0] === "create").args;
  assert.ok(create.includes(imageId));
  assert.ok(create.includes("--pull=never"));
  assert.ok(create.includes("--network=none"));
  assert.equal(create.filter(arg => arg === "--mount").length, 1);
  assert.ok(!create.some(arg => arg.startsWith("--env")));
  const mount = create[create.indexOf("--mount") + 1];
  assert.ok(mount.startsWith(`type=bind,src=${options.tempRoot}`));
  assert.ok(mount.endsWith(",dst=/input/artifact.tgz,readonly"));
  assert.equal(calls.at(-1).args[0], "rm");
  assert.deepEqual(await fs.readdir(options.tempRoot), []);
});

test("client timeout still removes the container and its temporary artifact", async t => {
  const { options, calls } = await setup(t, { startError: Object.assign(new Error("timed out"), { killed: true }) });
  await assert.rejects(runLocalContainer(options), /timed out/);
  assert.equal(calls.at(-1).args[0], "rm");
  assert.deepEqual(await fs.readdir(options.tempRoot), []);
});

test("cleanup failure cannot return successful evidence", async t => {
  const { options } = await setup(t, { cleanupError: true });
  await assert.rejects(runLocalContainer(options), /Could not remove local sandbox/);
});

test("Docker isolation attestation rejects weakened controls and extra mounts", () => {
  validateContainer(container(), imageId);
  for (const change of [{ NetworkMode: "host" }, { ReadonlyRootfs: false }, { Privileged: true },
    { Memory: 0 }, { MemorySwap: -1 }, { PidsLimit: 0 }, { NanoCpus: 0 },
    { SecurityOpt: ["seccomp=unconfined"] }, { CapAdd: ["SYS_ADMIN"] }, { PidMode: "host" }]) {
    const value = container(); Object.assign(value.HostConfig, change);
    assert.throws(() => validateContainer(value, imageId), /isolation/);
  }
  for (const extra of [{ Type: "bind", Destination: "/host", RW: true }, { Type: "volume", Destination: "/data", RW: true }]) {
    const value = container(); value.Mounts.push(extra);
    assert.throws(() => validateContainer(value, imageId), /mount/);
  }
});

test("CLI local execution is explicit and incompatible with hosted or retained sandboxes", () => {
  const options = parseArgs(["resolve", "npm:fixture@1.0.0", "--local-container", "--yes-run-untrusted-code"]);
  assert.equal(options.localContainer, true); assert.equal(options.allowExecution, true);
  for (const flags of [["--resolver-url", "https://example.com"], ["--keep-sandbox"], ["--tls-mitm"]]) {
    assert.throws(() => parseArgs(["resolve", "npm:fixture@1.0.0", "--local-container", ...flags]), /cannot be combined/);
  }
  assert.throws(() => parseArgs(["guard", "npm:fixture@1.0.0", "--local-container"]), /only valid with resolve/);
});

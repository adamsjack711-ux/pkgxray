"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const fsp = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { execFile } = require("node:child_process");
const { promisify } = require("node:util");
const { Transform } = require("node:stream");
const { pipeline } = require("node:stream/promises");

const execute = promisify(execFile);
const IMAGE = "pkgxray-sandbox:local";
const SCENARIO = "npm-install-v2";
const MAX_ARTIFACT_BYTES = 64 * 1024 * 1024;
const MAX_OUTPUT_BYTES = 512 * 1024;
const CAPABILITIES = ["CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID", "KILL"];

function sha(value, label) {
  if (!/^[a-f0-9]{64}$/.test(String(value || ""))) throw new Error(`${label} must be a SHA-256 digest`);
  return value;
}

function requireLocalSocket(endpoint) {
  if (typeof endpoint !== "string" || /[\r\n\0]/.test(endpoint) ||
      !(/^(unix:\/\/\/)/.test(endpoint) || /^npipe:\/\/\/\/\.\/pipe\/[^/]+$/.test(endpoint))) {
    throw new Error("Local sandbox requires a local Docker socket; remote Docker contexts are refused");
  }
  return endpoint;
}

async function copyArtifact(source, destination, expected) {
  const handle = await fsp.open(source, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size <= 0 || stat.size > MAX_ARTIFACT_BYTES) {
      throw new Error("Local sandbox requires a bounded regular artifact file");
    }
    let bytes = 0;
    const digest = crypto.createHash("sha256");
    await pipeline(handle.createReadStream({ autoClose: false }), new Transform({
      transform(chunk, _encoding, callback) {
        bytes += chunk.length;
        if (bytes > MAX_ARTIFACT_BYTES) return callback(new Error("Local sandbox artifact exceeds size limit"));
        digest.update(chunk); callback(null, chunk);
      }
    }), fs.createWriteStream(destination, { flags: "wx", mode: 0o400 }));
    if (bytes !== stat.size || digest.digest("hex") !== expected) {
      throw new Error("Local sandbox artifact does not match the scanned SHA-256");
    }
  } finally {
    await handle.close();
  }
}

function createArguments(name, archive, imageId, digest) {
  if (archive.includes(",") || archive.includes("\n")) throw new Error("Unsupported sandbox temporary path");
  return [
    "create", "--name", name, "--pull=never", "--init", "--network=none",
    "--read-only", "--security-opt=no-new-privileges:true", "--cap-drop=ALL",
    ...CAPABILITIES.map(capability => `--cap-add=${capability}`),
    "--memory=256m", "--memory-swap=256m", "--cpus=1", "--pids-limit=128",
    "--ulimit", "core=0:0", "--log-driver=none", "--user=0:0", "--workdir=/work",
    "--tmpfs", "/work:rw,nosuid,nodev,size=384m,mode=0755",
    "--tmpfs", "/home/pkgxray:rw,nosuid,nodev,noexec,size=16m,mode=0700",
    "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777",
    "--mount", `type=bind,src=${archive},dst=/input/artifact.tgz,readonly`,
    "--entrypoint=/usr/bin/timeout", imageId,
    "--signal=TERM", "--kill-after=2s", "50s", "node", "/opt/pkgxray/runner.mjs",
    "--artifact", "/input/artifact.tgz", "--expected-sha256", digest, "--scenario", SCENARIO
  ];
}

function validateContainer(container, imageId) {
  const config = container?.HostConfig;
  const capabilities = values => (values || []).map(value => value.replace(/^CAP_/, "")).sort();
  if (container?.Image !== imageId || config?.NetworkMode !== "none" || config?.ReadonlyRootfs !== true ||
      config?.Privileged !== false || config?.Memory !== 256 * 1024 * 1024 ||
      config?.MemorySwap !== config.Memory || config?.PidsLimit !== 128 || config?.NanoCpus !== 1e9 ||
      !config?.SecurityOpt?.some(value => /^no-new-privileges(?::true)?$/.test(value)) ||
      config.SecurityOpt.some(value => /unconfined/.test(value)) ||
      JSON.stringify(capabilities(config.CapDrop)) !== '["ALL"]' ||
      JSON.stringify(capabilities(config.CapAdd)) !== JSON.stringify([...CAPABILITIES].sort()) ||
      [config.PidMode, config.IpcMode, config.UTSMode, config.UsernsMode].includes("host") ||
      (config.Devices || []).length || (config.VolumesFrom || []).length) {
    throw new Error("Docker did not apply the required sandbox isolation and resource limits");
  }
  const mounts = container.Mounts || [];
  const binds = mounts.filter(mount => mount.Type === "bind");
  if (binds.length !== 1 || binds[0].Destination !== "/input/artifact.tgz" || binds[0].RW !== false ||
      mounts.some(mount => !["bind", "tmpfs"].includes(mount.Type))) {
    throw new Error("Docker exposed an unexpected mount to the sandbox");
  }
}

async function runLocalContainer(options) {
  if (options.allowExecution !== true) throw new Error("Local container execution requires explicit authorization");
  const artifactSha256 = sha(options.artifactSha256, "Artifact identity");
  const scannerBuildId = sha(options.scannerBuildId, "Scanner build identity");
  const policySha256 = sha(options.policySha256, "Policy identity");
  if (options.scenarioVersion && options.scenarioVersion !== SCENARIO) throw new Error("Unsupported local sandbox scenario");
  if (options.keepSandbox || options.tlsMitm) throw new Error("Local containers are disposable and have no network access");
  const exec = options.execFile || execute;
  const environment = { ...process.env };
  const command = async (args, timeout = 15_000, pinned = []) => {
    try {
      return await exec("docker", [...pinned, ...args], {
        encoding: "utf8", timeout, maxBuffer: MAX_OUTPUT_BYTES, windowsHide: true, env: environment
      });
    } catch (error) {
      const detail = error.killed ? "timed out" : String(error.stderr || error.message || error).trim().slice(0, 500);
      throw new Error(`Local sandbox Docker command failed: ${detail}`);
    }
  };

  const base = options.tempRoot || path.join(os.homedir(), ".cache", "pkgxray", "sandbox-runs");
  await fsp.mkdir(base, { recursive: true, mode: 0o700 });
  const directory = await fsp.mkdtemp(path.join(base, "run-"));
  const name = `pkgxray-sandbox-${crypto.randomUUID()}`;
  let createAttempted = false;
  let pinned;
  try {
    const archive = path.join(directory, "artifact.tgz");
    await copyArtifact(options.archivePath, archive, artifactSha256);
    // Resolve once and pin the socket. Never upload an artifact to an SSH/TCP
    // Docker context when the user selected local execution.
    let endpoint = process.env.DOCKER_CONTEXT ? null : process.env.DOCKER_HOST;
    if (!endpoint) {
      const result = await command(["context", "inspect", "--format", "{{json .Endpoints.docker.Host}}"]);
      endpoint = JSON.parse(result.stdout);
    }
    requireLocalSocket(endpoint);
    // An empty Docker CLI configuration prevents configured proxy credentials
    // from being automatically injected into the container environment.
    const configDirectory = path.join(directory, "docker-config");
    await fsp.mkdir(configDirectory, { mode: 0o700 });
    await fsp.writeFile(path.join(configDirectory, "config.json"), "{}\n", { mode: 0o600 });
    for (const key of ["DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "DOCKER_TLS", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"]) delete environment[key];
    pinned = ["--config", configDirectory, "--host", endpoint];
    const info = JSON.parse((await command(["info", "--format", "{{json .}}"], 15_000, pinned)).stdout);
    if (info.OSType !== "linux" || info.MemoryLimit !== true || info.PidsLimit !== true ||
        info.SwapLimit !== true || info.CpuCfsQuota !== true ||
        !info.SecurityOptions?.some(value => value.includes("name=seccomp") && !value.includes("unconfined"))) {
      throw new Error("Local sandbox requires Linux containers with seccomp, memory and process limits");
    }
    const image = JSON.parse((await command(["image", "inspect", options.image || IMAGE], 15_000, pinned)).stdout)[0];
    if (!/^sha256:[a-f0-9]{64}$/.test(image?.Id || "") || image?.Os !== "linux" ||
        image?.Config?.Labels?.["org.pkgxray.scenario"] !== SCENARIO) {
      throw new Error("Build the current pkgxray local sandbox image before execution");
    }
    createAttempted = true;
    await command(createArguments(name, archive, image.Id, artifactSha256), 15_000, pinned);
    const inspect = async () => JSON.parse((await command(["inspect", name], 15_000, pinned)).stdout)[0];
    validateContainer(await inspect(), image.Id);
    const timeout = Math.min(Math.max(Number(options.timeoutMs) || 65_000, 1000), 65_000);
    const output = await command(["start", "--attach", name], timeout, pinned);
    const completed = await inspect();
    if (completed.State?.Running !== false || completed.State?.ExitCode !== 0 || completed.State?.OOMKilled) {
      throw new Error("Local sandbox scenario failed, exceeded its deadline, or exhausted memory");
    }
    const result = JSON.parse(output.stdout);
    if (result?.schemaVersion !== 1 || !result.behavioral ||
        !["block", "review", "not-observed"].includes(result.behavioral.verdict) || !Array.isArray(result.behavioral.findings)) {
      throw new Error("Local sandbox returned invalid behavioral evidence");
    }
    return {
      ...result.behavioral, isolation: "local-container", netConfined: true, resourceLimited: true,
      localEvidence: { artifactSha256, scannerBuildId, policySha256, scenarioVersion: SCENARIO, sandboxImage: image.Id }
    };
  } finally {
    try {
      if (createAttempted) {
        // Name is generated before create, so a partial create/start failure
        // can still be cleaned up. Cleanup failure must prevent approval.
        try { await command(["rm", "--force", name], 15_000, pinned); }
        catch (error) {
          if (!/No such container/i.test(error.message)) {
            throw new Error(`Could not remove local sandbox ${name}; execution denied. ${error.message}`);
          }
        }
      }
    } finally {
      await fsp.rm(directory, { recursive: true, force: true });
    }
  }
}

function createLocalContainerRunner(options = {}) {
  return run => runLocalContainer({ ...options, ...run });
}

module.exports = { IMAGE, SCENARIO, requireLocalSocket, createArguments, validateContainer, runLocalContainer, createLocalContainerRunner };

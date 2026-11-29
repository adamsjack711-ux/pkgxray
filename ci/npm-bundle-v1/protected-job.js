"use strict";
// Protected runner command: deliberately does not read scenario.json, package
// scripts, environment overrides or any executable name from submitted inputs.
const fs = require("node:fs");
const { spawnSync } = require("node:child_process");
const args = ["/scanner/bin/audit.js", "bundle", "build", "/work/project", "--bundle", "/work/bundle",
  "--policy", "/operator/policy.json", "--trust", "/operator/trust.json",
  "--runner-config", "/operator/runner.json", "--audit", "/work/audit.jsonl"];
const start = process.hrtime.bigint();
const result = spawnSync(process.execPath, args, { cwd: "/work/project", encoding: "utf8", timeout: 60000, maxBuffer: 2 * 1024 * 1024 });
const status = fs.readFileSync("/proc/self/status", "utf8");
const operatorMountReadOnly = fs.readFileSync("/proc/self/mountinfo", "utf8").split("\n").some(line => {
  const fields = line.split(" "); return fields[4] === "/operator" && fields[5].split(",").includes("ro");
});
fs.writeFileSync("/work/process.json", JSON.stringify({ exitCode: result.status, error: result.error?.code || null,
  elapsedMs: Number(process.hrtime.bigint() - start) / 1e6, stdout: result.stdout, stderr: result.stderr,
  uid: process.getuid(), capabilities: status.match(/^CapEff:\s*(.*)$/m)?.[1],
  noNewPrivileges: status.match(/^NoNewPrivs:\s*(.*)$/m)?.[1], operatorMountReadOnly,
  signingKeyAbsent: !fs.existsSync("/operator/signing.key"), protectedCommand: args }));
process.exitCode = result.status ?? 1;

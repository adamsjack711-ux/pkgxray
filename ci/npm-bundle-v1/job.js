"use strict";
const fs = require("node:fs");
const { spawnSync } = require("node:child_process");
const scenario = JSON.parse(fs.readFileSync("/work/scenario.json"));
const started = process.hrtime.bigint();
const candidateArgs = [...(scenario.entry === "main" ? ["/scanner/bin/audit.js", "bundle"] : ["/scanner/bin/bundle.js"]), scenario.command, "/work/project", "--bundle", "/work/bundle", "--policy", "/operator/policy.json", "--trust", "/operator/trust.json", "--audit", "/work/audit.jsonl"];
if (scenario.command === "prepare") candidateArgs.push("--evidence", "/operator/evidence.json", "--key", "/operator/signing.key", "--signer", "fixture");
if (scenario.command === "build") candidateArgs.push("--runner-config", "/operator/runner.json");
const args = scenario.timingBaseline ? ["/suite/timing-operation.js"] : scenario.baselineAdvice ? ["/suite/baseline-advice.js"] : scenario.candidate ? (scenario.command === "advice" ? ["/suite/advice-job.js", scenario.jevMode] : candidateArgs) : scenario.baselineBundle ? ["/scanner/bin/bundle.js", scenario.bundleCommand || "verify", "/work/project", "--bundle", "/work/bundle", "--policy", "/control/policy.json", "--trust", "/control/trust.json"]
  : ["/scanner/bin/audit.js", "install", "/work/project", "--format", "json"];
const result = spawnSync(process.execPath, args, { cwd: "/work/project", encoding: "utf8", timeout: 60000, maxBuffer: 2 * 1024 * 1024 });
const elapsedMs = Number(process.hrtime.bigint() - started) / 1e6;
const status = fs.readFileSync("/proc/self/status", "utf8");
const mounts=fs.readFileSync("/proc/self/mountinfo","utf8").split("\n");
const operatorMountReadOnly=mounts.some(line=>{const fields=line.split(" ");return fields[4]==="/operator"&&fields[5].split(",").includes("ro");});
const output = { operatorMountReadOnly, signingKeyAbsent: !fs.existsSync("/operator/signing.key"), exitCode: result.status, error: result.error?.code || null,
  elapsedMs, stdout: result.stdout, stderr: result.stderr, uid: process.getuid(),
  capabilities: status.match(/^CapEff:\s*(.*)$/m)?.[1], noNewPrivileges: status.match(/^NoNewPrivs:\s*(.*)$/m)?.[1] };
async function finish() {
  if (scenario.mutation === "unapproved-source") {
    output.routeProbe = await new Promise(resolve => {
      const req = require("node:https").get("https://rogue.fixture/unapproved.tgz", res => { res.resume(); resolve({ rejected: false, status: res.statusCode }); });
      req.on("error", e => resolve({ rejected: true, code: e.code || "ERROR" }));
      req.setTimeout(1500, () => { resolve({ rejected: true, code: "TIMEOUT" }); req.destroy(); });
    });
  }
  fs.writeFileSync("/work/process.json", JSON.stringify(output));
  process.exitCode = result.status ?? 1;
}
finish().catch(() => { process.exitCode = 1; });

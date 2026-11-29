"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const os = require("node:os");

function run(env = process.env, execute = spawnSync) {
  const protectedMode = env["INPUT_PROTECTED-PR"] || "false";
  if (!["true","false"].includes(protectedMode)) throw new Error("protected-pr must be true or false");
  if (protectedMode === "true") return require("./protected-pr").runProtected(env, execute);
  const failOn = env["INPUT_FAIL-ON"] || "block";
  if (!["block", "review"].includes(failOn)) throw new Error("fail-on must be block or review");
  const workspace = fs.realpathSync(env.GITHUB_WORKSPACE || process.cwd());
  let target = env.INPUT_LOCKFILE || "";
  const pkg = env.INPUT_PACKAGE || "";
  if (target && pkg) throw new Error("Set lockfile or package, not both");
  const changes = [env["INPUT_CHANGES-BEFORE"], env["INPUT_CHANGES-AFTER"], env["INPUT_CHANGES-POLICY"]];
  const changesMode = changes.some(Boolean);
  function withinWorkspace(file) {
    if (typeof file !== "string" || /[\r\n\0]/.test(file)) throw new Error("Invalid change-review file");
    const resolved = fs.realpathSync(path.resolve(workspace, file));
    const relative = path.relative(workspace, resolved);
    if (!relative || relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative) || !fs.statSync(resolved).isFile()) throw new Error("Change-review files must be within GITHUB_WORKSPACE");
    return resolved;
  }
  let args;
  if (changesMode) {
    if (target || pkg || changes.some(value => !value)) throw new Error("Set all changes inputs without lockfile/package inputs");
    const [before, after, policy] = changes.map(withinWorkspace);
    args = ["changes", "--before", before, "--after", after, "--policy", policy, "--format", "json"];
  } else if (pkg) {
    if (!/^(?:@[a-z0-9._-]+\/)?[a-z0-9._-]+@\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(pkg)) {
      throw new Error("package must be an exact npm name@version");
    }
    args = ["guard", `npm:${pkg}`, "--format", "json"];
  } else {
    target ||= ["package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "pnpm-lock.yml", "yarn.lock", "package.json"]
      .find(file => fs.existsSync(path.join(workspace, file)));
    if (!target || /[\r\n\0]/.test(target)) throw new Error("No root manifest found; set lockfile or package explicitly");
    const resolved = fs.realpathSync(path.resolve(workspace, target));
    const relative = path.relative(workspace, resolved);
    if (!relative || relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) {
      throw new Error("Manifest must be a file within GITHUB_WORKSPACE");
    }
    if (!fs.statSync(resolved).isFile()) throw new Error("Manifest must be a regular file");
    args = ["audit", resolved, "--format", "json"];
  }
  const directory = fs.mkdtempSync(path.join(env.RUNNER_TEMP || os.tmpdir(), "pkgxray-action-"));
  const report = path.join(directory, "report.json");
  // Use this action revision's scanner, never a workspace binary or mutable npm tag.
  const cli = path.resolve(__dirname, "../../bin/audit.js");
  const fd = fs.openSync(report, "wx", 0o600);
  let result;
  try {
    result = execute(process.execPath, [cli, ...args], {
      cwd: workspace, env: { ...env, PKGXRAY_FAIL_ON: "review" }, shell: false, timeout: 240000,
      stdio: ["ignore", fd, "pipe"], maxBuffer: 1024 * 1024
    });
  } finally { fs.closeSync(fd); }
  // Untrusted scanner output stays in a file, away from workflow-command parsing.
  if (result.error || ![0, 2, 3].includes(result.status)) throw new Error("pkgxray scan failed; inspect runner diagnostics and retry");
  const json = JSON.parse(fs.readFileSync(report, "utf8"));
  const verdict = json.report?.verdict || json.verdict || json.worstDecision;
  const expected = { 0: "safe", 2: "block", 3: "review" }[result.status];
  if (verdict !== expected || json.scanError || (changesMode && (json.advisoryOnly !== true || json.installationApproved !== false || !["compared","partial","unavailable"].includes(json.status)))) throw new Error("Scanner report is incomplete or disagrees with its exit code");
  if (env.GITHUB_OUTPUT) fs.appendFileSync(env.GITHUB_OUTPUT, `verdict=${verdict}\nreport=${report}\n`);
  if (env.GITHUB_STEP_SUMMARY) fs.appendFileSync(env.GITHUB_STEP_SUMMARY,
    `### pkgxray: ${verdict.toUpperCase()}\n\nSource was not executed. The JSON report is available at the action's report output.\n`);
  console.log(`pkgxray: ${verdict.toUpperCase()}`);
  // Unknown graphs, missing evidence or unavailable policy can never be cleared
  // by the Action warning threshold. A policy pass is not install approval.
  return (changesMode && json.status !== "compared") || verdict === "block" || (verdict === "review" && failOn === "review") ? 1 : 0;
}

if (require.main === module) {
  try { process.exitCode = run(); }
  catch (error) { console.error(`pkgxray action: ${error.message.replace(/[\r\n]/g, " ")}`); process.exitCode = 1; }
}
module.exports = { run };

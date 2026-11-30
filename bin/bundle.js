#!/usr/bin/env node
"use strict";
const fs = require("node:fs/promises");
const path = require("node:path");
const bundle = require("../src/bundle");
function printUsage() {
  process.stderr.write([
    "Usage: pkgxray bundle <prepare|verify|stage|install|build|recover> [project-dir] [options]",
    "  prepare --bundle DIR --policy FILE --evidence FILE --key PRIVATE_PEM --signer ID --audit FILE",
    "  verify  --bundle DIR --policy FILE --trust FILE --audit FILE",
    "  stage   --bundle DIR --policy FILE --trust FILE --stage DIR --audit FILE",
    "  recover --bundle DIR --policy FILE --workspace-config FILE --transaction ID --audit FILE",
    "  install --bundle DIR --policy FILE --trust FILE --audit FILE",
    "  build   --bundle DIR --policy FILE --trust FILE --runner-config FILE --audit FILE",
    "Workspace install/build: --workspace-config FILE (explicit cooperating-developer mode).",
    "Protected workspace selection remains unavailable; prepared stages grant no install authority.",
    "Optional preparation: --review-grants FILE; --jev-review yes (redacted advisory only).",
    "npm lockfile v3; ranges validate locked versions, never resolve new versions.",
    "Offline install/build require runner network isolation; lifecycle scripts stay disabled.",
    "Trust comes from independent operator configuration. No account is required.",
    "Exit codes: 0 completed; 3 refused. The standalone bin/bundle.js command is also supported.",
    ""
  ].join("\n"));
}
async function execute(argv) {
  if (!argv.length || argv.includes("--help") || argv.includes("-h")) { printUsage(); return; }
  const [command, ...rest] = argv;
  if (!["prepare", "verify", "stage", "install", "build", "recover"].includes(command)) throw new Error("Unsupported command");
  const project = rest[0] && !rest[0].startsWith("--") ? rest.shift() : ".";
  const args = rest;
  const options = { project: path.resolve(project) };
  for (let i = 0; i < args.length; i += 2) {
    const names = { "--bundle": "bundle", "--policy": "policy", "--trust": "trust", "--evidence": "evidence", "--key": "key", "--signer": "signer", "--runner-config": "runnerConfig", "--audit": "audit", "--jev-review": "jev", "--review-grants": "reviewGrantsFile", "--stage": "stage", "--workspace-config": "workspaceConfig", "--transaction": "transactionId" };
    if (!names[args[i]] || !args[i+1] || args[i+1].startsWith("--") || options[names[args[i]]] !== undefined) throw new Error("Unsupported option");
    options[names[args[i]]] = args[i+1];
  }
  if (command !== "prepare" && ["evidence", "key", "signer", "jev", "reviewGrantsFile"].some(k => options[k] !== undefined)) throw new Error("Preparation options require prepare");
  if (options.stage !== undefined && command !== 'stage' || options.transactionId !== undefined && command !== 'recover' || options.workspaceConfig !== undefined && !['install','build','recover'].includes(command)) throw new Error('Option is not valid for this command');
  if (options.jev && options.jev !== "yes") throw new Error("Use --jev-review yes for explicit redacted excerpt opt-in");
  // Advisory output is explicitly requested, separate from signed/exported and
  // authorization records. The adapter supplies grounded references, no snippets.
  options.onAdvice = advisory => {
    const { reason, status, model, requests, references, classifications, selection, scope } = advisory;
    process.stderr.write(JSON.stringify({ advisoryOnly: true, reason, status, model, requests, references, classifications, selection, scope }) + "\n");
  };
  const decisions = [];
  // Establish durable, non-symlink audit output before acquiring/installing.
  const flags = require("node:fs").constants;
  if (!options.audit) throw new Error("Required audit output");
  const audit = await fs.open(options.audit, flags.O_WRONLY | flags.O_CREAT | flags.O_APPEND | (flags.O_NOFOLLOW || 0), 0o600);
  if (!(await audit.stat()).isFile()) { await audit.close(); throw new Error("Regular audit file required"); }
  try {
  await audit.sync();
  options.onDecision = async d => { decisions.push(d); await audit.write(JSON.stringify({ schemaVersion: 1, command, ...d }) + "\n"); await audit.sync(); };
  let result;
  try {
    if (!["prepare", "verify", "stage", "install", "build", "recover"].includes(command) || !options.bundle || !options.policy || !options.audit) throw new Error("Required: command project --bundle --policy --audit; verification also requires --trust");
    if (options.reviewGrantsFile) options.reviewGrants = JSON.parse(await fs.readFile(options.reviewGrantsFile));
    const { body, policy, ...safe } = await bundle[command](options);
    result = { decision: "allow", ...safe };
  } catch (error) {
    let inputSha256 = null, bundleSha256 = null;
    try { inputSha256 = bundle.hash(await fs.readFile(path.join(options.project, "package-lock.json"))); } catch {}
    try { bundleSha256 = bundle.bundleIdentity(JSON.parse(await fs.readFile(path.join(options.bundle, "manifest.json")))); } catch {}
    result = { decision: "deny", bundleSha256, reason: error.reason || "UNSUPPORTED_INPUT", artifactDigest: error.artifactDigest || inputSha256, inputSha256 };
    process.exitCode = 3;
  }
  const receipt = { schemaVersion: 1, command, ...result, artifactSha256: result.bundleSha256 || result.inputSha256, decisions, issuedAt: new Date().toISOString() };
  await audit.write(JSON.stringify(receipt) + "\n"); await audit.sync();
  console.log(JSON.stringify(receipt));
  } finally { await audit.close(); }
}
async function main(argv = process.argv.slice(2)) {
  try { await execute(argv); }
  catch { console.error("Bundle command failed; no authorization granted. Use pkgxray bundle --help."); process.exitCode = 3; }
}
if (require.main === module) void main();
module.exports = { main };

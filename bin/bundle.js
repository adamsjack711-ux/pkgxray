#!/usr/bin/env node
"use strict";
const fs = require("node:fs/promises");
const path = require("node:path");
const bundle = require("../src/bundle");
async function main() {
  const [command, project = ".", ...args] = process.argv.slice(2);
  const options = { project: path.resolve(project) };
  for (let i = 0; i < args.length; i += 2) {
    const names = { "--bundle": "bundle", "--policy": "policy", "--trust": "trust", "--evidence": "evidence", "--key": "key", "--signer": "signer", "--runner-config": "runnerConfig", "--audit": "audit", "--jev-review": "jev", "--review-grants": "reviewGrantsFile" };
    if (!names[args[i]] || !args[i+1]) throw new Error("Unsupported option");
    options[names[args[i]]] = args[i+1];
  }
  if (options.jev && options.jev !== "yes") throw new Error("Use --jev-review yes for explicit redacted excerpt opt-in");
  // Advisory output is explicitly requested, separate from signed/exported and
  // authorization records. The adapter supplies grounded references, no snippets.
  options.onAdvice = advisory => {
    const { reason, status, model, requests, references, classifications } = advisory;
    process.stderr.write(JSON.stringify({ advisoryOnly: true, reason, status, model, requests, references, classifications }) + "\n");
  };
  const decisions = [];
  // Establish durable, non-symlink audit output before acquiring/installing.
  const flags = require("node:fs").constants;
  if (!options.audit) throw new Error("Required audit output");
  const audit = await fs.open(options.audit, flags.O_WRONLY | flags.O_CREAT | flags.O_APPEND | (flags.O_NOFOLLOW || 0), 0o600);
  if (!(await audit.stat()).isFile()) { await audit.close(); throw new Error("Regular audit file required"); }
  await audit.sync();
  options.onDecision = async d => { decisions.push(d); await audit.write(JSON.stringify({ schemaVersion: 1, command, ...d }) + "\n"); await audit.sync(); };
  let result;
  try {
    if (!["prepare", "verify", "install", "build"].includes(command) || !options.bundle || !options.policy || !options.audit) throw new Error("Required: command project --bundle --policy --audit; verification also requires --trust");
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
  await audit.write(JSON.stringify(receipt) + "\n"); await audit.sync(); await audit.close();
  console.log(JSON.stringify(receipt));
}
main().catch(() => { console.error("Bundle command failed; no authorization granted"); process.exitCode = 3; });

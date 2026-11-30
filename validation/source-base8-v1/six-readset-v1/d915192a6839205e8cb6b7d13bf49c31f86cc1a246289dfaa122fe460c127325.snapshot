#!/usr/bin/env node
"use strict";
const fs = require("node:fs/promises");
const constants = require("node:fs").constants;
const { compareDependencyChanges } = require("../src/dependency-changes");
const { sanitizeForTerminal } = require("../src/lockfile");
async function readJson(file) {
  const initial = await fs.lstat(file);
  if (!initial.isFile() || initial.isSymbolicLink()) throw new Error("Expected regular JSON");
  const handle = await fs.open(file, constants.O_RDONLY | (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0));
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > 8 * 1024 * 1024) throw new Error("Expected regular JSON under 8 MiB");
    const chunks = []; let total = 0;
    while (true) {
      const buffer = Buffer.alloc(65536), { bytesRead } = await handle.read(buffer,0,buffer.length,null);
      if (!bytesRead) break;
      total += bytesRead; if (total > 8 * 1024 * 1024) throw new Error("JSON exceeds limit");
      chunks.push(buffer.subarray(0,bytesRead));
    }
    return JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(Buffer.concat(chunks)));
  } finally { await handle.close(); }
}

function render(result) {
  const category = value => /^[a-z][a-z0-9-]{0,127}$/.test(value) ? value : "invalid-category";
  const action = value => ["block","warn","monitor","ignore"].includes(value) ? value : "unknown";
  const version = value => typeof value === "string" && /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(value) ? value : "absent";
  const verdict = ["safe","review","block"].includes(result.verdict) ? result.verdict : "review";
  const reason = value => /^UPDATE_[A-Z_]+$/.test(value) ? value : "UPDATE_INPUT_UNSUPPORTED";
  const reference = value => typeof value === "string" && value.length <= 2048 && !/[\x00-\x1f\x7f]/.test(value) && /^(?:before|after)\.(?:evidence|lock)/.test(value) ? sanitizeForTerminal(value) : "input evidence";
  return [`Dependency change review: ${verdict.toUpperCase()} (${reason(result.reason)})`,
    "Offline comparison only. No package code ran; no installation is approved.",
    result.evidenceAuthenticated === true ? "Local authenticated scanner observations. This comparison grants no installation approval." : "Evidence consists of caller-supplied observations; receipt authenticity and archive bytes are not verified here.",
    ...result.changes.map(item => `- ${["added","removed","updated"].includes(item.type) ? item.type : "changed"}: ${sanitizeForTerminal(item.location)} (${version(item.before?.version)} -> ${version(item.after?.version)})`),
    ...result.facts.map(item => `- ${action(item.action)}: ${category(item.category)} (${["changed","introduced","observed","not-observed"].includes(item.change) ? item.change : "observed"}, ${Number.isSafeInteger(item.count) ? item.count : 0}). Evidence: ${reference(item.reference)}`),
    ...result.limitations.map(item => `- Required review: ${reason(item.code)}${item.reference ? ` at ${reference(item.reference)}` : ""}`), ""].join("\n");
}
function unavailable(reason = "UPDATE_SNAPSHOT_INPUT_INVALID") {
  if (!/^UPDATE_SNAPSHOT_[A-Z_]+$/.test(reason)) reason = "UPDATE_SNAPSHOT_INPUT_INVALID";
  return { schemaVersion:1,status:"unavailable",verdict:"review",reason,advisoryOnly:true,installationApproved:false,evidenceAuthenticated:false,changes:[],facts:[],limitations:[{code:reason}] };
}
function parse(argv, allowed) {
  const options = { format:"markdown" }, seen = new Set();
  for (let i=0; i<argv.length; i+=2) {
    const name=argv[i];
    if (!allowed.includes(name) || seen.has(name) || !argv[i+1] || argv[i+1].startsWith("--")) throw new Error("Invalid arguments");
    seen.add(name);options[name.slice(2)]=argv[i+1];
  }
  if (!["json","markdown"].includes(options.format)) throw new Error("Invalid format");
  return options;
}
async function main(argv) {
  if ((argv.length === 1 && ["--help","-h"].includes(argv[0])) || (argv.length === 2 && argv[0] === "snapshot" && ["--help","-h"].includes(argv[1]))) {
    process.stdout.write("Usage: pkgxray changes --before SNAPSHOT.json --after SNAPSHOT.json --policy POLICY.json [--format json|markdown]\nOffline npm lockfile v3 update review; supplied observations, no acquisition or installation approval.\nAuthenticated comparison: add all of --trust TRUST.json --scan-policy SCANPOLICY.json --before-project DIR --after-project DIR; before/after must be signed observation envelopes.\nCreate observations: pkgxray changes snapshot --project DIR --archives INDEX.json --evidence VULNS.json --scan-policy SCANPOLICY.json --policy REVIEWPOLICY.json --key PRIVATE.pem --signer ID --output OUT.json [--format json]\nAuthenticated observations remain advisory and grant no installation approval. Use a clean trusted launcher; preloads can execute before CLI checks.\nExit: 0 policy pass or snapshot created, 2 policy block, 3 incomplete or review.\n");return;
  }
  const authFlags=["--trust","--scan-policy","--before-project","--after-project"];
  const snapshot=argv[0] === "snapshot", authenticated=authFlags.some(flag=>argv.includes(flag));
  if (snapshot || authenticated) {
    let options, result;
    // Even malformed authenticated invocations receive a structured, redacted
    // failure. Never retry them as caller-supplied advisory snapshots.
    const jsonRequested=argv.some((value,index)=>value === "--format" && argv[index+1] === "json");
    try {
      if (snapshot) {
        const required=["project","archives","evidence","scan-policy","policy","key","signer","output"];
        options=parse(argv.slice(1),[...required.map(key=>"--"+key),"--format"]);
        if (required.some(key=>!options[key])) throw new Error("Incomplete snapshot arguments");
        const { prepareSnapshot }=require("../src/change-snapshot-prepare");
        const prepared=await prepareSnapshot({project:options.project,archives:options.archives,evidence:options.evidence,scanPolicy:options["scan-policy"],policy:options.policy,key:options.key,signer:options.signer,output:options.output});
        if (prepared?.reason !== "UPDATE_SNAPSHOT_CREATED" || !/^[a-f0-9]{64}$/.test(prepared.snapshotSha256)) throw new Error("Invalid producer result");
        result={schemaVersion:1,reason:"UPDATE_SNAPSHOT_CREATED",snapshotSha256:prepared.snapshotSha256,advisoryOnly:true,installationApproved:false};
      } else {
        options=parse(argv,["--before","--after","--policy","--format",...authFlags]);
        if (["before","after","policy","trust","scan-policy","before-project","after-project"].some(key=>!options[key])) throw new Error("Incomplete authenticated arguments");
        const { compareAuthenticatedChanges }=require("../src/change-snapshot");
        result=await compareAuthenticatedChanges({before:options.before,after:options.after,policy:options.policy,trust:options.trust,scanPolicy:options["scan-policy"],beforeProject:options["before-project"],afterProject:options["after-project"]});
        if (result?.advisoryOnly !== true || result.installationApproved !== false || result.evidenceAuthenticated !== true || !["safe","review","block"].includes(result.verdict)) throw new Error("Invalid authenticated result");
      }
    } catch(error) { result=unavailable(error?.reason); }
    if (options?.format === "json" || jsonRequested) process.stdout.write(JSON.stringify(result,null,2)+"\n");
    else if (result.reason === "UPDATE_SNAPSHOT_CREATED") process.stdout.write("Dependency review snapshot created: "+result.snapshotSha256+"\nNo installation is approved.\n");
    else process.stdout.write(render(result));
    process.exitCode=result.reason === "UPDATE_SNAPSHOT_CREATED" ? 0 : result.verdict === "block" ? 2 : result.verdict === "safe" ? 0 : 3;
    return;
  }
  const options=parse(argv,["--before","--after","--policy","--format"]);
  if (!options.before || !options.after) throw new Error("Changes requires before/after snapshots");
  let result;
  try {
    const [before,after] = await Promise.all([readJson(options.before),readJson(options.after)]);
    let policy = null;
    if (options.policy) { try { policy = await readJson(options.policy); } catch { /* Missing/malformed policy stays unavailable, never a default. */ } }
    result = compareDependencyChanges(before,after,policy);
  } catch {
    result = { schemaVersion:1,status:"unavailable",verdict:"review",reason:"UPDATE_INPUT_UNSUPPORTED",advisoryOnly:true,installationApproved:false,evidenceTrust:"Input unavailable; no comparison completed.",changes:[],facts:[],limitations:[{code:"UPDATE_INPUT_UNSUPPORTED"}] };
  }
  process.stdout.write(options.format === "json" ? JSON.stringify(result,null,2)+"\n" : render(result));
  process.exitCode = result.verdict === "block" ? 2 : result.verdict === "review" ? 3 : 0;
}

if (require.main === module) main(process.argv.slice(2)).catch(() => { process.stderr.write("pkgxray changes: invalid invocation; use --help\n"); process.exitCode=3; });
module.exports = { main, readJson, render };

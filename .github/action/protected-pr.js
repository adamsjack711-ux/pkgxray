"use strict";
// Local runner adapter only. The trusted workflow must select this Action and
// provision the root-owned launcher; a PR cannot supply executable paths.
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const { spawnSync } = require("node:child_process");
const LAUNCHER = "/usr/local/libexec/pkgxray-protected-pr";
const LIMIT = 1024 * 1024;
const HEX = /^[a-f0-9]{64}$/;
const COMMIT = /^[a-f0-9]{40}$/;
const validHex=value=>typeof value === "string" && value.length === 64 && HEX.test(value);
const validCommit=value=>typeof value === "string" && value.length === 40 && COMMIT.test(value);
const REPOSITORY = /^[A-Za-z0-9][A-Za-z0-9-]{0,38}\/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$/;
const REASONS = new Set(["PR_REVIEW_SAFE","PR_REVIEW_BLOCKED","PR_REVIEW_REQUIRED","PR_REVIEW_CONTEXT_INVALID","PR_REVIEW_SELECTION_INVALID","PR_REVIEW_COMMIT_INVALID","PR_REVIEW_INPUT_INVALID","PR_REVIEW_EVIDENCE_INVALID","PR_REVIEW_OUTPUT_INVALID"]);
const ROOT = path.resolve(__dirname, "../..");
function reject() { throw new Error("PR_ACTION_INVALID"); }
function readEvent(env, io = fs) {
  if (env.GITHUB_EVENT_NAME !== "pull_request_target" || (!REPOSITORY.test(env.GITHUB_REPOSITORY || "") || /[\r\n\0]/.test(env.GITHUB_REPOSITORY || ""))) reject();
  const file=env.GITHUB_EVENT_PATH;
  if (typeof file !== "string" || !path.isAbsolute(file) || /[\r\n\0]/.test(file)) reject();
  const initial=io.lstatSync(file);
  if (!initial.isFile() || initial.isSymbolicLink() || initial.nlink !== 1 || initial.size > LIMIT) reject();
  const fd=io.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0));
  let bytes;
  try {
    const stat=io.fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1 || stat.ino !== initial.ino || stat.dev !== initial.dev || stat.size > LIMIT) reject();
    const buffer=Buffer.alloc(LIMIT+1);let total=0;
    while (total < buffer.length) { const count=io.readSync(fd,buffer,total,buffer.length-total,null);if (!count) break;total+=count; }
    if (total > LIMIT) reject();bytes=buffer.subarray(0,total);
  } finally { io.closeSync(fd); }
  const { parseJson }=require("../../src/change-snapshot");
  const event=parseJson(bytes),pr=event.pull_request;
  if (event.repository?.full_name !== env.GITHUB_REPOSITORY || pr?.base?.repo?.full_name !== env.GITHUB_REPOSITORY || !validCommit(pr?.base?.sha) || !validCommit(pr?.head?.sha)) reject();
  return { repositoryId:env.GITHUB_REPOSITORY,baseCommit:pr.base.sha,headCommit:pr.head.sha };
}
function checkLauncher(io = fs) {
  const pieces=LAUNCHER.split("/").filter(Boolean);let current="/";
  for (let i=-1;i<pieces.length;i++) {
    if (i>=0) current=path.join(current,pieces[i]);
    const stat=io.lstatSync(current),last=i===pieces.length-1;
    if (stat.isSymbolicLink() || stat.uid !== 0 || (stat.mode & 0o022) !== 0 || (last ? !stat.isFile() || stat.nlink !== 1 || (stat.mode & 0o111) === 0 : !stat.isDirectory())) reject();
  }
}
function exactKeys(value, keys) {
  if (!value || typeof value !== "object" || Array.isArray(value) || JSON.stringify(Object.keys(value).sort()) !== JSON.stringify([...keys].sort())) reject();
}
function validateReceipt(receipt, exit, selected, identities) {
  exactKeys(receipt,["schemaVersion","reason","verdict","status","advisoryOnly","installationApproved","selection","scannerBuildId","controllerBuildId","snapshots","inputDigests","envelopeFileDigests","reviewReason","decisionSha256"]);
  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt) || receipt.schemaVersion !== 1 || ![0,2,3].includes(exit) || receipt.verdict !== {0:"safe",2:"block",3:"review"}[exit] ||
      !["compared","unavailable","partial"].includes(receipt.status) || !REASONS.has(receipt.reason) ||
      receipt.advisoryOnly !== true || receipt.installationApproved !== false || !validHex(receipt.decisionSha256) || identities.decisionIdentity(receipt) !== receipt.decisionSha256) reject();
  // Even a plausible SAFE stdout receipt cannot clear a different selected PR,
  // stale scanner/controller runtime, or unknown/partial comparison.
  const selection=receipt.selection;
  exactKeys(selection,["repositoryId","baseCommit","headCommit"]);
  exactKeys(receipt.snapshots,["before","after"]);
  exactKeys(receipt.inputDigests,["beforeManifest","beforeLock","afterManifest","afterLock"]);
  exactKeys(receipt.envelopeFileDigests,["before","after"]);
  if (Object.values(receipt.envelopeFileDigests).some(value=>value !== null && !validHex(value))) reject();
  if (!selection || Object.keys(selected).some(key=>selection[key]!==selected[key]) || receipt.scannerBuildId !== identities.scannerBuildId || receipt.controllerBuildId !== identities.controllerBuildId) reject();
  const hashes=[receipt.snapshots?.before,receipt.snapshots?.after,...["beforeManifest","beforeLock","afterManifest","afterLock"].map(key=>receipt.inputDigests?.[key])];
  if (hashes.some(value=>!validHex(value)) || !(receipt.reviewReason === null || /^UPDATE_[A-Z0-9_]{1,100}$/.test(receipt.reviewReason))) reject();
  if (exit === 0 && (receipt.reason !== "PR_REVIEW_SAFE" || receipt.status !== "compared" || receipt.reviewReason !== "UPDATE_REVIEW_COMPLETE")) reject();
  if ((exit === 0 && Object.values(receipt.envelopeFileDigests).some(value=>value === null)) || (exit === 2 && receipt.reason !== "PR_REVIEW_BLOCKED") || (exit === 3 && ["PR_REVIEW_SAFE","PR_REVIEW_BLOCKED"].includes(receipt.reason))) reject();
  // Strict known fields only; preserve the exact receipt so its decision digest
  // remains independently rehashable after it is written to the report file.
  return receipt;
}
function runProtected(env=process.env, execute=spawnSync, dependencies={}) {
  // Dependency injection is for isolated unit tests, not an Action input or an
  // environment override. Production always uses real fs/platform/identities.
  const io=dependencies.fs || fs;
  let report={schemaVersion:1,reason:"PR_ACTION_INVALID",verdict:"review",status:"unavailable",advisoryOnly:true,installationApproved:false};
  try {
    if ((dependencies.platform || process.platform) !== "linux" || ["INPUT_LOCKFILE","INPUT_PACKAGE","INPUT_CHANGES-BEFORE","INPUT_CHANGES-AFTER","INPUT_CHANGES-POLICY"].some(key=>Boolean(env[key]))) reject();
    const selected=readEvent(env,io);checkLauncher(io);
    const helper=dependencies.identity || require("../../ci/protected-pr-v1/identity");
    const identities={scannerBuildId:require("../../src/artifact").BUILD_ID,controllerBuildId:helper.controllerBuildId(ROOT),decisionIdentity:helper.decisionIdentity};
    const result=execute(LAUNCHER,[],{cwd:"/",env:{PATH:"/usr/local/bin:/usr/bin:/bin",HOME:"/tmp",LANG:"C"},shell:false,timeout:240000,maxBuffer:LIMIT,encoding:"buffer",stdio:["ignore","pipe","ignore"]});
    if (result.error || result.signal || ![0,2,3].includes(result.status) || !(Buffer.isBuffer(result.stdout) || typeof result.stdout === "string")) reject();
    const stdout=Buffer.from(result.stdout);
    if (stdout.length > LIMIT) reject();
    const {parseJson}=require("../../src/change-snapshot");
    report=validateReceipt(parseJson(stdout),result.status,selected,identities);
  } catch { /* All external diagnostics stay outside workflow command parsing. */ }
  const temp=env.RUNNER_TEMP || os.tmpdir();
  if (typeof temp !== "string" || /[\r\n\0]/.test(temp)) reject();
  const directory=io.mkdtempSync(path.join(temp,"pkgxray-protected-action-")),file=path.join(directory,"report.json");
  io.writeFileSync(file,JSON.stringify(report,null,2)+"\n",{flag:"wx",mode:0o600});
  if (env.GITHUB_OUTPUT) io.appendFileSync(env.GITHUB_OUTPUT,`verdict=${report.verdict}\nreport=${file}\n`);
  if (env.GITHUB_STEP_SUMMARY) io.appendFileSync(env.GITHUB_STEP_SUMMARY,`### pkgxray protected review: ${report.verdict.toUpperCase()}\n\nReason: ${report.reason}. No installation is approved.\n`);
  console.log(`pkgxray protected review: ${report.verdict.toUpperCase()} (${report.reason})`);
  return report.verdict === "safe" && report.status === "compared" && report.reason === "PR_REVIEW_SAFE" ? 0 : 1;
}
module.exports={runProtected,readEvent,checkLauncher,validateReceipt,LAUNCHER};

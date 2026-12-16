#!/usr/bin/env node
"use strict";

// Captured-local cohort parity with npm's large-run workflow. No acquisition,
// package execution, enrichment or Jev upload. Hash and scan private snapshots.
const fs = require("node:fs/promises");
const constants = require("node:fs").constants;
const path = require("node:path");
const os = require("node:os");
const crypto = require("node:crypto");
const { Worker, isMainThread, parentPort, workerData } = require("node:worker_threads");
const { execFileSync } = require("node:child_process");
const { BUILD_ID } = require("../src/artifact");
const ROOT = path.resolve(__dirname,"..");
const SURFACES = ["actions","skills","rust-go","vsix"];
const LIMITS = Object.freeze({maxCases:1000,maxManifestBytes:1024*1024,maxEntries:5000,maxFiles:1000,
  maxFileBytes:32*1024*1024,maxTotalBytes:64*1024*1024,maxDepth:32,timeoutMs:15000,maxTimeoutMs:60000,maxTotalMs:900000});
const sha = bytes => crypto.createHash("sha256").update(bytes).digest("hex");
const fail = code => { const error=new Error(code); error.cohortCode=code; throw error; };
const within = (root,file) => {const r=path.relative(root,file);return r==="" || (!path.isAbsolute(r)&&r!==".."&&!r.startsWith(`..${path.sep}`));};
function relative(value) {
  if(typeof value!=="string"||!value||value.length>4096||/[\\\x00-\x1f\x7f]/.test(value)||path.posix.isAbsolute(value)||/^[A-Za-z]:/.test(value))fail("invalid-relative-path");
  const clean=value.replace(/^\.\//,"");
  if(clean.split("/").some(p=>!p||p==="."||p===".."))fail("invalid-relative-path");
  return clean;
}
async function regularPath(root,raw) {
  const clean=relative(raw),parts=clean.split("/");
  for(let i=1;i<=parts.length;i++) {
    const file=path.join(root,...parts.slice(0,i)),stat=await fs.lstat(file);
    if(stat.isSymbolicLink()||await fs.realpath(file)!==file||!within(root,file)||(i<parts.length&&!stat.isDirectory()))fail("link-or-escape");
  }
  return path.join(root,clean);
}
async function readStable(file,cap) {
  const initial=await fs.lstat(file);
  if(!initial.isFile()||await fs.realpath(file)!==file)fail("nonregular-or-link-input");
  const handle=await fs.open(file,constants.O_RDONLY|(constants.O_NOFOLLOW||0)|(constants.O_NONBLOCK||0));
  try {
    const before=await handle.stat();
    if(!before.isFile()||before.dev!==initial.dev||before.ino!==initial.ino||before.size>cap)fail("input-byte-limit");
    const buffer=Buffer.alloc(before.size+1);let count=0;
    while(count<buffer.length){const r=await handle.read(buffer,count,buffer.length-count,count);if(!r.bytesRead)break;count+=r.bytesRead;}
    const after=await handle.stat(),current=await fs.lstat(file);
    if(count!==before.size||before.size!==after.size||before.mtimeMs!==after.mtimeMs||before.ctimeMs!==after.ctimeMs||current.dev!==before.dev||current.ino!==before.ino||await fs.realpath(file)!==file)fail("input-changed");
    return buffer.subarray(0,count);
  } finally {await handle.close();}
}
function validateManifest(value) {
  if(!value||value.schemaVersion!==1||!Array.isArray(value.entries)||!value.entries.length||value.entries.length>LIMITS.maxCases)fail("invalid-manifest");
  const ids=new Set();
  return value.entries.map(entry=>{
    if(!entry||typeof entry!=="object"||Array.isArray(entry)||Object.keys(entry).some(k=>!["id","surface","targetPath","baselinePath","sourceSha256","sourceIdentity","expectedLabel"].includes(k)))fail("invalid-entry");
    if(typeof entry.id!=="string"||!/^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/.test(entry.id)||ids.has(entry.id)||!SURFACES.includes(entry.surface))fail("invalid-entry");
    ids.add(entry.id);relative(entry.targetPath);
    if(entry.surface==="vsix"){relative(entry.baselinePath);}
    else if(entry.baselinePath!==undefined)fail("unexpected-baseline");
    if(entry.sourceSha256!==undefined&&!/^[a-f0-9]{64}$/.test(entry.sourceSha256))fail("invalid-source-pin");
    const label=entry.expectedLabel??"unlabelled";
    if(!["unlabelled","benign","malicious"].includes(label))fail("invalid-label");
    let sourceIdentity;
    if(entry.sourceIdentity!==undefined){
      const identity=entry.sourceIdentity;
      if(!identity||typeof identity!=="object"||Array.isArray(identity)||Object.keys(identity).some(k=>!["kind","revision","originSha256"].includes(k))||!["git","archive","directory"].includes(identity.kind)||
        (identity.revision!==undefined&&!/^[a-f0-9]{40,64}$/.test(identity.revision))||(identity.originSha256!==undefined&&!/^[a-f0-9]{64}$/.test(identity.originSha256)))fail("invalid-source-identity");
      sourceIdentity={...identity};
    }
    return {...entry,expectedLabel:label,...(sourceIdentity?{sourceIdentity}:{})};
  });
}
async function capture(root,entry,workspace) {
  const digest=crypto.createHash("sha256"),budget={entries:0,files:0,bytes:0};
  let targetPath,baselinePath;
  digest.update(`surface-cohort-v1\0${entry.surface}\0`);
  for(const [role,raw] of [["target",entry.targetPath],...(entry.surface==="vsix"?[["baseline",entry.baselinePath]]:[])]) {
    const requested=await regularPath(root,raw),stat=await fs.lstat(requested);
    const directory=entry.surface!=="vsix"&&(stat.isDirectory()||entry.surface==="rust-go"&&stat.isFile());
    if(!directory&&!stat.isFile()||entry.surface!=="vsix"&&!directory)fail("unsupported-input-kind");
    const inputRoot=directory?(stat.isDirectory()?requested:path.dirname(requested)):null;
    if(inputRoot===root)fail("snapshot-root-must-be-below-manifest-root");
    const selector=directory&&!stat.isDirectory()?path.basename(requested):"";
    digest.update(`${role}\0${directory?"directory":"archive"}\0${selector}\0`);
    const output=path.join(workspace,role);await fs.mkdir(output,{mode:0o700});
    if(directory) {
      const directories=[{file:inputRoot,relative:"",depth:0}],files=[];
      for(let i=0;i<directories.length;i++) {
        const current=directories[i];
        if(await fs.realpath(current.file)!==current.file||!(await fs.lstat(current.file)).isDirectory())fail("link-or-changed-directory");
        if(current.depth>LIMITS.maxDepth)fail("snapshot-depth-limit");
        for await(const child of await fs.opendir(current.file)) {
          if(++budget.entries>LIMITS.maxEntries)fail("snapshot-entry-limit");
          if(/[\x00-\x1f\x7f\\]/.test(child.name))fail("unsupported-source-path");
          const file=path.join(current.file,child.name),rel=path.posix.join(current.relative,child.name);
          if(child.isSymbolicLink())fail("link-or-escape");
          if(child.isDirectory())directories.push({file,relative:rel,depth:current.depth+1});
          else if(child.isFile())files.push({file,relative:rel});else fail("nonregular-input");
        }
      }
      for(const dir of directories.sort((a,b)=>a.relative<b.relative?-1:a.relative>b.relative?1:0)) {
        digest.update(`directory\0${dir.relative}\0`);if(dir.relative)await fs.mkdir(path.join(output,dir.relative),{recursive:true,mode:0o700});
      }
      for(const file of files.sort((a,b)=>a.relative<b.relative?-1:a.relative>b.relative?1:0)) {
        if(++budget.files>LIMITS.maxFiles)fail("snapshot-file-limit");
        const bytes=await readStable(file.file,Math.min(LIMITS.maxFileBytes,LIMITS.maxTotalBytes-budget.bytes));budget.bytes+=bytes.length;
        digest.update(`file\0${file.relative}\0${bytes.length}\0${sha(bytes)}\0`);
        await fs.writeFile(path.join(output,file.relative),bytes,{flag:"wx",mode:0o600});
      }
    } else {
      if(!/\.vsix$/i.test(requested))fail("unsupported-vsix-name");
      const bytes=await readStable(requested,Math.min(LIMITS.maxFileBytes,LIMITS.maxTotalBytes-budget.bytes));
      budget.files++;budget.entries++;budget.bytes+=bytes.length;
      digest.update(`archive\0${bytes.length}\0${sha(bytes)}\0`);
      await fs.writeFile(path.join(output,"input.vsix"),bytes,{flag:"wx",mode:0o600});
    }
    const captured=directory?(selector?path.join(output,selector):output):path.join(output,"input.vsix");
    if(role==="target")targetPath=captured;else baselinePath=captured;
  }
  return {sourceSha256:digest.digest("hex"),files:budget.files,bytes:budget.bytes,targetPath,baselinePath};
}
function summarize(result) {
  if(!result?.report||!["safe","review","block"].includes(result.report.verdict))fail("invalid-scanner-result");
  const counts={};
  for(const finding of result.report.findings||[]){const category=/^[a-z0-9-]{1,100}$/.test(finding.category||"")?finding.category:"unknown";const severity=["critical","high","medium","low","info"].includes(finding.severity)?finding.severity:"unknown";const key=`${severity}:${category}`;counts[key]=(counts[key]||0)+1;}
  const coverage=result.sourceCoverage||{},count=value=>Number.isSafeInteger(value)&&value>=0?value:null;
  const actionsContext=["sourceContext","workspaceRelativeReferencesUnresolved","sourceLimits"].some(key=>Object.hasOwn(coverage,key))?require("../src/actions-scan").publicActionsContextCoverage(coverage):undefined;
  const actionInputIntegrity=require("../src/actions-input-bindings").publicActionInputIntegrity(coverage.actionInputIntegrity);
  const actionInputFlows=require("../src/actions-input-flows").publicActionInputFlowCoverage(coverage.actionInputFlows);
  const workflowSecretFlows=require("../src/actions-workflow-secret-flows").publicWorkflowSecretFlowCoverage(coverage.workflowSecretFlows);
  const largeInputFlows=require("../src/actions-large-input-flows").publicLargeInputFlowCoverage(coverage.largeInputFlows);
  const workflowFlows=require("../src/actions-workflow-flows").publicWorkflowFlowCoverage(coverage.workflowFlows);
  const goSourceSignals=require("../src/go-source-signals").publicGoSourceCoverage(coverage.goSourceSignals);
  const rustSourceSignals=require("../src/rust-source-signals").publicRustSourceCoverage(coverage.rustSourceSignals);
  const cargoBuildReferences=require("../src/cargo-source-references").publicCargoBuildReferences(coverage.cargoBuildReferences);
  const cargoSourceRoles=require("../src/cargo-source-roles").publicCargoSourceRoles(coverage.cargoSourceRoles);
  const shellStages=require("../src/shell-stage-signals").publicShellStageCoverage(coverage.shellStages);
  const gitObjectIntegrity=coverage.gitObjectIntegrity===undefined?undefined:require("../src/git-object-proof").publicGitObjectIntegrity(coverage.gitObjectIntegrity);
  const pinnedActionArtifact=coverage.pinnedActionArtifact===undefined?undefined:require("../src/actions-artifact").publicPinnedActionArtifact(coverage.pinnedActionArtifact);
  const originalArtifacts=result.comparison?.artifacts;
  const omissionCategories=["adapter-source-budget","native-inventory-only","opaque-executable-inventory-only","unsupported-executable-language","content-hash-only","static-source-budget","invalid-text","scanner-unavailable"];
  const omissionCounts=Object.fromEntries(omissionCategories.filter(key=>Number.isSafeInteger(coverage.omissionCounts?.[key])&&coverage.omissionCounts[key]>=0).map(key=>[key,coverage.omissionCounts[key]]));
  const large=coverage.largeEntrypoints;
  const largeEntrypoints=large?.requested===true?{requested:true,status:["completed","not-requested","busy","timeout","report-limit","worker-failed"].includes(large.status)?large.status:"unknown",
    ...Object.fromEntries(["stagedFiles","stagedBytes","inspectedFiles","inspectedBytes"].map(key=>[key,count(large[key])]))}:null;
  const artifactIdentities=originalArtifacts?Object.fromEntries(["before","after"].map(side=>[side,{sha256:/^[a-f0-9]{64}$/.test(originalArtifacts[side]?.sha256||"")?originalArtifacts[side].sha256:null,size:Number.isSafeInteger(originalArtifacts[side]?.size)?originalArtifacts[side].size:null}])):null;
  return {verdict:result.report.verdict,decision:["review","block","allow"].includes(result.decision)?result.decision:"unknown",findingCounts:counts,
    coverage:{complete:coverage.complete===true,scannedFiles:count(coverage.scannedFiles),skippedFiles:count(coverage.skippedFiles),truncatedFiles:count(coverage.truncatedFiles),
      ...(actionsContext||{}),
      ...(workflowFlows?{workflowFlows}:{}),
      ...(workflowSecretFlows?{workflowSecretFlows}:{}),
      ...(actionInputFlows?{actionInputFlows}:{}),
      ...(largeInputFlows?{largeInputFlows}:{}),
      ...(actionInputIntegrity?{actionInputIntegrity}:{}),
      ...(shellStages?{shellStages}:{}),
      ...(gitObjectIntegrity?{gitObjectIntegrity}:{}),
      ...(pinnedActionArtifact?{pinnedActionArtifact}:{}),
      limitationCount:Array.isArray(coverage.reasons)?coverage.reasons.length:0,...(Object.keys(omissionCounts).length?{omissionCounts}:{}),
      ...(Number.isSafeInteger(coverage.scriptTextFiles)&&coverage.scriptTextFiles>=0?{scriptTextFiles:coverage.scriptTextFiles}:{}),...(largeEntrypoints?{largeEntrypoints}:{}),...(goSourceSignals?{goSourceSignals}:{}),
      ...(rustSourceSignals?{rustSourceSignals}:{}),
      ...(cargoBuildReferences?{cargoBuildReferences}:{}),...(cargoSourceRoles?{cargoSourceRoles}:{}),...(Number.isSafeInteger(coverage.sensitivePathsExcluded)&&coverage.sensitivePathsExcluded>=0?{sensitivePathsExcluded:coverage.sensitivePathsExcluded}:{})},
    mandatoryHoldReasons:(result.assessment?.authorization?.mandatoryHoldReasons||[]).filter(r=>/^[a-z0-9-]{1,100}$/.test(r)),
    installationAuthorized:false,...(artifactIdentities?{artifactIdentities}: {})};
}
async function work(data) {
  require("../src/vsix/offline").denyExternalEffects();
  const captured=await capture(data.root,data.entry,data.workspace);
  const row={observedSourceSha256:captured.sourceSha256,snapshotFiles:captured.files,snapshotBytes:captured.bytes,
    pinStatus:!data.entry.sourceSha256?"missing":data.entry.sourceSha256===captured.sourceSha256?"matched":"mismatch"};
  if(!data.run)return {...row,status:"planned"};
  if(row.pinStatus!=="matched")return {...row,status:"error",errorCategory:row.pinStatus==="missing"?"source-pin-required":"source-pin-mismatch"};
  const result=await require("../src/surface-scans").scanLocalSurface(data.entry.surface,captured.targetPath,{vulnerabilityCheck:false,verifyArtifacts:false,...(data.inspectLargeEntrypoints&&data.entry.surface==="actions"?{inspectLargeEntrypoints:true}:{}),...(captured.baselinePath?{baselinePath:captured.baselinePath}:{})});
  return {...row,status:"scanned",...summarize(result)};
}
async function workerEntry(root,entry,run,timeoutMs,inspectLargeEntrypoints) {
  const workspace=await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(),"pkgxray-cohort-snapshot-")));await fs.chmod(workspace,0o700);
  try {
    return await new Promise(resolve=>{
      const worker=new Worker(__filename,{workerData:{cohortEntry:true,root,entry,run,workspace,inspectLargeEntrypoints},resourceLimits:{maxOldGenerationSizeMb:256,maxYoungGenerationSizeMb:32}});
      let done=false;
      const finish=async row=>{if(done)return;done=true;clearTimeout(timer);await worker.terminate();resolve(row);};
      const timer=setTimeout(()=>void finish({status:"error",errorCategory:"entry-timeout"}),timeoutMs);
      worker.once("message",row=>void finish(row));worker.once("error",()=>void finish({status:"error",errorCategory:"worker-failed"}));
      worker.once("exit",()=>{if(!done)void finish({status:"error",errorCategory:"worker-exited"});});
    });
  } finally {await fs.rm(workspace,{recursive:true,force:true});}
}
async function evaluate(manifestPath,options={}) {
  if(options.inspectLargeEntrypoints!==undefined&&typeof options.inspectLargeEntrypoints!=="boolean")fail("invalid-large-entrypoint-mode");
  const requested=path.resolve(manifestPath),stat=await fs.lstat(requested);if(!stat.isFile())fail("manifest-must-be-regular");
  const file=await fs.realpath(requested),root=path.dirname(file),bytes=await readStable(file,LIMITS.maxManifestBytes);
  let entries;try{entries=validateManifest(JSON.parse(bytes.toString("utf8")));}catch(error){if(error.cohortCode)throw error;fail("invalid-manifest");}
  const timeoutMs=options.timeoutMs??LIMITS.timeoutMs,totalMs=options.totalMs??LIMITS.maxTotalMs;
  if(!Number.isSafeInteger(timeoutMs)||timeoutMs<1||timeoutMs>LIMITS.maxTimeoutMs||!Number.isSafeInteger(totalMs)||totalMs<1||totalMs>3600000)fail("invalid-time-budget");
  const report={schemaVersion:1,mode:options.run===true?"offline-snapshot-scan":"offline-plan",manifestSha256:sha(bytes),scannerBuildId:BUILD_ID,nodeVersion:process.version,
    sourceContentReturned:false,packageCodeExecuted:false,networkRequested:false,jevRequested:false,artifactVerificationRequested:false,limits:{...LIMITS,timeoutMs,totalMs},
    labelPolicy:"Labels are manifest declarations, not independently verified ground truth. Unlabelled BLOCK is an observation, not a false positive. No accuracy metrics are inferred.",...(options.inspectLargeEntrypoints?{largeEntrypointInspectionRequested:true}:{}),startedAt:new Date().toISOString(),rows:[]};
  try{report.sourceRevision=execFileSync("git",["rev-parse","HEAD"],{cwd:ROOT,encoding:"utf8",timeout:3000,stdio:["ignore","pipe","ignore"]}).trim();}catch{report.sourceRevision=null;}
  const deadline=Date.now()+totalMs;
  for(const entry of entries){
    const base={id:entry.id,surface:entry.surface,expectedLabel:entry.expectedLabel,...(entry.sourceIdentity?{sourceIdentity:entry.sourceIdentity}:{}),expectedSourceSha256:entry.sourceSha256||null};
    if(Date.now()>=deadline){report.rows.push({...base,status:"not-run",errorCategory:"cohort-deadline"});continue;}
    let outcome;try{outcome=await workerEntry(root,entry,options.run===true,Math.min(timeoutMs,Math.max(1,deadline-Date.now())),options.inspectLargeEntrypoints===true);}catch{outcome={status:"error",errorCategory:"worker-setup-or-cleanup-failed"};}
    report.rows.push({...base,...outcome});
  }
  report.summary={cases:entries.length,scanned:report.rows.filter(r=>r.status==="scanned").length,planned:report.rows.filter(r=>r.status==="planned").length,
    errors:report.rows.filter(r=>r.status==="error").length,notRun:report.rows.filter(r=>r.status==="not-run").length,
    observedVerdicts:Object.fromEntries(["safe","review","block"].map(v=>[v,report.rows.filter(r=>r.verdict===v).length])),
    byDeclaredLabel:Object.fromEntries(["unlabelled","benign","malicious"].map(label=>[label,Object.fromEntries(["safe","review","block","error","not-run"].map(outcome=>[outcome,report.rows.filter(r=>r.expectedLabel===label&&(r.verdict===outcome||r.status===outcome)).length]))])),metrics:null};
  report.completedAt=new Date().toISOString();return report;
}
function parseArgs(argv){const options={run:false};let manifestPath;
  for(let i=0;i<argv.length;i++){if(argv[i]==="--manifest"){manifestPath=argv[++i];if(!manifestPath||manifestPath.startsWith("--"))fail("manifest-path-required");}
    else if(argv[i]==="--run")options.run=true;else if(argv[i]==="--inspect-large-entrypoints")options.inspectLargeEntrypoints=true;else if(argv[i]==="--timeout-ms")options.timeoutMs=Number(argv[++i]);else if(argv[i]==="--total-ms")options.totalMs=Number(argv[++i]);else if(argv[i]==="--output"){options.output=argv[++i];if(!options.output||options.output.startsWith("--"))fail("output-path-required");}else if(argv[i]==="--help"||argv[i]==="-h")options.help=true;else fail("unknown-option");}
  if(!options.help&&!manifestPath)fail("manifest-path-required");return{manifestPath,options};}
async function main(argv=process.argv.slice(2)){const{manifestPath,options}=parseArgs(argv);if(options.help){process.stdout.write("Usage: node scripts/validate-surface-cohort.js --manifest captured-cohort.json [--run] [--inspect-large-entrypoints] [--timeout-ms 15000] [--total-ms 900000] [--output new-results.json]\nDefault: local hash plan only; --run requires matching per-entry sourceSha256. No remote acquisition or target execution.\n");return;}
  const report=await evaluate(manifestPath,options),output=JSON.stringify(report,null,2)+"\n";
  if(options.output){const target=path.resolve(options.output);await fs.mkdir(path.dirname(target),{recursive:true});await fs.writeFile(target,output,{flag:"wx",mode:0o600});}else process.stdout.write(output);
  if(report.summary.errors||report.summary.notRun)process.exitCode=1;
}
if(!isMainThread&&workerData?.cohortEntry)work(workerData).then(row=>parentPort.postMessage(row),error=>parentPort.postMessage({status:"error",errorCategory:error.cohortCode||"capture-or-scan-incomplete"}));
else if(require.main===module)main().catch(()=>{process.stderr.write("Surface cohort validation failed; source, credentials and raw errors are not printed.\n");process.exitCode=1;});
module.exports={evaluate,validateManifest,parseArgs,LIMITS,summarize};

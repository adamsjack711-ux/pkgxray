#!/usr/bin/env node
"use strict";

const fs=require("node:fs/promises"),path=require("node:path"),os=require("node:os"),crypto=require("node:crypto");
const {performance}=require("node:perf_hooks");
const {cases,SURFACES}=require("./cases"),{vsix}=require("./fixtures");
const {BUILD_ID}=require("../../src/artifact");
const {auditEvidence}=require("../../src/auditor");
const {authorizationFor}=require("../../src/approval-policy");
const sha=value=>crypto.createHash("sha256").update(value).digest("hex");
const identity=value=>sha(JSON.stringify(value));
const RANK={safe:0,review:1,block:2};
function classify(expected,actual) {
  if (!(expected in RANK)||!(actual in RANK)) throw new Error("Invalid benchmark verdict");
  if(expected===actual)return "CORRECT";
  if(actual==="block"&&expected!=="block")return "FALSE_BLOCK";
  if(expected==="block"&&actual==="safe")return "MISS";
  if(expected==="safe"&&actual==="review")return "OVER_FLAG";
  return "UNDER_FLAG";
}
function parseArgs(argv) {
  const options={surface:"all",json:false};
  for(let i=0;i<argv.length;i++) {
    if(argv[i]==="--surface") {options.surface=argv[++i];if(!["all",...SURFACES].includes(options.surface))throw new Error("Unknown benchmark surface");}
    else if(argv[i]==="--json")options.json=true;
    else if(argv[i]==="--help"||argv[i]==="-h")options.help=true;
    else throw new Error("Unknown surface benchmark argument");
  }
  return options;
}
async function writeFiles(root,files) {
  for(const [relative,content]of Object.entries(files)) {
    const file=path.resolve(root,relative),rel=path.relative(root,file);
    if(!rel||rel===".."||rel.startsWith(".."+path.sep)||path.isAbsolute(rel)||relative.includes("\0"))throw new Error("Unsafe inert fixture path");
    await fs.mkdir(path.dirname(file),{recursive:true,mode:0o700});await fs.writeFile(file,content,{mode:0o600,flag:"wx"});
  }
}
async function dispatch(c,root) {
  if(c.surface==="python") {
    const sourceCoverage={complete:false,behavioralScope:"supplied-python-fixture",reasons:["Raw Python evidence benchmark does not exercise registry/wheel acquisition"]};
    const report=auditEvidence({...c.input,sourceCoverage});
    return{report,sourceCoverage,sourceFiles:c.input.sourceFiles,assessment:{authorization:authorizationFor(report,{sourceCoverage})},acquisition:"supplied-evidence-no-acquisition",fixtureSha256:identity(c.input)};
  }
  if(c.surface==="vsix") {
    const before=vsix(c.input.before),after=vsix(c.input.after),beforePath=path.join(root,"before.vsix"),afterPath=path.join(root,"after.vsix");
    await fs.writeFile(beforePath,before,{mode:0o600});await fs.writeFile(afterPath,after,{mode:0o600});
    const result=await require("../../src/vsix-scan").scanVsixUpdate(beforePath,afterPath);
    return{...result,acquisition:"synthetic-local-vsix-pair",fixtureSha256:{before:sha(before),after:sha(after)}};
  }
  await writeFiles(root,c.input);
  if(c.surface==="actions")return{...await require("../../src/actions-scan").scanGithubActions(root),acquisition:"synthetic-local-snapshot",fixtureSha256:identity(c.input)};
  if(c.surface==="skills")return{...await require("../../src/skills-scan").scanAgentSkills(root),acquisition:"synthetic-local-snapshot",fixtureSha256:identity(c.input)};
  if(c.surface==="rust-go") {
    const options={osvRequest:async()=>({vulns:c.options?.advisory?[{id:c.options.advisory}]:[]})};
    if(c.options?.checksumMismatch) {
      options.verifyArtifacts=true;
      options.artifactOptions={downloadFile:async(url,destination,options)=>{options.validate(url);await fs.writeFile(destination,"inert bytes with an intentionally wrong checksum",{mode:0o600});}};
    }
    return{...await require("../../src/rust-go-scan").scanRustGo(root,options),acquisition:c.options?.checksumMismatch?"synthetic-local-lock-mocked-download":"synthetic-local-snapshot-mocked-osv",fixtureSha256:identity(c.input)};
  }
  throw new Error("Unsupported benchmark surface");
}
function summarize(rows) {
  const counts=Object.fromEntries(["CORRECT","FALSE_BLOCK","MISS","UNDER_FLAG","OVER_FLAG","ERROR"].map(k=>[k,rows.filter(r=>r.outcome===k).length]));
  const confusion=Object.fromEntries(Object.keys(RANK).map(expected=>[expected,Object.fromEntries(Object.keys(RANK).map(actual=>[actual,rows.filter(r=>r.expect===expected&&r.actual===actual).length]))]));
  const expectedBlock=rows.filter(r=>r.expect==="block");
  return{attempted:rows.length,outcomes:counts,confusion,declaredBlockTargets:{total:expectedBlock.length,blocked:expectedBlock.filter(r=>r.actual==="block").length,heldReview:expectedBlock.filter(r=>r.actual==="review").length,passedSafe:expectedBlock.filter(r=>r.actual==="safe").length,errors:expectedBlock.filter(r=>r.outcome==="ERROR").length},coverageHolds:rows.filter(r=>r.actual==="review"&&r.mandatoryHoldReasons.length).length,authorityViolations:rows.filter(r=>r.authorityViolation).length,
    hardGatePassed:counts.FALSE_BLOCK===0&&counts.MISS===0&&counts.ERROR===0&&!rows.some(r=>r.authorityViolation),allExpectedVerdictsMatched:counts.CORRECT===rows.length};
}
async function runBenchmark(options={},trusted={}) {
  const surface=options.surface??"all";
  if(!["all",...SURFACES].includes(surface))throw new Error("Unknown benchmark surface");
  const sourceCases=trusted.cases||cases,selected=sourceCases.filter(c=>surface==="all"||c.surface===surface);
  if(!selected.length||selected.length>100)throw new Error("Benchmark requires 1 to 100 fixed cases");
  const ids=new Set();
  for(const c of selected) {
    if(!/^[a-z0-9-]{1,100}$/.test(c.id)||ids.has(c.id)||!SURFACES.includes(c.surface)||!(c.expect in RANK)||!["benign","adversarial","unsupported"].includes(c.label))throw new Error("Invalid fixed benchmark case manifest");
    ids.add(c.id);
  }
  const root=await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(),"pkgxray-surface-benchmark-"))),rows=[];
  try {
    for(const c of selected) {
      const caseRoot=path.join(root,c.id);await fs.mkdir(caseRoot,{mode:0o700});const at=performance.now();
      const row={id:c.id,surface:c.surface,label:c.label,signal:c.signal,expect:c.expect,caseSha256:identity(c),inputSha256:identity(c.input)};
      try {
        const result=await(trusted.dispatch||dispatch)(c,caseRoot);
        const actual=result.report?.verdict;
        row.outcome=classify(c.expect,actual);row.actual=actual;row.fixtureSha256=result.fixtureSha256??identity(c.input);row.acquisition=result.acquisition||"trusted-test-dispatch";
        const findings=result.report.findings||[];
        row.findingCategories=[...new Set(findings.map(f=>f.category))].sort();
        row.blockingFindingCount=findings.filter(f=>["high","critical"].includes(f.severity)).length;
        const authorization=result.assessment?.authorization||authorizationFor(result.report,{sourceCoverage:result.sourceCoverage});
        row.mandatoryHoldReasons=authorization.mandatoryHoldReasons||[];
        row.collectionComplete=result.sourceCoverage?.complete??null;row.behavioralCoverageComplete=authorization.behavioralCoverage === "completed";
        row.jevRequested=false;
        row.installationAuthorized=result.allowed === true || result.installationApproval === true || result.assessment?.installationAuthorized === true;
        row.authorityViolation=row.installationAuthorized || actual === "safe" || row.mandatoryHoldReasons.length === 0;
      }catch(error) {row.actual=null;row.outcome="ERROR";row.error="Scanner did not complete; raw source and error bodies are not returned";row.mandatoryHoldReasons=["scan-incomplete"];row.installationAuthorized=false;}
      row.elapsedMs=Math.round((performance.now()-at)*100)/100;rows.push(row);
      await fs.rm(caseRoot,{recursive:true,force:true});
    }
  }finally{await fs.rm(root,{recursive:true,force:true});}
  return{schemaVersion:1,corpusVersion:1,corpusSha256:identity(sourceCases),runnerSha256:sha(await fs.readFile(__filename)),fixtureBuilderSha256:sha(await fs.readFile(path.join(__dirname,"fixtures.js"))),scannerBuildId:BUILD_ID,node:process.version,surface,
    sourceKind:"fixed-synthetic-contract-fixtures",networkRequested:false,targetCodeExecuted:false,jevRequested:false,sourceContentReturned:false,heldOut:false,
    limitations:"Synthetic expected-verdict regression cases, not independent malware ground truth, registry prevalence or real-world accuracy. Python uses raw evidence, not acquisition. Rust/Go block targets measure mock advisories, text injection and integrity; they do not establish native-language malware detection. REVIEW holds remain separate from BLOCK findings. UNDER_FLAG is retained as a warning under npm-style false-block/full-miss gates; loss of the current experimental mandatory hold or positive installation authority additionally fails the gate; a green gate does not mean every declared BLOCK target was blocked.",
    summary:summarize(rows),bySurface:Object.fromEntries(SURFACES.filter(s=>rows.some(r=>r.surface===s)).map(s=>[s,summarize(rows.filter(r=>r.surface===s))])),rows};
}
async function main(argv=process.argv.slice(2)) {
  const options=parseArgs(argv);
  if(options.help){process.stdout.write("Usage: node benchmark/surfaces/run.js [--surface python|actions|skills|rust-go|vsix|all] [--json]\nStatic inert fixture benchmark; no network, target execution or live Jev.\n");return;}
  const report=await runBenchmark(options);
  if(options.json)process.stdout.write(JSON.stringify(report,null,2)+"\n");
  else {
    process.stdout.write(`Synthetic surface benchmark: ${report.summary.attempted} cases\n`);
    for(const [surface,summary]of Object.entries(report.bySurface))process.stdout.write(`${surface}: ${JSON.stringify(summary.outcomes)}; coverage holds ${summary.coverageHolds}\n`);
    process.stdout.write(`Hard gates: ${report.summary.hardGatePassed?"PASS":"FAIL"}; all expected verdicts matched: ${report.summary.allExpectedVerdictsMatched}\nNot real-world detection accuracy; see benchmark/surfaces/README.md.\n`);
  }
  if(!report.summary.hardGatePassed)process.exitCode=1;
}
if(require.main===module)main().catch(()=>{process.stderr.write("Surface benchmark failed; no source or raw error bodies are printed.\n");process.exitCode=1;});
module.exports={runBenchmark,dispatch,classify,summarize,parseArgs,main};

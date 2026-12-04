"use strict";
const test=require("node:test"),assert=require("node:assert/strict"),fs=require("node:fs/promises"),path=require("node:path"),os=require("node:os");
const {scanGithubActions}=require("../src/actions-scan"),{scanLocalSurface,publicSurfaceResult}=require("../src/surface-scans"),{authorizationFor}=require("../src/approval-policy");
const {gitProofFixture}=require("./helpers/git-proof-fixture"),{getCollectedActionContext,getScannedActionInputContext}=require("../src/actions-input-bindings");
const {analyzeActionInputFlows,discoverActionInputImports}=require("../src/actions-input-flows");
const padding=n=>`/*${"q".repeat(n)}*/\n`,positive="const {execFile}=require('node:child_process');execFile('node',['--eval',process.env.INPUT_COMMAND]);\n";
const flow=r=>r.report.findings.filter(f=>f.category==="actions-declared-input-flow");
async function fixture(t,{code=positive,bytes=1200*1024,extra={},main="dist/main.js",type="commonjs",pre}={}){
 const root=await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(),"pkgxray-large-input-")));t.after(()=>fs.rm(root,{recursive:true,force:true}));
 const files={"action.yml":`name: authored fixture\ninputs:\n  command:\n    default: inert default\nruns:\n  using: node20\n  main: ${main}\n${pre?`  pre: ${pre}\n`:""}`, [main]:padding(bytes)+code,...(type===null?{}:{"package.json":JSON.stringify({type})}),...extra};
 for(const[file,text]of Object.entries(files)){await fs.mkdir(path.dirname(path.join(root,file)),{recursive:true});await fs.writeFile(path.join(root,file),text);}
 const proof=gitProofFixture(files);return{root,files,proof,options:{sourceContext:"action-repository",expectedActionGitRevision:proof.expectedRevision,actionGitObjectProof:proof.proof,inspectLargeInputFlows:true}};
}
test("separate opt-in admits complete original >1MiB roots with package format before discovery, not heuristic mode",async t=>{
 const f=await fixture(t),defaultScan=await scanGithubActions(f.root,{sourceContext:"action-repository"}),old=await scanGithubActions(f.root,{sourceContext:"action-repository",inspectLargeEntrypoints:true}),result=await scanGithubActions(f.root,f.options);
 assert.equal(Object.hasOwn(defaultScan.sourceFiles,"dist/main.js"),false);assert.equal(flow(old).length,0);assert.equal(Object.hasOwn(old.sourceCoverage,"largeInputFlows"),false);
 assert.equal(flow(result).length,1);assert.equal(flow(result)[0].severity,"medium");assert.match(flow(result)[0].snippet,/interpreter-code.*caller-unknown/);
 assert.equal(result.sourceFiles["dist/main.js"],f.files["dist/main.js"]);assert.equal(result.sourceFiles["package.json"],f.files["package.json"]);
 assert.equal(result.sourceCoverage.actionInputFlows.filesParsed,1);assert.equal(result.sourceCoverage.actionInputFlows.syntaxErrors,0);assert.equal(result.sourceCoverage.actionInputFlows.parseNotAttempted.format,0);
 assert.equal(result.sourceCoverage.largeInputFlows.parsedFiles,1);assert.equal(result.sourceCoverage.largeInputFlows.parsedBytes,Buffer.byteLength(f.files["dist/main.js"]));assert.equal(Object.hasOwn(result.sourceCoverage,"largeEntrypoints"),false);
 assert.equal(result.sourceCoverage.actionInputIntegrity.selectedPathCount,3);assert.equal(result.report.verdict,"review");assert.equal(result.allowed,false);
});
test("same original large source with script-filename argv is data; shadowed process and wrong package type hold",async t=>{
 for(const change of[{code:positive.replace("--eval","script.js")},{code:"const process={env:{INPUT_COMMAND:'literal'}};"+positive},{type:"module"}]){const f=await fixture(t,change),result=await scanGithubActions(f.root,f.options);assert.equal(flow(result).length,0);assert.equal(result.report.verdict,"review");assert.equal(result.sourceCoverage.largeInputFlows.bundlerModulesModeled,false);}
 const f=await fixture(t);await fs.writeFile(path.join(f.root,"package.json"),'{"type":"module"}');let requests=0;
 await assert.rejects(scanGithubActions(f.root,{...f.options,jevReview:"live",jevOptions:{apiKey:"test-inert",request:()=>{requests++;}}}),e=>e.code==="GIT_PROOF_BLOB_HASH");assert.equal(requests,0);
});
test("two large roots are charged once and cannot starve verified package context's normal pool",async t=>{
 const f=await fixture(t,{bytes:2200*1024,pre:"dist/pre.js",extra:{"dist/pre.js":padding(2200*1024)+positive}}),result=await scanGithubActions(f.root,f.options);
 assert.equal(result.sourceCoverage.largeInputFlows.stagedFiles,2);assert.equal(result.sourceCoverage.largeInputFlows.parsedFiles,2);assert.equal(flow(result).length,2);assert.equal(result.sourceCoverage.actionInputIntegrity.importFiles,1);assert.equal(result.sourceFiles["package.json"],f.files["package.json"]);
 assert.equal(result.sourceCoverage.actionInputFlows.collectionGapCounts["source-budget"],0);
});
test("normal imports remain 256KiB reads and do not become large roots by content or forged coverage",async t=>{
 const f=await fixture(t,{code:"const helper=require('./helper.cjs');"+positive,extra:{"dist/helper.cjs":padding(300*1024)+"module.exports=1;"}}),result=await scanGithubActions(f.root,f.options);
 assert.equal(Object.hasOwn(result.sourceFiles,"dist/helper.cjs"),false);assert.equal(flow(result).length,0);assert.ok(result.sourceCoverage.actionInputFlows.collectionGapCounts["source-unavailable"]>0);
 const fake=await scanGithubActions(f.root,{sourceContext:"action-repository",sourceCoverage:{largeInputFlows:{requested:true},largeInputFlowFiles:["dist/main.js"]}});assert.equal(Object.hasOwn(fake.sourceFiles,"dist/main.js"),false);
});
test("parse-not-attempted gates are distinct from actual syntax errors and unsupported loader semantics",async t=>{
 const f=await fixture(t),old=await scanGithubActions(f.root,{sourceContext:"action-repository",inspectLargeEntrypoints:true});assert.equal(old.sourceCoverage.actionInputFlows.filesParsed,0);assert.ok(old.sourceCoverage.actionInputFlows.discoveryParseNotAttempted.size>0);assert.equal(old.sourceCoverage.actionInputFlows.syntaxErrors,0);
 const missing=await fixture(t,{type:null}),unknown=await scanGithubActions(missing.root,missing.options);assert.equal(unknown.sourceCoverage.actionInputFlows.filesParsed,0);assert.ok(unknown.sourceCoverage.actionInputFlows.parseNotAttempted.format>0);assert.equal(unknown.sourceCoverage.actionInputFlows.gapCounts["parse-subset"],0);
 const broken=await fixture(t,{code:"const broken = ;"}),syntax=await scanGithubActions(broken.root,broken.options);assert.equal(syntax.sourceCoverage.actionInputFlows.discoverySyntaxErrors,1);assert.equal(syntax.sourceCoverage.actionInputFlows.syntaxErrors,1);assert.equal(syntax.sourceCoverage.actionInputFlows.parseNotAttempted.format,0);
 const loader=await fixture(t,{code:"const table={};const loader=table[process.env.INPUT_COMMAND];loader();"}),unsupported=await scanGithubActions(loader.root,loader.options);assert.equal(flow(unsupported).length,0);assert.equal(unsupported.sourceCoverage.actionInputFlows.syntaxErrors,0);assert.ok(unsupported.sourceCoverage.actionInputFlows.gapCounts["unknown-call"]>0);assert.equal(unsupported.sourceCoverage.largeInputFlows.bundlerModulesModeled,false);
});
test("huge AST, oversized physical source and worker cancellation preserve holds without prefix facts",async t=>{
 const f=await fixture(t,{code:"0;".repeat(30000)+positive}),result=await scanGithubActions(f.root,f.options);assert.equal(flow(result).length,0);assert.ok(result.sourceCoverage.actionInputFlows.gapCounts["ast-budget"]>0);assert.equal(result.allowed,false);
 const g=await fixture(t,{bytes:4*1024*1024}),tooBig=await scanGithubActions(g.root,{sourceContext:"action-repository",inspectLargeInputFlows:true});assert.equal(Object.hasOwn(tooBig.sourceFiles,"dist/main.js"),false);
 const valid=await fixture(t),complete=await scanGithubActions(valid.root,valid.options),context=getScannedActionInputContext(complete);assert.equal((await analyzeActionInputFlows(context,{deadline:Date.now()-1})).status,"timeout");
 const a=new AbortController(),b=new AbortController(),source={"main.cjs":padding(1200*1024)+positive};
 const x=discoverActionInputImports(source,{largeRootFiles:["main.cjs"],signal:a.signal}),y=discoverActionInputImports(source,{largeRootFiles:["main.cjs"],signal:b.signal});assert.equal((await discoverActionInputImports(source,{largeRootFiles:["main.cjs"]})).status,"busy");a.abort();b.abort();assert.ok((await Promise.allSettled([x,y])).every(row=>row.status==="rejected"));
 await assert.rejects(analyzeActionInputFlows({largeInputFlowFiles:["main.cjs"]}),e=>e.code==="ACTIONS_INPUT_CAPTURE_CONTEXT");assert.equal(getCollectedActionContext(context).largeInputFlowFiles.length,1);
});
test("original-only Jev, entire static policy and source-free projected large counters remain invariant",async t=>{
 const f=await fixture(t),plain=await scanLocalSurface("actions",f.root,f.options),auth=authorizationFor(plain.report,{sourceCoverage:plain.sourceCoverage});
 for(const probability of[null,0,1,"failure"]){let requests=0,wireErrors=0;const result=await scanLocalSurface("actions",f.root,{...f.options,jevReview:probability===null?"preview":"live",jevOptions:{apiKey:probability===null?"":"test-inert",request:async(_,options)=>{requests++;const body=JSON.parse(options.body);try{assert.deepEqual(Object.keys(body.state),["excerpts"]);for(const excerpt of body.state.excerpts)assert.equal(excerpt.text,plain.sourceFiles[excerpt.file].slice(excerpt.startOffset,excerpt.endOffset));}catch(e){wireErrors++;throw e;}if(probability==="failure")throw new Error("inertmock");return{model:require("../src/jev-review").MODEL,answers:Object.fromEntries(Object.keys(body.questions).map(id=>[id,{type:"noul",noul:probability}])),usage:{input_tokens:1,output_tokens:1}};}}});
 assert.deepEqual(result.report,plain.report);assert.deepEqual(authorizationFor(result.report,{sourceCoverage:result.sourceCoverage}),auth);assert.equal(result.installationApproval,false);assert.equal(result.assessment.installationAuthorized,false);assert.equal(wireErrors,0);
 if(probability===null){assert.equal(requests,0);assert.equal(result.jevReview.status,"preview");for(const request of result.jevReview.requests)for(const excerpt of request.state.excerpts)assert.equal(excerpt.text,result.sourceFiles[excerpt.file].slice(excerpt.startOffset,excerpt.endOffset));}else{assert.ok(requests>0&&requests<=8);assert.equal(result.jevReview.status,probability==="failure"?"unavailable":"completed");}
 const safe=publicSurfaceResult(result);assert.equal(Object.hasOwn(safe,"sourceFiles"),false);assert.equal(safe.sourceCoverage.largeInputFlows.parsedFiles,1);assert.equal(JSON.stringify(safe).includes(f.proof.proof.commitBase64),false);}
 const projected=require("../src/actions-large-input-flows").publicLargeInputFlowCoverage({...plain.sourceCoverage.largeInputFlows,paths:["opaque-marker"],executionObserved:true});assert.equal(JSON.stringify(projected).includes("opaque-marker"),false);assert.equal(projected.executionObserved,false);
 for(const surface of["skills","rust-go","vsix"])await assert.rejects(scanLocalSurface(surface,f.root,{inspectLargeInputFlows:true}),/only for actions/);
 await assert.rejects(scanGithubActions(f.root,{inspectLargeInputFlows:"true"}),/boolean/);
});
test("explicit CJS and ESM physical formats work without parent package inference; old and new flags compose",async t=>{
 for(const main of["dist/main.cjs","dist/main.mjs"]){const code=main.endsWith(".mjs")?"import {execFile} from 'node:child_process';execFile('node',['--eval',process.env.INPUT_COMMAND]);":positive,f=await fixture(t,{main,type:null,code}),result=await scanGithubActions(f.root,{...f.options,inspectLargeEntrypoints:true});assert.equal(flow(result).length,1);assert.equal(result.sourceCoverage.largeInputFlows.parsedFiles,1);assert.equal(result.sourceCoverage.largeEntrypoints.status,"completed");assert.equal(result.counts.collectedFiles,Object.keys(result.sourceFiles).length);assert.equal(new Set(result.sourceCoverage.runtimeFiles).size,result.sourceCoverage.runtimeFiles.length);}
});
test("pinned artifact SDK forwards the new opt-in without provider expansion",{skip:process.platform==="win32"?"Pinned archive utilities are POSIX-only":false},async()=>{
 const {actionFixture}=require("./helpers/actions-artifact-fixture"),{scanPinnedGithubAction}=require("../src/actions-artifact"),files={"action.yml":"inputs:\n  command:\n    default: literal\nruns:\n  using: node20\n  main: dist/main.js\n","dist/main.js":padding(1200*1024)+positive,"package.json":'{"type":"commonjs"}'},f=actionFixture({files});let calls=0;
 const result=await scanPinnedGithubAction(f.input,{inspectLargeInputFlows:true},async(url,destination,options)=>{calls++;options.validate(url);await fs.writeFile(destination,f.bytes,{flag:"wx",mode:0o600});});assert.equal(calls,1);assert.equal(result.sourceCoverage.largeInputFlows.parsedFiles,1);assert.equal(flow(result).length,1);assert.equal(result.sourceCoverage.pinnedActionArtifact.archiveSHA256Verified,true);assert.equal(result.installationApproval,false);
 await assert.rejects(scanPinnedGithubAction(f.input,{inspectLargeInputFlows:"yes"},()=>assert.fail("invalid options reached acquisition")),e=>e.code==="ACTIONS_ARTIFACT_INPUT");
});

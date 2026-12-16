"use strict";
const test=require("node:test"),assert=require("node:assert/strict"),fs=require("node:fs"),os=require("node:os"),path=require("node:path"),{spawnSync}=require("node:child_process");
const {renderSemanticCoverage,renderSurfaceMarkdown}=require("../bin/cli/semantic-coverage");
const {renderMarkdown}=require("../src/auditor");
const {inspectRustSources}=require("../src/rust-source-signals");
const {scanLocalSurface}=require("../src/surface-scans");
const report={verdict:"review",grade:"A",score:100,parameters:{},findings:[],riskBands:[],summary:"Authored static report."};
const rust=coverage=>({surface:"rust-go",report,sourceCoverage:{rustSourceSignals:coverage}});
test("human Rust coverage beside grades distinguishes accepted files from attempted reads and facts",()=>{
 const marker="PRIVATE_PATH_OR_SOURCE_1182",sources=Object.fromEntries(Array.from({length:16},(_,i)=>[`${marker}${i}.rs`,`// ${marker}\nasync fn main(){}`]));
 const result=rust(inspectRustSources(sources).coverage),before=JSON.stringify(result),text=renderSurfaceMarkdown(result);
 assert.match(text,/Grade: \*\*A\*\* \(100\/100\)\nRust semantic coverage: 0\/16 selected files accepted by the source subset; 0 source facts \(16 read for signals\)\./);assert.match(text,/Reasons: unsupported-syntax=16\./);assert.match(text,/Grades describe reported findings; source coverage and installation holds apply separately\./);assert.ok(!text.includes(marker));assert.equal(JSON.stringify(result),before);
});
test("human reasons are compact, controlled and capped at three types",()=>{
 const coverage=inspectRustSources({"async.rs":"async fn main(){}","cfg.rs":"#[cfg(any())]\nfn main(){}","token.rs":";".repeat(12001),"large.rs":" ".repeat(131073)}).coverage;
 const text=renderSemanticCoverage(rust(coverage));assert.match(text,/\+1 more reason types/);assert.equal((text.match(/=1/g)||[]).length,3);assert.ok(text.length<550);
});
test("missing or forged metrics, Go-only Rust exclusions and other surfaces do not invent coverage",()=>{
 assert.equal(renderSemanticCoverage(rust(inspectRustSources({"go.mod":"module example.invalid/inert","main.go":"package main"}).coverage)),"");
 for(const surface of ["npm","vsix","skills",undefined]){const r={...rust(inspectRustSources({"main.rs":"async fn main(){}"}).coverage),surface};assert.equal(renderSurfaceMarkdown(r),renderMarkdown(report));}
 for(const value of [undefined,null,{},[],{filesSupportedSemantically:0,sourceFacts:0,statusCounts:{matched:0}},{filesReadForSignals:1,filesSupportedSemantically:129,sourceFacts:0,statusCounts:{matched:0,analyzed:0,abstained:1,budget:0,excluded:0}}])assert.equal(renderSemanticCoverage(rust(value)),"");
 let traps=0;const proxy=new Proxy({}, {get(){traps++;throw Error("PRIVATE_TRAP");},ownKeys(){traps++;throw Error("PRIVATE_TRAP");},getOwnPropertyDescriptor(){traps++;throw Error("PRIVATE_TRAP");}});assert.equal(renderSemanticCoverage(proxy),"");assert.equal(renderSemanticCoverage(rust(proxy)),"");assert.equal(traps,0);
 const coverage=inspectRustSources({"main.rs":"async fn main(){}"}).coverage;coverage.reasonCounts.PRIVATE_MARKER=99;coverage.reasonCounts["unsupported-syntax"]="PRIVATE_MARKER";assert.ok(!renderSemanticCoverage(rust(coverage)).includes("PRIVATE_MARKER"));
});
test("Actions parser counters are described as attempts, with controlled capture and analysis gaps",()=>{
 const value={status:"completed",filesParsed:0,rootsAnalyzed:1,factCount:0,collectionGapCounts:{"source-budget":1,PRIVATE_PATH:1},gapCounts:{"module-format":1,PRIVATE_SOURCE:1}};
 const result={surface:"actions",sourceCoverage:{actionInputFlows:value}},text=renderSemanticCoverage(result);assert.match(text,/0 files reached parser; 1 root attempted; 0 source facts/);assert.match(text,/capture:source-budget=1/);assert.match(text,/analysis:module-format=1/);assert.ok(!text.includes("PRIVATE_"));assert.ok(!text.includes("successfully"));
 assert.match(renderSemanticCoverage({surface:"actions",sourceCoverage:{actionInputFlows:{status:"context-unavailable"}}}),/not attempted \(source context unavailable\)/);
 assert.match(renderSemanticCoverage({surface:"actions",sourceCoverage:{actionInputFlows:{status:"timeout"}}}),/unavailable \(analysis timed out\)/);
 for(const bad of [{status:"PRIVATE_STATUS"},{status:"completed",filesParsed:101,rootsAnalyzed:0,factCount:0},{}])assert.equal(renderSemanticCoverage({surface:"actions",sourceCoverage:{actionInputFlows:bad}}),"");
 const one=renderSemanticCoverage({surface:"actions",sourceCoverage:{actionInputFlows:{...value,filesParsed:1,gapCounts:{"parse-subset":1}}}});assert.match(one,/1 file reached parser/);assert.match(one,/analysis:parse-subset=1/);
});
function fixture(t){const root=fs.mkdtempSync(path.join(os.tmpdir(),"pkgxray-human-coverage-"));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));const preload=path.join(root,"deny.cjs");fs.writeFileSync(preload,`require(${JSON.stringify(path.resolve(__dirname,"../src/http-client"))}).requestJson=()=>{throw Error('NETWORK_DENIED');};`);return{root,preload};}
function cli(f,surface,target,extra=[]){return spawnSync(process.execPath,["--require",f.preload,path.resolve(__dirname,"../bin/audit.js"),"scan",surface,target,"--no-vulnerability-check",...extra],{cwd:f.root,env:{...process.env,TYPESAFE_API_KEY:"",HOME:f.root},encoding:"utf8",timeout:15000});}
test("actual Rust CLI adds human coverage while JSON and keyless Jev static authorization stay unchanged",async t=>{
 const f=fixture(t),project=path.join(f.root,"project");fs.mkdirSync(project);fs.mkdirSync(path.join(project,"src"));fs.writeFileSync(path.join(project,"Cargo.toml"),'[package]\nname="inert-human-coverage"\nversion="1.0.0"\n');fs.writeFileSync(path.join(project,"src/main.rs"),'async fn main() {}');
 const sdk=await scanLocalSurface("rust-go",project,{vulnerabilityCheck:false}),json=cli(f,"rust-go",project,["--format","json"]),human=cli(f,"rust-go",project),preview=cli(f,"rust-go",project,["--jev-review-dry-run"]);assert.equal(json.status,3,json.stderr);assert.equal(human.status,3,human.stderr);assert.equal(preview.status,3,preview.stderr);
 assert.deepEqual(JSON.parse(json.stdout),JSON.parse(JSON.stringify(sdk)));assert.match(human.stdout,/Rust semantic coverage: 0\/1/);assert.match(human.stdout,/unsupported-syntax=1/);assert.match(preview.stdout,/Rust semantic coverage: 0\/1/);assert.match(preview.stdout,/Jev/);
 const previewJson=JSON.parse(cli(f,"rust-go",project,["--format","json","--jev-review-dry-run"]).stdout);assert.deepEqual(previewJson.report,sdk.report);assert.deepEqual(previewJson.assessment,sdk.assessment);assert.deepEqual(previewJson.sourceCoverage,sdk.sourceCoverage);
});
test("actual Actions CLI exposes zero parser inputs for an oversized authored entrypoint",async t=>{
 const f=fixture(t),project=path.join(f.root,"actions"),action=path.join(project,".github/actions/inert");fs.mkdirSync(action,{recursive:true});fs.mkdirSync(path.join(project,".github/workflows"),{recursive:true});fs.writeFileSync(path.join(project,".github/workflows/ci.yml"),'on: push\njobs:\n  job:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ./.github/actions/inert\n');fs.writeFileSync(path.join(action,"action.yml"),'name: inert\ninputs:\n  command:\n    description: inert\nruns:\n  using: node20\n  main: main.cjs\n');fs.writeFileSync(path.join(action,"main.cjs"),'// '+"x".repeat(256*1024)+'\nmodule.exports="inert";\n');
 const json=cli(f,"actions",project,["--format","json"]),human=cli(f,"actions",project);assert.equal(json.status,3,json.stderr);assert.equal(human.status,3,human.stderr);const result=JSON.parse(json.stdout);assert.equal(result.sourceCoverage.actionInputFlows.filesParsed,0);assert.match(human.stdout,/Actions input-flow coverage: 0 files reached parser/);assert.ok(!human.stdout.includes("module.exports"));assert.ok(!human.stdout.includes("x".repeat(100)));assert.equal(result.allowed,false);assert.equal(result.installationApproval,false);
});

test("default npm evidence rendering remains byte-identical and does not load surface formatting",t=>{
 const f=fixture(t),evidence=path.join(f.root,"evidence.json");fs.writeFileSync(evidence,JSON.stringify({packageName:"authored-npm-output",npmMetadata:{name:"authored-npm-output",version:"1.0.0"},sourceFiles:{"package.json":'{"name":"authored-npm-output","version":"1.0.0","main":"index.js"}',"index.js":"module.exports=42;"}}));
 const preload=path.join(f.root,"npm-guard.cjs");fs.writeFileSync(preload,`const Module=require('node:module'),old=Module._load;Module._load=function(request,...rest){if(request.includes('semantic-coverage'))throw Error('SURFACE_FORMATTER_MUST_NOT_LOAD');return old.call(this,request,...rest);};`);
 const run=format=>spawnSync(process.execPath,["--require",preload,path.resolve(__dirname,"../bin/audit.js"),"--file",evidence,"--format",format],{cwd:f.root,env:{...process.env,HOME:f.root,TYPESAFE_API_KEY:""},encoding:"utf8",timeout:15000});
 const json=run("json"),human=run("markdown");assert.equal(human.status,json.status);const report=JSON.parse(json.stdout),effects=require("../src/config").renderConfigEffects(report.configEffects);assert.equal(human.stdout,[renderMarkdown(report),...effects].join("\n")+"\n");assert.ok(!human.stdout.includes("semantic coverage"));assert.ok(!human.stderr.includes("SURFACE_FORMATTER_MUST_NOT_LOAD"));
});

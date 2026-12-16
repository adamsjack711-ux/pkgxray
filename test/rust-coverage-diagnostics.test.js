"use strict";
const test=require("node:test"),assert=require("node:assert/strict"),fs=require("node:fs"),os=require("node:os"),path=require("node:path"),{spawnSync}=require("node:child_process");
const {inspectRustSources,publicRustSourceCoverage,LIMITS}=require("../src/rust-source-signals");
const {scanLocalSurface,publicSurfaceResult}=require("../src/surface-scans");
const {start}=require("./helpers/mcp-load-client");
const matched='fn main() { ::std::println!("{:?}", ::std::env::vars_os().collect::<::std::vec::Vec<_>>()); }';
test("terminal reason counts distinguish attempted bytes, accepted subsets and emitted source facts",()=>{
 const sources={"Cargo.toml":"[package]","src/main.rs":matched,"src/benign.rs":'fn main() { ::std::println!("{}", "inert"); }',"src/async.rs":"async fn main() {}","src/cfg.rs":"#[cfg(any())]\nfn main() {}","src/type.rs":'fn main() { let value=true; ::std::println!("{}",value); }',"src/clipped.rs":matched,"examples/ignored.rs":matched,"src/invalid.rs":null,"src/large.rs":" ".repeat(LIMITS.maxFileBytes+1),"src/tokens.rs":";".repeat(LIMITS.maxTokens+1)};
 const result=inspectRustSources(sources,new Set(["src/clipped.rs"])),c=result.coverage;
 assert.equal(result.matches.length,1);assert.equal(c.sourceFacts,1);assert.equal(c.filesReadForSignals,6);assert.equal(c.filesSupportedSemantically,2);
 assert.equal(c.bytesReadForSignals,["src/main.rs","src/benign.rs","src/async.rs","src/cfg.rs","src/type.rs","src/tokens.rs"].reduce((n,file)=>n+Buffer.byteLength(sources[file]),0));
 assert.deepEqual(c.reasonCounts,{"excluded-extension":1,"excluded-path":1,"unsupported-syntax":1,"truncated-source":1,"unsupported-attribute":1,"unsupported-source":1,"file-byte-budget":1,"token-budget":1,"unsupported-format-type":1});
 assert.equal(c.reasonCountsTruncated,false);assert.equal(c.complete,false);assert.equal(c.nativeBehaviorModeled,false);assert.equal(c.graphResolved,false);
 assert.deepEqual(publicRustSourceCoverage(c).reasonCounts,c.reasonCounts);
});
test("file, aggregate-byte and CFG transfer limits expose controlled terminal budget reasons",()=>{
 const files=inspectRustSources(Object.fromEntries(Array.from({length:129},(_,i)=>[`${i}.rs`,matched])));assert.deepEqual(files.coverage.reasonCounts,{"signal-file-budget":1});assert.equal(files.matches.length,128);
 const large=matched+" ".repeat(LIMITS.maxFileBytes-Buffer.byteLength(matched));const bytes=inspectRustSources(Object.fromEntries(Array.from({length:33},(_,i)=>[`${i}.rs`,large])));assert.deepEqual(bytes.coverage.reasonCounts,{"signal-byte-budget":1});assert.equal(bytes.matches.length,32);
 const busy='fn helper(){'+"true;".repeat(55)+'}fn main(){'+"helper();".repeat(32)+'}';const cfg=inspectRustSources(Object.fromEntries(Array.from({length:20},(_,i)=>[`${i}.rs`,busy])));
 assert.equal(cfg.matches.length,0);assert.ok(cfg.coverage.reasonCounts["transfer-budget"]>0);assert.ok(cfg.coverage.reasonCounts["aggregate-transfer-budget"]>0);assert.ok(cfg.coverage.controlFlow.transferSteps>0);
 assert.equal(cfg.coverage.sourceFacts,0);assert.ok(cfg.coverage.filesSupportedSemantically>0);
});
test("unknown internal refusal codes normalize without copying source or Error.message",()=>{
 const cfg=require("../src/rust-flow-analysis"),saved=cfg.analyzeRustFlow,marker="PRIVATE_SOURCE_REASON_7281";
 cfg.analyzeRustFlow=()=>{const error=new Error(marker);error.rustFlowCode=marker;throw error;};
 try{const result=inspectRustSources({"inert.rs":"async fn main() {}"});assert.deepEqual(result.coverage.reasonCounts,{"unsupported-syntax":1});assert.equal(result.matches.length,0);assert.ok(!JSON.stringify(result.coverage).includes(marker));}finally{cfg.analyzeRustFlow=saved;}
});
test("public diagnostics drop unknown keys/accessors and bound each count and aggregate",()=>{
 const marker="PRIVATE_REASON_OR_PATH_1869";let getterCalls=0;
 const reasons={"unsupported-syntax":2,[marker]:marker};Object.defineProperty(reasons,"token-budget",{enumerable:true,get(){getterCalls++;throw Error(marker);}});
 const input={reasonCounts:reasons,reasonCountsTruncated:false,filesSupportedSemantically:marker,sourceFacts:129,statusCounts:{budget:5001},truncatedFilesExcluded:5001,diagnosticLimits:{[marker]:marker}};
 const safe=publicRustSourceCoverage(input);assert.deepEqual(safe.reasonCounts,{"unsupported-syntax":2});assert.equal(safe.reasonCountsTruncated,true);assert.equal(safe.filesSupportedSemantically,null);assert.equal(safe.sourceFacts,null);assert.equal(safe.statusCounts.budget,null);assert.equal(safe.truncatedFilesExcluded,null);assert.deepEqual(safe.diagnosticLimits,{maxReasonFiles:5000});assert.equal(getterCalls,0);assert.ok(!JSON.stringify(safe).includes(marker));
 const top={};Object.defineProperty(top,"reasonCounts",{get(){getterCalls++;throw Error(marker);}});assert.equal(publicRustSourceCoverage(top).reasonCounts,null);assert.equal(getterCalls,0);
 for(const reasonCounts of [{"unsupported-source":5001},{"unsupported-source":5000,"unsupported-syntax":1},{"unsupported-source":-1},{"unsupported-source":"5000"},[],marker]){const result=publicRustSourceCoverage({reasonCounts});assert.ok(result.reasonCounts===null||Object.keys(result.reasonCounts).length===0);assert.equal(result.reasonCountsTruncated,true);}
 const capped=inspectRustSources(Object.fromEntries(Array.from({length:5005},(_,i)=>[`examples/${i}.rs`,matched])));assert.deepEqual(capped.coverage.reasonCounts,{"excluded-path":5000});assert.equal(capped.coverage.reasonCountsTruncated,true);assert.deepEqual(publicRustSourceCoverage(capped.coverage).reasonCounts,{"excluded-path":5000});
});
test("public diagnostic reflection rejects proxies without traps and probes only fixed code names",()=>{
 let traps=0;const proxy=new Proxy({}, {get(){traps++;throw Error("PRIVATE_PROXY");},ownKeys(){traps++;throw Error("PRIVATE_PROXY");},getOwnPropertyDescriptor(){traps++;throw Error("PRIVATE_PROXY");},getPrototypeOf(){traps++;throw Error("PRIVATE_PROXY");}});
 assert.equal(publicRustSourceCoverage(proxy),undefined);
 const nested=publicRustSourceCoverage({reasonCounts:proxy,reasonCountsTruncated:proxy,filesSupportedSemantically:proxy,sourceFacts:proxy});assert.equal(nested.reasonCounts,null);assert.equal(nested.reasonCountsTruncated,true);assert.equal(nested.filesSupportedSemantically,null);assert.equal(nested.sourceFacts,null);assert.equal(traps,0);assert.ok(!JSON.stringify(nested).includes("PRIVATE_PROXY"));
 const reasons={"unsupported-syntax":3};for(let i=0;i<20000;i++)Object.defineProperty(reasons,`PRIVATE_UNKNOWN_${i}`,{enumerable:true,get(){traps++;throw Error("PRIVATE_UNKNOWN");}});
 const descriptor=Object.getOwnPropertyDescriptor,descriptors=Object.getOwnPropertyDescriptors;const probes=[];
 Object.getOwnPropertyDescriptor=(target,key)=>{if(target===reasons)probes.push(key);return descriptor(target,key);};Object.getOwnPropertyDescriptors=()=>assert.fail("unbounded descriptor enumeration");
 let safe;try{safe=publicRustSourceCoverage({reasonCounts:reasons,reasonCountsTruncated:false});}finally{Object.getOwnPropertyDescriptor=descriptor;Object.getOwnPropertyDescriptors=descriptors;}
 assert.deepEqual(safe.reasonCounts,{"unsupported-syntax":3});assert.equal(safe.reasonCountsTruncated,false);assert.equal(traps,0);assert.ok(probes.length>0&&probes.length<=128);assert.equal(new Set(probes).size,probes.length);assert.ok(!probes.some(key=>key.startsWith("PRIVATE_UNKNOWN")));assert.ok(!JSON.stringify(safe).includes("PRIVATE_UNKNOWN"));
});
test("unsupported async and cfg sources remain abstentions with no source facts or transfer work",()=>{
 const result=inspectRustSources({"async.rs":"async fn main() {}","cfg.rs":"#[cfg(any())]\n"+matched});assert.equal(result.matches.length,0);assert.equal(result.coverage.sourceFacts,0);assert.equal(result.coverage.filesSupportedSemantically,0);assert.equal(result.coverage.controlFlow.transferSteps,0);assert.equal(result.coverage.statusCounts.abstained,2);assert.deepEqual(result.coverage.reasonCounts,{"unsupported-syntax":1,"unsupported-attribute":1});
});
test("controlled Rust diagnostics reach CLI, MCP and cohort with Jev/static authorization parity",async t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),"pkgxray-rust-diagnostics-"));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));const project=path.join(root,"project");fs.mkdirSync(project);fs.mkdirSync(path.join(project,"src"));
 const marker="PRIVATE_RUST_COMMENT_0192";fs.writeFileSync(path.join(project,"Cargo.toml"),'[package]\nname="inert-diagnostics"\nversion="1.0.0"\n');fs.writeFileSync(path.join(project,"src/main.rs"),`// ${marker}\nasync fn main() {}`);
 const deny=()=>assert.fail("network requested"),plain=await scanLocalSurface("rust-go",project,{vulnerabilityCheck:false}),preview=await scanLocalSurface("rust-go",project,{vulnerabilityCheck:false,jevReview:"preview",jevOptions:{apiKey:"",request:deny}});
 const coverage=plain.sourceCoverage.rustSourceSignals;assert.equal(coverage.sourceFacts,0);assert.equal(coverage.filesSupportedSemantically,0);assert.equal(coverage.reasonCounts["unsupported-syntax"],1);assert.equal(plain.report.verdict,"review");assert.ok(plain.report.findings.some(f=>f.category==="unsupported-behavior"));
 assert.deepEqual(preview.report,plain.report);assert.deepEqual(preview.assessment.authorization,plain.assessment.authorization);assert.deepEqual(preview.sourceCoverage,plain.sourceCoverage);assert.equal(preview.installationApproval,false);assert.equal(preview.allowed,false);assert.equal(preview.jevReview.status,"preview");assert.ok(preview.jevReview.request.state.excerpts.some(e=>e.file==="src/main.rs"&&e.text.includes(marker)));
 const projected=publicRustSourceCoverage(coverage),safe=publicSurfaceResult(preview);assert.deepEqual(safe.sourceCoverage.rustSourceSignals,projected);assert.ok(!JSON.stringify(safe).includes(marker));const cohort=require("../scripts/validate-surface-cohort").summarize(preview);assert.deepEqual(cohort.coverage.rustSourceSignals,projected);
 const preload=path.join(root,"deny.cjs");fs.writeFileSync(preload,`require(${JSON.stringify(path.resolve(__dirname,"../src/http-client"))}).requestJson=()=>{throw Error('NETWORK_DENIED');};`);
 const env={...process.env,HOME:root,PKGXRAY_SURFACE_SCANS:"1",PKGXRAY_MCP_ALLOWED_ROOTS:root,TYPESAFE_API_KEY:"",PKGXRAY_JEV_REVIEW:"0"};
 const cli=spawnSync(process.execPath,["--require",preload,path.resolve(__dirname,"../bin/audit.js"),"scan","rust-go",project,"--format","json","--no-vulnerability-check","--jev-review-dry-run"],{cwd:root,env,encoding:"utf8",timeout:15000});assert.equal(cli.status,3,cli.stderr);const cliResult=JSON.parse(cli.stdout);assert.deepEqual(cliResult.sourceCoverage.rustSourceSignals,coverage);assert.deepEqual(cliResult.assessment.authorization,plain.assessment.authorization);
 const client=start("static",{cwd:root,env,execArgv:["--require",preload]});try{await client.init();const response=await client.request("tools/call",{name:"audit_local_supply_chain_surface",arguments:{surface:"rust-go",targetPath:project,outputFormat:"json",vulnerabilityCheck:false,jevReview:"preview"}});assert.ok(response.result,response.error?.message);const mcp=response.result.structuredContent;assert.deepEqual(mcp.sourceCoverage.rustSourceSignals,projected);assert.deepEqual(mcp.assessment.authorization,plain.assessment.authorization);assert.equal(mcp.allowed,false);assert.equal(mcp.installationApproval,false);assert.ok(!JSON.stringify(response).includes(marker));}finally{await client.close();}
});

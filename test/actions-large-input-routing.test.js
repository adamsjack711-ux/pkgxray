"use strict";
const test=require("node:test"),assert=require("node:assert/strict"),fs=require("node:fs"),path=require("node:path"),os=require("node:os"),{spawnSync}=require("node:child_process"),{start}=require("./helpers/mcp-load-client");
test("large typed mode propagates independently through CLI and source-free root-gated MCP",async t=>{
 const root=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),"pkgxray-large-typed-routing-")));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 const marker="opaque-large-typed-source-4019",main=`// ${marker}\n/*${"k".repeat(1200*1024)}*/\nconst {execFile}=require('node:child_process');execFile('node',['--eval',process.env.INPUT_COMMAND]);`;
 fs.writeFileSync(path.join(root,"action.yml"),"inputs:\n  command:\n    default: literal\nruns:\n  using: node20\n  main: main.js\n");fs.writeFileSync(path.join(root,"main.js"),main);fs.writeFileSync(path.join(root,"package.json"),'{"type":"commonjs"}');
 const env={...process.env,HOME:root,TYPESAFE_API_KEY:"test-inert",PKGXRAY_SURFACE_SCANS:"1",PKGXRAY_MCP_ALLOWED_ROOTS:root},cli=path.resolve(__dirname,"../bin/audit.js");
 const run=extra=>spawnSync(process.execPath,[cli,"scan","actions",root,"--format","json",...extra],{cwd:root,env,encoding:"utf8",timeout:20000,maxBuffer:16*1024*1024});
 const defaultScan=run([]);assert.equal(defaultScan.status,3,defaultScan.stderr);assert.equal(Object.hasOwn(JSON.parse(defaultScan.stdout).sourceFiles,"main.js"),false);
 const enabled=run(["--inspect-large-input-flows","--jev-review-dry-run"]);assert.equal(enabled.status,3,enabled.stderr);const result=JSON.parse(enabled.stdout);assert.equal(result.sourceCoverage.largeInputFlows.parsedFiles,1);assert.equal(result.jevReview.status,"preview");assert.equal(Object.hasOwn(result.sourceCoverage,"largeEntrypoints"),false);assert.ok(result.report.findings.some(f=>f.category==="actions-declared-input-flow"));
 const client=start("static",{cwd:root,env});
 try{const initialized=await client.init(),tool=initialized.result.tools.find(tool=>tool.name==="audit_local_supply_chain_surface");assert.equal(tool.inputSchema.properties.inspectLargeInputFlows.default,false);
 const args={surface:"actions",targetPath:root,outputFormat:"json",vulnerabilityCheck:false,inspectLargeInputFlows:true,jevReview:"preview"};const reply=await client.request("tools/call",{name:tool.name,arguments:args}),safe=reply.result.structuredContent;assert.equal(safe.sourceCoverage.largeInputFlows.parsedFiles,1);assert.equal(safe.installationApproval,false);assert.equal(safe.jevReview.status,"preview");assert.equal(JSON.stringify(reply).includes(marker),false);
 for(const invalid of[{inspectLargeInputFlows:"true"},{surface:"skills"},{targetPath:path.dirname(root)},{largeInputFlowFiles:["main.js"]}]){const denied=await client.request("tools/call",{name:tool.name,arguments:{...args,...invalid}});assert.equal(denied.error.code,-32602);}
 }finally{await client.close();}
 for(const surface of["skills","rust-go","vsix"]){const denied=spawnSync(process.execPath,[cli,"scan",surface,root,"--inspect-large-input-flows"],{env,encoding:"utf8",timeout:10000});assert.equal(denied.status,1);assert.match(denied.stderr,/requires actions/);}
});

test("public module membership rejects a combined normal pool above 4 MiB",()=>{
 const project=require("../src/actions-input-flows").publicActionInputFlowCoverage,unit=1024*1024;
 const forged={importMembershipScope:"includes-staged-large-roots",capturedImportFiles:3,capturedImportBytes:7*unit,normalReadFiles:1,normalReadBytes:3*unit,cachedNormalModuleFiles:1,cachedNormalModuleBytes:3*unit,cachedLargeModuleFiles:1,cachedLargeModuleBytes:unit};
 const safe=project(forged);assert.equal(safe.importMembershipScope,null);assert.equal(safe.capturedImportBytes,null);assert.equal(safe.normalReadBytes,null);
 const valid=project({...forged,capturedImportBytes:5*unit,normalReadBytes:2*unit,cachedNormalModuleBytes:2*unit});assert.equal(valid.importMembershipScope,"includes-staged-large-roots");assert.equal(valid.capturedImportBytes,5*unit);
});

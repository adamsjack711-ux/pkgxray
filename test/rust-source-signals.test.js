"use strict";
const test=require("node:test"),assert=require("node:assert/strict"),fs=require("node:fs/promises"),os=require("node:os"),path=require("node:path");
const{inspectRustSource,inspectRustSources,publicRustSourceCoverage,LIMITS}=require("../src/rust-source-signals");
const{scanRustGo}=require("../src/rust-go-scan");
const expression="::std::env::vars_os().collect::<::std::vec::Vec<_>>()";
const direct=`fn main() { ::std::println!("{:?}", ${expression}); }`;
const bound=`fn main() { let snapshot = ${expression}; ::std::println!("{:?}", snapshot); }`;
const matched=source=>inspectRustSource("src/main.rs",source).status==="matched";
test("exact direct and single immutable Rust environment debug stdout linkages are source facts",()=>{
 assert.ok(matched(direct));assert.ok(matched(bound));
 assert.ok(matched(direct.replace("fn main()", "fn\nmain\t( )")));
 assert.ok(matched("// inert introductory comment\n"+bound.replace("let snapshot", "/* outer /* nested */ comment */ let snapshot")));
 const result=inspectRustSource("build.rs","// inert\n"+direct);assert.equal(result.status,"matched");assert.equal(result.matches[0].line,2);
 assert.deepEqual(Object.keys(result.matches[0]).sort(),["index","line"]);
});
test("benign and invalid formatting/type neighbors cannot earn whole environment stdout facts",()=>{
 const variants=[direct.replace(expression,'"inert"'),direct.replace('"{:?}"','"{}"'),direct.replace('"{:?}"','"{{:?}}"'),
 direct.replace("vars_os()",'var_os("INERT_SETTING")'),direct.replace("vars_os()","vars()"),direct.replace("collect", "count"),direct.replace("Vec", "Option"),
 direct.replace("<_>","<u8>"),direct.replace(expression,expression+".len()"),direct.replace("println", "eprintln"),direct.replace("println!", "println"),
 direct.replace("::std::println", "println"),direct.replace("::std::env", "std::env"),direct.replace("; }", ", 42); }"),
 bound.replace("snapshot);",'"inert");'),bound.replace("let snapshot", "let mut snapshot"),bound.replace("snapshot);", "unknown);"),
 bound.replace("let snapshot", "let _"),bound.replaceAll("snapshot","gen"),bound.replaceAll("snapshot","self")];
 for(const source of variants)assert.ok(!matched(source),source);
});
test("whole-file syntax, control flow, shadowing and mutations abstain",()=>{
 for(const source of [direct.replace("main", "dormant"),direct.replace("main()", "main(x: u8)"),direct.replace("main()", "main() -> u8"),
 direct.replace("fn main", "pub fn main"),direct.replace("fn main", "async fn main"),"#[cfg(any())]\n"+direct,"#![no_std]\n"+direct,
 "use other as std;\n"+direct,"extern crate other as std;\n"+direct,"mod std {}\n"+direct,direct+" fn helper() {}",direct+" unsupported",direct+";",
 direct.replace("::std::println", "if false { ::std::println").replace("; }", "; } }"),direct.replace("::std::println", "return; ::std::println"),
 direct.replace("::std::println", "unknown(); ::std::println"),bound.replace("::std::println", "snapshot = other; ::std::println"),
 bound.replace("::std::println", `let snapshot = ${expression}; ::std::println`),bound.replace("::std::println", "drop(snapshot); ::std::println"),
 direct.replace("::std::println", "macro_rules! println { () => {} } ::std::println")])assert.ok(!matched(source),source);
});
test("strings, documentation, dormant examples and malformed comments do not manufacture linkage",()=>{
 for(const source of ["// "+direct,"/* "+direct+" */",`fn main() { let example = ${JSON.stringify(direct)}; }`,"/// documented example\n"+direct,"//! example\n"+direct,"/** documented */\n"+direct,"/*! crate docs */\n"+direct,"/* unterminated "+direct,
 direct.replace('"{:?}"', 'r"{:?}"'),direct.replace('"{:?}"','"\\x7b:?}"'),"\ufeff"+direct,direct+"\0"]){assert.ok(!matched(source),source);}
 for(const file of ["docs/main.rs","examples/main.rs","test/main.rs","testdata/main.rs",".hidden/main.rs","readme.md"]){
  assert.equal(inspectRustSource(file,direct).status,"excluded",file);
 }
});
test("per-file, aggregate, token and nested comment ceilings retain coverage uncertainty",()=>{
 assert.equal(inspectRustSource("main.rs",direct+" ".repeat(LIMITS.maxFileBytes)).status,"budget");
 assert.equal(inspectRustSource("main.rs","/*".repeat(33)+"*/".repeat(33)+direct).status,"budget");
 assert.equal(inspectRustSource("main.rs",";".repeat(LIMITS.maxTokens+1)+direct).status,"budget");
 const map=Object.fromEntries(Array.from({length:129},(_,i)=>[`src/file${i}.rs`,direct]));
 const limited=inspectRustSources(map);assert.equal(limited.matches.length,128);assert.equal(limited.coverage.statusCounts.budget,1);
 const large=direct+" ".repeat(LIMITS.maxFileBytes-Buffer.byteLength(direct));
 const aggregate=inspectRustSources(Object.fromEntries(Array.from({length:33},(_,i)=>[`file${i}.rs`,large])));
 assert.equal(aggregate.matches.length,32);assert.equal(aggregate.coverage.bytesReadForSignals,LIMITS.maxTotalBytes);assert.equal(aggregate.coverage.statusCounts.budget,1);
 const truncated=inspectRustSources({"main.rs":direct},new Set(["main.rs"]));assert.equal(truncated.matches.length,0);assert.equal(truncated.coverage.truncatedFilesExcluded,1);
});
test("public Rust signal coverage projects fixed numeric fields without source-derived data",()=>{
 const marker="private-source-marker-173946";const value={scope:marker,complete:true,filesReadForSignals:129,bytesReadForSignals:LIMITS.maxTotalBytes+1,truncatedFilesExcluded:marker,statusCounts:{matched:1,abstained:-1,excluded:marker,budget:0,[marker]:1},limits:{source:marker},source:marker,nativeBehaviorModeled:true,graphResolved:true};
 const safe=publicRustSourceCoverage(value);assert.ok(!JSON.stringify(safe).includes(marker));assert.equal(safe.complete,false);assert.equal(safe.graphResolved,false);assert.equal(safe.nativeBehaviorModeled,false);assert.equal(safe.filesReadForSignals,null);assert.equal(safe.bytesReadForSignals,null);assert.deepEqual(safe.statusCounts,{matched:1,analyzed:null,abstained:null,excluded:null,budget:0});
 const result=require("../src/surface-scans").publicSurfaceResult({sourceFiles:{"main.rs":marker},sourceCoverage:{rustSourceSignals:value},report:{findings:[]}});
 assert.deepEqual(result.sourceCoverage.rustSourceSignals,safe);assert.ok(!JSON.stringify(result).includes(marker));
 const cohort=require("../scripts/validate-surface-cohort").summarize({report:{verdict:"review",findings:[]},sourceCoverage:{rustSourceSignals:value}});
 assert.deepEqual(cohort.coverage.rustSourceSignals,safe);assert.ok(!JSON.stringify(cohort).includes(marker));
 for(const input of [null,undefined,[],marker])assert.equal(publicRustSourceCoverage(input),undefined);
});
test("real Rust inventory emits REVIEW-only linkage while retaining graph and native holds",async t=>{
 const dir=await fs.mkdtemp(path.join(os.tmpdir(),"pkgxray-rust-signal-"));t.after(()=>fs.rm(dir,{recursive:true,force:true}));
 await fs.writeFile(path.join(dir,"Cargo.toml"),'[package]\nname = "inert-fixture"\nversion = "1.0.0"\n');
 await fs.writeFile(path.join(dir,"main.rs"),bound);
 const scan=await scanRustGo(dir,{vulnerabilityCheck:false});assert.equal(scan.report.verdict,"review");assert.equal(scan.installationApproval,false);
 const findings=scan.report.findings.filter(f=>f.category==="rust-environment-stdout");assert.equal(findings.length,1);assert.equal(findings[0].severity,"medium");assert.ok(!findings[0].snippet.includes(expression));assert.ok(scan.report.findings.some(f=>f.category==="unsupported-behavior"));
 assert.equal(scan.sourceCoverage.rustSourceSignals.statusCounts.matched,1);assert.equal(scan.sourceCoverage.rustSourceSignals.complete,false);
 // A plausible prefix must never certify the uninspected remainder of a file.
 await fs.writeFile(path.join(dir,"main.rs"),direct+" ".repeat(1024)+" fn uninspected() {} ");
 const clipped=await scanRustGo(dir,{vulnerabilityCheck:false,maxFileBytes:Buffer.byteLength(direct)});
 assert.equal(clipped.sourceCoverage.rustSourceSignals.truncatedFilesExcluded,1);assert.ok(!clipped.report.findings.some(f=>f.category==="rust-environment-stdout"));
});
test("verified inert Cargo artifact source shares Rust signal inspection without runtime authority",async t=>{
 const fixture=await require("./helpers/cargo-fixture").crate(t,{files:{"src/main.rs":direct}});
 const root=await fs.mkdtemp(path.join(os.tmpdir(),"pkgxray-rust-artifact-signal-"));t.after(()=>fs.rm(root,{recursive:true,force:true}));
 await fs.writeFile(path.join(root,"Cargo.lock"),`version=4\n[[package]]\nname="${fixture.dep.name}"\nversion="${fixture.dep.version}"\nsource="${fixture.dep.source}"\nchecksum="${fixture.dep.checksum}"\n`);
 const result=await scanRustGo(path.join(root,"Cargo.lock"),{vulnerabilityCheck:false,verifyArtifacts:true,artifactOptions:{downloadFile:fixture.downloadFile}});
 const facts=result.report.findings.filter(f=>f.category==="rust-environment-stdout");assert.equal(facts.length,1);assert.match(facts[0].file,/^cargo\/sample@1\.2\.3\/src\/main\.rs$/);assert.equal(facts[0].severity,"medium");
 assert.equal(result.report.verdict,"review");assert.equal(result.installationApproval,false);assert.equal(result.sourceCoverage.rustSourceSignals.statusCounts.matched,1);assert.equal(result.sourceCoverage.rustSourceSignals.nativeBehaviorModeled,false);
 const safe=require("../src/surface-scans").publicSurfaceResult(result);assert.equal(safe.sourceFiles,undefined);assert.ok(!JSON.stringify(safe).includes(expression));
});
test("Rust signal uses existing Jev preview excerpts without changing static findings or authority",async t=>{
 const root=await fs.mkdtemp(path.join(os.tmpdir(),"pkgxray-rust-signal-jev-"));t.after(()=>fs.rm(root,{recursive:true,force:true}));
 await fs.writeFile(path.join(root,"Cargo.toml"),'[package]\nname="inert-stdout-fixture"\nversion="1.0.0"\n');
 await fs.writeFile(path.join(root,"main.rs"),bound);
 const noRequest=()=>assert.fail("static/preview requested network");
 const options={vulnerabilityCheck:false,osvRequest:noRequest,jevOptions:{apiKey:"",request:noRequest}};
 const plain=await scanRustGo(root,options),preview=await scanRustGo(root,{...options,jevReview:"preview"});
 assert.equal(preview.jevReview.status,"preview");assert.equal(preview.jevReview.advisoryOnly,true);
 assert.ok(preview.jevReview.request.state.excerpts.some(excerpt=>excerpt.file==="main.rs"&&excerpt.text===bound));
 assert.deepEqual(preview.report,plain.report);
 const {authorizationFor}=require("../src/approval-policy");
 const authorization=authorizationFor(plain.report,{sourceCoverage:plain.sourceCoverage});
 assert.deepEqual(authorizationFor(preview.report,{sourceCoverage:preview.sourceCoverage}),authorization);
 assert.equal(authorization.behavioralCoverage,"partial");assert.equal(authorization.explicitOverride,false);
 assert.equal(preview.report.verdict,plain.report.verdict);assert.equal(preview.decision,plain.decision);assert.equal(preview.installationApproval,false);
 assert.deepEqual(preview.sourceCoverage.rustSourceSignals,plain.sourceCoverage.rustSourceSignals);
 const safe=require("../src/surface-scans").publicSurfaceResult(preview);assert.ok(!JSON.stringify(safe).includes(expression));assert.equal(safe.jevReview.contentReturned,false);
});

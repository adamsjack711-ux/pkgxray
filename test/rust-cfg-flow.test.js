"use strict";
const test=require("node:test"),assert=require("node:assert/strict"),crypto=require("node:crypto"),fs=require("node:fs/promises"),os=require("node:os"),path=require("node:path");
const {inspectRustSource:inspect,inspectRustSources,publicRustSourceCoverage}=require("../src/rust-source-signals");
const {analyzeRustFlow,LIMITS}=require("../src/rust-flow-analysis");
const {parseRustUnit}=require("../src/rust-flow-ir");
const {scanRustGo}=require("../src/rust-go-scan");
const {authorizationFor}=require("../src/approval-policy");
const sha=s=>crypto.createHash("sha256").update(s).digest("hex");
const read=p=>`::std::fs::read_to_string(${JSON.stringify(p)}).unwrap()`;
const input=read("inert-public.txt"),env='::std::env::vars_os().collect::<::std::vec::Vec<_>>()';
const main=body=>`fn main(){${body}}`,print=value=>`::std::println!("{}",${value});`;
const check=body=>inspect("src/main.rs",main(body));
const matched=body=>{const result=check(body);assert.equal(result.status,"matched",result.reason);return result.matches;};
const abstains=source=>{const result=inspect("src/main.rs",source);assert.ok(["abstained","budget"].includes(result.status),source);assert.deepEqual(result.matches,[]);return result;};

test("CFG mutation, lexical shadowing and literal replacement retain or kill exact output origins",()=>{
 assert.equal(matched(`let mut s=${input};s.push_str(" suffix");${print("s")}`)[0].sinkKind,"stdout");
 for(const body of [`let mut s=${input};s.clear();${print("s")}`,`let mut s=${input};s=::std::string::String::from("redacted");${print("s")}`,`let s=${input};let s="redacted";${print("s")}`]){assert.equal(check(body).status,"analyzed");assert.deepEqual(check(body).matches,[]);}
 assert.equal(matched(`let s=${input};{let s="redacted";${print("s")}}${print("s")}`).length,1);
 // These formerly unsupported forms are deliberate new-scope support.
 for(const text of [main(`let mut s=${input};${print("s")}`),main(print('::std::env::vars().collect::<::std::vec::Vec<_>>()')).replace('"{}"','"{:?}"'),main(print(input))+" fn unused() {}",main(print(input)).replace("main()","main()->()")])assert.equal(inspect("src/main.rs",text).status,"matched");
});

test("typed branches preserve guard correlation and do not emit dead or both-arm-redacted flows",()=>{
 const flag='let b=::std::env::var_os("INERT_FLAG").is_some();';
 const base=`${flag}let mut s=::std::string::String::from("redacted");if b{s=${input};}`;
 for(const condition of ["!b","b==false","false==b","b!=true","true!=b"]){const result=check(base+`if ${condition}{${print("s")}}`);assert.equal(result.status,"analyzed",result.reason);}
 for(const condition of ["b","b==true","true==b","b!=false","false!=b"]){assert.equal(matched(base+`if ${condition}{${print("s")}}`).length,1);}
 assert.equal(check(`if false{${print(input)}}else{${print('"literal"')}}`).status,"analyzed");
 assert.equal(check(`${flag}let mut s=${input};if b{s.clear();}else{s=::std::string::String::from("safe");}${print("s")}`).status,"analyzed");
 assert.equal(matched(`${base}b;${print("s")}`).length,1);
 assert.equal(check(`${flag}if b&&!b{${print(input)}}`).status,"analyzed");
 assert.equal(check(`let mut b=true;let mut s=::std::string::String::from("safe");if b{s=${input};}b=false;if b{${print("s")}}`).status,"analyzed");
 assert.equal(check(`let p=::std::env::var_os("FLAG");let a=p.is_some();let b=p.is_some();if a&&!b{${print(input)}}`).status,"analyzed");
});

test("all syntactic arms and dormant helper bodies undergo ownership and type validation",()=>{
 for(const body of [
 `let s=${input};let other=s;${print("s")}`,
 `let b=true;let s=${input};if b{let moved=s;}${print("s")}`,
 `let s: ::std::string::String;if false{s=${input};}${print("s")}`,
 `let mut s=${input};s=true;${print("s")}`,
 `let s=${input};s=::std::string::String::from("replacement");${print("s")}`,
 `if false{unknown();}${print(input)}`,
 `if false{let x=true;${print("x")}}${print(input)}`,
 `let s=if true{${input}}else{false};${print("s")}`,
 `let b=true;let s=if b{::std::env::vars().collect::<::std::vec::Vec<_>>()}else{${env}};::std::println!("{:?}",s);`,
 `let mut c=::std::process::Command::new("inert");let r=if true{c.status()}else{c.output()};${print(input)}`,
 `let mut c=::std::process::Command::new("inert");let r=if true{c.status().unwrap()}else{c.spawn().unwrap()};${print(input)}`
 ])abstains(main(body));
 abstains(main(print(input))+" fn dormant(){unknown();}");
 // A dormant source/sink body can type-check without becoming an entrypoint fact.
 assert.equal(inspect("src/main.rs",main('::std::println!("{}","literal");')+`fn dormant(){${print(input)}}`).status,"analyzed");
});

test("same-file monomorphic calls carry owned arguments/results and honor returns without dormant facts",()=>{
 const helper='fn relay(value: ::std::string::String)->::std::string::String{let moved=value;return moved;}';
 const relay=inspect("main.rs",helper+'fn wrap(value: ::std::string::String)->::std::string::String{relay(value)}'+main(`let s=wrap(${input});${print("s")}`));assert.equal(relay.status,"matched",relay.reason);assert.equal(relay.matches.length,1);
 const choose='fn choose(value: ::std::string::String,flag: bool)->::std::string::String{if flag{return ::std::string::String::from("redacted");}value}';
 const correlated=choose+main(`let b=::std::env::var_os("FLAG").is_some();let s=choose(${input},b);if b{${print("s")}}`);assert.equal(inspect("main.rs",correlated).status,"analyzed");
 assert.equal(inspect("main.rs",correlated.replace('if b{::std::println','if !b{::std::println')).status,"matched");
 const guard='fn gate()->bool{return true;}';assert.equal(inspect("main.rs",guard+main(`if gate(){${print(input)}}`)).status,"matched");
 for(const source of [
  helper+main(`let s=${input};let t=relay(s);${print("s")}`),
  'fn relay(value: bool)->::std::string::String{value}'+main(print(input)),
  'fn relay(value: ::std::string::String)->::std::string::String{relay(value)}'+main(print(input)),
  'fn gate()->bool{!{return true;}}'+main(`if !gate(){${print(input)}}`),
  'fn gate()->bool{false=={return true;}}'+main(`if !gate(){${print(input)}}`),
  'fn gate()->bool{true=={return false;}}'+main(`if gate(){${print(input)}}`),
  'fn helper(value: bool){}'+main(`helper(${input});${print(input)}`)
 ])abstains(source);
});

test("file-write and explicit argument-to-launch are separate request-only sink families",()=>{
 const written=matched(`let s=${input};::std::fs::write("inert-output.txt",s).expect("inert");`)[0];assert.equal(written.sinkKind,"file-write-request");assert.equal(written.destinationPathnameSha256,sha("inert-output.txt"));
 for(const method of ["status","spawn","output"]){const fact=matched(`let s=${input};let mut c=::std::process::Command::new("inert-tool");c.arg(s);c.${method}();`)[0];assert.equal(fact.sinkKind,"command-argument-launch-request");assert.equal(fact.launchKind,method);assert.equal(fact.programSha256,sha("inert-tool"));}
 const temp=matched(`::std::process::Command::new("inert-tool").arg(${input}).status();`)[0];assert.equal(temp.sinkKind,"command-argument-launch-request");
 for(const body of [`let mut c=::std::process::Command::new("inert-tool");c.arg(${input});`,`let mut c=::std::process::Command::new("inert-tool");c.arg(${input});c=::std::process::Command::new("other");c.status();`,`let s=${input};::std::fs::write("out","literal");`])assert.equal(check(body).status,"analyzed");
 for(const origin of ["public/readme.txt",".aws/credentials"]){const fact=matched(`::std::fs::write(${JSON.stringify(origin)},${read(origin)});`)[0];assert.equal(fact.sourceKind,"stdlib-file-text");assert.equal(fact.pathnameSha256,sha(origin));assert.equal(fact.destinationPathnameSha256,sha(origin));assert.ok(!JSON.stringify(fact).includes(origin));}
});

test("mutable receiver arguments cannot overlap, reassign or restore a stale source snapshot",()=>{
 for(const body of [
 `let mut s=${input};s.push_str({s.clear();"suffix"});${print("s")}`,
 `let mut s=${input};s.push_str({s=::std::string::String::from("clear");"suffix"});${print("s")}`,
 `let mut c=::std::process::Command::new("inert");c.arg({c=::std::process::Command::new("other");${input}});c.status();`,
 `let mut c=::std::process::Command::new("inert");c.arg({c.arg(${input});"literal"}).status();`,
 `let c=::std::process::Command::new("inert");c.arg(${input}).status();`,
 `let mut c=::std::process::Command::new("inert");let alias=c.arg(${input});alias.status();`
 ])abstains(main(body));
});

test("quoted syntax, unsupported operators/attributes/foreign models and invalid signatures abstain",()=>{
 const invalid=[
 'fn gate(flag: "bool")->bool{flag}', 'fn gate(flag: bool)->"bool"{flag}', 'fn gate(flag: bool) "->" bool{flag}',
 'fn gate(flag ":" bool)->bool{flag}', 'fn gate(a: bool "," b: bool)->bool{a}',
 ];for(const helper of invalid)abstains(helper+main(`if gate(true){${print(input)}}`));
 for(const body of [`"let" x=${input};${print("x")}`,`let "mut" x=${input};${print("x")}`,`let x "=" ${input};${print("x")}`,`${print(input)}"return" ();`,`if true{} "else" {${print(input)}}`,`if true "==" false{${print(input)}}`,`if true==false==false{${print(input)}}`,`::std::fs::write("out" "," ${input});`,`let s=${input};s.clone();${print("s")}`,`::reqwest::post(${input});`])abstains(main(body));
 for(const prefix of ['#[cfg(any())]','#![no_std]','use other as std;','extern crate other;','mod std{}'])abstains(prefix+main(print(input)));
});

test("structural, branch, call, statement, transfer and fact limits discard all unit CFG facts",()=>{
 for(const expr of [Array(1200).fill("true").join("&&"),Array(1200).fill("true").join("=="),'::std::process::Command::new("inert")'+'.arg("literal")'.repeat(1000)]){
  const result=abstains(main(`let x=${expr};${print(input)}`));assert.ok(["budget","abstained"].includes(result.status));assert.notEqual(result.reason,"RangeError");
 }
 assert.throws(()=>parseRustUnit(main('{'.repeat(9)+print(input)+'}'.repeat(9))),e=>e.rustFlowCode?.endsWith("budget"));
 const branch='let b=::std::env::var_os("FLAG").is_some();'+Array(5).fill('if b{}else{}').join('');assert.equal(check(branch+print(input)).status,"budget");
 assert.equal(check(Array(128).fill('true;').join('')+print(input)).status,"budget");
 const deep=Array.from({length:5},(_,i)=>`fn f${i}(){${i===4?'':'f'+(i+1)+'();'}}`).join('');assert.equal(inspect("main.rs",deep+main('f0();'+print(input))).status,"budget");
 const manyCalls='fn noop(){}'+main('noop();'.repeat(33)+print(input));assert.equal(inspect("main.rs",manyCalls).status,"budget");
 const work={steps:LIMITS.maxTotalSteps,facts:0};assert.equal(inspect("main.rs",main(`let mut s=${input};${print("s")}`),null,work).status,"budget");
 const full={steps:0,facts:LIMITS.maxFacts};assert.equal(inspect("main.rs",main(`let mut s=${input};${print("s")}`),null,full).status,"budget");
 const busy=n=>'fn helper(){'+'true;'.repeat(n)+'}'+main('helper();'.repeat(32));
 assert.equal(inspect("main.rs",busy(63)).reason,"transfer-budget");
 const aggregate=inspectRustSources(Object.fromEntries(Array.from({length:20},(_,i)=>[`unit${i}.rs`,busy(55)])));
 assert.ok(aggregate.coverage.controlFlow.statusCounts.analyzed>0);assert.ok(aggregate.coverage.controlFlow.statusCounts.budget>0);assert.equal(aggregate.matches.length,0);assert.ok(aggregate.coverage.controlFlow.transferSteps<=LIMITS.maxTotalSteps+1);
 const manyFacts='fn consume(s: ::std::string::String){'+print('s').repeat(5)+'}'+main(Array.from({length:32},(_,i)=>`consume(${read('inert'+i)});`).join(''));
 const factFailure=inspect("main.rs",manyFacts);assert.equal(factFailure.reason,"fact-budget");assert.deepEqual(factFailure.matches,[]);
 const output=analyzeRustFlow(main(`let mut s=${input};${print("s")}`));assert.ok(output.steps>0);
});

test("legacy match objects/categories and historical coverage survive without CFG crowd-out",()=>{
 const old=main(`::std::println!("{:?}",${env});`);const result=inspect("main.rs",old);assert.deepEqual(result.matches,[{line:1,index:old.indexOf("::std::println")}]);assert.equal(result.controlFlowStatus,undefined);
 const source=main(print(input)),before=inspect("main.rs",source);assert.deepEqual(before.matches,[{line:1,index:source.indexOf("::std::println"),sourceKind:"stdlib-file-text",pathnameSha256:sha("inert-public.txt")}]);
 const map={"a.rs":main(`let mut s=${input};${print("s")}`),...Object.fromEntries(Array.from({length:128},(_,i)=>[`z${i}.rs`,old]))};
 // File ceiling admits 128 inputs: reserve the 127 old results before CFG facts.
 const aggregate=inspectRustSources(map);assert.equal(aggregate.matches.length,128);assert.equal(aggregate.coverage.statusCounts.budget,1);assert.equal(aggregate.coverage.controlFlow.statusCounts.matched,1);
 map["a.rs"]=main(`let mut s=${input};${print("s")}s.push_str("literal");${print("s")}`);const reserved=inspectRustSources(map);assert.equal(reserved.matches.length,127);assert.ok(reserved.matches.every(match=>match.sinkKind===undefined));assert.equal(reserved.coverage.controlFlow.statusCounts.budget,1);
 for(const scope of ["rust-whole-environment-stdlib-debug-stdout-literal-subset","rust-typed-immutable-stdlib-stdout-subset"]){const p=publicRustSourceCoverage({scope,statusCounts:{matched:1}});assert.equal(p.scope,scope);assert.equal(p.statusCounts.analyzed,null);assert.equal(p.controlFlow.transferSteps,null);assert.equal(p.controlFlow.statusCounts.matched,null);}
 const poisoned=publicRustSourceCoverage({controlFlow:{source:"PRIVATE_IR",transferSteps:"PRIVATE_IR",statusCounts:{matched:"PRIVATE_IR"}}});assert.ok(!JSON.stringify(poisoned).includes("PRIVATE_IR"));assert.equal(poisoned.controlFlow.statusCounts.matched,null);
});

test("new proc-macro CFG profiles bind only complete original captured bytes and matching role",()=>{
 const roles=require("../src/cargo-source-roles"),builds=require("../src/cargo-source-references");
 const manifest='[package]\nname="sample"\nversion="1.2.3"\n[lib]\nproc-macro=true\npath="tools/macro.payload"\n';
 const text='extern crate proc_macro; #[proc_macro] pub fn expand(input: ::proc_macro::TokenStream)->::proc_macro::TokenStream{let mut s='+input+';s.push_str("literal");::std::fs::write("inert-out",s);input}';
 const files={"Cargo.toml":manifest,"tools/macro.payload":text},record=s=>({status:"collected",sha256:sha(s),bytes:Buffer.byteLength(s)}),reads=new Map(Object.entries(files).map(([f,s])=>[f,record(s)])),inventory=new Set(Object.keys(files));
 const ledger=roles.createSourceRoleReferences(manifest,{files:inventory,buildReferences:builds.createBuildReferences(manifest,{files:inventory}),manifestRead:record(manifest)});roles.finishSourceRoleReferences(ledger,reads,files);
 const profiles=roles.capturedSourceProfiles(ledger),result=inspectRustSources(files,new Set(),profiles);assert.equal(result.matches[0].declaredSourceRole,"cargo-proc-macro-function");assert.equal(result.matches[0].sinkKind,"file-write-request");assert.equal(ledger.references[0].flowStatus,"linked");
 assert.equal(inspect("tools/macro.payload",text).status,"excluded");assert.equal(inspectRustSources(files,new Set(),roles.capturedSourceProfiles(JSON.parse(JSON.stringify(ledger)))).matches.length,0);
 const changed={...files,"tools/macro.payload":text+" "};roles.finishSourceRoleReferences(ledger,reads,changed);assert.equal(roles.capturedSourceProfiles(ledger).size,0);assert.equal(inspectRustSources(changed,new Set(),roles.capturedSourceProfiles(ledger)).matches.length,0);
});

test("new flow never performs target IO, invokes a compiler or uses host environment",()=>{
 const modules=[[require("node:fs"),["readFileSync","openSync","statSync"]],[fs,["open","readFile","stat"]],[require("node:child_process"),["spawn","exec","execFile","spawnSync","execSync"]]],saved=[];
 for(const [module,keys]of modules)for(const key of keys){saved.push([module,key,module[key]]);module[key]=()=>assert.fail("target IO/exec");}
 try{assert.equal(check(`let mut s=${input};s.push_str("x");::std::fs::write("unopened",s);`).status,"matched");assert.equal(check(`let b=::std::env::var_os("UNREAD_HOST_FLAG").is_some();if b{::std::process::Command::new("unresolved").arg(${input}).status();}`).status,"matched");}finally{for(const [module,key,original]of saved)module[key]=original;}
});

test("declared role, artifact namespace, Jev original-only preview and public counters retain REVIEW policy",async t=>{
 const root=await fs.mkdtemp(path.join(os.tmpdir(),"pkgxray-rust-cfg-"));t.after(()=>fs.rm(root,{recursive:true,force:true}));
 const text=main(`let mut s=${input};s.push_str(" INERT_PRIVATE_MARKER");::std::process::Command::new("unresolved-tool").arg(s).status();`);
 await fs.mkdir(path.join(root,"tools"));await fs.writeFile(path.join(root,"Cargo.toml"),'[package]\nname="inert-cfg"\nversion="1.0.0"\nbuild="tools/custom.payload"\n');await fs.writeFile(path.join(root,"tools/custom.payload"),text);
 const noCall=()=>assert.fail("network/live Jev");const options={vulnerabilityCheck:false,osvRequest:noCall,jevOptions:{apiKey:"",request:noCall}};
 const plain=await scanRustGo(root,options),preview=await scanRustGo(root,{...options,jevReview:"preview"});
 const fact=plain.report.findings.find(f=>f.category==="rust-source-command-argument-launch-request");assert.equal(fact?.severity,"medium");assert.equal(fact.declaredSourceRole,"cargo-build-main");assert.equal(fact.sourceSHA256,sha(text));assert.equal(plain.report.verdict,"review");assert.equal(plain.installationApproval,false);assert.deepEqual(preview.report,plain.report);assert.deepEqual(authorizationFor(preview.report,{sourceCoverage:preview.sourceCoverage}),authorizationFor(plain.report,{sourceCoverage:plain.sourceCoverage}));assert.ok(preview.jevReview.request.state.excerpts.some(e=>e.text===text));
 const safe=require("../src/surface-scans").publicSurfaceResult(preview),cohort=require("../scripts/validate-surface-cohort").summarize(preview);
 assert.equal(safe.sourceCoverage.rustSourceSignals.controlFlow.statusCounts.matched,1);assert.equal(cohort.coverage.rustSourceSignals.controlFlow.statusCounts.matched,1);for(const data of [safe,cohort])for(const marker of ["INERT_PRIVATE_MARKER","unresolved-tool","inert-public.txt"])assert.ok(!JSON.stringify(data).includes(marker));
 // Truncated complete-looking prefix and a forged public ledger never grant proof.
 const clipped=await scanRustGo(root,{...options,maxFileBytes:Buffer.byteLength(text)-1});assert.ok(!clipped.report.findings.some(f=>f.category==="rust-source-command-argument-launch-request"));
 const fixture=await require("./helpers/cargo-fixture").crate(t,{files:{"tools/custom.payload":text,"Cargo.toml":'[package]\nname="sample"\nversion="1.2.3"\nbuild="tools/custom.payload"\n'}});
 const lock=path.join(root,"Cargo.lock");await fs.writeFile(lock,`version=4\n[[package]]\nname="${fixture.dep.name}"\nversion="${fixture.dep.version}"\nsource="${fixture.dep.source}"\nchecksum="${fixture.dep.checksum}"\n`);
 const artifact=await scanRustGo(lock,{...options,verifyArtifacts:true,artifactOptions:{downloadFile:fixture.downloadFile}});const f=artifact.report.findings.find(f=>f.file==="cargo/sample@1.2.3/tools/custom.payload"&&f.category==="rust-source-command-argument-launch-request");assert.equal(f?.declaredSourceRole,"cargo-build-main");assert.equal(artifact.installationApproval,false);
});

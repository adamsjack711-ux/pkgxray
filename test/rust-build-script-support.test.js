"use strict";
// Handwritten inert programs only; no original-case source or identifiers.
const test=require("node:test"),assert=require("node:assert/strict"),crypto=require("node:crypto"),fs=require("node:fs/promises"),os=require("node:os"),path=require("node:path");
const {inspectRustSource:inspect}=require("../src/rust-source-signals");
const {scanRustGo}=require("../src/rust-go-scan"),{authorizationFor}=require("../src/approval-policy");
const hash=s=>crypto.createHash("sha256").update(s).digest("hex");
const imports='use std::{env,process::Command};';
const body='let item=env::var_os("INERT_ARGUMENT").unwrap();Command::new("inert-tool").arg(item).status().unwrap();';
const source=(b=body,p=imports)=>p+'fn main(){'+b+'}';
const check=s=>inspect("build.rs",s),positive=s=>{const r=check(s);assert.equal(r.status,"matched",r.reason);return r.matches;},negative=s=>{const r=check(s);assert.ok(["abstained","budget"].includes(r.status),r.status+': '+s);assert.deepEqual(r.matches,[]);};
test("bounded std modules, nested grouped imports, aliases and imported functions resolve exactly",()=>{
 for(const program of [source(),source(body.replaceAll('env::','settings::').replace('Command::','Launch::'),'use ::std::{env as settings,process::{Command as Launch}};'),source(body.replaceAll('env::','settings::'),'use std::env::{self as settings};use std::process::Command;'),source(body.replace('env::var_os','lookup'),'use std::{env::var_os as lookup,process::Command};')]){
  const fact=positive(program)[0];assert.equal(fact.sourceKind,"stdlib-environment-value");assert.equal(fact.environmentNameSha256,hash("INERT_ARGUMENT"));assert.equal(fact.sinkKind,"command-argument-launch-request");assert.equal(fact.programSha256,hash("inert-tool"));assert.equal(fact.programIdentityResolved,false);assert.ok(!JSON.stringify(fact).includes("INERT_ARGUMENT"));
 }
 const vector='use std::{env,vec::Vec,println as output};fn main(){let x=env::vars_os().collect::<Vec<_>>();output!("{:?}",x);}';assert.equal(positive(vector)[0].sourceKind,"stdlib-whole-environment");
});
test("documentation and exact inert lint/doc attributes preserve original token coordinates",()=>{
 for(const prefix of ['/// inert documentation\n','//! inert crate docs\n','/** inert nested /* note */ docs */\n','/*! inert crate docs */\n','#![allow(unused,clippy::needless_return)]\n','#[warn(unused)]\n','#[doc = "inert text"]\n','#[doc(hidden)]\n']){
  const program=prefix+source(),fact=positive(program)[0];assert.equal(fact.line,2);assert.equal(program.slice(fact.index,fact.index+6),'status');
 }
 for(const prefix of ['#[cfg(any())]','#![cfg_attr(any(),no_std)]','#[derive(Debug)]','#[unmodeled_attribute]','#![no_std]','#![no_implicit_prelude]','#[allow(unused,reason="inert")]','#[doc = include_str!("unopened")]'])negative(prefix+source());
 // Documentation alone never manufactures a code body or sink.
 negative('/// '+source());negative('/** '+source()+' */');
 negative(source()+'\n/// dangling documentation');negative(source().replace('let item=','let item=/// unsupported expression doc\n'));negative('/// outer\n//! misplaced inner\n'+source());negative('/// bare\rreturn\n'+source());
 for(const prefix of ['//// ordinary comment\n','/*** ordinary block */\n','/**/\n'])positive(prefix+source());
});
test("OsString Option success is distinct from Result/String, Display, copies and unknown conversions",()=>{
 for(const suffix of ['unwrap()','expect("inert option")'])assert.equal(positive(source(body.replace('unwrap()',suffix)))[0].sourceKind,"stdlib-environment-value");
 const debug='use std::env;fn main(){let x=env::var_os("INERT_OS").unwrap();::std::println!("{:?}",x);}';assert.equal(positive(debug)[0].sinkKind,"stdout");negative(debug.replace('"{:?}"','"{}"'));
 for(const b of [body.replace('.unwrap()',''),body.replace('var_os("INERT_ARGUMENT").unwrap()','var("INERT_ARGUMENT").is_some()'),body.replace('unwrap()','unwrap_or("literal")'),body.replace('var_os("INERT_ARGUMENT")','var_os("INVALID=KEY")'),body.replace('arg(item)','arg(item.to_string_lossy())'),body.replace('arg(item)','arg(item.clone())'),body.replace('arg(item)','arg(item).arg(item)'),body.replace('let item=','let item: ::std::string::String='),body.replace('Command::new("inert-tool")','Command::new(true)')])negative(source(b));
 assert.equal(check(source('let item=::std::ffi::OsString::from("literal");Command::new("inert-tool").arg(item).status();')).status,"analyzed");
});
test("typed dynamic String/OsString programs stay unresolved and never become argument origins",()=>{
 for(const program of ['env::var_os("INERT_PROGRAM").unwrap()','::std::fs::read_to_string("inert-program.txt").unwrap()','::std::string::String::from("unresolved")']){
  const facts=positive(source('let program='+program+';let item=env::var_os("INERT_ARGUMENT").unwrap();Command::new(program).arg(item).output().unwrap();'));assert.equal(facts.length,1);assert.equal(facts[0].environmentNameSha256,hash("INERT_ARGUMENT"));assert.equal(facts[0].programIdentityResolved,false);assert.equal(facts[0].programSha256,undefined);assert.equal(facts[0].launchKind,"output");assert.ok(!JSON.stringify(facts).includes(hash("INERT_PROGRAM")));
 }
 assert.equal(check(source('let program=env::var_os("INERT_PROGRAM").unwrap();Command::new(program).arg("literal").spawn();')).status,"analyzed");
 negative(source('let program=env::var_os("INERT_PROGRAM").unwrap();Command::new(program).arg(program).status();'));
});
test("owned OsString helper flow and Option predicate correlation retain typed control semantics",()=>{
 const p='use std::{env,ffi::OsString,process::Command};fn relay(value: OsString)->OsString{value;}';
 // An explicit tail is required; a semicolon discards the returned owned value.
 negative(source('let item=relay(env::var_os("INERT_ARGUMENT").unwrap());Command::new("inert-tool").arg(item).status();',p));
 const valid=p.replace('{value;}','{value}');positive(source('let item=relay(env::var_os("INERT_ARGUMENT").unwrap());Command::new("inert-tool").arg(item).status();',valid));
 const b='let option=env::var_os("INERT_ARGUMENT");let absent=option.is_none();let present=option.is_some();if absent&&present{Command::new("inert-tool").arg(option.unwrap()).status();}';assert.equal(check(source(b)).status,"analyzed");
 const panics='let option=env::var_os("INERT_ARGUMENT");if option.is_none(){Command::new("inert-tool").arg(option.unwrap()).status();}';assert.equal(check(source(panics)).status,"analyzed");
 const impliesSome='let option=env::var_os("INERT_ARGUMENT");let absent=option.is_none();let value=option.unwrap();if absent{Command::new("inert-tool").arg(value).status();}';assert.equal(check(source(impliesSome)).status,"analyzed");
 negative(source(body+ '::std::println!("{:?}",item);'));
});
test("imports cannot be shadowed, globbed, rebound from unknown crates or used through unknown types",()=>{
 for(const p of ['use other::{env,process::Command};','use std::env::*;','use std::env as std;','use std::{env,env};','use std::{env,process::Command::new};','use std::{env,io::Read,process::Command};','use std::{env,process::Command};fn env(){}'])negative(source(body,p));
 for(const b of ['let env=true;'+body,'let Command=true;'+body,'use std::env;'+body,body+'unknown();',body+'if false{unknown();}'])negative(source(b));
 negative(source(body)+'use std::fs;');negative('type Launch=::std::process::Command;'+source());
});
test("new source relationships retain exact declared role hashes, fixed caps and whole-file abstention",()=>{
 const program=source(),profile={role:"cargo-build-main",manifestSHA256:hash("inert manifest"),sourceSHA256:hash(program)};
 assert.equal(inspect("unusual.fixture",program,profile).matches[0].declaredSourceRole,"cargo-build-main");assert.equal(inspect("unusual.fixture",program,{...profile,sourceSHA256:hash("other")}).status,"excluded");
 negative(source()+' '+Array.from({length:8},(_,i)=>'fn helper'+i+'(){}').join(''));
 negative(source()+' fn dormant(){unknown();}');
});
test("inert build facts preserve raw source, keyless Jev static/policy parity and false installation holds",async t=>{
 const root=await fs.mkdtemp(path.join(os.tmpdir(),"pkgxray-rust-common-"));t.after(()=>fs.rm(root,{recursive:true,force:true}));
 const program='#![allow(unused)]\n/// inert comments retained verbatim\n'+source('let program=env::var_os("INERT_PROGRAM").expect("inert");let item=env::var_os("INERT_ARGUMENT").unwrap();Command::new(program).arg(item).status();');
 await fs.writeFile(path.join(root,"Cargo.toml"),'[package]\nname="inert-common-script"\nversion="1.0.0"\n');await fs.writeFile(path.join(root,"build.rs"),program);
 const noRequest=()=>assert.fail("network/model request forbidden"),options={vulnerabilityCheck:false,osvRequest:noRequest,jevOptions:{apiKey:"",request:noRequest}};
 const plain=await scanRustGo(root,options),preview=await scanRustGo(root,{...options,jevReview:"preview"});
 const finding=plain.report.findings.find(f=>f.category==="rust-source-command-argument-launch-request");assert.ok(finding);assert.equal(finding.programIdentityResolved,false);assert.equal(finding.launchKind,"status");assert.match(finding.snippet,/One standard-library environment value/);assert.ok(!finding.snippet.includes("Whole environment"));assert.equal(plain.sourceFiles['build.rs'],program);assert.equal(preview.sourceFiles['build.rs'],program);
 assert.deepEqual(preview.report,plain.report);assert.deepEqual(preview.sourceCoverage,plain.sourceCoverage);assert.equal(preview.installationApproval,false);assert.equal(plain.installationApproval,false);assert.equal(preview.jevReview.advisoryOnly,true);assert.ok(preview.jevReview.request.state.excerpts.some(x=>x.file==="build.rs"&&program.includes(x.text)));
 const a=authorizationFor(plain.report,{sourceCoverage:plain.sourceCoverage});assert.deepEqual(authorizationFor(preview.report,{sourceCoverage:preview.sourceCoverage}),a);assert.equal(a.explicitOverride,false);assert.equal(a.behavioralCoverage,"partial");
});
test("new import/Option/OsString/dynamic-program analysis never performs modeled IO or observes host secrets",()=>{
 const rawfs=require("node:fs"),cp=require("node:child_process"),saved=[];
 for(const [module,key] of [[rawfs,"readFileSync"],[rawfs,"openSync"],[cp,"spawn"],[cp,"execFileSync"]]){saved.push([module,key,module[key]]);module[key]=()=>assert.fail("source reader attempted target IO");}
 const old=process.env.INERT_ARGUMENT;process.env.INERT_ARGUMENT="synthetic-host-secret-not-source-data";
 try{const facts=positive(source('let program=env::var_os("INERT_PROGRAM").unwrap();let argument=env::var_os("INERT_ARGUMENT").unwrap();Command::new(program).arg(argument).status();'));assert.equal(facts[0].programIdentityResolved,false);assert.ok(!JSON.stringify(facts).includes(process.env.INERT_ARGUMENT));}
 finally{if(old===undefined)delete process.env.INERT_ARGUMENT;else process.env.INERT_ARGUMENT=old;for(const [module,key,original] of saved)module[key]=original;}
});
test("program and compiler-result control dependence never masquerade as direct environment stdout dataflow",()=>{
 const programOnly='let program=env::var_os("INERT_PROGRAM").unwrap();let output=Command::new(program).arg("literal").output().unwrap();::std::println!("{}","literal result");';assert.equal(check(source(programOnly)).status,"analyzed");
 assert.equal(check(source('if env::var_os("INERT_FLAG").is_some(){::std::println!("{}","literal diagnostic");}')).status,"analyzed");
 // Child output contents and process-result control methods have no model.
 negative(source(programOnly.replace('"{}","literal result"','"{:?}",output')));
 negative(source(programOnly.replace('"{}","literal result"','"{:?}",output.stdout')));
 negative(source('let program=env::var_os("INERT_PROGRAM").unwrap();let status=Command::new(program).status().unwrap();if status.success(){::std::println!("{}","literal diagnostic");}'));
 const controlled='if env::var_os("INERT_FLAG").is_some(){let text=::std::fs::read_to_string("inert.txt").unwrap();::std::println!("{}",text);}';const facts=positive(source(controlled));assert.equal(facts.length,1);assert.equal(facts[0].sourceKind,"stdlib-file-text");assert.equal(facts[0].environmentNameSha256,undefined);
});
test("primitive bool cannot be rebound by an imported owned type and bypass dormant ownership checks",()=>{
 const aliased='use std::{env,process::Command,ffi::OsString as bool};fn dormant(value:bool)->bool{let first=value;let again=value;first}fn main(){let item=env::var_os("INERT_TYPE_ALIAS").unwrap();Command::new("inert").arg(item).status();}';negative(aliased);
 // A real primitive bool is Copy, while a non-conflicting owned alias must move.
 const genuine=source(body,imports+'fn dormant(value:bool)->bool{let first=value;let again=value;first}');positive(genuine);
 negative(aliased.replaceAll('as bool','as Owned').replaceAll('value:bool','value:Owned').replaceAll('->bool','->Owned'));
 positive(aliased.replaceAll('as bool','as Owned').replaceAll('value:bool','value:Owned').replaceAll('->bool','->Owned').replace('let again=value;',''));
});
test("special proc_macro root cannot be replaced by a std import in a declared macro profile",()=>{
 const text='extern crate proc_macro;use std::env as proc_macro;#[proc_macro]pub fn inert(input: ::proc_macro::TokenStream)->::proc_macro::TokenStream{let values=::std::env::vars_os().collect::<::std::vec::Vec<_>>();::std::println!("{:?}",values);input}';
 const profile={role:"cargo-proc-macro-function",manifestSHA256:hash("inert macro manifest"),sourceSHA256:hash(text)},result=inspect("macro.rs",text,profile);assert.equal(result.status,"abstained");assert.deepEqual(result.matches,[]);
});

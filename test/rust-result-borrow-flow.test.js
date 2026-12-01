"use strict";
// Newly authored inert programs only; no original case identities or sources.
const test=require("node:test"),assert=require("node:assert/strict");
const {inspectRustSource:inspect}=require("../src/rust-source-signals");
const examples=[
  {
    "name": "result_to_borrowed_argument",
    "source": "use std::{env,process::Command}; fn main(){let item=env::var(\"INERT_ARGUMENT\").unwrap();Command::new(\"inert-tool\").arg(&item).arg(&item).status();}",
    "status": "matched"
  },
  {
    "name": "result_error_panics_before_sink",
    "source": "use std::{env,process::Command}; fn main(){let pending=env::var(\"INERT_ARGUMENT\");if pending.is_err(){Command::new(\"inert-tool\").arg(pending.unwrap()).status();}}",
    "status": "analyzed"
  },
  {
    "name": "control_only_result",
    "source": "use std::env; fn main(){if env::var(\"INERT_FLAG\").is_ok(){::std::println!(\"{}\",\"literal output\");}}",
    "status": "analyzed"
  },
  {
    "name": "program_only_borrow",
    "source": "use std::{env,process::Command};fn main(){let program=env::var(\"INERT_PROGRAM\").unwrap();Command::new(&program).arg(\"literal\").status();}",
    "status": "analyzed"
  },
  {
    "name": "separate_program_and_argument",
    "source": "use std::{env,process::Command};fn main(){let program=env::var(\"INERT_PROGRAM\").unwrap();let input=env::var(\"INERT_ARGUMENT\").unwrap();Command::new(&program).arg(&input).output();}",
    "status": "matched"
  },
  {
    "name": "typed_readonly_helper",
    "source": "use std::{env,string::String,process::Command};fn relay(value:&str)->String{::std::format!(\"{}\",value)}fn main(){let input=env::var(\"INERT_ARGUMENT\").unwrap();let item=relay(&input);Command::new(\"inert-tool\").arg(&item).status();}",
    "status": "matched"
  },
  {
    "name": "borrowed_file_content",
    "source": "use std::fs;fn main(){let content=fs::read_to_string(\"inert-input.txt\").unwrap();fs::write(\"inert-output.txt\",&content).unwrap();}",
    "status": "matched"
  },
  {
    "name": "destination_not_payload",
    "source": "use std::{env,fs};fn main(){let destination=env::var(\"INERT_DESTINATION\").unwrap();fs::write(&destination,\"literal content\").unwrap();}",
    "status": "abstained"
  },
  {
    "name": "borrow_does_not_resurrect_move",
    "source": "use std::{env,process::Command};fn main(){let input=env::var(\"INERT_ARGUMENT\").unwrap();let moved=input;Command::new(\"inert-tool\").arg(&input).status();}",
    "status": "abstained"
  },
  {
    "name": "argument_copies_before_later_clear",
    "source": "use std::{env,process::Command};fn main(){let mut input=env::var(\"INERT_ARGUMENT\").unwrap();let mut command=Command::new(\"inert-tool\");command.arg(&input);input.clear();command.status();}",
    "status": "matched"
  },
  {
    "name": "borrow_frame_rejects_later_mutation",
    "source": "use std::{env,string::String};fn pair(value:&str,other:())->String{::std::format!(\"{}\",value)}fn main(){let mut input=env::var(\"INERT_ARGUMENT\").unwrap();let result=pair(&input,{input.clear();});::std::println!(\"{}\",result);}",
    "status": "abstained"
  },
  {
    "name": "stored_reference_deferred",
    "source": "use std::env;fn main(){let input=env::var(\"INERT_ARGUMENT\").unwrap();let reference=&input;::std::println!(\"{}\",reference);}",
    "status": "abstained"
  },
  {
    "name": "primitive_str_alias_shadow",
    "source": "use std::{ffi::OsString as str,env};fn dormant(value:&str){}fn main(){let value=env::var(\"INERT_ARGUMENT\").unwrap();::std::println!(\"{}\",value);}",
    "status": "abstained"
  }
];
for(const x of examples)test("Result/borrow: "+x.name,()=>{const r=inspect("build.rs",x.source);assert.equal(r.status,x.status,r.reason||r.status);if(x.status!=="matched")assert.deepEqual(r.matches,[]);});

const crypto=require("node:crypto");
const hash=value=>crypto.createHash("sha256").update(value).digest("hex");
const prefix='use std::{env,process::Command,string::String,ffi::OsString};';
const main=body=>prefix+'fn main(){'+body+'}';
const read='env::var("INERT_PAYLOAD").unwrap()';
const launch=value=>'Command::new("inert-tool").arg('+value+').status();';
const analyze=source=>inspect("build.rs",source);
const positive=source=>{const r=analyze(source);assert.equal(r.status,"matched",r.reason||r.status);return r.matches;};
const empty=source=>{const r=analyze(source);assert.equal(r.status,"analyzed",r.reason||r.status);assert.deepEqual(r.matches,[]);};
const rejected=source=>{const r=analyze(source);assert.ok(["abstained","budget"].includes(r.status),r.status);assert.deepEqual(r.matches,[]);};

test("Result success atoms follow moves and predicates but not independent reads of the same key",()=>{
 for(const body of [
  'let pending=env::var("INERT_PAYLOAD");if pending.is_err()&&pending.is_ok(){'+launch('pending.unwrap()')+'}',
  'let pending=env::var("INERT_PAYLOAD");let failed=pending.is_err();let value=pending.unwrap();if failed{'+launch('value')+'}',
  'let pending=env::var("INERT_PAYLOAD");let ok=pending.is_ok();if !ok{'+launch('pending.expect("inert")')+'}'
 ])empty(main(body));
 const independent=main('let first=env::var("INERT_PAYLOAD");let second=env::var("INERT_PAYLOAD");if first.is_err()&&second.is_ok(){'+launch('second.unwrap()')+'}');
 assert.equal(positive(independent)[0].environmentNameSha256,hash("INERT_PAYLOAD"));
 rejected(main('let pending=env::var("INERT_PAYLOAD");let moved=pending;pending.is_ok();'+launch('moved.unwrap()')));
 positive(main('let pending=env::var("INERT_PAYLOAD");let moved=pending;if moved.is_ok(){'+launch('moved.expect("inert")')+'}'));
});

test("a known Err unwrap terminates sequential execution only after full-body validation",()=>{
 const body='let pending=env::var("INERT_PAYLOAD");if pending.is_err(){let value=pending.unwrap();'+launch('&value')+'::std::println!("{}",&value);}';
 empty(main(body));
 // Compilation/type obligations do not disappear merely because this path panics.
 rejected(main(body.replace('::std::println!("{}",&value);','unknown();')));
 rejected(main(body.replace('::std::println!("{}",&value);','let moved=value;'+launch('&value'))));
});

test("exact Result imports and String/OsString types remain separate",()=>{
 for(const source of [
  'use std::{env::var as fetch,process::Command};fn main(){let x=fetch("INERT_PAYLOAD").expect("inert");Command::new("inert-tool").arg(&x).spawn();}',
  'use std::{env as settings,process::Command};fn main(){let x=settings::var("INERT_PAYLOAD").unwrap();::std::println!("{}",&x);}'
 ])assert.equal(positive(source)[0].environmentNameSha256,hash("INERT_PAYLOAD"));
 for(const expression of ['env::var("INVALID=KEY").unwrap()','env::var("").unwrap()','env::var("INERT_PAYLOAD").is_some()','env::var_os("INERT_PAYLOAD").is_ok()','env::var("INERT_PAYLOAD").unwrap_or("literal")','env::var("INERT_PAYLOAD").ok().unwrap()','env::var("INERT_PAYLOAD").unwrap_err()'])rejected(main('let value='+expression+';'+launch('value')));
 rejected(main('let value:OsString='+read+';'+launch('value')));
});

test("reference type aliases resolve to canonical owned targets rather than primitive or familiar spelling",()=>{
 const renamed='use std::{env,ffi::OsString as String};fn show(value:&String)->::std::string::String{::std::format!("FORMAT",value)}fn main(){let input=env::var_os("INERT_PAYLOAD").unwrap();let output=show(&input);::std::println!("{}",&output);}';
 rejected(renamed.replace('"FORMAT"','"{}"'));assert.equal(positive(renamed.replace('"FORMAT"','"{:?}"'))[0].environmentNameSha256,hash("INERT_PAYLOAD"));
 const textAlias='use std::{env,string::String as OsString};fn show(value:&OsString)->::std::string::String{::std::format!("{}",value)}fn main(){let input=env::var("INERT_PAYLOAD").unwrap();let output=show(&input);::std::println!("{}",&output);}';positive(textAlias);
 rejected('use std::{string::String as str,env};fn dormant(value:&str){}fn main(){let input=env::var("INERT_PAYLOAD").unwrap();::std::println!("{}",input);}');
});

test("readonly helper parameters preserve payload only and never resolve the executable",()=>{
 for(const [type,expression,format]of [['&str',read,'{}'],['&String',read,'{}'],['&OsString','env::var_os("INERT_PAYLOAD").unwrap()','{:?}']]){
  const program=prefix+'fn relay(value:'+type+')->String{::std::format!("'+format+'",value)}fn main(){let original='+expression+';let copied=relay(&original);'+launch('&copied')+'}';
  assert.equal(positive(program)[0].environmentNameSha256,hash("INERT_PAYLOAD"));
 }
 empty(prefix+'fn only_control(value:&str)->bool{true}fn main(){let value='+read+';if only_control(&value){::std::println!("{}","literal");}}');
 empty(prefix+'fn tool(value:&str){Command::new(value).arg("literal").output();}fn main(){let value='+read+';tool(&value);}');
 const facts=positive(main('let program=env::var("INERT_PROGRAM").unwrap();let argument='+read+';Command::new(&program).arg(&argument).output();'));
 assert.equal(facts.length,1);assert.equal(facts[0].environmentNameSha256,hash("INERT_PAYLOAD"));assert.equal(facts[0].programSha256,undefined);assert.equal(facts[0].programIdentityResolved,false);assert.ok(!JSON.stringify(facts).includes(hash("INERT_PROGRAM")));
});

test("argument loans cover subsequent moves, assignments and mutations without freezing later statements",()=>{
 const helper='fn pair(value:&str,other:())->String{::std::format!("{}",value)}';
 for(const later of ['input.clear();','input=String::from("literal");','let moved=input;'])rejected(prefix+helper+'fn main(){let mut input='+read+';let result=pair(&input,{'+later+'});'+launch('&result')+'}');
 empty(prefix+'fn observe(value:&String){::std::println!("{}","literal");}fn main(){let mut input='+read+';observe(&input);input.clear();::std::println!("{}",&input);}');
 empty(prefix+'fn pair(first:(),value:&str)->String{::std::format!("{}",value)}fn main(){let mut input='+read+';let output=pair({input.clear();},&input);::std::println!("{}",&output);}');
 const copied=positive(main('let mut input='+read+';let mut command=Command::new("inert-tool");command.arg(&input);input.clear();command.status();'));
 assert.equal(copied[0].environmentNameSha256,hash("INERT_PAYLOAD"));
 rejected(main('let mut input='+read+';input.push_str({::std::println!("{}",&input);"suffix"});'));
});

test("readonly forwarding, literal references and borrowing leave owned move rules intact",()=>{
 const helpers='fn relay(value:&str)->String{::std::format!("{}",value)}fn forward(value:&str)->String{relay(value)}';
 assert.equal(positive(prefix+helpers+'fn main(){let item='+read+';let copied=forward(&item);'+launch('&copied')+'}')[0].environmentNameSha256,hash("INERT_PAYLOAD"));
 empty(prefix+helpers+'fn main(){let value=forward("literal");'+launch('&value')+'}');
 positive(prefix+'fn observe(value:&String){}fn main(){let item='+read+';observe(&item);let moved=item;'+launch('moved')+'}');
 rejected(prefix+'fn consume(value:String){}fn main(){let item='+read+';consume(&item);}');
});

test("stored, escaping, mutable, nested and custom reference semantics abstain for the whole unit",()=>{
 for(const body of [
  'let input='+read+';let reference=&input;'+launch('reference'),
  'let input='+read+';'+launch('{let temporary='+read+';&temporary}'),
  'let input='+read+';'+launch('{&input}'),
  'let input='+read+';'+launch('&mut input'),
  'let input='+read+';'+launch('&&input'),
  'let input='+read+';let reference:&String;',
  'let input='+read+';'+launch('input.as_str()')
 ])rejected(main(body));
 for(const helper of ['fn escape(value:&str)->&str{value}','fn invalid(value:&OsString){::std::println!("{}",value);}','fn store(value:&String){let stored=value;}'])rejected(prefix+helper+'fn main(){let input='+read+';'+launch('&input')+'}');
 for(const [type,arg]of [['&OsString','&input'],['&String','"literal"'],['&str','input']])rejected(prefix+'fn helper(value:'+type+'){}fn main(){let input='+read+';helper('+arg+');}');
 rejected(prefix+'fn helper(value:&str){}fn main(){let input=env::var_os("INERT_PAYLOAD").unwrap();helper(&input);}');
});

test("file destination, Result control and process output do not become payload origins",()=>{
 const fact=positive(main('let content=::std::fs::read_to_string("inert-input.txt").unwrap();::std::fs::write("inert-output.txt",&content).unwrap();'))[0];
 assert.equal(fact.sourceKind,"stdlib-file-text");assert.equal(fact.pathnameSha256,hash("inert-input.txt"));assert.equal(fact.destinationPathnameSha256,hash("inert-output.txt"));
 empty(main('if env::var("INERT_CONTROL").is_ok(){::std::fs::write("inert-output.txt","literal");}'));
 empty(main('let pending=env::var("INERT_CONTROL");Command::new("inert-tool").arg(if pending.is_ok(){"on"}else{"off"}).status();'));
 const conditional=positive(main('if env::var("INERT_CONTROL").is_ok(){let text=::std::fs::read_to_string("inert-input.txt").unwrap();'+launch('&text')+'}'));
 assert.equal(conditional[0].sourceKind,"stdlib-file-text");assert.equal(conditional[0].environmentNameSha256,undefined);
 empty(main('let program='+read+';let output=Command::new(&program).output().unwrap();::std::println!("{}","literal");'));
 rejected(main('let program='+read+';let output=Command::new(&program).output().unwrap();::std::println!("{:?}",output.stdout);'));
});

test("Result/ref analysis never performs modeled IO or reads host environment values",()=>{
 const fs=require("node:fs"),cp=require("node:child_process"),saved=[];
 for(const [module,key]of [[fs,"readFileSync"],[fs,"openSync"],[cp,"spawn"],[cp,"execFileSync"]]){saved.push([module,key,module[key]]);module[key]=()=>assert.fail("modeled target operation executed");}
 const previous=process.env.INERT_PAYLOAD;process.env.INERT_PAYLOAD="INERT_HOST_VALUE_MUST_NOT_ENTER_FACTS";
 try{const data=positive(main('let value='+read+';'+launch('&value')));assert.equal(data[0].environmentNameSha256,hash("INERT_PAYLOAD"));assert.ok(!JSON.stringify(data).includes(process.env.INERT_PAYLOAD));}
 finally{if(previous===undefined)delete process.env.INERT_PAYLOAD;else process.env.INERT_PAYLOAD=previous;for(const [module,key,value]of saved)module[key]=value;}
});

test("new inert Result/shared-reference flows preserve original source, public privacy and complete preview invariants",async t=>{
 const fs=require("node:fs/promises"),path=require("node:path"),os=require("node:os");
 const {scanRustGo}=require("../src/rust-go-scan"),{authorizationFor}=require("../src/approval-policy"),{publicSurfaceResult}=require("../src/surface-scans");
 const root=await fs.mkdtemp(path.join(os.tmpdir(),"pkgxray-result-borrow-"));t.after(()=>fs.rm(root,{recursive:true,force:true}));
 const program=prefix+'fn relay(value:&str)->String{::std::format!("{}",value)}fn main(){let program=env::var("INERT_PRIVATE_PROGRAM").unwrap();let item=env::var("INERT_PRIVATE_PAYLOAD").expect("inert");let copied=relay(&item);Command::new(&program).arg(&copied).status();::std::fs::write("inert-private-destination.txt",&copied).unwrap();}';
 await fs.writeFile(path.join(root,"Cargo.toml"),'[package]\nname="inert-result-borrow"\nversion="1.0.0"\n');await fs.writeFile(path.join(root,"build.rs"),program);
 const deny=()=>assert.fail("inert scan attempted external/model request"),options={vulnerabilityCheck:false,osvRequest:deny,jevOptions:{apiKey:"",request:deny}};
 const plain=await scanRustGo(root,options),preview=await scanRustGo(root,{...options,jevReview:"preview"});
 const launchFact=plain.report.findings.find(f=>f.category==="rust-source-command-argument-launch-request"),writeFact=plain.report.findings.find(f=>f.category==="rust-source-file-write-request");
 assert.ok(launchFact);assert.ok(writeFact);assert.equal(launchFact.environmentNameSha256,hash("INERT_PRIVATE_PAYLOAD"));assert.equal(launchFact.programSha256,undefined);assert.equal(launchFact.programIdentityResolved,false);assert.equal(writeFact.environmentNameSha256,hash("INERT_PRIVATE_PAYLOAD"));assert.equal(writeFact.destinationPathnameSha256,hash("inert-private-destination.txt"));
 assert.equal(launchFact.declaredSourceRole,"cargo-build-main");assert.equal(launchFact.sourceSHA256,hash(program));assert.equal(plain.sourceFiles['build.rs'],program);assert.equal(preview.sourceFiles['build.rs'],program);
 assert.deepEqual(preview.report,plain.report);assert.deepEqual(preview.sourceCoverage,plain.sourceCoverage);assert.equal(plain.report.verdict,"review");assert.equal(plain.installationApproval,false);assert.equal(preview.installationApproval,false);assert.equal(preview.jevReview.advisoryOnly,true);assert.ok(preview.jevReview.request.state.excerpts.some(e=>e.file==="build.rs"&&program.includes(e.text)));
 const policy=authorizationFor(plain.report,{sourceCoverage:plain.sourceCoverage});assert.deepEqual(authorizationFor(preview.report,{sourceCoverage:preview.sourceCoverage}),policy);assert.equal(policy.explicitOverride,false);assert.equal(policy.behavioralCoverage,"partial");assert.deepEqual(policy.mandatoryHoldReasons,["incomplete-dependency-scan","unsupported-behavior"]);
 const safe=publicSurfaceResult(preview);for(const marker of ["INERT_PRIVATE_PROGRAM","INERT_PRIVATE_PAYLOAD","inert-private-destination.txt",program])assert.ok(!JSON.stringify(safe).includes(marker));assert.equal(safe.sourceCoverage.rustSourceSignals.complete,false);assert.equal(safe.sourceCoverage.rustSourceSignals.nativeBehaviorModeled,false);assert.equal(safe.sourceCoverage.rustSourceSignals.graphResolved,false);
});

"use strict";
const test=require("node:test"),assert=require("node:assert/strict"),fs=require("node:fs/promises"),os=require("node:os"),path=require("node:path");
const{inspectRustSource:inspect,inspectRustSources}=require("../src/rust-source-signals");
const{parseRustUnit,LIMITS}=require("../src/rust-flow-ir");
const{scanRustGo}=require("../src/rust-go-scan");
const{authorizationFor}=require("../src/approval-policy");
const declaration='macro_rules! emit { ($value:expr) => { println!("{}", $value) } }';
const env='::std::env::var("INERT_MACRO_KEY").unwrap()';
const program=body=>`${declaration}\nfn main() { ${body} }`;
const check=text=>inspect("src/main.rs",text);
test("single expr template preserves invocation and capture positions and borrows without moving",()=>{
 const text=program(`let token=${env};\nemit!(token); emit!(token);`),result=check(text);
 assert.equal(result.status,"matched");assert.equal(result.matches.length,2);
 assert.deepEqual(result.matches.map(m=>m.index),[text.indexOf("emit!(token)"),text.lastIndexOf("emit!(token)")]);
 assert.ok(result.matches.every(m=>m.line===3&&m.sinkKind==="stdout"&&m.sourceKind==="stdlib-environment-value"));
 const node=parseRustUnit(text).functions.get("main").body.statements[1].value;
 assert.equal(node.value.index,text.indexOf("token);"));
 // The expression's String move happens once, within ordinary typed transfer.
 assert.equal(check(program(`let token=${env}; emit!({ let moved=token; moved });`)).status,"matched");
 assert.equal(check(program(`let token=${env}; emit!({ let moved=token; moved }); emit!(token);`)).reason,"unavailable-binding");
});
test("format roles, replacement and mutation preserve existing typed behavior",()=>{
 for(const body of [`let token=${env}; emit!("[redacted]");`,`let mut token=${env}; token.clear(); token.push_str("public"); emit!(token);`,`emit!(18446744073709551615u64);`])assert.equal(check(program(body)).status,"analyzed",body);
 for(const body of [`emit!(::std::env::var("INERT_MACRO_KEY"));`,`emit!(::std::env::var_os("INERT_MACRO_KEY").unwrap());`,`let token: u32=${env}; emit!(token);`,`emit!(unknown());`,`emit!(::std::io::stdin());`,`emit!(18446744073709551616u64);`,`let token=${env}; emit!(token.replace("x", "redacted"));`])assert.equal(check(program(body)).status,"abstained",body);
 assert.equal(check(program(`emit!(::std::env::var_os("INERT_MACRO_KEY").unwrap());`).replace('println!("{}"','::std::println!("{:?}"')).status,"matched");
 assert.equal(check(program(`emit!(${env});`).replace('println!("{}", $value) } }','::std::println!("{}", $value); }; }')).status,"matched");
});
test("ambiguous, hygienic, scoped, shadowed and generalized templates refuse as whole files",()=>{
 const body=`fn main() { let token=${env}; emit!(token); }`;
 const variants=[
 declaration.replace('($value:expr)','($value:expr, $other:expr)'),
 declaration.replace('($value:expr)','($value:ident)'),
 declaration.replace('($value:expr)','($($value:expr),*)'),
 declaration.replace('($value:expr)','($value:expr $value:expr)'),
 declaration.replace(' } }',' }; ($other:expr) => { println!("{}", $other) } }'),
 declaration.replace('$value) }','token) }'),
 declaration.replace('$value) }','$value, $value) }'),
 declaration.replace('"{}"','"{value}"'),
 declaration.replace('"{}"','"{:width$}"'),
 declaration.replace('println!','format!'),
 declaration.replace('println!','other!'),
 declaration.replace('{ println!', '{ let token="public"; println!'),
 declaration+'\n'+declaration,
 declaration.replace('emit {','println {')+'\n'+declaration,
 'use ::std::format as println;\n'+declaration,
 declaration+'\nuse ::std::format as println;',
 declaration+'\nuse ::std::println as emit;',
 ];
 for(const head of variants){const result=check(head+'\n'+body);assert.equal(result.status,"abstained",head);assert.deepEqual(result.matches,[]);}
 for(const text of [`fn main() { ${declaration} emit!(${env}); }`,`mod nested { ${declaration} ${body} }`,body+'\n'+declaration,program(`emit!(emit!(${env}));`),program('emit!(_);'),program('emit!(const { 1 });'),program(`emit!(${env},);`),program(`emit![${env}];`)])assert.equal(check(text).status,"abstained",text);
 const coverage=inspectRustSources({"main.rs":variants[0]+'\n'+body}).coverage;
 assert.equal(coverage.reasonCounts["unsupported-declarative-macro"],1);
});
test("invocation and token limits refuse without partial facts",()=>{
 assert.equal(check(program(Array(LIMITS.maxDeclarativeInvocations).fill(`emit!(${env});`).join(""))).matches.length,LIMITS.maxDeclarativeInvocations);
 const result=check(program(Array(LIMITS.maxDeclarativeInvocations+1).fill(`emit!(${env});`).join("")));
 assert.equal(result.status,"budget");assert.equal(result.reason,"declarative-invocation-budget");assert.deepEqual(result.matches,[]);
 assert.equal(check(program('emit!('+"(".repeat(LIMITS.maxTokens)+');')).status,"budget");
});
test("macro source remains original in Jev preview with report parity and installation held",async t=>{
 const root=await fs.mkdtemp(path.join(os.tmpdir(),"pkgxray-authored-macro-"));t.after(()=>fs.rm(root,{recursive:true,force:true}));
 const text=program(`let captured=${env};\nemit!(captured);`);
 await fs.writeFile(path.join(root,"Cargo.toml"),'[package]\nname="inert-macro-example"\nversion="1.0.0"\n');await fs.writeFile(path.join(root,"main.rs"),text);
 const noRequest=()=>assert.fail("source inspection attempted network"),options={vulnerabilityCheck:false,osvRequest:noRequest,jevOptions:{apiKey:"",request:noRequest}};
 const plain=await scanRustGo(root,options),preview=await scanRustGo(root,{...options,jevReview:"preview"});
 assert.equal(plain.report.verdict,"review");assert.equal(plain.installationApproval,false);assert.equal(preview.installationApproval,false);
 assert.deepEqual(preview.report,plain.report);assert.deepEqual(authorizationFor(preview.report,{sourceCoverage:preview.sourceCoverage}),authorizationFor(plain.report,{sourceCoverage:plain.sourceCoverage}));
 assert.ok(preview.jevReview.request.state.excerpts.some(x=>x.text===text));
 assert.ok(plain.report.findings.some(f=>f.category==="rust-environment-stdout"));
});

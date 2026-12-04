"use strict";
const test=require("node:test"),assert=require("node:assert/strict"),fs=require("node:fs/promises"),os=require("node:os"),path=require("node:path");
const {inspectRustSource:inspect,inspectRustSources,publicRustSourceCoverage}=require("../src/rust-source-signals");
const {parseIntegerLiteral,TYPES,MAX_LITERAL_CHARS}=require("../src/rust-integers");
const {scanLocalSurface,publicSurfaceResult}=require("../src/surface-scans");
const env='::std::env::vars_os().collect::<::std::vec::Vec<_>>()',sink=`::std::println!("{:?}",${env});`,main=body=>`fn main(){${body}}`;
function read(body){return inspect("main.rs",main(body));}
function rejects(source){const r=inspect("main.rs",source);assert.ok(["abstained","budget"].includes(r.status),source);assert.deepEqual(r.matches,[]);return r;}
test("suffixed integer locals, Copy moves, assignment and primitive formatting allow connected source flows",()=>{
 for(const setup of ['let n=42u32;let copy=n;let again=n;','let mut n=1i64;n=2i64;','let n:u128; n=1u128;','let i32=1i32;let n:i32=i32;']){
  const r=read(setup+sink);assert.equal(r.status,"matched");assert.equal(r.matches.length,1);assert.equal(r.matches[0].sourceKind,"stdlib-whole-environment");
 }
 const copy=read(`let mut n=1u32;let old=n;n=2u32;if old==1u32&&n==2u32{${sink}}`);assert.equal(copy.matches.length,1);
 const formatted=read('let n=42u64;::std::println!("{}",n);::std::println!("{:?}",n);');assert.equal(formatted.status,"analyzed");assert.deepEqual(formatted.matches,[]);
 const formattedPath=read(`let n=42u32;let text=::std::format!("{}",n);if text==::std::string::String::from("42"){${sink}}`);assert.equal(formattedPath.matches.length,1);
});
test("all six integer comparisons prune exact constants, including neighboring values beyond Number precision",()=>{
 const a='9007199254740992u64',b='9007199254740993u64';
 for(const [op,truth]of [['==',false],['!=',true],['<',true],['<=',true],['>',false],['>=',false]]){
  const r=read(`let a=${a};let b=${b};if a${op}b{${sink}}`);assert.equal(r.matches.length,Number(truth),op);assert.equal(r.status,truth?"matched":"analyzed");
 }
 for(const [a,b]of [['0xff_u32','255u32'],['0o7_7u32','63u32'],['0b_1111u32','15u32'],['1__000_u64','1000u64'],['0001i32','1i32'],['-0i32','0i32'],['-2147483648i32','-0x8000_0000i32'],['18446744073709551615u64','0xffff_ffff_ffff_ffffu64'],['340282366920938463463374607431768211455u128','0xffffffffffffffffffffffffffffffffu128']]){
  assert.equal(read(`if ${a}==${b}{${sink}}`).matches.length,1,`${a}==${b}`);
 }
 assert.equal(read(`if -170141183460469231731687303715884105728i128<0i128{${sink}}`).matches.length,1);
 assert.equal(read(`if (1u32<2u32)==true{${sink}}`).matches.length,1);
});
test("dash strings stay strings and cannot substitute for a numeric negation token",()=>{
 const valid=read(`let n=1i32;let dash="-";::std::println!("{}",dash);${sink}`);assert.equal(valid.status,"matched");assert.equal(valid.matches.length,1);
 const bare=read(`let dash="-";let n=1i32;if n>0i32{${sink}}`);assert.equal(bare.status,"matched");assert.equal(bare.matches.length,1);
 for(const spelling of ['"-" 1i32','"-" 2147483648i32','"-" 1u32','"-" -1i32'])rejects(main(`let n=${spelling};${sink}`));
 assert.equal(read(`let n=-1i32;if n<0i32{${sink}}`).matches.length,1);
});
test("typed helpers and branch-assigned integers preserve correlation without environment-to-integer taint",()=>{
 const helpers='fn identity(n:u64)->u64{n}fn emit(n:u64,s: ::std::string::String){if n>9007199254740992u64{::std::println!("{}",s);}}';
 const file='::std::fs::read_to_string("authored-never-read.txt").unwrap()';
 for(const [value,count]of [['9007199254740993u64',1],['9007199254740992u64',0]]){const r=inspect("main.rs",helpers+main(`let n=identity(${value});emit(n,${file});`));assert.equal(r.matches.length,count);if(count)assert.equal(r.matches[0].sourceKind,"stdlib-file-text");}
 const gate='let gate=::std::env::var_os("INERT_FLAG").is_some();let n=if gate{1u32}else{2u32};';
 assert.equal(read(gate+`if n==1u32{if !gate{${sink}}}`).matches.length,0);
 assert.equal(read(gate+'::std::println!("{}",n);').matches.length,0,"control-only environment dependency is not a payload origin");
 assert.equal(read(gate+`if n==1u32{if gate{${sink}}}`).matches.length,1);
});
test("bounds and minimum values are exact, serialization-safe and checked before BigInt conversion",()=>{
 for(const type of TYPES){const bits=BigInt(type.slice(1)),signed=type[0]==='i',max=signed?(1n<<(bits-1n))-1n:(1n<<bits)-1n,min=signed?-(1n<<(bits-1n)):0n;
  const parsed=parseIntegerLiteral(max.toString()+type);assert.deepEqual(parsed,{type,value:max.toString()});assert.doesNotThrow(()=>JSON.stringify(parsed));
  assert.throws(()=>parseIntegerLiteral((max+1n).toString()+type),e=>e.rustFlowCode==="integer-overflow");
  if(signed){assert.deepEqual(parseIntegerLiteral((-min).toString()+type,true),{type,value:min.toString()});assert.throws(()=>parseIntegerLiteral((-min+1n).toString()+type,true),e=>e.rustFlowCode==="integer-overflow");}
  else assert.throws(()=>parseIntegerLiteral('0'+type,true),e=>e.rustFlowCode==="unsupported-integer-negation");
 }
 let calls=0;const original=globalThis.BigInt;globalThis.BigInt=(...args)=>{calls++;return original(...args);};try{assert.throws(()=>parseIntegerLiteral('0'.repeat(MAX_LITERAL_CHARS)+'u128'),e=>e.rustFlowCode==="integer-literal-budget");assert.throws(()=>parseIntegerLiteral('0b2u32'),e=>e.rustFlowCode==="unsupported-integer-literal");assert.equal(calls,0);}finally{globalThis.BigInt=original;}
 assert.equal(rejects(main('let n='+"0".repeat(MAX_LITERAL_CHARS)+'u32;'+sink)).reason,"integer-literal-budget");
 assert.doesNotThrow(()=>JSON.stringify(inspectRustSources({"main.rs":main('let n=340282366920938463463374607431768211455u128;'+sink)})));
});
test("unknown inference, overflow, operators, aliases and unrelated unsupported syntax still abstain whole-file",()=>{
 const variants=['let n=1;','let n:u64=1;','let n=1usize;','let n=1i8;','let n=1f32;','let n=1.0;','let n=2147483648i32;','let n=-2147483649i32;','let n=4294967296u32;','let n=-1u32;','let n=1u32;let m=-n;','let n=-(1i32);','let n=1u32+1u32;','let n=1u32-1u32;','let n=1u32*1u32;','let n=1u32/1u32;','let n=1u32%1u32;','let n=1u32<<1u32;','let n=1u32&1u32;','let n=1u32 as i32;','let n=1u32.checked_add(1u32);','let n=1i32;let m:u32=n;','if 1u32==1i32{}','if true<false{}','if "a"<"b"{}','if 1u32<2u32<3u32{}','let n=0b2u32;','let n=0o8u32;','let n=0x_ u32;','let n=1u32suffix;','let n=1_u32_;',"let c='1';"];
 for(const body of variants)rejects(main(body+sink));
 for(const source of ['use ::std::string::String as u32;'+main('let n:u32=1u32;'+sink),'async '+main('let n=1u32;'+sink),"fn helper<'a>(){}"+main('let n=1u32;'+sink)])rejects(source);
});
test("integer branch pruning cannot hide dormant type, ownership, mutation or unsupported-body failures",()=>{
 for(const source of [main(`if 1u32==1u32{${sink}}else{let bad=-1u32;}`),'fn dormant(n:u32){let bad:i32=n;}'+main(sink),main('let s=::std::string::String::from("inert");let moved=s;if 1u32<0u32{::std::println!("{}",s);}'+sink),main('let n=1u32;n=2u32;'+sink),main('let n=if true{1u32}else{1i32};'+sink),main(`if 1u32==0u32{unknown();}${sink}`)])rejects(source);
});
test("integer-looking comments and strings do not become tokens, facts or literal-budget work",()=>{
 const comment=main('// '+"9".repeat(1000)+'u128\n'+sink);assert.equal(inspect("main.rs",comment).matches.length,1);
 const literal=main('let example="9007199254740993u64 < 1u64";::std::println!("{}",example);');assert.equal(inspect("main.rs",literal).matches.length,0);
 const diag=inspectRustSources({"main.rs":main('let n=1;'+sink)});assert.deepEqual(diag.coverage.reasonCounts,{"unsupported-integer-type":1});assert.deepEqual(publicRustSourceCoverage(diag.coverage).reasonCounts,diag.coverage.reasonCounts);
});
test("integer guards connect existing file/Command flow with unchanged original Jev text and installation holds",async t=>{
 const root=await fs.mkdtemp(path.join(os.tmpdir(),"pkgxray-rust-integer-"));t.after(()=>fs.rm(root,{recursive:true,force:true}));await fs.mkdir(path.join(root,"src"));
 await fs.writeFile(path.join(root,"Cargo.toml"),'[package]\nname="authored-integer-flow"\nversion="1.0.0"\n');
 const source=main('let limit=9007199254740993u64;let text=::std::fs::read_to_string("authored-not-opened.txt").unwrap();if limit>9007199254740992u64{::std::process::Command::new("authored-never-launched").arg(text).status();}');await fs.writeFile(path.join(root,"src/main.rs"),source);
 const deny=()=>assert.fail("network requested"),options={vulnerabilityCheck:false},plain=await scanLocalSurface("rust-go",root,options),preview=await scanLocalSurface("rust-go",root,{...options,jevReview:"preview",jevOptions:{apiKey:"",request:deny}});
 assert.equal(plain.report.findings.filter(f=>f.category==="rust-source-command-argument-launch-request").length,1);assert.equal(plain.sourceCoverage.rustSourceSignals.sourceFacts,1);assert.equal(plain.sourceCoverage.rustSourceSignals.filesSupportedSemantically,1);assert.equal(plain.sourceFiles['src/main.rs'],source);
 assert.deepEqual(preview.report,plain.report);assert.deepEqual(preview.sourceCoverage,plain.sourceCoverage);assert.deepEqual(preview.assessment.authorization,plain.assessment.authorization);assert.equal(plain.report.verdict,"review");assert.equal(preview.allowed,false);assert.equal(preview.installationApproval,false);assert.ok(preview.assessment.authorization.mandatoryHoldReasons.includes("unsupported-behavior"));
 const excerpts=preview.jevReview.request.state.excerpts.filter(e=>e.file==="src/main.rs");assert.ok(excerpts.length);for(const e of excerpts)assert.equal(e.text,source.slice(e.startOffset,e.endOffset));
 const safe=publicSurfaceResult(preview);assert.ok(!JSON.stringify(safe).includes('authored-never-launched'));assert.equal(safe.sourceCoverage.rustSourceSignals.sourceFacts,1);
});

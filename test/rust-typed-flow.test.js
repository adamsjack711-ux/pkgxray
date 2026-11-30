"use strict";
const test=require("node:test"),assert=require("node:assert/strict"),fs=require("node:fs"),fsp=require("node:fs/promises"),os=require("node:os"),path=require("node:path"),crypto=require("node:crypto");
const{inspectRustSource:inspect,inspectRustSources,publicRustSourceCoverage,LIMITS}=require("../src/rust-source-signals");
const{scanRustGo}=require("../src/rust-go-scan");
const{authorizationFor}=require("../src/approval-policy");
const sha=text=>crypto.createHash("sha256").update(text).digest("hex");
const target="/inert-fixture/.aws/credentials";
const read=pathname=>`::std::fs::read_to_string(${JSON.stringify(pathname)})`;
const source=body=>`fn main() { ${body} }`;
const fileSource=source(`let pending = ${read(target)}; let contents = pending.expect("inert fixture only"); let output = contents; ::std::println!("{}", output);`);
const env="::std::env::vars_os()";
const collect=".collect::<::std::vec::Vec<_>>()";
const check=text=>inspect("src/main.rs",text);

test("typed file Result/String and environment iterator/vector move aliases preserve exact source origins",()=>{
 for(const text of [fileSource,source(`::std::println!("{}", ${read(target)}.unwrap());`),source(`::std::println!("{:?}", ${read(target)}.expect("inert"));`),source(`let name = ${JSON.stringify(target)}; let copy = name; let pending = ::std::fs::read_to_string(copy); let moved = pending; let contents = moved.unwrap(); let alias = contents; ::std::println!("{}", alias);`)]){
  const result=check(text);assert.equal(result.status,"matched");assert.equal(result.matches.length,1);assert.equal(result.matches[0].sourceKind,"stdlib-file-text");assert.equal(result.matches[0].pathnameSha256,sha(target));assert.ok(!JSON.stringify(result).includes(target));
 }
 for(const text of [source(`let iterator = ${env}; let other = iterator; let collected = other${collect}; let alias = collected; ::std::println!("{:?}", alias);`),source(`let iterator = ${env}; ::std::println!("{:?}", iterator${collect});`)]){
  const result=check(text);assert.equal(result.status,"matched");assert.equal(result.matches[0].sourceKind,undefined);
 }
});
test("constant replacement and independent source neighbors do not confuse co-location with file output",()=>{
 for(const body of [`let input = ${read(target)}.unwrap(); let output = "[redacted]"; ::std::println!("{}", output);`,`let input = ${read(target)}.expect("inert"); let output = "public diagnostic"; let alias = output; ::std::println!("{:?}", alias);`,`::std::println!("{}", "inert literal only");`]){
  const result=check(source(body));assert.equal(result.status,"analyzed");assert.deepEqual(result.matches,[]);
 }
 const publicPath="public/fixture-readme.txt";
 const result=check(source(`let unused = ${read(target)}.unwrap(); let output = ${read(publicPath)}.unwrap(); ::std::println!("{}", output);`));
 assert.equal(result.status,"matched");assert.equal(result.matches[0].pathnameSha256,sha(publicPath));assert.notEqual(result.matches[0].pathnameSha256,sha(target));
 // A public diagnostic uses the same generic fact, without a credential label.
 assert.equal(result.matches[0].sourceKind,"stdlib-file-text");
});
test("owned Result/String/iterator/vector moves reject use-after-move and shadowing for the whole file",()=>{
 for(const body of [
 `let first = ${read(target)}.unwrap(); let second = first; ::std::println!("{}", first);`,
 `let first = ${read(target)}.unwrap(); let second = first; let third = first; ::std::println!("{}", second);`,
 `let pending = ${read(target)}; let first = pending.unwrap(); let second = pending.expect("inert"); ::std::println!("{}", first);`,
 `let pending = ${read(target)}; let moved = pending; ::std::println!("{}", pending.unwrap());`,
 `let iterator = ${env}; let moved = iterator; ::std::println!("{:?}", iterator${collect});`,
 `let original = ${env}${collect}; let moved = original; ::std::println!("{:?}", original);`,
 `let input = ${read(target)}.unwrap(); let input = "replacement"; ::std::println!("{}", input);`,
 `let mut input = ${read(target)}.unwrap(); ::std::println!("{}", input);`
 ])assert.equal(check(source(body)).status,"abstained",body);
 // The path literal has type &str (Copy), so repeated path uses remain valid.
 assert.equal(check(source(`let name = "inert.txt"; let alias = name; let unused = ::std::fs::read_to_string(name); ::std::println!("{}", ::std::fs::read_to_string(alias).unwrap());`)).status,"matched");
});
test("type, signature, path and method neighbors abstain instead of inferring unsupported Rust behavior",()=>{
 for(const body of [
 `::std::println!("{}", ${env}${collect});`, `::std::println!("{:?}", ${env});`,
 `::std::println!("{}", ${read(target)});`, `::std::println!("{:?}", ${read(target)});`,
 `::std::println!("{}", ${read(target)}.expect());`, `::std::println!("{}", ${read(target)}.expect(unknown));`,
 `::std::println!("{}", ${read(target)}.unwrap("inert"));`, `::std::println!("{}", ${read(target)}.unwrap_or_default());`,
 `let input = ${read(target)}.unwrap(); ::std::println!("{}", input.clone());`,
 `let input = ${read(target)}.unwrap(); ::std::println!("{}", input.replace("secret", "redacted"));`,
 `let input = ${read(target)}.unwrap(); ::std::println!("{}", ::std::fs::read_to_string(input).unwrap());`,
 `::std::println!("{}", ${read("")}.unwrap());`, `::std::println!("{}", ${read("a\nb")}.unwrap());`,
 `::std::println!("{}", ::std::fs::read_to_string(host_variable).unwrap());`,
 `::std::println!("{}", ::std::fs::read_to_string("inert", "extra").unwrap());`,
 `::std::println!("{}", ::std::fs::read("inert").unwrap());`,
 `::std::println!("{}", "inert", "extra");`
 ])assert.equal(check(source(body)).status,"abstained",body);
 for(const text of [fileSource.replace("fn main()", "fn main() -> ()"),fileSource.replace("fn main", "async fn main"),fileSource.replace("::std::fs", "fs"),"use other as std; "+fileSource,fileSource+" fn unused() {}",fileSource.replace("let pending", "unknown(); let pending"),fileSource.replace("let pending", "if false { let pending")+"}"]){assert.equal(check(text).status,"abstained",text);}
});
test("new typed statement budget and analyzed coverage are additive with unknown historical values",()=>{
 const aliases=count=>{let text=`let value0 = ${read(target)}.unwrap();`;for(let i=1;i<count;i++)text+=`let value${i} = value${i-1};`;return source(text+`::std::println!("{}", value${count-1});`);};
 assert.equal(check(aliases(LIMITS.maxStatements-1)).status,"matched");assert.equal(check(aliases(LIMITS.maxStatements)).status,"budget");
 const coverage=inspectRustSources({"a.rs":fileSource,"b.rs":source('::std::println!("{}", "redacted");'),"c.rs":"unknown"},new Set(["a.rs"])).coverage;
 assert.equal(coverage.statusCounts.analyzed,1);assert.equal(coverage.statusCounts.matched,0);assert.equal(coverage.statusCounts.abstained,1);assert.equal(coverage.truncatedFilesExcluded,1);assert.equal(coverage.complete,false);
 const{analyzed,...historical}=coverage.statusCounts;const safe=publicRustSourceCoverage({...coverage,scope:"rust-whole-environment-stdlib-debug-stdout-literal-subset",statusCounts:historical});assert.equal(safe.statusCounts.analyzed,null);assert.equal(safe.scope,"rust-whole-environment-stdlib-debug-stdout-literal-subset");
 for(const value of [-1,129,"private-source-value",{}]){const projected=publicRustSourceCoverage({...coverage,statusCounts:{...coverage.statusCounts,analyzed:value}});assert.equal(projected.statusCounts.analyzed,null);assert.ok(!JSON.stringify(projected).includes("private-source-value"));}
});
test("typed read recognition never opens the referenced file or expands host environment",()=>{
 const saved=[],oldEnv=process.env;
 for(const[module,keys]of[[fs,["openSync","readFileSync","statSync","lstatSync","realpathSync"]],[fsp,["open","readFile","stat","lstat","realpath"]],[require("node:child_process"),["spawn","spawnSync","exec","execSync","execFile","execFileSync"]]])for(const key of keys){saved.push([module,key,module[key]]);module[key]=()=>assert.fail("typed source inspection attempted target I/O");}
 process.env=new Proxy(oldEnv,{get(object,key){if(key==="INERT_FILE_PATH")assert.fail("host environment expanded");return Reflect.get(object,key);}});
 try{assert.equal(check(fileSource).status,"matched");assert.equal(check(source('::std::println!("{}", ::std::env::var("INERT_FILE_PATH").unwrap());')).status,"abstained");}finally{process.env=oldEnv;for(const[module,key,value]of saved)module[key]=value;}
});
test("local file stdout facts and constant replacement preserve REVIEW, Jev original-only selection and authorization",async t=>{
 const root=await fsp.mkdtemp(path.join(os.tmpdir(),"pkgxray-rust-typed-flow-"));t.after(()=>fsp.rm(root,{recursive:true,force:true}));
 await fsp.writeFile(path.join(root,"Cargo.toml"),'[package]\nname="inert-typed-flow"\nversion="1.0.0"\n');await fsp.writeFile(path.join(root,"main.rs"),fileSource);
 const noRequest=()=>assert.fail("typed source inspection attempted network");const options={vulnerabilityCheck:false,osvRequest:noRequest,jevOptions:{apiKey:"",request:noRequest}};
 const plain=await scanRustGo(root,options),preview=await scanRustGo(root,{...options,jevReview:"preview"});
 assert.equal(plain.report.verdict,"review");assert.equal(plain.installationApproval,false);assert.ok(!plain.report.findings.some(f=>["high","critical"].includes(f.severity)));
 const facts=plain.report.findings.filter(f=>f.category==="rust-file-stdout");assert.equal(facts.length,1);assert.equal(facts[0].severity,"medium");assert.equal(facts[0].sourceOriginKind,"stdlib-file-text");assert.equal(facts[0].pathnameSha256,sha(target));assert.ok(!JSON.stringify(facts).includes(target));
 assert.deepEqual(preview.report,plain.report);assert.deepEqual(authorizationFor(preview.report,{sourceCoverage:preview.sourceCoverage}),authorizationFor(plain.report,{sourceCoverage:plain.sourceCoverage}));assert.equal(preview.installationApproval,false);assert.equal(preview.jevReview.status,"preview");assert.ok(preview.jevReview.request.state.excerpts.some(x=>x.text===fileSource));
 const safe=require("../src/surface-scans").publicSurfaceResult(preview);assert.ok(!JSON.stringify(safe).includes(target));assert.equal(safe.sourceCoverage.rustSourceSignals.statusCounts.matched,1);
 await fsp.writeFile(path.join(root,"main.rs"),source(`let input=${read(target)}.unwrap(); let output="[redacted]"; ::std::println!("{}", output);`));
 const redacted=await scanRustGo(root,options);assert.equal(redacted.report.verdict,"review");assert.equal(redacted.sourceCoverage.rustSourceSignals.statusCounts.analyzed,1);assert.ok(!redacted.report.findings.some(f=>f.category==="rust-file-stdout"));
 await fsp.writeFile(path.join(root,"main.rs"),fileSource+" ".repeat(1000)+" fn uninspected() {}");const truncated=await scanRustGo(root,{...options,maxFileBytes:Buffer.byteLength(fileSource)});assert.equal(truncated.sourceCoverage.rustSourceSignals.truncatedFilesExcluded,1);assert.ok(!truncated.report.findings.some(f=>f.category==="rust-file-stdout"));
});
test("verified inert Cargo artifact file reads join the same typed source flow without physical target I/O",async t=>{
 const fixture=await require("./helpers/cargo-fixture").crate(t,{files:{"src/main.rs":fileSource}});const root=await fsp.mkdtemp(path.join(os.tmpdir(),"pkgxray-rust-typed-artifact-"));t.after(()=>fsp.rm(root,{recursive:true,force:true}));
 await fsp.writeFile(path.join(root,"Cargo.lock"),`version=4\n[[package]]\nname="${fixture.dep.name}"\nversion="${fixture.dep.version}"\nsource="${fixture.dep.source}"\nchecksum="${fixture.dep.checksum}"\n`);
 const options={vulnerabilityCheck:false,verifyArtifacts:true,artifactOptions:{downloadFile:fixture.downloadFile},jevOptions:{apiKey:"",request:()=>assert.fail("artifact preview requested network")}};
 const result=await scanRustGo(path.join(root,"Cargo.lock"),options);assert.equal(result.report.verdict,"review");const facts=result.report.findings.filter(f=>f.category==="rust-file-stdout");assert.equal(facts.length,1);assert.equal(facts[0].file,"cargo/sample@1.2.3/src/main.rs");assert.equal(result.installationApproval,false);assert.equal(result.sourceCoverage.rustSourceSignals.statusCounts.matched,1);
 const preview=await scanRustGo(path.join(root,"Cargo.lock"),{...options,jevReview:"preview"});assert.deepEqual(preview.report,result.report);assert.deepEqual(authorizationFor(preview.report,{sourceCoverage:preview.sourceCoverage}),authorizationFor(result.report,{sourceCoverage:result.sourceCoverage}));assert.ok(preview.jevReview.request.state.excerpts.some(x=>x.text===fileSource));assert.equal(preview.installationApproval,false);
});

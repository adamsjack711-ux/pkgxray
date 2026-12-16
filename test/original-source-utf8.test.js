"use strict";
const test=require("node:test"),assert=require("node:assert/strict"),fs=require("node:fs/promises"),os=require("node:os"),path=require("node:path"),crypto=require("node:crypto");
const {decodeOriginalSourceUtf8}=require("../src/original-source-utf8");
const {scanRustGo}=require("../src/rust-go-scan"),{scanGithubActions}=require("../src/actions-scan");
const {authorizationFor}=require("../src/approval-policy");
const {gitProofFixture}=require("./helpers/git-proof-fixture");
const sha=bytes=>crypto.createHash("sha256").update(bytes).digest("hex");
async function fixture(t,files){const root=await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(),"pkgxray-original-utf8-")));t.after(()=>fs.rm(root,{recursive:true,force:true}));for(const[file,bytes]of Object.entries(files)){await fs.mkdir(path.dirname(path.join(root,file)),{recursive:true});await fs.writeFile(path.join(root,file),bytes);}return root;}
const previewOptions={apiKey:"",request:()=>assert.fail("no live model transport")};
function exactSources(result,files){for(const[file,bytes]of Object.entries(files)){const raw=Buffer.from(bytes);assert.ok(Buffer.from(result.sourceFiles[file],"utf8").equals(raw),file);assert.equal(sha(result.sourceFiles[file]),sha(raw),file);}}
function originalExcerpts(result,files){const excerpts=result.jevReview.request.state.excerpts;for(const excerpt of excerpts){const original=decodeOriginalSourceUtf8(Buffer.from(files[excerpt.file]));assert.equal(excerpt.text,original.slice(excerpt.startOffset,excerpt.endOffset));}return excerpts;}
test("original source UTF-8 codec preserves BOM and exact bytes while malformed encodings remain rejected",()=>{
 for(const text of ["","\ufeff","\ufeff// inert unicode π 😀\r\n","inert\ufeffmiddle\n"]){const bytes=Buffer.from(text);assert.equal(decodeOriginalSourceUtf8(bytes),text);assert.ok(Buffer.from(decodeOriginalSourceUtf8(bytes)).equals(bytes));}
 for(const bytes of [Buffer.from([0xef,0xbb]),Buffer.from([0xc0,0x80]),Buffer.from([0xed,0xa0,0x80]),Buffer.from([0xff])])assert.throws(()=>decodeOriginalSourceUtf8(bytes));
});
test("Rust local BOM manifest and library retain original hashes and Jev slices with strict semantic abstention",async t=>{
 const manifest='[package]\nname="inert-bom"\nversion="1.0.0"\n[lib]\nproc-macro=true\n';
 const library='extern crate proc_macro; #[proc_macro] pub fn inert(input: ::proc_macro::TokenStream) -> ::proc_macro::TokenStream { let pending = ::std::fs::read_to_string("inert-public-config.txt"); let text = pending.expect("inert"); let output = text; ::std::println!("{}", output); input }\n';
 const control=await scanRustGo(await fixture(t,{"Cargo.toml":manifest,"src/lib.rs":library}),{vulnerabilityCheck:false});assert.ok(control.report.findings.some(finding=>finding.category==="rust-file-stdout"&&finding.declaredSourceRole==="cargo-proc-macro-function"));
 for(const manifestBom of [false,true]){
  const files={"Cargo.toml":(manifestBom?"\ufeff":"")+manifest,"src/lib.rs":"\ufeff"+library},root=await fixture(t,files),options={vulnerabilityCheck:false};
  const plain=await scanRustGo(root,options),preview=await scanRustGo(root,{...options,jevReview:"preview",jevOptions:previewOptions});
  exactSources(plain,files);assert.equal(plain.sourceCoverage.cargoSourceRoles.manifestSHA256,sha(files["Cargo.toml"]));assert.equal(plain.sourceCoverage.cargoSourceRoles.manifestTextSHA256,sha(files["Cargo.toml"]));
  if(!manifestBom){const role=plain.sourceCoverage.cargoSourceRoles.references.find(ref=>ref.role==="cargo-proc-macro-function");assert.equal(role.capturedSHA256,sha(files["src/lib.rs"]));assert.equal(role.capturedBytes,Buffer.byteLength(files["src/lib.rs"]));assert.equal(role.flowStatus,"abstained");}
  assert.ok(!plain.report.findings.some(finding=>finding.declaredSourceRole));assert.equal(plain.sourceCoverage.scannedBytes,Object.values(files).reduce((sum,text)=>sum+Buffer.byteLength(text),0));
  assert.deepEqual(preview.report,plain.report);assert.deepEqual(authorizationFor(preview.report,{sourceCoverage:preview.sourceCoverage}),authorizationFor(plain.report,{sourceCoverage:plain.sourceCoverage}));assert.equal(preview.installationApproval,false);
  const excerpts=originalExcerpts(preview,files);for(const file of Object.keys(files))assert.ok(excerpts.some(excerpt=>excerpt.file===file&&excerpt.startOffset===0&&excerpt.text===files[file]),file);
 }
});
test("Actions BOM workflow and helper snapshots preserve raw proof identity and original-only preview",async t=>{
 const workflow="jobs:\n  inert:\n    steps:\n      - uses: actions/github-script@v7\n        with:\n          script: require('${{ github.workspace }}/sample-tools/inert.cjs')\n",helper="\ufeff// original inert BOM helper\nmodule.exports=1;\n";
 for(const workflowBom of [false,true]){
  const all={".github/workflows/inert.yml":(workflowBom?"\ufeff":"")+workflow,"sample-tools/inert.cjs":helper},root=await fixture(t,all),proof=gitProofFixture(all),options={expectedGitRevision:proof.expectedRevision,gitObjectProof:proof.proof};
  const plain=await scanGithubActions(root,options),preview=await scanGithubActions(root,{...options,jevReview:"preview",jevOptions:previewOptions}),selected=Object.fromEntries(Object.keys(plain.sourceFiles).map(file=>[file,all[file]]));
  exactSources(plain,selected);assert.equal(plain.sourceCoverage.gitObjectIntegrity.selectedPathsVerified,true);assert.deepEqual(plain.sourceCoverage.runtimeFiles,[]);assert.equal(plain.sourceCoverage.actionInputFlows.factCount,0);
  if(workflowBom)assert.equal(Object.hasOwn(plain.sourceFiles,"sample-tools/inert.cjs"),false);else assert.equal(plain.sourceFiles["sample-tools/inert.cjs"],helper);
  assert.deepEqual(preview.report,plain.report);assert.deepEqual(preview.assessment,plain.assessment);assert.equal(preview.allowed,false);
  const excerpts=originalExcerpts(preview,selected);for(const file of Object.keys(selected))assert.ok(excerpts.some(excerpt=>excerpt.file===file&&excerpt.startOffset===0&&excerpt.text===selected[file]),file);
 }
});

test("Actions local entrypoint and independently imported BOM helper retain exact selected proof bytes",async t=>{
 const files={"action.yml":"name: inert original source\ninputs:\n  payload:\n    default: inert\nruns:\n  using: node20\n  main: main.cjs\n","main.cjs":"\ufeffconst cp=require('node:child_process');const forward=require('./helper.cjs');cp.exec(forward(process.env.INPUT_PAYLOAD));\n","helper.cjs":"\ufeff// original inert import\nmodule.exports=function(value){return value;};\n"},root=await fixture(t,files),proof=gitProofFixture(files),options={sourceContext:"action-repository",expectedActionGitRevision:proof.expectedRevision,actionGitObjectProof:proof.proof,expectedGitRevision:proof.expectedRevision,gitObjectProof:proof.proof};
 const plain=await scanGithubActions(root,options),preview=await scanGithubActions(root,{...options,jevReview:"preview",jevOptions:previewOptions});
 exactSources(plain,files);assert.equal(plain.sourceCoverage.actionInputIntegrity.selectedPathsVerified,true);assert.equal(plain.sourceCoverage.actionInputIntegrity.selectedPathCount,3);assert.equal(plain.sourceCoverage.actionInputIntegrity.importFiles,1);assert.equal(plain.sourceCoverage.gitObjectIntegrity.selectedPathCount,3);
 assert.deepEqual(plain.sourceCoverage.runtimeFiles,["main.cjs"]);assert.equal(plain.sourceCoverage.actionInputFlows.factCount,1);assert.equal(plain.sourceCoverage.actionInputFlows.filesParsed,2);const fact=plain.report.findings.find(finding=>finding.category==="actions-declared-input-flow");assert.ok(fact.snippet.includes("sink shell-command; origin caller-unknown"));
 assert.deepEqual(preview.report,plain.report);assert.deepEqual(preview.assessment,plain.assessment);assert.equal(preview.allowed,false);for(const excerpt of originalExcerpts(preview,files))assert.equal(excerpt.text,files[excerpt.file].slice(excerpt.startOffset,excerpt.endOffset));
 for(const file of["main.cjs","helper.cjs"])assert.ok(preview.jevReview.request.state.excerpts.some(excerpt=>excerpt.file===file&&excerpt.startOffset===0&&excerpt.text===files[file]),file);
});

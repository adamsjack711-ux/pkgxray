"use strict";
const test=require("node:test"),assert=require("node:assert/strict"),fs=require("node:fs/promises"),os=require("node:os"),path=require("node:path");
const {workflowWorkspaceHelpers}=require("../src/actions-workspace-scripts");
const {scanGithubActions}=require("../src/actions-scan");
const helper="sample-tools/inert-unit.cjs",anchor="${{ github.workspace }}/";
function workflow(script,uses="actions/github-script@v7") {return `jobs:\n  inert:\n    steps:\n      - uses: ${uses}\n        with:\n          script: |\n${script.split("\n").map(line=>"            "+line).join("\n")}\n`;}
async function fixture(t,files) {const root=await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(),"pkgxray-workspace-helper-")));t.after(()=>fs.rm(root,{recursive:true,force:true}));for(const[file,text]of Object.entries(files)){await fs.mkdir(path.dirname(path.join(root,file)),{recursive:true});await fs.writeFile(path.join(root,file),text);}return root;}
test("unrelated scalar lists retain exact helper evidence and shared Jev/collector bounds",async t=>{
 const text="envelope:\n  dependencies:\n    - alpha_item\n    - beta_item\n"+workflow("require('"+anchor+helper+"');"),original="// original inert helper\nmodule.exports=1;\n";
 const root=await fixture(t,{".github/workflows/inert.yml":text,[helper]:original});
 const plain=await scanGithubActions(root),preview=await scanGithubActions(root,{jevReview:"preview",jevOptions:{apiKey:"",request:()=>assert.fail("no model transport")}});
 assert.equal(plain.sourceFiles[".github/workflows/inert.yml"],text);assert.equal(plain.sourceFiles[helper],original);
 assert.deepEqual(plain.sourceCoverage.runtimeFiles,[]);assert.equal(plain.sourceCoverage.actionInputFlows.factCount,0);assert.equal(plain.sourceCoverage.shellStages.filesReadForSignals,0);
 assert.deepEqual(preview.report,plain.report);assert.deepEqual(preview.sourceCoverage,plain.sourceCoverage);assert.deepEqual(preview.assessment.authorization,plain.assessment.authorization);assert.equal(preview.allowed,false);
 assert.ok(preview.jevReview.request.state.excerpts.some(excerpt=>excerpt.file===helper&&excerpt.text===original));
 const limited=await scanGithubActions(root,{maxFiles:1});assert.ok(!Object.hasOwn(limited.sourceFiles,helper));assert.ok(limited.sourceCoverage.localReferences.some(ref=>ref.status==="omitted"));
});
test("recognized adapter collects only anchored literal CommonJS candidates",()=>{
 for(const quote of ["'",'"',"`"])assert.deepEqual(workflowWorkspaceHelpers(workflow(`require(${quote}${anchor}${helper}${quote});`)).map(ref=>ref.target),[helper]);
 const negatives=[`// require('${anchor}${helper}')`,`const x = "require('${anchor}${helper}')";`,`require('./${helper}')`,`require('pkg-helper')`,`require('${anchor}../inert.cjs')`,`require('${anchor}a/../../inert.cjs')`,`require('${anchor}a\\\\b.cjs')`,`require('${anchor}a.sh')`,`require('${anchor}.env.cjs')`,`require('${anchor}.ssh/inert.cjs')`,`require('${anchor}credentials.js')`,`require('${anchor}node_modules/inert.cjs')`,`for(require of loaders){};require('${anchor}${helper}')`,`require('${anchor}${helper}', {})`,`require(prefix + '${helper}')`,`require(\`${anchor}\${name}.cjs\`)`,`require('${'${{ github.action_path }}/'}${helper}')`,`const require=()=>{}; require('${anchor}${helper}')`,`function f(require){require('${anchor}${helper}')}`,`const {require}=loader; require('${anchor}${helper}')`,`try{}catch(require){require('${anchor}${helper}')}`,`require = loader; require('${anchor}${helper}')`,`const requireAlias=require; requireAlias('${anchor}${helper}')`,`require?.('${anchor}${helper}')`];
 for(const script of negatives)assert.deepEqual(workflowWorkspaceHelpers(workflow(script)),[],script);
 assert.deepEqual(workflowWorkspaceHelpers(workflow(`require('${anchor}${helper}')`,"other/github-script@v7")),[]);
 assert.deepEqual(workflowWorkspaceHelpers(workflow(" ".repeat(16385)+`require('${anchor}${helper}')`)),[]);
 assert.deepEqual(workflowWorkspaceHelpers(workflow("[".repeat(130)+`require('${anchor}${helper}')`+"]".repeat(130))),[]);
 assert.deepEqual(workflowWorkspaceHelpers(workflow(`require('PKGXRAY_WORKSPACE_LITERAL/${helper}')`)),[]);
 for(const modified of [workflow(`require('${anchor}${helper}')`).replace("script: |","other: |"),workflow(`require('${anchor}${helper}')`).replace("with:\n","with:\n          script: ignored\n"),workflow(`require('${anchor}${helper}')`).replace("jobs:\n","jobs: {}\njobs:\n")])assert.deepEqual(workflowWorkspaceHelpers(modified),[]);
});
test("workspace helper remains original-only Jev text context with static parity and no live transport",async t=>{
 const original="// inert original helper marker\nmodule.exports = 1;\n",root=await fixture(t,{".github/workflows/inert.yml":workflow(`require('${anchor}${helper}')`),[helper]:original});
 const plain=await scanGithubActions(root),preview=await scanGithubActions(root,{jevReview:"preview",jevOptions:{apiKey:"",request:()=>assert.fail("no model transport")}});
 assert.equal(plain.sourceFiles[helper],original);assert.deepEqual(plain.sourceCoverage.runtimeFiles,[]);assert.ok(plain.sourceCoverage.localReferences.some(ref=>ref.kind==="workflow-context-script"&&ref.status==="collected"));
 assert.deepEqual(preview.report,plain.report);assert.deepEqual(preview.assessment,plain.assessment);assert.equal(preview.allowed,false);assert.equal(preview.jevReview.status,"preview");assert.ok(preview.jevReview.request.state.excerpts.some(excerpt=>excerpt.file===helper&&excerpt.text===original));
 const remote=await fixture(t,{"action.yml":"name: inert\nruns:\n  using: composite\n  steps:\n    - uses: actions/github-script@v7\n      with:\n        script: require('"+anchor+helper+"')\n",[helper]:original});
 assert.ok(!Object.hasOwn((await scanGithubActions(remote,{sourceContext:"action-repository"})).sourceFiles,helper));
});
test("helpers share safe readers and source/reference budgets",async t=>{
 for(const variant of ["symlink","hardlink","oversized","aggregate","files","references"]){
  const root=await fixture(t,{".github/workflows/inert.yml":workflow(`require('${anchor}${helper}')`),[helper]:"module.exports=1;\n"}),target=path.join(root,helper),options={};
  if(variant==="symlink"||variant==="hardlink"){const outside=await fixture(t,{"inert.cjs":"// outside inert marker"});await fs.unlink(target);await fs[variant==="symlink"?"symlink":"link"](path.join(outside,"inert.cjs"),target);}
  if(variant==="oversized")await fs.writeFile(target," ".repeat(262145));
  if(variant==="aggregate")options.maxTotalBytes=Buffer.byteLength(workflow(`require('${anchor}${helper}')`));
  if(variant==="files")options.maxFiles=1;
  if(variant==="references") {options.maxLocalReferences=1;await fs.writeFile(path.join(root,".github/workflows/inert.yml"),workflow(`require('${anchor}${helper}'); require('${anchor}sample-tools/second.cjs');`));await fs.writeFile(path.join(root,"sample-tools/second.cjs"),"module.exports=2;");}
  const result=await scanGithubActions(root,options);
  if(variant==="references"){assert.equal(result.sourceCoverage.localReferences.length,1);assert.equal([helper,"sample-tools/second.cjs"].filter(file=>Object.hasOwn(result.sourceFiles,file)).length,1);}
  else {assert.ok(!Object.hasOwn(result.sourceFiles,helper),variant);assert.ok(result.sourceCoverage.localReferences.some(ref=>ref.status==="omitted"),variant);}
 }
});
test("independent runtime role survives helper discovery in either workflow order",async t=>{
 for(const reversed of [false,true]){
  const helperStep=`      - uses: actions/github-script@v7\n        with:\n          script: require('${anchor}${helper}')\n`,local="      - uses: ./local\n",text="jobs:\n  inert:\n    steps:\n"+(reversed?local+helperStep:helperStep+local);
  const root=await fixture(t,{".github/workflows/inert.yml":text,"local/action.yml":"name: inert\nruns:\n  using: node20\n  main: ../"+helper+"\n",[helper]:"module.exports=1;\n"});
  // Escaping action entrypoints remain unsupported; use a root action's explicit source instead.
  await fs.writeFile(path.join(root,"action.yml"),"name: inert\nruns:\n  using: node20\n  main: "+helper+"\n");
  const result=await scanGithubActions(root);assert.ok(result.sourceCoverage.runtimeFiles.includes(helper));
 }
});

test("unrelated opaque flow sequence admits original helper context without runtime or input authority",async t=>{
 const original="// inert original helper behind unrelated flow-sequence metadata\nmodule.exports=1;\n",text="envelope:\n  marker: [sample_flag]\n"+workflow(`require('${anchor}${helper}')`),root=await fixture(t,{".github/workflows/inert.yml":text,[helper]:original});
 const plain=await scanGithubActions(root),preview=await scanGithubActions(root,{jevReview:"preview",jevOptions:{apiKey:"",request:()=>assert.fail("no live transport")}});
 assert.equal(plain.sourceFiles[helper],original);assert.deepEqual(plain.sourceCoverage.runtimeFiles,[]);assert.equal(plain.sourceCoverage.actionInputFlows.factCount,0);assert.equal(plain.sourceCoverage.actionInputFlows.capturedImportFiles,0);assert.equal(plain.sourceCoverage.shellStages.filesReadForSignals,0);
 assert.ok(plain.sourceCoverage.localReferences.some(ref=>ref.kind==="workflow-context-script"&&ref.status==="collected"));
 assert.deepEqual(preview.report,plain.report);assert.deepEqual(preview.assessment,plain.assessment);assert.equal(preview.allowed,false);assert.ok(preview.jevReview.request.state.excerpts.some(excerpt=>excerpt.file===helper&&excerpt.text===original));
});

test("literal chomping context preserves original Jev source, static policy and shared source budgets",async t=>{
 const original="// inert original helper for literal chomping context\nmodule.exports=1;\n",text="envelope:\n  marker: |-\n    sample_text\n"+workflow(`require('${anchor}${helper}')`).replace("script: |\n","script: |-\n"),root=await fixture(t,{".github/workflows/inert.yml":text,[helper]:original});
 const plain=await scanGithubActions(root),preview=await scanGithubActions(root,{jevReview:"preview",jevOptions:{apiKey:"",request:()=>assert.fail("no live model transport")}});
 assert.equal(plain.sourceFiles[".github/workflows/inert.yml"],text);assert.equal(plain.sourceFiles[helper],original);assert.deepEqual(plain.sourceCoverage.runtimeFiles,[]);assert.equal(plain.sourceCoverage.actionInputFlows.factCount,0);assert.equal(plain.sourceCoverage.shellStages.filesReadForSignals,0);
 assert.deepEqual(preview.report,plain.report);assert.deepEqual(preview.sourceCoverage,plain.sourceCoverage);assert.deepEqual(preview.assessment,plain.assessment);assert.equal(preview.allowed,false);
 for(const [file,source]of [[".github/workflows/inert.yml",text],[helper,original]])assert.ok(preview.jevReview.request.state.excerpts.some(excerpt=>excerpt.file===file&&excerpt.text===source),file);
 for(const options of [{maxFiles:1},{maxTotalBytes:Buffer.byteLength(text)}]){const bounded=await scanGithubActions(root,options);assert.ok(!Object.hasOwn(bounded.sourceFiles,helper));assert.ok(bounded.sourceCoverage.localReferences.some(ref=>ref.kind==="workflow-context-script"&&ref.status==="omitted"));assert.deepEqual(bounded.sourceCoverage.runtimeFiles,[]);assert.equal(bounded.allowed,false);}
});

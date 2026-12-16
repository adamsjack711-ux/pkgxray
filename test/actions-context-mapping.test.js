"use strict";
const test=require("node:test"),assert=require("node:assert/strict");
const {readActionsMappingSubset:strict,readActionsContextMappingSubset:context,inspectWorkflowFlow}=require("../src/actions-workflow-flows");
const {inspectWorkflowSecretFlow}=require("../src/actions-workflow-secret-flows");
const {workflowWorkspaceHelpers}=require("../src/actions-workspace-scripts");
const target="sample-tools/inert-unit.cjs",valid="jobs:\n  sample:\n    steps:\n      - uses: actions/github-script@v7\n        with:\n          script: require('${{ github.workspace }}/"+target+"')\n";
const envelope=value=>`envelope:\n  marker: ${value}\n`;
test("context reader preserves simple one-line flow sequences only as opaque nodes",()=>{
 for(const value of ["[sample_flag]","[]","[sample_flag, 12, true, sample/path]",'["sample, flag", \'sample \'\' flag\', "colon: [] # data"] # inert comment']){
  const text=envelope(value)+valid,root=context(text),node=root.get("envelope").children.get("marker");
  assert.equal(node.kind,"opaque");assert.equal(Object.hasOwn(node,"value"),false);assert.equal(node.children.size,0);
  assert.deepEqual(workflowWorkspaceHelpers(text).map(ref=>ref.target),[target]);
  assert.throws(()=>strict(text),error=>error.flowCode==="yaml-subset");
  assert.throws(()=>strict(text,true),error=>error.flowCode==="yaml-subset");
  assert.equal(inspectWorkflowFlow(".github/workflows/inert.yml",text).status,"abstained");
  assert.equal(inspectWorkflowSecretFlow(".github/workflows/inert.yml",text).status,"abstained");
 }
});
test("opaque arrays cannot establish helper ownership or turn marker data into fields",()=>{
 const texts=["jobs: [sample]\n","jobs:\n  sample: [steps]\n","jobs:\n  sample:\n    steps: [uses]\n",valid.replace("actions/github-script@v7","[sample_flag]"),valid.replace("        with:\n          script: require('${{ github.workspace }}/"+target+"')","        with: [script]"),valid.replace("script: require('${{ github.workspace }}/"+target+"')","script: [sample_flag]")];
 for(const text of texts){context(text);assert.deepEqual(workflowWorkspaceHelpers(text),[],text);}
 assert.deepEqual(workflowWorkspaceHelpers(envelope('["uses: actions/github-script@v7", "script: require(sample)"]')),[]);
 assert.deepEqual(workflowWorkspaceHelpers(envelope("[sample_flag] # uses: actions/github-script@v7\n# script: require(sample)")),[]);
});
test("malformed, nested, tagged, ambiguous and multiline sequence neighbors stay rejected",()=>{
 for(const value of ["[sample_flag","[[sample_flag]]","[sample_flag,]","[,sample_flag]","[sample_flag,,other]","[sample_flag other]","[sample: value]","[sample:value]","[!tag value]","[&anchor value]","[*anchor]","[---]","[...]","[sample_flag # ]","[sample_flag]# no boundary","[sample_flag] trailing",'["bad\\q"]',"['bad]",'["bad]',"[sample_flag\n    other]","[sample_flag]\n    child: marker"]){
  const text=envelope(value)+valid;assert.throws(()=>context(text),undefined,value);assert.deepEqual(workflowWorkspaceHelpers(text),[],value);
 }
 for(const prefix of ["envelope:\n  marker: [sample_flag]\n  marker: [other]\n","envelope: [sample_flag]\nenvelope: [other]\n","---\n","envelope: !tag [sample_flag]\n","envelope: &anchor [sample_flag]\n"]){
  assert.throws(()=>context(prefix+valid));assert.deepEqual(workflowWorkspaceHelpers(prefix+valid),[]);
 }
});
test("opaque sequences retain fixed atom, scalar, line, node and file ceilings without overrides",()=>{
 const values=["["+Array(65).fill("sample").join(",")+"]","["+"x".repeat(257)+"]","["+Array(64).fill("x".repeat(32)).join(",")+"]"];
 for(const value of values)assert.throws(()=>context(envelope(value)+valid,{maxNodes:Infinity,maxFileBytes:Infinity}));
 const many=Array.from({length:32},(_,index)=>`  marker${index}: [${Array(64).fill("sample").join(",")}]\n`).join("");
 assert.throws(()=>context("envelope:\n"+many+valid),error=>error.flowCode==="budget");
 assert.throws(()=>context("#"+"x".repeat(262144)+"\n"+valid),error=>error.flowCode==="budget");
});

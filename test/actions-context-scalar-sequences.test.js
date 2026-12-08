"use strict";
const test=require("node:test"),assert=require("node:assert/strict");
const {readActionsMappingSubset:strict,readActionsContextMappingSubset:context,inspectWorkflowFlow}=require("../src/actions-workflow-flows");
const {inspectWorkflowSecretFlow}=require("../src/actions-workflow-secret-flows");
const {workflowWorkspaceHelpers}=require("../src/actions-workspace-scripts");
const target="sample-tools/inert-unit.cjs",prefix="$"+"{{ github.workspace }}/";
const workflow="jobs:\n  sample:\n    steps:\n      - uses: actions/github-script@v7\n        with:\n          script: |-\n            require('"+prefix+target+"');\n";
test("scalar block lists remain opaque while unrelated helper ownership is retained",()=>{
 for(const item of ["alpha_item","'with: script'",'"uses: actions/github-script@v7"',"false","17","'v*'","-alpha","?alpha",":alpha","'- alpha'"]){
  const text="envelope:\n  dependencies:\n    - "+item+"\n    - beta_item\n"+workflow;
  const items=context(text).get("envelope").children.get("dependencies").children;
  assert.equal(items.length,2);for(const node of items){assert.equal(node.kind,"opaque");assert.equal(node.fields.size,0);assert.equal(node.value,undefined);}
  assert.deepEqual(workflowWorkspaceHelpers(text).map(ref=>ref.target),[target]);
  assert.throws(()=>strict(text),error=>error.flowCode==="yaml-subset");
  assert.equal(inspectWorkflowFlow(".github/workflows/inert.yml",text).status,"abstained");
  assert.equal(inspectWorkflowSecretFlow(".github/workflows/inert.yml",text).status,"abstained");
 }
});
test("scalar list data cannot establish mapping fields, nested script ownership or continuations",()=>{
 for(const text of [
  "jobs:\n  - sample\n",
  "jobs:\n  sample:\n    steps:\n      - 'uses: actions/github-script@v7'\n      - 'with: script'\n",
  "envelope:\n  dependencies:\n    - alpha_item\n      uses: actions/github-script@v7\n"+workflow,
  "envelope:\n  dependencies:\n    - 'alpha_item'\n      - beta_item\n"+workflow,
 ])assert.deepEqual(workflowWorkspaceHelpers(text),[]);
 for(const item of ["*alias","&anchor value","!tag value","[alpha, beta]","{alpha: beta}","|",">-","---","...","alpha: beta: gamma","'unterminated",'"bad\\q"',"- alpha","? alpha",": alpha","-","?",":","  - alpha"]){
  const text="envelope:\n  dependencies:\n    - "+item+"\n"+workflow;
  assert.throws(()=>context(text),undefined,item);assert.deepEqual(workflowWorkspaceHelpers(text),[],item);
 }
});
test("scalar items consume fixed node and item-size budgets without an option override",()=>{
 const largeItem="envelope:\n  dependencies:\n    - "+"x".repeat(257)+"\n"+workflow;
 assert.throws(()=>context(largeItem),error=>error.flowCode==="budget");
 const many="envelope:\n  dependencies:\n"+"    - alpha_item\n".repeat(2000)+workflow;
 assert.throws(()=>context(many,{maxNodes:Infinity}),error=>error.flowCode==="budget");
 assert.deepEqual(workflowWorkspaceHelpers(largeItem),[]);assert.deepEqual(workflowWorkspaceHelpers(many),[]);
});

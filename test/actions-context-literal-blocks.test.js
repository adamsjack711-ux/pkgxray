"use strict";
const test=require("node:test"),assert=require("node:assert/strict");
const {readActionsMappingSubset:strict,readActionsContextMappingSubset:context,inspectWorkflowFlow}=require("../src/actions-workflow-flows");
const {inspectWorkflowSecretFlow}=require("../src/actions-workflow-secret-flows");
const {workflowWorkspaceHelpers}=require("../src/actions-workspace-scripts");
const target="sample-tools/inert-unit.cjs",script=`require('${'${{ github.workspace }}/'}${target}');`;
const workflow=(header="|",body=script)=>"jobs:\n  sample:\n    steps:\n      - uses: actions/github-script@v7\n        with:\n          script: "+header+"\n"+body.split("\n").map(line=>"            "+line).join("\n")+"\n";
const blockValue=(text)=>context(text).get("marker").value;
test("context literal blocks infer indentation and apply exact strip, clip and keep semantics",()=>{
 for(const [body,values]of [
  ["  sample_text\n",["sample_text","sample_text\n","sample_text\n"]],
  ["  sample_text\n\n\n",["sample_text","sample_text\n","sample_text\n\n\n"]],
  ["  sample_text",["sample_text","sample_text","sample_text"]],
  ["\n  sample_text\n",["\nsample_text","\nsample_text\n","\nsample_text\n"]],
  ["  sample_text\n    indented\n",["sample_text\n  indented","sample_text\n  indented\n","sample_text\n  indented\n"]],
  ["  sample_text\n    \n",["sample_text\n  ","sample_text\n  \n","sample_text\n  \n"]],
  ["\n\n",["","","\n\n"]],
  ["",["","",""]]
 ])for(const [index,header]of ["|-","|","|+"].entries())assert.equal(blockValue(`marker: ${header}\n${body}`),values[index],header+JSON.stringify(body));
 assert.equal(blockValue("marker: |- # inert header comment\r\n  first\r\n  second\r\n"),"first\nsecond");
 // The strict reader's original bare-| representation remains unchanged.
 assert.equal(strict("marker: |\n  sample_text\n").get("marker").value,"  sample_text\n");
});
test("unrelated chomping blocks no longer discard otherwise valid helper context",()=>{
 for(const header of ["|","|-","|+","|- # inert comment","|+ # inert comment"]){
  const text=`envelope:\n  marker: ${header}\n    sample_text\n`+workflow();
  assert.deepEqual(workflowWorkspaceHelpers(text).map(ref=>ref.target),[target]);
  if(header.startsWith("|-")||header.startsWith("|+")){
   assert.throws(()=>strict(text),error=>error.flowCode==="yaml-subset");assert.equal(inspectWorkflowFlow(".github/workflows/inert.yml",text).status,"abstained");assert.equal(inspectWorkflowSecretFlow(".github/workflows/inert.yml",text).status,"abstained");
  }
 }
});
test("script chomping uses cooked JavaScript while block/comment data cannot invent ownership",()=>{
 for(const header of ["|","|-","|+"]){
  const text=workflow(header),step=context(text).get("jobs").children.get("sample").children.get("steps").children[0].fields;
  assert.equal(step.get("with").children.get("script").value,script+(header==="|-"?"":"\n"));assert.deepEqual(workflowWorkspaceHelpers(text).map(ref=>ref.target),[target]);
  assert.deepEqual(workflowWorkspaceHelpers(workflow(header,"// "+script)),[]);
  assert.deepEqual(workflowWorkspaceHelpers(workflow(header,`const example = ${JSON.stringify(script)};`)),[]);
 }
 const continued = "require('${{ github.workspace }}/sample-tools/" + "\\\n" + "inert-unit.cjs');";
 assert.deepEqual(workflowWorkspaceHelpers(workflow("|-",continued)).map(ref=>ref.target),[target]);
 for(const text of ["jobs: |-\n  sample:\n    steps:\n      - uses: actions/github-script@v7\n",workflow().replace("        with:\n          script: |\n            "+script,"        with: |-\n          script: "+script),workflow().replace("uses: actions/github-script@v7","uses: |-\n          actions/github-script@v7")])assert.deepEqual(workflowWorkspaceHelpers(text),[]);
 assert.deepEqual(workflowWorkspaceHelpers("marker: |-\n  # jobs:\n  # sample: fake metadata\n"),[]);
});
test("unsupported headers, malformed indentation and duplicates retain whole-context abstention",()=>{
 for(const header of ["|--","|++","|-+","|+-","| -","|-#comment","|+#comment","|2-","|-2",">-","!tag |-","&anchor |-","|- extra"]){const text=`envelope:\n  marker: ${header}\n    sample_text\n`+workflow();assert.throws(()=>context(text),undefined,header);assert.deepEqual(workflowWorkspaceHelpers(text),[],header);}
 for(const prefix of ["envelope:\n  marker: |-\n      \n    sample_text\n","envelope:\n  marker: |-\n      sample_text\n    under_indented\n","envelope:\n  marker: |-\n    sample_text\n  marker: |-\n    duplicate\n","envelope:\n\tmarker: |-\n    sample_text\n"]){assert.throws(()=>context(prefix+workflow()));assert.deepEqual(workflowWorkspaceHelpers(prefix+workflow()),[]);}
 const oversized="marker: |-\n  "+"x".repeat(262144)+"\n"+workflow();assert.throws(()=>context(oversized,{maxFileBytes:Infinity}),error=>error.flowCode==="budget");assert.deepEqual(workflowWorkspaceHelpers(oversized),[]);
});

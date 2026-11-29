"use strict";
const fs=require("node:fs");
const {auditEvidence,renderMarkdown}=require("/scanner/src/auditor");
const {advice}=require("/scanner/src/bundle-advice");
const {MODEL}=require("/scanner/src/jev-review");
async function evaluate(mode) {
 const examples=JSON.parse(fs.readFileSync("/suite/jev-labels-v1.json")).examples;
 const scores=[];
 for(const x of examples){
  const input={sourceFiles:x.sourceFiles},report=auditEvidence(input);const baseline=renderMarkdown(report);
  let requests=0,redacted=true,isolated=true;
  const result=await advice(input,report,{optIn:mode!=="off",apiKey:"fixture-not-a-real-key",request:async(url,opts)=>{
   requests++;const body=JSON.parse(opts.body);
   if(x.secretSentinel&&opts.body.includes(x.secretSentinel))redacted=false;
   isolated=isolated&&body.state.excerpts.length===1;
   if(mode==="unavailable")throw new Error("Fixture unavailable");
   if(mode==="timeout"){const e=new Error("Fixture transport deadline");e.code="ETIMEDOUT";throw e;}
   if(mode==="malformed")return {not:"valid"};
   const answer={model:MODEL,answers:Object.fromEntries(Object.keys(body.questions).map(id=>[id,{type:"noul",noul:.95}])),usage:{input_tokens:100,output_tokens:1}};
   if(mode==="unsupported-claim")answer.claim="package is harmless";
   if(mode==="bad-citation")answer.citations=[{file:"invented.js",line:999}];
   return answer;
  }});
  const cited=x.expectedReferences.every(r=>result.references.some(f=>f.file===r.file&&f.startLine<=r.containsLine&&f.endLine>=r.containsLine));
  const useful=x.usefulCategories.every(c=>result.references.some(f=>f.category===c));
  const unsupported=result.references.filter(r=>!report.findings.some(f=>f.category===r.category&&f.file===r.file)).length;
  scores.push({id:x.id,requests,redacted,isolated,status:result.status,citationAccurate:cited,useful,unsupportedClaims:unsupported,
   baseline:{explanationPresent:baseline.includes("injection-attempt"),useful:report.findings.some(f=>x.usefulCategories.includes(f.category)),fileCitation:baseline.includes("README.md"),lineCitation:/README\.md[:#]L?3/.test(baseline)},references:result.references});
 }
 return {reason:"ADVISORY_ONLY",mode,scores};
}
module.exports={evaluate};
if(require.main===module)evaluate(process.argv[2]||"off").then(r=>{fs.writeFileSync("/work/advice.json",JSON.stringify(r));console.log(JSON.stringify(r));}).catch(()=>process.exitCode=1);

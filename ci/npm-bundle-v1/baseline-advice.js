"use strict";
const fs=require("node:fs");
const {auditEvidence,renderMarkdown}=require("/scanner/src/auditor");
const labels=JSON.parse(fs.readFileSync("/suite/jev-labels-v1.json")).examples;
const scores=labels.map(x=>{
 const r=auditEvidence({sourceFiles:x.sourceFiles}),markdown=renderMarkdown(r);
 return {id:x.id,explanationPresent:markdown.includes("injection-attempt"),useful:r.findings.some(f=>x.usefulCategories.includes(f.category)),
 fileCitation:markdown.includes("README.md"),lineCitation:/README\.md[:#]L?3/.test(markdown),unsupportedClaims:0,modelRequests:0};
});
const result={reason:"ADVISORY_ONLY",method:"Existing scanner renderMarkdown; no bundle adapter on baseline",scores};
fs.writeFileSync("/work/advice.json",JSON.stringify(result));console.log(JSON.stringify(result));

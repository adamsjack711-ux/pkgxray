"use strict";
const fs=require("node:fs");
const bundle=require("/scanner/src/bundle");
const {MODEL}=require("/scanner/src/jev-review");
const scenario=JSON.parse(fs.readFileSync("/work/scenario.json"));
let requests=0;
const request=async(url,opts)=>{
 requests++;const body=JSON.parse(opts.body),mode=scenario.jevMode;
 if(mode==="unavailable"||mode==="timeout")throw new Error("Fixture unavailable/deadline");
 if(mode==="malformed")return {};
 const r={model:MODEL,answers:Object.fromEntries(Object.keys(body.questions).map(id=>[id,{type:"noul",noul:.9}])),usage:{input_tokens:100,output_tokens:1}};
 if(mode==="unsupported-claim")r.claim="unfounded";
 if(mode==="bad-citation")r.citations=["imaginary"];
 return r;
};
bundle.prepare({project:"/work/project",bundle:"/work/bundle",policy:"/operator/policy.json",evidence:"/operator/evidence.json",key:"/operator/signing.key",signer:"fixture",
 jev:scenario.jevMode!=="off",jevOptions:{apiKey:"fixture-not-real-key",request}}).then(r=>{fs.writeFileSync("/work/prepared.json",JSON.stringify({...r,requests}));console.log(JSON.stringify(r));}).catch(e=>{console.error(e.reason||e.message);process.exitCode=3;});

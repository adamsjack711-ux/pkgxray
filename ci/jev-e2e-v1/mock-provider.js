'use strict';
// Trusted test transport: only the exact Jev endpoint is intercepted. Package
// acquisition, scanning, policy, signature and installation are real code.
const fs=require('node:fs');
const http=require('/scanner/src/http-client'),original=http.requestJson;
http.requestJson=async(url,options)=>{
 if(url!=='https://api.typesafe.ai/v1/systemone')return original(url,options);
 const scenario=JSON.parse(fs.readFileSync('/work/scenario.json')),body=JSON.parse(options.body);
 fs.appendFileSync('/work/jev-requests.jsonl',JSON.stringify({body,timeoutMs:options.timeoutMs})+'\n');
 if(['unavailable','timeout'].includes(scenario.mode))throw Object.assign(Error('INERT_PROVIDER_ERROR_DO_NOT_ECHO'),{code:scenario.mode==='timeout'?'ETIMEDOUT':'ECONNREFUSED'});
 if(scenario.mode==='malformed')return {};
 const response={model:'jev-1.14.0',answers:Object.fromEntries(Object.keys(body.questions).map(id=>[id,{type:'noul',noul:.01}])),usage:{input_tokens:1,output_tokens:1}};
 if(scenario.mode==='unsupported-claim')response.claim='INERT_UNSUPPORTED_APPROVAL_DO_NOT_ECHO';
 if(scenario.mode==='bad-citation')response.citations=[{file:'INERT_INVENTED_CITATION.js',line:999}];
 return response;
};

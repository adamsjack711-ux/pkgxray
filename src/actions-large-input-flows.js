"use strict";
// Separate opt-in typed admission, never a bundler loader or execution model.
const LIMITS=Object.freeze({maxFileBytes:4*1024*1024,maxTotalBytes:8*1024*1024,maxFiles:8});
function publicLargeInputFlowCoverage(value) {
  if(!value||typeof value!=="object"||Array.isArray(value))return undefined;
  const count=(v,max)=>Number.isSafeInteger(v)&&v>=0&&v<=max?v:null;
  const requested=value.requested===true,stagedFiles=requested?count(value.stagedFiles,LIMITS.maxFiles):null,stagedBytes=requested?count(value.stagedBytes,LIMITS.maxTotalBytes):null,parsedFiles=count(value.parsedFiles,LIMITS.maxFiles),parsedBytes=count(value.parsedBytes,LIMITS.maxTotalBytes);
  const valid=stagedFiles!==null&&stagedBytes!==null&&parsedFiles!==null&&parsedBytes!==null&&parsedFiles<=stagedFiles&&parsedBytes<=stagedBytes&&((parsedFiles===0)===(parsedBytes===0));
  return {requested,scope:"selected-original-physical-roots-typed-subset",complete:false,
    stagedFiles,stagedBytes,
    parsedFiles:valid?parsedFiles:null,parsedBytes:valid?parsedBytes:null,
    limits:{...LIMITS},bundlerModulesModeled:false,executionObserved:false,installationAuthorized:false};
}
module.exports={LIMITS,publicLargeInputFlowCoverage};

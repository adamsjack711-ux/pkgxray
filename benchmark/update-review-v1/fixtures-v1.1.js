"use strict";
const {fixtures}=require('./fixtures');const contract=require('./contract-v1.1.json');
function cases(now=Date.now()) {return contract.cases.map(([id,verdict,exitCode,reason])=>{
  const base=fixtures(now).find(c=>c.id===(['added-lifecycle-policy-block','added-lifecycle-policy-warn','added-invalid-provenance-policy-block','added-absent-provenance-policy-warn','added-denied-license','added-allowed-license-positive'].includes(id)?'add-direct':id==='malformed-finding-category-control'?'network-finding-added':'no-change'));
  const item={...base,id,expected:{verdict,exitCode,reason}},a=item.before.evidence['node_modules/alpha'],b=item.after.evidence['node_modules/alpha'],beta=item.after.evidence['node_modules/beta'];
  if(id.startsWith('added-lifecycle')){beta.manifest.scripts.postinstall='node harmless-marker.js';item.policy.rules['lifecycle-script-change']=id.endsWith('block')?'block':'warn';}
  if(id.startsWith('required-provenance')){item.policy.requiredEvidence.push('provenance');for(const value of [a,b]){value.outcome.assessment.checks.provenance='verified';value.manifest.provenance.status=id.endsWith('invalid')?'invalid':'absent';}}
  if(id==='added-invalid-provenance-policy-block'){beta.manifest.provenance.status='invalid';item.policy.rules['provenance-change']='block';}
  if(id==='added-absent-provenance-policy-warn')beta.manifest.provenance.status='absent';
  if(id.includes('denied-license')||id==='added-allowed-license-positive'){item.policy.deniedLicenses=['GPL-3.0-only'];item.policy.rules['license-policy-violation']='block';if(id==='added-denied-license')beta.manifest.license='GPL-3.0-only';if(id==='unchanged-denied-license'){a.manifest.license='GPL-3.0-only';b.manifest.license='GPL-3.0-only';}if(id==='changed-denied-license')b.manifest.license='GPL-3.0-only';}
  if(id==='malformed-finding-category-control')b.outcome.report.findings[0].category='\u001b[31mDO_NOT_ECHO_SUBMITTED_SOURCE\n';
  if(id==='empty-license-unknown')b.manifest.license='';
  return item;
});}
module.exports={cases};

#!/usr/bin/env node
"use strict";
const fs=require('node:fs');const path=require('node:path');const os=require('node:os');const Module=require('node:module');const crypto=require('node:crypto');const {fixtures}=require('./fixtures');const {structural}=require('./assertions');
function load(source,file){const instance=new Module(file,module);instance.filename=file;instance.paths=Module._nodeModulePaths(path.dirname(file));instance._compile(source,file);return instance.exports;}
function run(){
 const file=path.resolve(__dirname,'../../src/dependency-changes.js'),source=fs.readFileSync(file,'utf8');const now=Date.now(),cases=[...fixtures(now),...require('./fixtures-v1.1').cases(now),...require('./fixtures-v1.2').cases(now),...require('./fixtures-v1.3').cases(now)],rows=[];
 for(const [id,from,to]of [
  ['range-edge-check','!target || !ranges.satisfies(nodes.get(target).version, spec)','!target'],
  ['artifact-evidence-binding','supplied.binding?.name !== node.name || supplied.binding?.version !== node.version || supplied.binding?.integrity !== node.entry.integrity ||',''],
  ['missing-evidence-verdict','result.limitations.length || warned ? "review" : "safe"','warned ? "review" : "safe"'],
  ['added-hook-evaluation','if (Object.keys(newEvidence.manifest.scripts).length)','if (false && Object.keys(newEvidence.manifest.scripts).length)'],
  ['required-provenance-consistency','if (policy.requiredEvidence.includes("provenance") && manifest.provenance.status !== "verified") return fail();',''],
  ['explicit-license-denial','if (policy.deniedLicenses?.includes(newEvidence.manifest.license))','if (false && policy.deniedLicenses?.includes(newEvidence.manifest.license))'],
  ['finding-category-validation','!/^[a-z][a-z0-9-]{0,127}$/.test(finding?.category)','false'],
  ['explicit-own-policy-action','const configured = Object.hasOwn(policy.rules, item.category);','const configured = true;'],
  ['unsupported-platform-guard','["os","cpu","libc"].some(field => Object.hasOwn(manifest, field)) ||','']
 ]){
  if(!source.includes(from))throw Error(`Mutation did not match: ${id}`);const mutated=source.replace(from,to);const candidate=load(mutated,file);
  const failures=cases.filter(item=>{const r=candidate.compareDependencyChanges(item.before,item.after,item.policy,{now});return r.verdict!==item.expected.verdict||r.reason!==item.expected.reason||!structural(item,r);}).map(item=>item.id);
  rows.push({id,detected:failures.length>0,failedCaseIds:failures,mutantSha256:crypto.createHash('sha256').update(mutated).digest('hex')});
 }
 const actionFile=path.resolve(__dirname,'../../.github/action/run.js'),actionSource=fs.readFileSync(actionFile,'utf8');const from='(changesMode && json.status !== "compared") ||';if(!actionSource.includes(from))throw Error('Action mutation did not match');
 const modified=actionSource.replace(from,'');const action=load(modified,actionFile);const root=fs.mkdtempSync(path.join(os.tmpdir(),'pkgxray-action-mutant-'));
 try{for(const name of ['before','after','policy'])fs.writeFileSync(path.join(root,name+'.json'),'{}');const actual=action.run({GITHUB_WORKSPACE:root,RUNNER_TEMP:root,'INPUT_CHANGES-BEFORE':'before.json','INPUT_CHANGES-AFTER':'after.json','INPUT_CHANGES-POLICY':'policy.json'},(_node,_args,options)=>{fs.writeSync(options.stdio[1],JSON.stringify({verdict:'review',status:'partial',advisoryOnly:true,installationApproved:false}));return {status:3};});rows.push({id:'action-incomplete-threshold',detected:actual!==1,expected:1,actual,mutantSha256:crypto.createHash('sha256').update(modified).digest('hex')});}finally{fs.rmSync(root,{recursive:true,force:true});}
 const redactionFrom='if (!configured) { item.categorySha256 = hash(item.category); item.category = "unmapped-category"; }';
 if(!source.includes(redactionFrom))throw Error('Removed-label mutation did not match');
 const redactionMutant=source.replace(redactionFrom,'if (!configured && !item.action) { item.categorySha256 = hash(item.category); item.category = "unmapped-category"; }');
 const removed=fixtures(now).find(c=>c.id==='finding-not-observed');removed.before.evidence['node_modules/alpha'].outcome.report.findings[0].category='private-removed-marker-do-not-echo';
 const redactionResult=load(redactionMutant,file).compareDependencyChanges(removed.before,removed.after,removed.policy,{now});
 rows.push({id:'removed-label-redaction',detected:JSON.stringify(redactionResult).includes('private-removed-marker-do-not-echo'),unsafeOutputDetected:JSON.stringify(redactionResult).includes('private-removed-marker-do-not-echo'),mutantSha256:crypto.createHash('sha256').update(redactionMutant).digest('hex')});
 const rendererFile=path.resolve(__dirname,'../../bin/changes.js'),rendererSource=fs.readFileSync(rendererFile,'utf8');
 const rendererFrom='const category = value => /^[a-z][a-z0-9-]{0,127}$/.test(value) ? value : "invalid-category";';
 if(!rendererSource.includes(rendererFrom))throw Error('Renderer mutation did not match');
 const rendererMutant=rendererSource.replace(rendererFrom,'const category = value => String(value);');
 const rendered=load(rendererMutant,rendererFile).render({verdict:'review',reason:'UPDATE_EVIDENCE_INCOMPLETE',changes:[],facts:[{category:'\u001b[31mDO_NOT_ECHO_SUBMITTED_SOURCE\n',change:'observed',count:1,action:'warn',reference:'after.evidence'}],limitations:[]});
 rows.push({id:'markdown-category-defense',detected:rendered.includes('DO_NOT_ECHO_SUBMITTED_SOURCE'),unsafeOutputDetected:rendered.includes('DO_NOT_ECHO_SUBMITTED_SOURCE'),mutantSha256:crypto.createHash('sha256').update(rendererMutant).digest('hex')});
 return {schemaVersion:1,total:rows.length,detected:rows.filter(r=>r.detected).length,skipped:0,rows};
}
if(require.main===module){const original=console.log;console.log=()=>{};let result;try{result=run();}finally{console.log=original;}process.stdout.write(JSON.stringify(result,null,2)+'\n');process.exitCode=result.detected===result.total?0:1;}
module.exports={run};

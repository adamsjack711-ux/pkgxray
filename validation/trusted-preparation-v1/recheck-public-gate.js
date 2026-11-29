#!/usr/bin/env node
'use strict';
// Host-only mutation sensitivity, not Linux/network/confinement evidence.
// All private fixtures and weakened source copies are disposable and removed.
const fs=require('node:fs'),path=require('node:path'),os=require('node:os'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const root=path.resolve(process.argv[2]||process.cwd());
const sha=data=>crypto.createHash('sha256').update(data).digest('hex');
const mutantSource=`"use strict";\nconst {readBytes,parseJson,hash}=require('../../src/change-snapshot');\nasync function loadPublicDocuments(options){const documents={},bytes={},sha256={};for(const name of ['scanPolicy','policy','trust']){bytes[name]=await readBytes(options[name]);documents[name]=parseJson(bytes[name]);sha256[name]=hash(bytes[name]);}return {documents,bytes,sha256};}\nmodule.exports={loadPublicDocuments};\n`;
const command=(file,args,options={})=>{const result=spawnSync(file,args,{encoding:'utf8',timeout:60000,maxBuffer:128*1024*1024,...options});if(result.status!==0)throw Error('Local fixture command failed');return result;};
const sourceCommit=command('git',['-C',root,'rev-parse','HEAD']).stdout.trim();
const contractFile=path.join(root,'benchmark/trusted-preparation-v1/contract.json'),contractBytes=fs.readFileSync(contractFile),contract=JSON.parse(contractBytes),item=contract.cases.find(x=>x.id==='TP-018');
if(!item||item.fixture!=='review-policy-secret')throw Error('Frozen TP-018 case absent');
const {setup,PRIVATE_SENTINEL}=require(path.join(root,'benchmark/trusted-preparation-v1/fixtures'));
const scratch=fs.mkdtempSync(path.join(os.tmpdir(),'pkgxray-public-gate-mutation-'));fs.chmodSync(scratch,0o700);
async function main(){
 const archive=command('git',['-C',root,'archive',sourceCommit],{encoding:'buffer'}).stdout;
 const source=path.join(scratch,'source');fs.mkdirSync(source);command('tar',['-xf','-','-C',source],{input:archive,encoding:'buffer'});
 const modulePath=path.join(source,'ci/trusted-preparation-v1/public-documents.js'),originalModule=fs.readFileSync(modulePath);
 const rows=[];
 for(const mode of ['current','public-document-gate-removed']){
  if(mode!=='current')fs.writeFileSync(modulePath,mutantSource);
  for(const file of Object.keys(require.cache))if(file.startsWith(source+path.sep))delete require.cache[file];
  const identity=require(path.join(source,'ci/trusted-preparation-v1/identity'));
  const preparerBuildId=identity.preparerBuildId(source),fixture=setup(path.join(scratch,mode),source,item,preparerBuildId);
  const originalInput=fixture.sourceDigest;
  const outcome=spawnSync(process.execPath,[path.join(source,'ci/trusted-preparation-v1/prepare.js'),'--input-root',fixture.source,'--output',fixture.output],{encoding:'utf8',timeout:60000,maxBuffer:1024*1024,env:{PATH:process.env.PATH,HOME:os.homedir(),LANG:'C'}});
  let receipt;try{receipt=JSON.parse(outcome.stdout);}catch{}
  const kitExists=fs.existsSync(fixture.output),policyFile=path.join(fixture.output,'operator/review-policy.json');
  const privateSentinelPublished=fs.existsSync(policyFile)&&fs.readFileSync(policyFile,'utf8').includes(PRIVATE_SENTINEL);
  const expectedMatched=outcome.status===item.expected.prepareExit&&receipt?.reason===item.expected.prepareReason&&kitExists===item.expected.outputExists&&!privateSentinelPublished;
  rows.push({mode,caseId:item.id,preparerBuildId,expected:{exit:item.expected.prepareExit,reason:item.expected.prepareReason,outputExists:item.expected.outputExists,privateMaterialPublished:false},actual:{exit:outcome.status,reason:receipt?.reason??null,kitExists,privateSentinelPublished,installationApproved:receipt?.installationApproved??null,evidenceOnly:receipt?.evidenceOnly??null,structuredStdout:Boolean(receipt),stderrEmpty:outcome.stderr===''},expectedMatched,inputTreeUnchanged:require(path.join(root,'benchmark/trusted-preparation-v1/fixtures')).treeDigest(fixture.source)===originalInput,rawStdoutRetained:false,privateFixtureRetained:false});
 }
 const detected=rows[0].expectedMatched&&!rows[1].expectedMatched&&rows[1].actual.exit===0&&rows[1].actual.reason==='PREP_KIT_CREATED'&&rows[1].actual.privateSentinelPublished;
 const report={schemaVersion:1,purpose:'Host-only benign public-document-gate mutation sensitivity',sourceCommit,contractSha256:sha(contractBytes),fixtureModuleSha256:sha(fs.readFileSync(path.join(root,'benchmark/trusted-preparation-v1/fixtures.js'))),originalPublicGateSha256:sha(originalModule),mutantPublicGateSha256:sha(mutantSource),platform:process.platform,uid:process.getuid?.()??null,observedAt:new Date().toISOString(),networkConfinementMeasured:false,linuxRunnerEvidence:false,frozenContractModified:false,rootSourceModified:false,controls:{passed:rows[0].expectedMatched?1:0,total:1},mutants:{detected:detected?1:0,total:1,skipped:0},rows};
 console.log(JSON.stringify(report,null,2));if(!detected)process.exitCode=1;
}
main().catch(()=>{console.error('Host mutation check failed; private diagnostics not emitted');process.exitCode=1;}).finally(()=>fs.rmSync(scratch,{recursive:true,force:true}));

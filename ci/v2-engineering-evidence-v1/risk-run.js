#!/usr/bin/env node
'use strict';
// New frozen harmless archive cases; never execute package source or lifecycle hooks.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const {fixture,write,hash,treeDigest}=require('../../benchmark/authenticated-changes-v1/fixtures');
const {produce,invoke}=require('../../benchmark/authenticated-changes-v1/run');
const {portableArchive}=require('../../benchmark/trusted-preparation-v1/fixtures');
const contractPath=path.join(__dirname,'authenticated-risk-contract-v1.json');
const contract=JSON.parse(fs.readFileSync(contractPath));
function configure(f,kind,after){
 const dir=path.join(f.directory,'alpha','package'),manifest=JSON.parse(fs.readFileSync(path.join(dir,'package.json')));
 manifest.version=after?'1.1.0':'1.0.0';
 const changed=after&&kind.endsWith('-change');
 if(kind.startsWith('license')&&changed)manifest.license='ISC';
 if(kind.startsWith('lifecycle')&&changed)manifest.scripts.postinstall='node lifecycle-marker.js benign-argument';
 const source=after&&kind==='network-change'?"require('https').get('https://example.invalid/inert');\n":after&&(kind==='ignore-introduced'||kind==='credential-block'||kind==='credential-warn')?"require('fs').readFileSync(require('os').homedir()+'/.config/gcloud/application_default_credentials.json');\n":"module.exports = 42; // inert fixture\n";
 write(path.join(dir,'package.json'),manifest);fs.writeFileSync(path.join(dir,'index.js'),source);
 const archive=f.index['node_modules/alpha'];fs.writeFileSync(archive,portableArchive(dir));
 f.manifest.dependencies.alpha=manifest.version;f.lock.packages['']=f.manifest;
 f.lock.packages['node_modules/alpha']={version:manifest.version,resolved:`https://registry.npmjs.org/alpha/-/alpha-${manifest.version}.tgz`,integrity:'sha512-'+hash(fs.readFileSync(archive),'sha512','base64')};
 write(path.join(f.project,'package.json'),f.manifest);write(path.join(f.project,'package-lock.json'),f.lock);
 const feed=JSON.parse(fs.readFileSync(f.evidence));feed.packages={['alpha@'+manifest.version]:{issuedAt:f.issuedAt,validUntil:f.validUntil,vulnerabilities:kind==='ignore-incomplete'?[{id:'CVE-2099-0001',summary:'Inert local advisory',database_specific:{severity:'HIGH'}}]:[]}};write(f.evidence,feed);
}
function removeKeys(dir){for(const entry of fs.readdirSync(dir,{withFileTypes:true})){const p=path.join(dir,entry.name);if(entry.isDirectory())removeKeys(p);else if(entry.name.endsWith('.key'))fs.rmSync(p);}}
function run(root,work,expectedBuildId=contract.scannerBuildId,selectedContractPath=contractPath){
 const contract=JSON.parse(fs.readFileSync(selectedContractPath));
 if(hash(fs.readFileSync(selectedContractPath))!==fs.readFileSync(selectedContractPath+'.sha256','utf8').trim().split(/\s+/)[0])throw Error('Frozen contract changed');
 root=path.resolve(root);work=path.resolve(work);fs.mkdirSync(work,{recursive:false,mode:0o700});
 const artifact=require(path.join(root,'src/artifact.js'));if(!/^[a-f0-9]{64}$/.test(expectedBuildId)||artifact.computeBuildId(root)!==expectedBuildId)throw Error('expected source mismatch');
 const rows=[];
 for(const item of contract.cases){
  const dir=path.join(work,item.id);fs.mkdirSync(dir);const before=fixture(path.join(dir,'before'),root),after=fixture(path.join(dir,'after'),root);
  configure(before,item.fixture,false);configure(after,item.fixture,true);
  const policy=JSON.parse(fs.readFileSync(before.policy));for(const k of Object.keys(policy.rules))policy.rules[k]='monitor';
  policy.rules['network-access']='warn';policy.rules['lifecycle-script-change']='warn';policy.rules['license-change']='warn';policy.rules['credential-access']='block';
  if(item.fixture==='credential-warn')policy.rules['credential-access']='warn';
  if(item.fixture.startsWith('ignore'))for(const k of Object.keys(policy.rules))policy.rules[k]='ignore';
  write(before.policy,policy);fs.copyFileSync(before.policy,after.policy);fs.copyFileSync(before.scanPolicy,after.scanPolicy);
  const initial=[treeDigest(before.project),treeDigest(after.project)],network=path.join(dir,'network-attempts');let result,setup=true,snapshots=[];
  try{
   const a=produce(root,before,network),b=produce(root,after,network,{key:before.key,policy:before.policy,scanPolicy:before.scanPolicy});
   write(path.join(dir,'before-producer.json'),a.data||{exit:a.exit,reason:a.reason});write(path.join(dir,'after-producer.json'),b.data||{exit:b.exit,reason:b.reason});
   if(item.stage==='produce'){result=b;setup=a.reason===item.expected.reason;}
   else{
    setup=a.exit===0&&b.exit===0;for(const f of[before,after])if(fs.existsSync(f.output))snapshots.push(JSON.parse(fs.readFileSync(f.output)));
    result=invoke(root,['changes','--before',before.output,'--after',after.output,'--before-project',before.project,'--after-project',after.project,'--scan-policy',before.scanPolicy,'--trust',before.trust,'--policy',before.policy,'--format','json'],network);
   }
   write(path.join(dir,'comparison.json'),result.data||{exit:result.exit,reason:result.reason});
   const facts=result.data?.facts||[],entries=snapshots.flatMap(s=>Object.values(s.body.snapshot.evidence));
   const target=item.fixture.split('-')[0],category={network:'network-access',lifecycle:'lifecycle-script-change',license:'license-change'}[target];
   const checks={setup,reason:result.reason===item.expected.reason,exit:result.exit===item.expected.exit,verdict:item.expected.verdict===null||result.data?.verdict===item.expected.verdict,
    requiredFacts:item.expected.requiredFacts.every(f=>facts.some(g=>Object.entries(f).every(([k,v])=>g[k]===v))),unchangedFacts:!item.fixture.endsWith('-unchanged')||!facts.some(f=>f.category===category),
    noNetwork:!fs.existsSync(network),noLifecycle:![before,after].some(f=>fs.existsSync(path.join(f.directory,'LIFECYCLE_RAN'))),projectUnchanged:[before,after].every((f,i)=>treeDigest(f.project)===initial[i]),
    advisoryOnly:item.stage==='produce'?!fs.existsSync(after.output):result.data?.installationApproved===false&&result.data?.advisoryOnly===true,
    honestUnavailable:item.stage==='produce'||entries.length===2&&entries.every(e=>e.metadataCoverage.ownership==='unavailable'&&e.metadataCoverage.provenance==='unavailable'&&e.manifest.maintainers.length===0&&e.manifest.provenance.status==='unavailable'),
    scriptHashes:item.stage==='produce'||entries.every(e=>Object.values(e.manifest.scripts).every(s=>/^sha256:[a-f0-9]{64}$/.test(s))),
    credentialFinding:!['ignore-introduced','credential-block','credential-warn'].includes(item.fixture)||snapshots[1]?.body.snapshot.evidence['node_modules/alpha'].outcome.report.findings.some(f=>f.category==='credential-access'),
    absentInferredFacts:!['ownership-unavailable','provenance-unavailable'].includes(item.fixture)||!facts.some(f=>['ownership-change','provenance-change'].includes(f.category))};
   rows.push({id:item.id,expected:item.expected,actual:{exit:result.exit,reason:result.reason,verdict:result.data?.verdict??null},checks,passed:Object.values(checks).every(v=>v===true),skipped:false,artifacts:{beforeSnapshot:fs.existsSync(before.output)?path.relative(work,before.output):null,afterSnapshot:fs.existsSync(after.output)?path.relative(work,after.output):null,comparison:path.relative(work,path.join(dir,'comparison.json'))}});
  }finally{removeKeys(dir);}
 }
 return {schemaVersion:1,contractId:contract.contractId,contractSha256:hash(fs.readFileSync(selectedContractPath)),baselineCommit:contract.baselineCommit,baselineBuildId:contract.scannerBuildId,expectedBuildId,launcherCommit:spawnSync('git',['-C',root,'rev-parse','HEAD'],{encoding:'utf8'}).stdout.trim(),scannerBuildId:artifact.computeBuildId(root),runtimeStable:artifact.computeBuildId(root)===expectedBuildId,scope:'Internal inert fixture genuine producer/comparator; Node network APIs mocked denied; no kernel network isolation claim.',workRoot:work,evaluatedAt:new Date().toISOString(),total:rows.length,passed:rows.filter(r=>r.passed).length,failed:rows.filter(r=>!r.passed).length,skipped:0,rows};
}
if(require.main===module){const report=run(process.argv[2]||path.join(__dirname,'../..'),process.argv[3],process.argv[4]);process.stdout.write(JSON.stringify(report,null,2)+'\n');process.exitCode=report.passed===report.total?0:1;}
module.exports={run};

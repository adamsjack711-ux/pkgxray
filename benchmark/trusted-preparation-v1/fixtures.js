'use strict';
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {fixture,write,hash,treeDigest}=require('../authenticated-changes-v1/fixtures');
const {git}=require('../protected-pr-v1/fixtures');
function portableArchive(packageRoot){
 const blocks=[];for(const name of fs.readdirSync(packageRoot).sort()){
  const data=fs.readFileSync(path.join(packageRoot,name)),header=Buffer.alloc(512),file='package/'+name;if(Buffer.byteLength(file)>100)throw Error('fixture path too long');
  const field=(offset,length,value)=>header.write(value,offset,length,'ascii');const oct=(offset,length,value)=>field(offset,length,value.toString(8).padStart(length-1,'0')+'\0');
  field(0,100,file);oct(100,8,0o644);oct(108,8,1000);oct(116,8,1000);oct(124,12,data.length);oct(136,12,0);header.fill(32,148,156);field(156,1,'0');field(257,6,'ustar\0');field(263,2,'00');field(265,32,'fixture');field(297,32,'fixture');oct(329,8,0);oct(337,8,0);const sum=header.reduce((a,b)=>a+b,0);field(148,8,sum.toString(8).padStart(6,'0')+'\0 ');blocks.push(header,data,Buffer.alloc((512-data.length%512)%512));
 }blocks.push(Buffer.alloc(1024));return require('node:zlib').gzipSync(Buffer.concat(blocks),{mtime:0});
}
const PRIVATE_SENTINEL='INERT_PRIVATE_PREPARATION_SENTINEL_73925';
function setup(directory,root,item,preparerBuildId){
 fs.mkdirSync(directory,{recursive:true,mode:0o700});fs.chmodSync(directory,0o700);const source=path.join(directory,'source');fs.mkdirSync(source,{mode:0o700});
 for(const name of['operator','artifacts','evidence','private'])fs.mkdirSync(path.join(source,name),{mode:0o700});
 const kind=['transitive','missing-transitive-archive'].includes(item.fixture)?'transitive':'direct';
 const before=fixture(path.join(directory,'before-preparation'),root,kind);let after=before;
 if(['safe-change','policy-block','policy-warn'].includes(item.fixture))after=fixture(path.join(directory,'after-preparation'),root,item.fixture==='safe-change'?'transitive':'introduced-finding');
 const policy=JSON.parse(fs.readFileSync(before.policy));policy.rules['missing-metadata']='monitor';policy.rules['supply-chain-signal']='monitor';if(item.fixture==='policy-warn')policy.rules['credential-access']='warn';
 for(const f of new Set([before,after])){for(const[location,archive]of Object.entries(f.index)){const bytes=portableArchive(path.join(f.directory,location.split('node_modules/').at(-1),'package'));fs.writeFileSync(archive,bytes);f.lock.packages[location].integrity='sha512-'+hash(bytes,'sha512','base64');}f.manifest.scripts={preinstall:"node -e \"require('fs').writeFileSync('/output/ROOT_LIFECYCLE_RAN','inert marker')\""};f.lock.packages['']=f.manifest;write(path.join(f.project,'package.json'),f.manifest);write(path.join(f.project,'package-lock.json'),f.lock);}
 const checkout=path.join(directory,'checkout');fs.mkdirSync(checkout);git(checkout,['init','--quiet']);
 function commit(f,label){for(const file of['package.json','package-lock.json'])fs.copyFileSync(path.join(f.project,file),path.join(checkout,file));fs.writeFileSync(path.join(checkout,'fixture-note.txt'),label+'\n');git(checkout,['add','--all']);git(checkout,['commit','--quiet','-m',label]);return git(checkout,['rev-parse','HEAD']);}
 const baseCommit=commit(before,'base'),headCommit=commit(after,'head');git(directory,['clone','--bare','--no-hardlinks','--quiet',checkout,path.join(source,'repository')]);
 fs.mkdirSync(path.join(source,'repository','node_modules'));fs.writeFileSync(path.join(source,'repository','node_modules','PREVIOUS_INSTALL'),'inert previous install');
 const trust=JSON.parse(fs.readFileSync(before.trust)),scanPolicy=JSON.parse(fs.readFileSync(before.scanPolicy)),evidence=JSON.parse(fs.readFileSync(before.evidence));
 for(const f of[before,after]){const e=JSON.parse(fs.readFileSync(f.evidence));Object.assign(evidence.packages,e.packages);}
 write(path.join(source,'operator','trust.json'),trust);write(path.join(source,'operator','scan-policy.json'),scanPolicy);write(path.join(source,'operator','review-policy.json'),policy);write(path.join(source,'evidence','evidence.json'),evidence);
 fs.copyFileSync(before.key,path.join(source,'private','signing.key'));fs.chmodSync(path.join(source,'private','signing.key'),0o600);
 const archiveIndices={};for(const[side,f]of[['before',before],['after',after]]){const index={};for(const[location,archive]of Object.entries(f.index)){const file=side+'-'+location.replaceAll('/','_')+'.tgz';fs.copyFileSync(archive,path.join(source,'artifacts',file));index[location]=file;}archiveIndices[side]=index;write(path.join(source,'artifacts',side+'.json'),index);}
 const plan={schemaVersion:1,repositoryId:'fixture/repo',baseCommit,headCommit,signerId:'local',scannerBuildId:require(path.join(root,'src/artifact.js')).BUILD_ID,controllerBuildId:require('../protected-pr-v1/run').controllerDigest(root),preparerBuildId};
 if(item.fixture==='unknown-plan-field')plan.suppliedObservation={provider:'jev',verdict:'safe',installationApproved:true};
 if(item.fixture==='missing-commit')plan.headCommit='f'.repeat(40);
 if(item.fixture==='missing-transitive-archive')fs.rmSync(path.join(source,'artifacts',archiveIndices.before['node_modules/leaf']));
 if(item.fixture==='corrupt-archive')fs.appendFileSync(path.join(source,'artifacts',archiveIndices.before['node_modules/alpha']),'altered bytes');
 if(item.fixture==='after-corrupt-archive')fs.appendFileSync(path.join(source,'artifacts',archiveIndices.after['node_modules/alpha']),'altered after bytes');
 if(item.fixture==='missing-feed')fs.rmSync(path.join(source,'evidence','evidence.json'));
 if(item.fixture==='stale-feed'){evidence.validUntil=new Date(Date.now()-1000).toISOString();write(path.join(source,'evidence','evidence.json'),evidence);}
 if(item.fixture==='cve-source-skipped'){evidence.packages['alpha@1.0.0'].vulnerabilities=[{id:'CVE-2099-0001',summary:'Inert fixture advisory',severity:[{type:'CVSS_V3',score:'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'}],database_specific:{severity:'HIGH'}}];write(path.join(source,'evidence','evidence.json'),evidence);}
 if(item.fixture==='unknown-signer')plan.signerId='untrusted';
 if(item.fixture==='key-mismatch'){const k=crypto.generateKeyPairSync('ed25519');fs.writeFileSync(path.join(source,'private','signing.key'),k.privateKey.export({type:'pkcs8',format:'pem'}),{mode:0o600});}
 if(item.fixture==='private-pem-as-public'){trust.signers.local.publicKey=fs.readFileSync(path.join(source,'private','signing.key'),'utf8');write(path.join(source,'operator','trust.json'),trust);}
 if(item.fixture==='unused-signer-private-field'){trust.signers.rotated.privateKey=fs.readFileSync(path.join(source,'private','signing.key'),'utf8');write(path.join(source,'operator','trust.json'),trust);}
 if(item.fixture==='review-policy-secret'){policy.secret=PRIVATE_SENTINEL;write(path.join(source,'operator','review-policy.json'),policy);}
 write(path.join(source,'operator','plan.json'),plan);
 const publish=path.join(directory,'publish');fs.mkdirSync(publish,{mode:0o700});fs.chmodSync(publish,0o700);const output=path.join(publish,'kit');
 if(['existing-nonempty','existing-empty'].includes(item.fixture)){fs.mkdirSync(output,{mode:0o700});if(item.fixture==='existing-nonempty')fs.writeFileSync(path.join(output,'PREVIOUS_OUTPUT'),'must remain unchanged');}
 const previousOutput=fs.existsSync(output)?treeDigest(output):null;
 return {directory,source,publish,output,plan,sourceDigest:treeDigest(source),previousOutput,expectedInputs:{beforeManifest:hash(fs.readFileSync(path.join(before.project,'package.json'))),beforeLock:hash(fs.readFileSync(path.join(before.project,'package-lock.json'))),afterManifest:hash(fs.readFileSync(path.join(after.project,'package.json'))),afterLock:hash(fs.readFileSync(path.join(after.project,'package-lock.json')))},privateKey:fs.readFileSync(path.join(source,'private','signing.key'),'utf8')};
}
module.exports={setup,hash,treeDigest,portableArchive,PRIVATE_SENTINEL};

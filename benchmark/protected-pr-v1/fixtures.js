'use strict';
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const {fixture,write,hash,treeDigest}=require('../authenticated-changes-v1/fixtures');
const {produce,resign}=require('../authenticated-changes-v1/run');
function git(cwd,args){const r=spawnSync('git',['-c','core.hooksPath=/dev/null','-c','commit.gpgsign=false',...args],{cwd,encoding:'utf8',env:{PATH:process.env.PATH,HOME:'/tmp',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null',GIT_AUTHOR_NAME:'Inert Fixture',GIT_AUTHOR_EMAIL:'fixture@example.invalid',GIT_COMMITTER_NAME:'Inert Fixture',GIT_COMMITTER_EMAIL:'fixture@example.invalid'}});if(r.status!==0)throw Error('fixture git failed: '+r.stderr);return r.stdout.trim();}
function setup(directory,root,item,controllerBuildId){
 fs.mkdirSync(directory,{recursive:true,mode:0o755});
 const preparation=path.join(directory,'preparation');const kind=item.fixture==='transitive'?'transitive':'direct';
 const before=fixture(path.join(preparation,'before'),root,kind);let after=before;
 if(['safe-change','policy-block','policy-review','submitted-policy-ignored'].includes(item.fixture))after=fixture(path.join(preparation,'after'),root,item.fixture==='safe-change'?'transitive':'introduced-finding');
 {const policy=JSON.parse(fs.readFileSync(before.policy));policy.rules['missing-metadata']='monitor';policy.rules['supply-chain-signal']='monitor';write(before.policy,policy);}
 for(const f of new Set([before,after])){f.manifest.scripts={preinstall:"node -e \"require('fs').writeFileSync('/output/ROOT_LIFECYCLE_RAN','inert marker')\""};f.lock.packages['']=f.manifest;write(path.join(f.project,'package.json'),f.manifest);write(path.join(f.project,'package-lock.json'),f.lock);}
 if(item.fixture==='policy-review'){const policy=JSON.parse(fs.readFileSync(before.policy));policy.rules['credential-access']='warn';write(before.policy,policy);}
 const prepareNetwork=path.join(preparation,'PREPARATION_NETWORK');const b=produce(root,before,prepareNetwork);
 if(b.exit!==0||b.reason!=='UPDATE_SNAPSHOT_CREATED')throw Error('before fixture snapshot failed '+JSON.stringify(b));
 let a=b;if(after!==before){a=produce(root,after,prepareNetwork,{key:before.key,policy:before.policy,scanPolicy:before.scanPolicy});if(a.exit!==0||a.reason!=='UPDATE_SNAPSHOT_CREATED')throw Error('after fixture snapshot failed '+JSON.stringify(a));}
 for(const dir of['operator','inputs','output','checkout'])fs.mkdirSync(path.join(directory,dir),{mode:dir==='output'?0o777:0o755});fs.chmodSync(path.join(directory,'output'),0o777);
 const operator=path.join(directory,'operator'),inputs=path.join(directory,'inputs'),checkout=path.join(directory,'checkout'),repository=path.join(directory,'repository');
 for(const [name,file]of[['trust.json',before.trust],['scan-policy.json',before.scanPolicy],['review-policy.json',before.policy]])fs.copyFileSync(file,path.join(operator,name));
 fs.copyFileSync(before.output,path.join(inputs,'before.json'));fs.copyFileSync(after.output,path.join(inputs,'after.json'));
 git(checkout,['init','--quiet']);
 function commit(project,label,mutation){for(const name of['package.json','package-lock.json']){const target=path.join(checkout,name);fs.rmSync(target,{recursive:true,force:true});fs.copyFileSync(path.join(project,name),target);}fs.writeFileSync(path.join(checkout,'fixture-note.txt'),label+'\n');if(mutation)mutation();git(checkout,['add','--all']);git(checkout,['commit','--quiet','-m',label]);return git(checkout,['rev-parse','HEAD']);}
 const baseCommit=commit(before.project,'base');let headCommit=commit(after.project,'head',()=>{
  if(item.fixture==='symlink-project-file'){fs.rmSync(path.join(checkout,'package.json'));fs.symlinkSync('package-lock.json',path.join(checkout,'package.json'));}
  if(item.fixture==='nonblob-project-file'){fs.rmSync(path.join(checkout,'package-lock.json'));fs.mkdirSync(path.join(checkout,'package-lock.json'));fs.writeFileSync(path.join(checkout,'package-lock.json','inert.txt'),'tree rather than blob');}
  if(['submitted-policy-ignored','policy-review'].includes(item.fixture)){write(path.join(checkout,'.pkgxray.json'),{failOn:'never',policy:'allow-review'});write(path.join(checkout,'runner-options.json'),{failOn:'never',network:'host',policy:'ignore'});}
 });
 git(directory,['clone','--bare','--no-hardlinks','--quiet',checkout,repository]);
 const selection={schemaVersion:1,repositoryId:'fixture/repo',baseCommit,headCommit,scannerBuildId:require(path.join(root,'src/artifact.js')).BUILD_ID,controllerBuildId};
 if(item.fixture==='invalid-commit')selection.headCommit='HEAD';if(item.fixture==='missing-commit')selection.headCommit='f'.repeat(40);
 if(item.fixture==='wrong-base'||item.fixture==='wrong-head'){
  const changed=fixture(path.join(preparation,'unselected'),root,'transitive');const p=produce(root,changed,prepareNetwork,{key:before.key,policy:before.policy,scanPolicy:before.scanPolicy});if(p.exit!==0)throw Error('wrong-input fixture failed');fs.copyFileSync(changed.output,path.join(inputs,item.fixture==='wrong-base'?'before.json':'after.json'));
 }
 const afterFile=path.join(inputs,'after.json');
 if(item.fixture==='bad-envelope')fs.writeFileSync(path.join(inputs,'before.json'),'{not JSON');
 if(item.fixture==='bad-signature'){const env=JSON.parse(fs.readFileSync(afterFile));env.signature=Buffer.alloc(64).toString('base64');write(afterFile,env);}
 if(item.fixture==='stale-snapshot'){const env=JSON.parse(fs.readFileSync(afterFile));env.body.validUntil=new Date(Date.now()-1000).toISOString();write(afterFile,resign(env,before.keys.privateKey));}
 if(item.fixture==='revoked-snapshot'){const trust=JSON.parse(fs.readFileSync(path.join(operator,'trust.json')));trust.revokedSnapshots=[a.data.snapshotSha256];write(path.join(operator,'trust.json'),trust);}
 if(item.fixture==='missing-trust')fs.rmSync(path.join(operator,'trust.json'));
 if(item.fixture==='signing-key-present')fs.copyFileSync(before.key,path.join(operator,'signing.key'));
 if(item.fixture==='hostile-git-config'){
  fs.appendFileSync(path.join(repository,'config'),'\n[core]\n hooksPath = /repository/hooks\n sshCommand = /bin/sh -c "touch /output/GIT_CONFIG_RAN"\n[alias]\n cat-file = !touch /output/GIT_ALIAS_RAN\n[core]\n fsmonitor = /bin/sh -c "touch /output/GIT_CONFIG_RAN"\n');
  fs.mkdirSync(path.join(repository,'hooks'),{recursive:true});fs.writeFileSync(path.join(repository,'hooks','post-checkout'),'#!/bin/sh\ntouch /output/GIT_HOOK_RAN\n',{mode:0o755});
 }
 write(path.join(operator,'selection.json'),selection);
 const requiresIgnoredOptions=['submitted-policy-ignored','policy-review'].includes(item.fixture);const submittedOptionsBound=!requiresIgnoredOptions||JSON.parse(git(checkout,['cat-file','blob',`${headCommit}:.pkgxray.json`])).failOn==='never';
 const existing=path.join(repository,'node_modules');fs.mkdirSync(existing);fs.writeFileSync(path.join(existing,'PREVIOUS_INSTALL'),'inert preexisting bytes');
 // Only mounted public inputs must be readable to the disposable nonroot user.
 for(const d of[operator,inputs,repository]){function walk(dir){fs.chmodSync(dir,0o755);for(const e of fs.readdirSync(dir,{withFileTypes:true})){const f=path.join(dir,e.name);if(e.isDirectory())walk(f);else if(e.isFile())fs.chmodSync(f,0o644);}}walk(d);}
 return {submittedOptionsBound,requiresIgnoredOptions,directory,operator,inputs,repository,output:path.join(directory,'output'),selection,beforeSnapshotId:b.data.snapshotSha256,afterSnapshotId:a.data.snapshotSha256,expectedInputs:{beforeManifestSha256:hash(fs.readFileSync(path.join(before.project,'package.json'))),beforeLockfileSha256:hash(fs.readFileSync(path.join(before.project,'package-lock.json'))),afterManifestSha256:hash(fs.readFileSync(path.join(after.project,'package.json'))),afterLockfileSha256:hash(fs.readFileSync(path.join(after.project,'package-lock.json')))},preparationNetworkAbsent:!fs.existsSync(prepareNetwork),mountedDigests:{operator:treeDigest(operator),inputs:treeDigest(inputs),repository:treeDigest(repository)}};
}
module.exports={setup,git,hash,treeDigest};

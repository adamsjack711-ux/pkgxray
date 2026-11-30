'use strict';
// Execute only after independently verified portable proof. This module stages,
// never promotes or authorizes an install. The pinned whole-runtime image is an
// operator boundary; these in-process checks do not attest a container image.
const fs=require('node:fs/promises'),path=require('node:path'),crypto=require('node:crypto');
const model=require('./npm-composition');
const PROFILE=Object.freeze({nodeVersion:'v22.23.3',npmVersion:'10.9.9',npmCliSha256:'8e5f6f3429f8cdbe693cdc29904e9d5a7b127a494bd15c804bd54c7403bfcbe7',expectedRunnerImageId:'sha256:ee4f9e8732160bd59b9fc5742ab20360b145b5a1d4931c8c0f5cd733f7849bc6'});
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const fail=reason=>{const e=new Error(reason);e.reason=reason;throw e;};
function runtimeFacts(){const glibc=process.platform==='linux'?process.report?.getReport()?.header?.glibcVersionRuntime:null;return{os:process.platform,cpu:process.arch,libc:typeof glibc==='string'&&/^\d+\.\d+/.test(glibc)?'glibc':'unknown',nodeVersion:process.version,loadContextClean:!Object.hasOwn(process.env,'NODE_OPTIONS')&&!Object.hasOwn(process.env,'NODE_PATH')&&process.execArgv.length===0};}
function assertHostRuntime(facts,target){if(model.canonical(target)!==model.canonical({os:'linux',cpu:'arm64',libc:'glibc'})||facts.os!==target.os||facts.cpu!==target.cpu||facts.libc!==target.libc||facts.nodeVersion!==PROFILE.nodeVersion||facts.loadContextClean!==true)fail('RUNTIME_UNSUPPORTED');}
function assertRuntime(facts,target){assertHostRuntime(facts,target);if(facts.npmVersion!==PROFILE.npmVersion||facts.npmCliSha256!==PROFILE.npmCliSha256)fail('RUNTIME_UNSUPPORTED');return{reason:'RUNTIME_VALID'};}
function recipe(node,cli,stage,privateRoot){if(!path.isAbsolute(node)||!path.isAbsolute(cli)||!path.isAbsolute(stage)||!path.isAbsolute(privateRoot))fail('RUNTIME_UNSUPPORTED');const home=path.join(privateRoot,'home'),tmp=path.join(privateRoot,'tmp');return{command:node,args:[cli,'ci','--offline','--ignore-scripts','--no-audit','--no-fund','--no-update-notifier','--include=dev','--include=optional','--include=peer','--registry=http://127.0.0.1:9','--cache='+path.join(privateRoot,'cache'),'--userconfig='+path.join(home,'user.npmrc'),'--globalconfig='+path.join(home,'global.npmrc')],timeoutMs:300000,maxBytes:4*1024*1024,spawnOptions:{cwd:stage,env:{PATH:[path.dirname(node),'/usr/bin','/bin'].join(path.delimiter),LANG:'C',LC_ALL:'C',HOME:home,USERPROFILE:home,CI:'true',NO_UPDATE_NOTIFIER:'1',TMPDIR:tmp,TMP:tmp,TEMP:tmp}}};}
async function trustedNpm(project,explicit,facts,target){const cli=await require('./install').resolveTrustedNpmCli(project,{explicit}),bytes=await model.readBound(cli,2*1024*1024);let cursor=path.dirname(cli),version;
 for(let i=0;i<5;i++){try{const m=JSON.parse(await model.readBound(path.join(cursor,'package.json')));if(m.name==='npm'){version=m.version;break;}}catch{}const parent=path.dirname(cursor);if(parent===cursor)break;cursor=parent;}
 const identity={...facts,npmVersion:version,npmCliSha256:sha(bytes)};assertRuntime(identity,target);return{cli,identity};}
async function dispatchNpm(invocation, verifyBeforeNpm, expected) {
 if(typeof verifyBeforeNpm!=='function')fail('AUTHORITY_CHECK_UNAVAILABLE');
 let token;try{token=await verifyBeforeNpm();}catch(error){if(error?.reason)throw error;fail('AUTHORITY_CHECK_UNAVAILABLE');}
 const now=Date.now();
 if(!token||token.reason!=='STAGE_DISPATCH_AUTHORIZED'||token.bundleSha256!==expected.bundleSha256||token.inputSha256!==expected.inputSha256||!Number.isFinite(Date.parse(token.checkedAt))||Date.parse(token.checkedAt)>now||!Number.isFinite(Date.parse(token.validUntil))||Date.parse(token.validUntil)<=now)fail('AUTHORITY_CHECK_UNAVAILABLE');
 // This is a decision-time guard, not an atomic wallclock publication primitive.
 // No await or project hook runs between this guard and dispatch.
 await require('./bounded-process').runCapture(invocation.command,invocation.args,invocation);
 return {checkedAt:token.checkedAt,validUntil:token.validUntil};
}
async function populate({project,stage,policy,archives,captured,npmCli,verifiedBundleSha256,verifyBeforeNpm}){
 if(typeof verifyBeforeNpm!=='function'||!/^[a-f0-9]{64}$/.test(verifiedBundleSha256||''))fail('AUTHORITY_CHECK_UNAVAILABLE');
 const facts=runtimeFacts();assertHostRuntime(facts,policy.target);project=await fs.realpath(project);stage=path.resolve(stage);
 const rel=path.relative(project,stage);if(!rel||!rel.startsWith('..'+path.sep)&&rel!=='..')fail('WORKSPACE_PATH_INVALID');
 const tool=await trustedNpm(project,npmCli,facts,policy.target);const helpers=require('./npm-composition-stage');const prepared=await helpers.stageInputs(project,stage,policy,archives,{captured});
 const privateRoot=await fs.mkdtemp(path.join(path.dirname(stage),'.pkgxray-populate-'));const home=path.join(privateRoot,'home');for(const d of ['home','tmp','cache','quarantine'])await fs.mkdir(path.join(privateRoot,d),{mode:0o700});await fs.writeFile(path.join(home,'user.npmrc'),'');await fs.writeFile(path.join(home,'global.npmrc'),'');
 try{
  const packages=[],budget={files:0,bytes:0};
  for(const pkg of prepared.input.packages){const archive=prepared.archives.find(a=>a.location===pkg.location);const verified=await require('./artifact').verifyFile(archive.path,pkg.entry.integrity);if(verified.sha256!==archive.sha256)fail('ARCHIVE_DIGEST_MISMATCH');const extracted=await fs.mkdtemp(path.join(privateRoot,'quarantine','artifact-'));await require('./quarantine').extractTarball(archive.path,extracted);const files=await require('./install').inventory(extracted,budget);if(files.has('npm-shrinkwrap.json'))fail('UNSUPPORTED_INPUT');const manifest=JSON.parse(await model.readBound(path.join(extracted,'package.json')));model.assertArchive(pkg,manifest);packages.push({...pkg,files,artifactSha256:archive.sha256});if((await require('./artifact').verifyFile(archive.path,pkg.entry.integrity)).sha256!==archive.sha256)fail('ARCHIVE_DIGEST_MISMATCH');}
  for(const pkg of prepared.input.packages){const archive=prepared.archives.find(a=>a.location===pkg.location);if((await require('./artifact').verifyFile(archive.path,pkg.entry.integrity)).sha256!==archive.sha256)fail('ARCHIVE_DIGEST_MISMATCH');}
  await trustedNpm(project,tool.cli,runtimeFacts(),policy.target);
  const invocation=recipe(process.execPath,tool.cli,stage,privateRoot);const dispatchAuthority=await dispatchNpm(invocation,verifyBeforeNpm,{bundleSha256:verifiedBundleSha256,inputSha256:prepared.input.lockfileSha256});
  const afterTool=await trustedNpm(project,tool.cli,runtimeFacts(),policy.target);if(afterTool.cli!==tool.cli)fail('RUNTIME_UNSUPPORTED');await require('./bundle').recheckInputs(project,policy,prepared.input);
  const result=await helpers.verifyTree(stage,prepared,packages);return{...result,reason:'STAGE_TREE_VERIFIED',stage,prepared,runtime:tool.identity,expectedRunnerImageId:PROFILE.expectedRunnerImageId,dispatchAuthority,verification:{prepared,packages},installationApproved:false};
 }finally{await fs.rm(privateRoot,{recursive:true,force:true});}
}
module.exports={PROFILE,runtimeFacts,assertHostRuntime,assertRuntime,recipe,dispatchNpm,populate};

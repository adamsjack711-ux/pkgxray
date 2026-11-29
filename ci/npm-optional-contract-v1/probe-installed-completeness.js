#!/usr/bin/env node
'use strict';
// Discovery probe, not a passing optional-bundle acceptance test. The existing
// bundle preflight prevents reaching this legacy installer's optional-skip path.
const fs=require('node:fs/promises'),path=require('node:path'),os=require('node:os'),crypto=require('node:crypto');
const {execFileSync}=require('node:child_process');
const ROOT=path.resolve(__dirname,'../..');
const {verifyInstalled}=require(path.join(ROOT,'src/install'));
const {inputs}=require(path.join(ROOT,'src/bundle'));
const hash=b=>crypto.createHash('sha256').update(b).digest('hex');
async function main(){
 const temporary=await fs.mkdtemp(path.join(os.tmpdir(),'pkgxray-optional-completeness-'));
 const rows=[];
 try{
  const bytes=Buffer.from('{"name":"inert-optional","version":"1.0.0"}\n');
  for(const kind of ['complete','missing-optional','missing-optional-required-child','missing-optional-with-cache']){
   const root=path.join(temporary,kind);await fs.mkdir(path.join(root,'node_modules'),{recursive:true});
   const pkg=(name)=>({location:'node_modules/'+name,entry:{optional:true},files:new Map([['package.json',hash(bytes)]])});
   const packages=[pkg('inert-optional')];
   if(kind==='complete'||kind==='missing-optional-required-child'){
    await fs.mkdir(path.join(root,'node_modules/inert-optional'));await fs.writeFile(path.join(root,'node_modules/inert-optional/package.json'),bytes);
   }
   if(kind==='missing-optional-required-child')packages.push({...pkg('inert-child'),location:'node_modules/inert-optional/node_modules/inert-child'});
   if(kind==='missing-optional-with-cache'){await fs.mkdir(path.join(root,'cache'));await fs.writeFile(path.join(root,'cache/inert-bytes'),bytes);}
   let result,error;try{result=await verifyInstalled(root,packages);}catch(e){error=e.code||e.name;}
   rows.push({id:kind,expectedSelectedLocations:packages.map(p=>p.location),helperReturned:!!result,installed:result?.installed??null,skipped:result?.skipped??null,error:error??null,completeSelectedTree:!!result&&result.installed.length===packages.length&&result.skipped.length===0});
  }
  const project=path.join(temporary,'bundle-preflight');await fs.mkdir(project);
  const manifest={name:'inert-root',version:'1.0.0',optionalDependencies:{'inert-optional':'1.0.0'}};
  const lock={lockfileVersion:3,packages:{'':manifest,'node_modules/inert-optional':{version:'1.0.0',optional:true,resolved:'https://registry.fixture/inert-optional.tgz',integrity:'sha512-'+Buffer.alloc(64).toString('base64')}}};
  await fs.writeFile(path.join(project,'package.json'),JSON.stringify(manifest));await fs.writeFile(path.join(project,'package-lock.json'),JSON.stringify(lock));
  let bundleReason;try{await inputs(project,{allowedRegistries:['https://registry.fixture'],dependencyModel:'npm-required-peers-v1'});bundleReason='ACCEPTED';}catch(e){bundleReason=e.reason;}
  const discoveryConfirmed=rows[0].completeSelectedTree&&rows.slice(1).every(r=>r.helperReturned&&!r.completeSelectedTree&&r.skipped.length>0)&&bundleReason==='UNSUPPORTED_INPUT';
  console.log(JSON.stringify({schemaVersion:1,kind:'post-discovery baseline observation; not frozen optional feature acceptance',sourceCommit:execFileSync('git',['-C',ROOT,'rev-parse','HEAD'],{encoding:'utf8'}).trim(),scannerBuildId:require(path.join(ROOT,'src/artifact')).BUILD_ID,platform:process.platform,node:process.version,observedAt:new Date().toISOString(),productSourceChanged:false,installOrPromotionExecuted:false,networkConfinementMeasured:false,credentialsUsed:false,bundlePreflightReason:bundleReason,bundleCurrentlyExposesOptionalSkipping:false,discoveryConfirmed,rows,temporaryInputsDeleted:true},null,2));
  if(!discoveryConfirmed)process.exitCode=1;
 }finally{await fs.rm(temporary,{recursive:true,force:true});}
}
main().catch(()=>{console.error('Optional completeness discovery probe failed');process.exitCode=1;});

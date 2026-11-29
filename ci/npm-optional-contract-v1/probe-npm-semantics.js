#!/usr/bin/env node
'use strict';
// Post-discovery reference observations, not pre-frozen product acceptance.
// file: tarballs are used only by pinned npm; pkgxray still refuses that source.
const fs=require('node:fs'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const IMAGE='sha256:c3de60bf2f9dd0ac6370e6117950ff62d6e339527e7472301c9c78a017978392';
function worker(){
 const fs=require('node:fs'),path=require('node:path'),os=require('node:os'),{spawnSync}=require('node:child_process');
 const root=fs.mkdtempSync('/tmp/optional-reference-'),env={PATH:'/usr/local/bin:/usr/bin:/bin',HOME:root,LANG:'C'};
 const run=(file,args,cwd)=>spawnSync(file,args,{cwd,env,encoding:'utf8',timeout:30000,maxBuffer:1024*1024});
 const normal=value=>JSON.parse(JSON.stringify(value).replaceAll(root,'<FIXTURE_ROOT>'));
 const flag=(entry,name)=>({present:Object.hasOwn(entry,name),value:entry[name]??null});
 function pack(directory,name,dependencies={}){
  const packageDir=path.join(directory,name,'package');fs.mkdirSync(packageDir,{recursive:true});
  fs.writeFileSync(path.join(packageDir,'package.json'),JSON.stringify({name,version:'1.0.0',dependencies,scripts:{postinstall:'node lifecycle-marker.js'}}));
  fs.writeFileSync(path.join(packageDir,'index.js'),'module.exports=1;\n');
  fs.writeFileSync(path.join(packageDir,'lifecycle-marker.js'),"require('node:fs').writeFileSync("+JSON.stringify(path.join(root,'LIFECYCLE_RAN'))+",'inert marker');\n");
  const file=path.join(directory,name+'.tgz');if(run('/bin/tar',['-czf',file,'-C',path.dirname(packageDir),'package'],directory).status!==0)throw Error('INERT_ARCHIVE_CREATION_FAILED');return 'file:'+file;
 }
 const npm=run('/usr/local/bin/npm',['--version'],root).stdout.trim();if(process.version!=='v22.23.3'||npm!=='10.9.9'||process.platform!=='linux')throw Error('PINNED_REFERENCE_RUNTIME_MISMATCH');
 const definitions=[
  ['NS-01','root-optional',false,false,false],
  ['NS-02','transitive-optional-subtree',false,false,false],
  ['NS-03','shared-required-optional',false,false,false],
  ['NS-04','same-name-optional-overrides',false,false,false],
  ['NS-05','missing-optional',false,false,false],
  ['NS-06','dev-shared-optional',true,true,false],
  ['NS-07','optional-root-missing-cold',true,true,false],
  ['NS-08','optional-subtree-missing-cold',true,true,false],
  ['NS-09','required-shared-missing-cold',true,true,false],
  ['NS-10','optional-warm-cache-source-missing',true,true,true],
  ['NS-11','optional-root-present-cold',true,false,false]
 ];
 const rows=[];
 try{
  for(const [id,kind,install,removeArchive,warm]of definitions){
   const directory=path.join(root,id);fs.mkdirSync(directory);
   const child=pack(directory,'fixture-child'),parent=pack(directory,'fixture-parent',{'fixture-child':child});
   let fields;
   if(kind==='missing-optional')fields={optionalDependencies:{'fixture-missing':'file:'+path.join(directory,'absent.tgz')}};
   else if(kind==='same-name-optional-overrides')fields={dependencies:{'fixture-child':'99.0.0'},optionalDependencies:{'fixture-child':child}};
   else if(['shared-required-optional','required-shared-missing-cold'].includes(kind))fields={dependencies:{'fixture-child':child},optionalDependencies:{'fixture-parent':parent}};
   else if(kind==='dev-shared-optional')fields={devDependencies:{'fixture-child':child},optionalDependencies:{'fixture-parent':parent}};
   else if(['transitive-optional-subtree','optional-subtree-missing-cold'].includes(kind))fields={optionalDependencies:{'fixture-parent':parent}};
   else fields={optionalDependencies:{'fixture-child':child}};
   const manifest={name:'inert-reference-project',version:'1.0.0',...fields};fs.writeFileSync(path.join(directory,'package.json'),JSON.stringify(manifest));
   const cache=path.join(directory,'lock-cache'),lockArgs=['install','--package-lock-only','--ignore-scripts','--offline','--no-audit','--no-fund','--cache',cache];
   const locked=run('/usr/local/bin/npm',lockArgs,directory);if(locked.status!==0)throw Error('REFERENCE_LOCK_CREATION_FAILED');
   const lock=JSON.parse(fs.readFileSync(path.join(directory,'package-lock.json')));
   if(removeArchive)fs.unlinkSync(child.slice(5));
   let ci=null,ciArgs=null;
   if(install){ciArgs=['ci','--ignore-scripts','--offline','--no-audit','--no-fund','--cache',warm?cache:path.join(directory,'fresh-ci-cache')];ci=run('/usr/local/bin/npm',ciArgs,directory);if(ci.error||ci.signal)throw Error('REFERENCE_INSTALL_PROCESS_FAILED');}
   const installed=['fixture-child','fixture-parent'].filter(name=>fs.existsSync(path.join(directory,'node_modules',name)));
   rows.push({id,kind,sourceProtocol:'file:',productSourceSupported:false,manifest:normal(manifest),lockRoot:normal(lock.packages['']),lockfileVersion:lock.lockfileVersion,
    nodes:Object.fromEntries(Object.entries(lock.packages).filter(([location])=>location).map(([location,entry])=>[location,{optional:flag(entry,'optional'),dev:flag(entry,'dev'),devOptional:flag(entry,'devOptional'),dependencies:normal(entry.dependencies||{})}])),
    lockCommand:normal(['/usr/local/bin/npm',...lockArgs]),lockExit:locked.status,installCommand:ciArgs?normal(['/usr/local/bin/npm',...ciArgs]):null,installExit:ci?.status??null,
    archiveRemovedBeforeInstall:removeArchive,installCache:install?(warm?'same private cache populated during lock generation':'new empty private cache'):null,installedLocations:installed.map(name=>'node_modules/'+name),lifecycleMarkerPresent:fs.existsSync(path.join(root,'LIFECYCLE_RAN')),
    observedNpmErrorCodes:ci?[...new Set((ci.stderr.match(/npm error code [A-Z0-9_]+/g)||[]).map(value=>value.slice('npm error code '.length)))]:[]});
  }
  const status=fs.readFileSync('/proc/self/status','utf8');
  return {platform:process.platform,node:process.version,npm,uid:process.getuid(),gid:process.getgid(),networkInterfaces:Object.keys(os.networkInterfaces()),noNewPrivs:status.match(/^NoNewPrivs:\s*(\S+)/m)?.[1]??null,capabilities:Object.fromEntries(['CapEff','CapPrm','CapInh','CapBnd','CapAmb'].map(name=>[name,status.match(new RegExp('^'+name+':\\s*(\\S+)','m'))?.[1]??null])),completedObservations:rows.length,skipped:0,rows};
 }finally{fs.rmSync(root,{recursive:true,force:true});}
}
if(require.main===module){try{
 // Keep worker source explicit and inspectable; no workspace or credentials are
 // mounted. Docker receives only this inert reference program on stdin.
 const inspected=spawnSync('docker',['image','inspect',IMAGE,'--format','{{json .}}'],{encoding:'utf8',timeout:10000,maxBuffer:1024*1024});let image;try{image=JSON.parse(inspected.stdout);}catch{throw Error('LOCAL_PINNED_IMAGE_UNAVAILABLE');}if(inspected.status!==0||image.Id!==IMAGE)throw Error('LOCAL_PINNED_IMAGE_ID_MISMATCH');
 const args=['run','--rm','--pull=never','-i','--network','none','--user','10001:10001','--cap-drop','ALL','--security-opt','no-new-privileges','--read-only','--pids-limit','128','--memory','256m','--tmpfs','/tmp:rw,nosuid,size=64m,uid=10001,gid=10001,mode=0700','--entrypoint','/usr/local/bin/node',IMAGE,'-'];
 const result=spawnSync('docker',args,{input:'console.log(JSON.stringify(('+worker.toString()+')()));\n',encoding:'utf8',timeout:120000,maxBuffer:4*1024*1024});if(result.status!==0)throw Error('PINNED_REFERENCE_PROBE_FAILED');
 const observations=JSON.parse(result.stdout),report={schemaVersion:1,purpose:'Post-discovery pinned npm reference semantics; not pre-frozen pkgxray acceptance',observedAt:new Date().toISOString(),scriptSha256:crypto.createHash('sha256').update(fs.readFileSync(__filename)).digest('hex'),image:{id:image.Id,repoDigests:image.RepoDigests,os:image.Os,architecture:image.Architecture},reproduction:'node ci/npm-optional-contract-v1/probe-npm-semantics.js > validation/npm-optional-contract-v1/npm-semantics.json',dockerCommand:['docker',...args],networkMode:'none',networkSyscallsMeasured:false,usesExternalRegistry:false,credentialsMounted:false,usesProductGate:false,sourceScope:'Inert local file: tgzs solely for npm semantics; file: remains unsupported by the product.',privateFixtureRetained:false,...observations};
 if(observations.rows.some(row=>row.lifecycleMarkerPresent)||observations.completedObservations!==11)throw Error('REFERENCE_OBSERVATION_INCOMPLETE');
 process.stdout.write(JSON.stringify(report,null,2)+'\n');
 }catch{process.stderr.write('Pinned npm reference probe unavailable; no private diagnostics emitted.\n');process.exitCode=1;}}

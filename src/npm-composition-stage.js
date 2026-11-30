'use strict';
// Private-stage helpers only. They cannot authorize or publish an installation.
const fs=require('node:fs/promises'),path=require('node:path'),crypto=require('node:crypto');
const {pathToFileURL}=require('node:url');
const model=require('./npm-composition'),artifact=require('./artifact');
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const fail=(reason,digest)=>{const e=new Error(reason);e.reason=reason;if(digest)e.artifactDigest=digest;throw e;};
async function sameInputs(project,policy,input){let current;try{current=await model.loadProject(project,policy);}catch{fail('INPUT_CHANGED');}if(current.manifestSha256!==input.manifestSha256||current.lockfileSha256!==input.lockfileSha256||model.canonical(current.composition.proof)!==model.canonical(input.composition.proof))fail('INPUT_CHANGED');}
async function stageInputs(project,stage,policy,archives,{captured}={}){
 const input=await model.loadProject(project,policy);if(captured)await sameInputs(project,policy,captured);
 stage=path.resolve(stage);project=await fs.realpath(project);
 const relative=path.relative(project,stage);if(!relative||!relative.startsWith('..'+path.sep)&&relative!=='..')fail('WORKSPACE_PATH_INVALID');
 const parent=path.dirname(stage),s=await fs.lstat(parent);if(!s.isDirectory()||s.isSymbolicLink()||await fs.realpath(parent)!==parent)fail('WORKSPACE_PATH_INVALID');
 const expected=input.packages.map(p=>p.location).sort();if(model.canonical(Object.keys(archives).sort())!==model.canonical(expected))fail('ARCHIVE_MISSING');
 // Read and hash every source before creating the new stage, including archives
 // excluded only from the target tree. No source path is reused for a later copy.
 const archiveBytes=[];let total=0;
 for(const pkg of input.packages){const selected=archives[pkg.location];let bytes;try{bytes=await model.readBound(selected.path,64*1024*1024);}catch{fail('ARCHIVE_MISSING',selected.sha256);}total+=bytes.length;if(total>512*1024*1024)fail('UNSUPPORTED_INPUT');
  if(!/^[a-f0-9]{64}$/.test(selected.sha256)||sha(bytes)!==selected.sha256)fail('ARCHIVE_DIGEST_MISMATCH',selected.sha256);
  const algorithms=artifact.integrityEntries(pkg.entry.integrity);if(!algorithms.some(a=>crypto.timingSafeEqual(crypto.createHash(a.algorithm).update(bytes).digest(),a.digest)))fail('ARCHIVE_DIGEST_MISMATCH',selected.sha256);
  archiveBytes.push({pkg,sha256:selected.sha256,bytes});
 }
 const bound=[];for(const file of input.composition.inputs){const bytes=await model.readBound(path.join(project,file.path));if(sha(bytes)!==file.sha256)fail('INPUT_CHANGED');bound.push({file,bytes});}
 try{await fs.mkdir(stage,{mode:0o700});}catch(e){if(e.code==='EEXIST')fail('STAGE_EXISTS');throw e;}
 const rewritten=JSON.parse(input.lockBytes),retained=[];await fs.mkdir(path.join(stage,'.pkgxray-archives'),{mode:0o700});
 for(const a of archiveBytes){const file=path.join(stage,'.pkgxray-archives',a.sha256+'.tgz');try{await fs.writeFile(file,a.bytes,{flag:'wx',mode:0o600});}catch(e){if(e.code!=='EEXIST')throw e;if(sha(await model.readBound(file,512*1024*1024))!==a.sha256)fail('ARCHIVE_DIGEST_MISMATCH',a.sha256);}
  rewritten.packages[a.pkg.location]={...a.pkg.entry,resolved:pathToFileURL(file).href,integrity:'sha256-'+Buffer.from(a.sha256,'hex').toString('base64')};retained.push({location:a.pkg.location,path:file,sha256:a.sha256});
 }
 for(const {file,bytes}of bound){const target=path.join(stage,file.path);await fs.mkdir(path.dirname(target),{recursive:true});await fs.writeFile(target,bytes,{flag:'wx',mode:0o600});}
 const rewrittenBytes=Buffer.from(JSON.stringify(rewritten));await fs.writeFile(path.join(stage,'package-lock.json'),rewrittenBytes,{flag:'wx',mode:0o600});await sameInputs(project,policy,input);
 return {reason:'STAGE_READY',stage,input,archives:retained,rewrittenLockSha256:sha(rewrittenBytes),installationApproved:false,lifecycleScripts:'not-executed',npmExecuted:false};
}
function safeFile(name){if(typeof name!=='string'||!name||name.startsWith('/')||name.includes('\\')||name.split('/').some(p=>!p||p==='.'||p==='..'||p==='node_modules'))fail('INSTALL_TREE_MISMATCH');}
function namespace(pkg,composition){const member=composition.members.filter(m=>pkg.location.startsWith(m.location+'/node_modules/')).sort((a,b)=>b.location.length-a.location.length)[0];const prefix=member?member.location:'';const rest=prefix?pkg.location.slice(prefix.length+1):pkg.location;const parts=rest.split('/');let index=0,last='';while(index<parts.length){if(parts[index++]!=='node_modules')fail('INSTALL_TREE_MISMATCH');last=[prefix,...parts.slice(0,index)].filter(Boolean).join('/');const name=parts[index];index+=name?.startsWith('@')?2:1;if(index>parts.length)fail('INSTALL_TREE_MISMATCH');}return last+'/.bin';}
async function verifyTree(stage,prepared,packages){
 stage=path.resolve(stage);if(stage!==prepared.stage)fail('INSTALL_TREE_MISMATCH');const composition=prepared.input.composition;const expectedLocations=composition.registry.map(p=>p.location).sort();if(model.canonical(packages.map(p=>p.location).sort())!==model.canonical(expectedLocations))fail('DEPENDENCY_SET_MISMATCH');
 for(const archive of prepared.archives){let bytes;try{bytes=await model.readBound(archive.path,64*1024*1024);}catch{fail('ARCHIVE_MISSING',archive.sha256);}if(sha(bytes)!==archive.sha256)fail('ARCHIVE_DIGEST_MISMATCH',archive.sha256);}
 const expected=new Map(),seen=new Set(),verified=new Map(),owners=new Map(),commands=new Map(),actualLinks=[],workspaceSeen=new Set(),hiddenLocks=[];let entries=0,totalBytes=0;
 function command(link,target,digest){if(commands.has(link)&&!commands.get(link).targets.has(target))fail('WORKSPACE_BIN_COLLISION',digest);if(!commands.has(link))commands.set(link,{targets:new Set(),digests:new Set()});commands.get(link).targets.add(target);commands.get(link).digests.add(digest);}
 for(const input of composition.inputs){let bytes;try{bytes=await model.readBound(path.join(stage,input.path));}catch{fail('INSTALL_INPUT_MISMATCH');}if(sha(bytes)!==input.sha256)fail('INSTALL_INPUT_MISMATCH');verified.set(input.path,bytes);}
 if(sha(await model.readBound(path.join(stage,'package-lock.json')))!==prepared.rewrittenLockSha256)fail('INSTALL_INPUT_MISMATCH');
 for(const p of packages){const original=composition.registry.find(x=>x.location===p.location),archive=prepared.archives.find(a=>a.location===p.location);if(!archive||archive.sha256!==p.artifactSha256||p.name!==original.name||p.version!==original.version||p.entry.integrity!==original.entry.integrity||p.entry.resolved!==original.entry.resolved)fail('DEPENDENCY_SET_MISMATCH');
  if(!composition.selected.includes(p.location))continue;
  let st;try{st=await fs.lstat(path.join(stage,p.location));}catch{fail('INSTALL_TREE_INCOMPLETE',p.artifactSha256);}if(!st.isDirectory()||st.isSymbolicLink())fail('INSTALL_TREE_MISMATCH',p.artifactSha256);
  if(!(p.files instanceof Map)||!p.files.has('package.json'))fail('INSTALL_TREE_MISMATCH',p.artifactSha256);
  for(const [name,digest]of p.files){safeFile(name);if(!/^[a-f0-9]{64}$/.test(digest))fail('INSTALL_TREE_MISMATCH');const file=p.location+'/'+name;expected.set(file,digest);owners.set(file,p.artifactSha256);}
 }
 const topRoots=['node_modules',...composition.members.map(m=>m.location+'/node_modules')];
 // Enumerate the entire private project without following links, rather than
 // only walking declared roots. Normal firstparty file contents are outside
 // archive approval; any unplanned dependency namespace is still forbidden.
 const namespaces=new Set(composition.managedRoots),selectedRoots=new Set(composition.selected);let catalogEntries=0;
 async function catalog(relative=''){for(const entry of await fs.readdir(path.join(stage,relative),{withFileTypes:true})){if(++catalogEntries>100000)fail('INSTALL_TREE_MISMATCH');const file=relative?relative+'/'+entry.name:entry.name;
  if(entry.name==='node_modules'&&!selectedRoots.has(file)&&(!namespaces.has(file)||!entry.isDirectory()))fail('INSTALL_TREE_MISMATCH');
  if(entry.isSymbolicLink()){const binNamespace=path.posix.dirname(file);if(!Object.hasOwn(composition.links,file)&&![...namespaces].some(n=>binNamespace===n+'/.bin')&&!topRoots.some(n=>file.startsWith(n+'/')))fail('INSTALL_TREE_MISMATCH');continue;}
  if(entry.isDirectory())await catalog(file);else if(!entry.isFile())fail('INSTALL_TREE_MISMATCH');
 }}
 await catalog();
 const allowedDirectories=new Set(topRoots);
 for(const file of [...expected.keys(),...Object.keys(composition.links),...composition.firstPartyBins.map(b=>'node_modules/.bin/'+b.command)]){let parent=path.posix.dirname(file);while(parent!=='.'){allowedDirectories.add(parent);parent=path.posix.dirname(parent);}}
 for(const p of packages.filter(p=>composition.selected.includes(p.location)))allowedDirectories.add(namespace(p,composition));
 async function walk(relative){for(const entry of await fs.readdir(path.join(stage,relative),{withFileTypes:true})){if(++entries>100000)fail('INSTALL_TREE_MISMATCH');const file=relative+'/'+entry.name,full=path.join(stage,file);
  if(entry.isSymbolicLink()){
   const text=await fs.readlink(full);
   if(Object.hasOwn(composition.links,file)){const target=composition.links[file];if(text!==path.posix.relative(path.posix.dirname(file),target))fail('INSTALL_WORKSPACE_LINK_MISMATCH');const stat=await fs.lstat(path.join(stage,target));if(!stat.isDirectory()||stat.isSymbolicLink())fail('INSTALL_WORKSPACE_LINK_MISMATCH');workspaceSeen.add(file);}
   else if(path.posix.basename(relative)==='.bin')actualLinks.push({file,text});
   else if(entry.name==='.package-lock.json')fail('INSTALL_TREE_MISMATCH');else fail('INSTALL_WORKSPACE_LINK_MISMATCH');
  }else if(entry.isDirectory()){if(!allowedDirectories.has(file))fail('INSTALL_TREE_MISMATCH');if(Object.hasOwn(composition.links,file))fail('INSTALL_WORKSPACE_LINK_MISMATCH');await walk(file);}
  else if(entry.isFile()){
   if(entry.name==='.package-lock.json'&&composition.managedRoots.includes(relative)){hiddenLocks.push(file);continue;}
   const bytes=await model.readBound(full);totalBytes+=bytes.length;if(totalBytes>512*1024*1024||!expected.has(file)||sha(bytes)!==expected.get(file))fail('INSTALL_TREE_MISMATCH',owners.get(file));seen.add(file);verified.set(file,bytes);
  }else fail('INSTALL_TREE_MISMATCH');
 }}
 for(const root of topRoots){try{const st=await fs.lstat(path.join(stage,root));if(!st.isDirectory()||st.isSymbolicLink())fail('INSTALL_TREE_MISMATCH');await walk(root);}catch(e){if(e.code!=='ENOENT')throw e;}}
 for(const location of Object.keys(composition.links))if(!workspaceSeen.has(location))fail('INSTALL_WORKSPACE_LINK_MISMATCH');
 for(const file of expected.keys())if(!seen.has(file))fail('INSTALL_TREE_INCOMPLETE',owners.get(file));
 for(const pkg of packages.filter(p=>composition.selected.includes(p.location))){let manifest;try{manifest=JSON.parse(verified.get(pkg.location+'/package.json'));model.assertArchive(pkg,manifest);}catch{fail('INSTALL_TREE_MISMATCH',pkg.artifactSha256);}for(const b of model.bins(manifest,pkg.location)){if(!expected.has(b.path))fail('INSTALL_BIN_TARGET_MISSING',pkg.artifactSha256);command(namespace(pkg,composition)+'/'+b.command,b.path,pkg.artifactSha256);}}
 for(const b of composition.firstPartyBins)command('node_modules/.bin/'+b.command,b.path,null);
 function resolveTyped(file,text){if(path.posix.isAbsolute(text)||text.includes('\\'))fail('INSTALL_BIN_MISMATCH');let target=path.posix.normalize(path.posix.join(path.posix.dirname(file),text));const visited=new Set();for(let depth=0;depth<=8;depth++){if(target.startsWith('../')||target==='..')fail('INSTALL_BIN_MISMATCH');const link=Object.keys(composition.links).find(p=>target===p||target.startsWith(p+'/'));if(!link)return target;if(depth===8||visited.has(link))fail('INSTALL_BIN_MISMATCH');visited.add(link);target=composition.links[link]+target.slice(link.length);}fail('INSTALL_BIN_MISMATCH');}
 const linked=new Set();for(const link of actualLinks){const plan=commands.get(link.file),target=resolveTyped(link.file,link.text);if(!plan||!plan.targets.has(target)||!verified.has(target))fail('INSTALL_BIN_MISMATCH');const actual=path.relative(stage,await fs.realpath(path.join(stage,link.file))).split(path.sep).join('/');if(actual!==target)fail('INSTALL_BIN_MISMATCH');linked.add(link.file);}
 for(const [file,plan]of commands)if(!linked.has(file))fail('INSTALL_BIN_MISSING',plan.digests.size===1?[...plan.digests][0]:undefined);
 // Generated npm metadata is never promoted. Remove only regular files within
 // this private stage after every tree/input/link check succeeds.
 for(const file of hiddenLocks){await model.readBound(path.join(stage,file));await fs.unlink(path.join(stage,file));}
 return {reason:'TREE_VALID',dependencyTreeSha256:artifact.fingerprint({inputs:composition.inputs,lock:prepared.rewrittenLockSha256,files:[...expected].sort(),workspaceLinks:composition.links,bins:actualLinks.sort((a,b)=>a.file.localeCompare(b.file)),selected:composition.selected,excluded:composition.excluded}),installed:composition.selected,excluded:composition.excluded,removedHiddenLocks:hiddenLocks,installationApproved:false};
}
module.exports={stageInputs,verifyTree};

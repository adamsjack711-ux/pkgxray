'use strict';
// One graph authority for portable proof preparation and installer preflight.
// This does not implement workspace staging or publication.
const fs = require('node:fs/promises');
const constants = require('node:fs').constants;
const path = require('node:path');
const crypto = require('node:crypto');
const range = require('./npm-range');
const artifact = require('./artifact');
const MODEL = 'npm-workspace-composition-v1';
const NAME = /^(?:@[a-zA-Z0-9][a-zA-Z0-9._-]*\/)?[a-zA-Z0-9][a-zA-Z0-9._-]*$/;
const FIELDS = ['name','version','dependencies','devDependencies','optionalDependencies','peerDependencies','peerDependenciesMeta','bin','os','cpu','libc'];
const hash = b => crypto.createHash('sha256').update(b).digest('hex');
const fail = reason => { const error = new Error(reason); error.reason = reason; throw error; };
const object = v => v !== null && typeof v === 'object' && !Array.isArray(v);
function canonical(v) { return Array.isArray(v) ? '['+v.map(canonical).join(',')+']' : object(v) ? '{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+canonical(v[k])).join(',')+'}' : JSON.stringify(v); }
function relative(v, glob = false) {
  if (typeof v !== 'string' || !v || v.length > 1024 || v.includes('\\') || v.startsWith('/') || v.split('/').some(p => !p || p === '.' || p === '..' || p === 'node_modules' || p.startsWith('.') || !(glob && p === '*') && !/^[A-Za-z0-9_@][A-Za-z0-9._@-]*$/.test(p))) fail('WORKSPACE_PATH_INVALID');
  return v;
}
function declarations(manifest) {
  const d = manifest.workspaces;
  if (!Array.isArray(d) || !d.length || d.length > 100 || new Set(d).size !== d.length) fail('UNSUPPORTED_INPUT');
  return d.map(s => relative(s, true)).sort();
}
function matches(pattern, location) { const a=pattern.split('/'), b=location.split('/'); return a.length === b.length && a.every((p,i)=>p === '*' || p === b[i]); }
function shape(m, registry = false) {
  if (!object(m)) fail('UNSUPPORTED_INPUT');
  for (const field of ['overrides','bundledDependencies','bundleDependencies','engines','engineStrict','devEngines','packageManager']) if (Object.hasOwn(m,field)) fail('UNSUPPORTED_INPUT');
  for (const field of ['dependencies','devDependencies','optionalDependencies','peerDependencies']) {
    if (m[field] !== undefined && !object(m[field])) fail('UNSUPPORTED_INPUT');
    for (const [name,spec] of Object.entries(m[field] || {})) if (!NAME.test(name) || typeof spec !== 'string' || !(registry && field === 'devDependencies') && !range.validRange(spec)) fail('UNSUPPORTED_INPUT');
  }
  if (m.peerDependenciesMeta !== undefined && !object(m.peerDependenciesMeta)) fail('UNSUPPORTED_INPUT');
  for (const [name,meta] of Object.entries(m.peerDependenciesMeta || {})) if (!Object.hasOwn(m.peerDependencies || {},name) || !object(meta) || Object.keys(meta).some(k=>k!=='optional') || typeof meta.optional !== 'boolean') fail('UNSUPPORTED_INPUT');
}
const TOKENS = {os:['aix','android','darwin','freebsd','linux','openbsd','sunos','win32'],cpu:['arm','arm64','ia32','mips','mipsel','ppc','ppc64','riscv64','s390','s390x','x64'],libc:['glibc','musl']};
function applicable(m,target) {
  let result=true;
  for (const field of Object.keys(TOKENS)) {
    if (!Object.hasOwn(m,field)) continue;
    const values=typeof m[field] === 'string' ? [m[field]] : m[field];
    if (!Array.isArray(values) || !values.length || new Set(values).size !== values.length || values.some(v=>typeof v!=='string' || (!TOKENS[field].includes(v.replace(/^!/,'')) && v!=='any')) || values.includes('any') && values.length !== 1) fail('UNSUPPORTED_INPUT');
    const positive=values.filter(v=>!v.startsWith('!') && v!=='any');
    result &&= !values.includes('!'+target[field]) && (!positive.length || positive.includes(target[field]));
  }
  return result;
}
function bins(m,base) {
  if (m.directories?.bin !== undefined) fail('UNSUPPORTED_INPUT');
  const d=typeof m.bin === 'string' ? {[m.name?.split('/').at(-1)]:m.bin} : m.bin;
  if (d === undefined) return [];
  if (!object(d)) fail('UNSUPPORTED_INPUT');
  return Object.entries(d).map(([command,target])=>{
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(command) || typeof target!=='string') fail('UNSUPPORTED_INPUT');
    const rel=relative(target.replace(/^\.\//,'')); return {command,path:(base ? base+'/' : '')+rel};
  }).sort((a,b)=>a.command.localeCompare(b.command));
}
function metadata(m) {
  if(!object(m))fail('FIRST_PARTY_MISMATCH');
  const maps=['dependencies','devDependencies','optionalDependencies','peerDependencies','peerDependenciesMeta'];
  const result=Object.fromEntries(FIELDS.filter(f=>f!=='bin'&&!maps.includes(f)&&Object.hasOwn(m,f)).map(f=>[f,m[f]]));
  for(const field of maps)result[field]=m[field] || {};
  result.bin=bins(m,'');return result;
}
function packageLocation(location,members) {
  const member=members.filter(p=>location.startsWith(p+'/node_modules/')).sort((a,b)=>b.length-a.length)[0];
  let rest=member ? location.slice(member.length+1) : location;
  const parts=rest.split('/'); let name, namespace=member || '';
  while (parts.length) {
    if (parts.shift()!=='node_modules') fail('WORKSPACE_PATH_INVALID');
    const first=parts.shift(); name=first?.startsWith('@') ? first+'/'+parts.shift() : first;
    if (!NAME.test(name || '')) fail('WORKSPACE_PATH_INVALID');
    if (!parts.length) return {name,namespace};
    namespace=(namespace ? namespace+'/' : '')+'node_modules/'+name;
  }
  fail('WORKSPACE_PATH_INVALID');
}
function compose({manifestBytes,lockBytes,memberBytes={},binFiles={},target,allowedRegistries}) {
  if (canonical(target)!==canonical({os:'linux',cpu:'arm64',libc:'glibc'}) || !Array.isArray(allowedRegistries) || !allowedRegistries.length) fail('UNSUPPORTED_INPUT');
  let manifest,lock;
  try { manifest=JSON.parse(manifestBytes);lock=JSON.parse(lockBytes); } catch { fail('UNSUPPORTED_INPUT'); }
  shape(manifest); const patterns=declarations(manifest);
  if (lock.lockfileVersion!==3 || !object(lock.packages) || !object(lock.packages[''])) fail('UNSUPPORTED_INPUT');
  shape(lock.packages['']);
  if (canonical(metadata(manifest))!==canonical(metadata(lock.packages[''])) || canonical(manifest.workspaces)!==canonical(lock.packages[''].workspaces)) fail('FIRST_PARTY_MISMATCH');
  const locations=Object.keys(memberBytes).sort();
  if (!locations.length || locations.length>200 || new Set(locations.map(p=>p.toLowerCase())).size!==locations.length) fail('FIRST_PARTY_MISMATCH');
  const firstParty=new Map([['',manifest]]), names=new Set(), members=[], inputs=[{path:'package.json',sha256:hash(manifestBytes)}];
  for (const location of locations) {
    relative(location);if (!patterns.some(p=>matches(p,location))) fail('FIRST_PARTY_MISMATCH');
    let m;try {m=JSON.parse(memberBytes[location]);}catch {fail('FIRST_PARTY_MISMATCH');}shape(m);
    if (!NAME.test(m.name || '') || !range.validVersion(m.version) || names.has(m.name.toLowerCase()) || m.workspaces!==undefined) fail('FIRST_PARTY_MISMATCH');
    if(!object(lock.packages[location]))fail('FIRST_PARTY_MISMATCH');shape(lock.packages[location]);
    if(canonical(metadata(m))!==canonical(metadata(lock.packages[location]))) fail('FIRST_PARTY_MISMATCH');
    names.add(m.name.toLowerCase());firstParty.set(location,m);members.push({location,name:m.name,version:m.version,manifestSha256:hash(memberBytes[location])});inputs.push({path:location+'/package.json',sha256:hash(memberBytes[location])});
  }
  for (const pattern of patterns) if (!locations.some(p=>matches(pattern,p))) fail('FIRST_PARTY_MISMATCH');
  const firstPartyBins=[];
  for (const [base,m] of firstParty) for (const bin of bins(m,base)) {
    if (!Object.hasOwn(binFiles,bin.path)) fail('FIRST_PARTY_MISMATCH');
    firstPartyBins.push({...bin,sha256:hash(binFiles[bin.path])});if(!inputs.some(i=>i.path===bin.path))inputs.push({path:bin.path,sha256:hash(binFiles[bin.path]),kind:'first-party-bin'});
  }
  if (new Set(inputs.map(i=>i.path)).size!==inputs.length) fail('FIRST_PARTY_MISMATCH');
  const expectedBins=new Set(inputs.filter(i=>i.kind==='first-party-bin').map(i=>i.path));
  if (Object.keys(binFiles).some(p=>!expectedBins.has(p))) fail('FIRST_PARTY_MISMATCH');
  const registry=[],links={},byLocation=new Map();
  for (const [location,e] of Object.entries(lock.packages)) {
    if (firstParty.has(location)) continue;
    if (!object(e)) fail('UNSUPPORTED_INPUT');
    if (e.link===true) {
      relative(e.resolved);if (!firstParty.has(e.resolved) || !e.resolved || Object.keys(e).some(k=>!['resolved','link'].includes(k))) fail('WORKSPACE_PATH_INVALID');
      const id=packageLocation(location,locations);if (id.name!==firstParty.get(e.resolved).name) fail('FIRST_PARTY_MISMATCH');links[location]=e.resolved;byLocation.set(location,{location:e.resolved,name:id.name,version:firstParty.get(e.resolved).version});continue;
    }
    if (!location.includes('node_modules/')) fail('FIRST_PARTY_MISMATCH');
    const id=packageLocation(location,locations);shape(e,true);if (!range.validVersion(e.version) || e.name!==undefined && e.name!==id.name || e.inBundle || e.link!==undefined) fail('UNSUPPORTED_INPUT');
    let url;try {url=new URL(e.resolved);artifact.integrityEntries(e.integrity);}catch {fail('UNSUPPORTED_INPUT');}
    if (url.protocol!=='https:' || url.username || url.password || url.hash || url.search || !allowedRegistries.includes(url.origin)) fail('UNSUPPORTED_INPUT');
    const p={location,name:id.name,version:e.version,entry:e,namespace:id.namespace};registry.push(p);byLocation.set(location,p);
  }
  if (registry.length>1000) fail('UNSUPPORTED_INPUT');registry.sort((a,b)=>a.location.localeCompare(b.location));
  for (const member of members) if (links['node_modules/'+member.name]!==member.location) fail('FIRST_PARTY_MISMATCH');
  // A link namespace must be rooted at the project, a declared member, or an
  // actual registry package. A syntactically valid phantom ancestor is not a node.
  for(const location of Object.keys(links)){const {namespace}=packageLocation(location,locations);if(namespace && !firstParty.has(namespace) && !registry.some(p=>p.location===namespace))fail('DEPENDENCY_SET_MISMATCH');}
  function resolve(from,name) {
    let cursor=from;
    while (true) {
      if (path.posix.basename(cursor)!=='node_modules') {const found=byLocation.get((cursor ? cursor+'/' : '')+'node_modules/'+name);if(found)return found;}
      if(!cursor)return null;cursor=path.posix.dirname(cursor);if(cursor==='.')cursor='';
    }
  }
  const graph=new Map(),edges=[];
  for (const [from,m] of [...firstParty,...registry.map(p=>[p.location,p.entry])]) {
    const list=[];graph.set(from,list);const local=firstParty.has(from);
    const dependencies={...m.dependencies,...(local ? m.devDependencies : {}),...m.optionalDependencies};
    for (const [name,spec] of Object.entries(dependencies)) {
      const p=resolve(from,name);if(!p || !range.satisfies(p.version,spec))fail('DEPENDENCY_SET_MISMATCH');
      const optional=Object.hasOwn(m.optionalDependencies || {},name),dev=local && !optional && Object.hasOwn(m.devDependencies || {},name);
      const edge={from,to:p.location,name,kind:optional?'optional':dev?'dev':'dependency',optional,dev};list.push(edge);edges.push(edge);
    }
    for (const [name,spec] of Object.entries(m.peerDependencies || {})) {
      const optional=m.peerDependenciesMeta?.[name]?.optional===true;
      const context=local ? from : registry.find(p=>p.location===from).namespace;
      const p=resolve(context,name);if(!p && !optional || p && !range.satisfies(p.version,spec))fail('DEPENDENCY_SET_MISMATCH');
      const edge={from,to:p?.location || null,name,kind:'peer',optional,dev:false};list.push(edge);edges.push(edge);
    }
  }
  if(edges.length>20000)fail('UNSUPPORTED_INPUT');
  const targetMatch=new Map();for(const [location,m]of [...firstParty,...registry.map(p=>[p.location,p.entry])])targetMatch.set(location,applicable(m,target));
  for(const location of firstParty.keys())if(!targetMatch.get(location))fail('TARGET_REQUIRED_MISMATCH');
  function reach(active) {
    const states=new Map(),pending=[];
    for(const location of firstParty.keys()){states.set(location,1);pending.push([location,0]);}
    for(let i=0;i<pending.length;i++) {
      const [from,state]=pending[i];for(const edge of graph.get(from)||[]) {
        if(edge.to===null)continue;const next=state | (edge.optional?2:0) | (edge.dev?1:0);
        if(active && !targetMatch.get(edge.to)){if(!(next&2))fail('TARGET_REQUIRED_MISMATCH');continue;}
        const bit=1<<next,previous=states.get(edge.to)||0;if(!(previous&bit)){states.set(edge.to,previous|bit);pending.push([edge.to,next]);}
      }
    }
    return states;
  }
  const all=reach(false),active=reach(true),roles={};
  for(const p of registry) {
    const bits=all.get(p.location);if(!bits)fail('DEPENDENCY_SET_MISMATCH');const dev=!(bits&(1|4)),optional=!(bits&(1|2));const expected={dev,optional,devOptional:!(bits&1)&&!dev&&!optional};roles[p.location]=expected;
    for(const [field,value]of Object.entries(expected)){if(Object.hasOwn(p.entry,field)&&typeof p.entry[field]!=='boolean')fail('UNSUPPORTED_INPUT');if((p.entry[field]===true)!==value)fail('DEPENDENCY_SET_MISMATCH');}
    if(p.entry.peer!==undefined && typeof p.entry.peer!=='boolean')fail('UNSUPPORTED_INPUT');
  }
  const selected=registry.filter(p=>active.has(p.location)).map(p=>p.location),excluded=registry.filter(p=>!active.has(p.location)).map(p=>p.location);
  // A concrete .bin pathname can authorize only one declared target. npm's
  // winner depends on reification order; accepting an arbitrary winner would
  // make the signed graph an ambiguous installed-byte plan. Separate physical
  // namespaces remain independent, and inactive optional nodes create no link.
  const commandTargets=new Map();
  function bindCommand(namespace,bin){const command=namespace+'/'+bin.command,previous=commandTargets.get(command);if(previous!==undefined&&previous!==bin.path)fail('WORKSPACE_BIN_COLLISION');commandTargets.set(command,bin.path);}
  for(const bin of firstPartyBins)bindCommand('node_modules/.bin',bin);
  for(const p of registry.filter(p=>active.has(p.location)))for(const bin of bins({...p.entry,name:p.name},p.location))bindCommand((p.namespace?p.namespace+'/':'')+'node_modules/.bin',bin);
  const managedRoots=[...new Set(['node_modules',...locations.map(p=>p+'/node_modules'),...registry.map(p=>(p.namespace?p.namespace+'/':'')+'node_modules')])].sort();
  const proof={schemaVersion:1,model:MODEL,target,runtime:require('./npm-composition-populate').PROFILE,registry:registry.map(p=>({location:p.location,name:p.name,version:p.version,resolved:p.entry.resolved,integrity:p.entry.integrity})),firstPartyBins,inputs:inputs.sort((a,b)=>a.path.localeCompare(b.path)),members,links:Object.fromEntries(Object.entries(links).sort()),edges:edges.sort((a,b)=>canonical(a).localeCompare(canonical(b))),roles,selected,excluded,managedRoots};
  return {...proof,registry,installationApproved:false,proof};
}
async function readBound(file, maximum = 8*1024*1024) {
  const absolute=path.resolve(file);let prefix=path.parse(absolute).root;
  for(const part of absolute.slice(prefix.length).split(path.sep).slice(0,-1)){prefix=path.join(prefix,part);const s=await fs.lstat(prefix);if(!s.isDirectory()||s.isSymbolicLink())fail('WORKSPACE_PATH_INVALID');}
  let handle;try{handle=await fs.open(absolute,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);const before=await handle.stat();if(!before.isFile()||before.nlink!==1||before.size>maximum)fail('FIRST_PARTY_MISMATCH');const bytes=await handle.readFile();const after=await handle.stat();if(before.size!==after.size||before.mtimeMs!==after.mtimeMs||before.ctimeMs!==after.ctimeMs)fail('FIRST_PARTY_MISMATCH');return bytes;}catch(error){if(error.reason)throw error;if(['ENOENT','ENOTDIR','ELOOP'].includes(error.code))fail('FIRST_PARTY_MISMATCH');throw error;}finally{await handle?.close();}
}
async function loadProject(project,policy) {
  const rootStat=await fs.lstat(project);if(!rootStat.isDirectory()||rootStat.isSymbolicLink())fail('WORKSPACE_PATH_INVALID');project=await fs.realpath(project);
  const manifestBytes=await readBound(path.join(project,'package.json')),lockBytes=await readBound(path.join(project,'package-lock.json'));let manifest;try{manifest=JSON.parse(manifestBytes);}catch{fail('UNSUPPORTED_INPUT');}const patterns=declarations(manifest),memberBytes={};let visited=0;
  async function expand(parts,prefix='') {
    if(!parts.length){memberBytes[prefix]=await readBound(path.join(project,prefix,'package.json'));return;}
    const [part,...rest]=parts;
    if(part!=='*'){const next=prefix?prefix+'/'+part:part;return expand(rest,next);}
    let entries;try{entries=await fs.readdir(path.join(project,prefix),{withFileTypes:true});}catch{fail('FIRST_PARTY_MISMATCH');}
    for(const entry of entries.sort((a,b)=>a.name.localeCompare(b.name))){if(++visited>10000)fail('UNSUPPORTED_INPUT');if(entry.name.startsWith('.')||entry.name==='node_modules')continue;if(entry.isSymbolicLink())fail('WORKSPACE_PATH_INVALID');if(entry.isDirectory())await expand(rest,prefix?prefix+'/'+entry.name:entry.name);}
  }
  for(const pattern of patterns)await expand(pattern.split('/'));
  const binFiles={};for(const [location,bytes]of [['',manifestBytes],...Object.entries(memberBytes)]){let m;try{m=JSON.parse(bytes);}catch{fail('FIRST_PARTY_MISMATCH');}for(const bin of bins(m,location))binFiles[bin.path]=await readBound(path.join(project,bin.path));}
  const composition=compose({manifestBytes,lockBytes,memberBytes,binFiles,target:policy.target,allowedRegistries:policy.allowedRegistries});
  return {manifestBytes,lockBytes,packages:composition.registry,manifestSha256:hash(manifestBytes),lockfileSha256:hash(lockBytes),composition};
}
function assertArchive(pkg,manifest) {
  shape(manifest,true);if(manifest.workspaces!==undefined || manifest.name!==pkg.name || manifest.version!==pkg.version)fail('DEPENDENCY_SET_MISMATCH');
  for(const field of ['dependencies','optionalDependencies','peerDependencies','peerDependenciesMeta'])if(canonical(manifest[field] || {})!==canonical(pkg.entry[field] || {}))fail('DEPENDENCY_SET_MISMATCH');
  for(const field of ['os','cpu','libc'])if(canonical(manifest[field])!==canonical(pkg.entry[field]))fail('DEPENDENCY_SET_MISMATCH');
  // npm normalizes string bins to the unscoped package command in lockfiles.
  // Compare declared commands and exact normalized targets, not arbitrary files.
  const archiveBins=bins(manifest,''),lockedBins=bins({...pkg.entry,name:pkg.name},'');
  if(canonical(archiveBins)!==canonical(lockedBins))fail('DEPENDENCY_SET_MISMATCH');
}
module.exports={MODEL,compose,loadProject,assertArchive,readBound,bins,canonical};

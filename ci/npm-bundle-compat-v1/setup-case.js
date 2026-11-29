"use strict";
// Trusted inert fixture controller, never product authorization.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),zlib=require('node:zlib'),{execFileSync}=require('node:child_process');
const phase=process.argv[2],s=JSON.parse(fs.readFileSync('/control/scenario.json'));
const read=file=>JSON.parse(fs.readFileSync(file)),write=(file,value)=>fs.writeFileSync(file,JSON.stringify(value));
if(phase==='registry'){
 const data=read('/registry/base-packages.json');
 const host=s.kind==='scoped'?'@fixture/host':'fixture-host';
 const addHost=!['ordinary','root'].includes(s.kind);
 if(addHost)data[host]={name:host,version:'1.0.0',main:'index.js',license:'MIT',dependencies:{},scripts:{postinstall:'node install.js'}};
 if(addHost)data['fixture-parent'].peerDependencies={[host]:'^1.0.0'};
 if(s.kind==='nested'||s.kind==='nearest-shadow'){
  delete data['fixture-parent'].peerDependencies;data['fixture-middle'].peerDependencies={[host]:'^1.0.0'};
 }
 if(s.kind==='cyclic')data[host].peerDependencies={'fixture-parent':'^1.0.0'};
 if(s.kind==='optional')data['fixture-parent'].peerDependenciesMeta={[host]:{optional:true}};
 for(const [name,p]of Object.entries(data)){
  const dir='/tmp/compat-pack/'+name+'/package';fs.mkdirSync(dir,{recursive:true});
  const manifest={...p};delete manifest.dist;delete manifest.maintainers;
  fs.writeFileSync(path.join(dir,'package.json'),JSON.stringify(manifest));
  const value=name==='fixture-parent'?"require('fixture-middle')":name==='fixture-middle'?"require('fixture-leaf')":'42';
  fs.writeFileSync(path.join(dir,'index.js'),`module.exports = ${value};\n`);
  fs.writeFileSync(path.join(dir,'install.js'),"require('fs').writeFileSync('/work/LIFECYCLE-RAN', 'inert marker');\n");
  fs.writeFileSync(path.join(dir,'README.md'),'Inert package for the local npm bundle acceptance suite.\n');
  const tar=execFileSync('tar',['--sort=name','--mtime=@0','--owner=0','--group=0','--numeric-owner','-cf','-','-C',path.dirname(dir),'package']);const bytes=zlib.gzipSync(tar,{level:6});
  fs.mkdirSync(path.dirname('/registry/archives/'+name+'.tgz'),{recursive:true});fs.writeFileSync('/registry/archives/'+name+'.tgz',bytes);
  p.dist={tarball:`https://registry.fixture/${name}/-/${name.split('/').at(-1)}-1.0.0.tgz`,integrity:'sha512-'+crypto.createHash('sha512').update(bytes).digest('base64')};p.maintainers=[{name:'local-fixture'}];
 }
 write('/registry/packages.json',data);
}else if(phase==='project'){
 const data=read('/registry/packages.json'),manifest=read('/work/project/package.json'),lock=read('/work/project/package-lock.json');
 const names=['fixture-parent','fixture-middle','fixture-leaf'];
 if(s.kind==='root')manifest.peerDependencies={'fixture-leaf':'^1.0.0'};
 const host=s.kind==='scoped'?'@fixture/host':'fixture-host';
 if(data[host])names.push(host);
 if(s.kind==='orphan')names.push('fixture-direct');
 function entry(name){const p=data[name];return {version:p.version,resolved:p.dist.tarball,integrity:p.dist.integrity,dependencies:p.dependencies,hasInstallScript:true,...(p.peerDependencies?{peerDependencies:p.peerDependencies}:{}),...(p.peerDependenciesMeta?{peerDependenciesMeta:p.peerDependenciesMeta}:{})};}
 lock.packages={'':{...manifest}};for(const name of names)lock.packages['node_modules/'+name]=entry(name);
 if(s.kind==='nested'||s.kind==='nearest-shadow'){
  lock.packages['node_modules/fixture-parent/node_modules/fixture-middle']=lock.packages['node_modules/fixture-middle'];delete lock.packages['node_modules/fixture-middle'];
  lock.packages['node_modules/fixture-parent/node_modules/'+host]=lock.packages['node_modules/'+host];
  if(s.kind==='nested')delete lock.packages['node_modules/'+host];else lock.packages['node_modules/fixture-parent/node_modules/'+host].version='2.0.0';
 }
 if(s.kind==='private-child'){
  lock.packages['node_modules/fixture-parent/node_modules/'+host]=lock.packages['node_modules/'+host];delete lock.packages['node_modules/'+host];
 }
 if(s.kind==='missing')delete lock.packages['node_modules/'+host];
 if(s.kind==='incompatible')lock.packages['node_modules/fixture-parent'].peerDependencies[host]='^2.0.0';
 if(s.kind==='workspace'){manifest.workspaces=['packages/*'];lock.packages[''].workspaces=manifest.workspaces;}
 if(s.kind==='platform')lock.packages['node_modules/fixture-parent'].os=['linux'];
 if(s.mutation==='archive-peer-mismatch')lock.packages['node_modules/fixture-parent'].peerDependencies[host]='>=1 <3';
 write('/work/project/package.json',manifest);write('/work/project/package-lock.json',lock);
 const input=read('/work/fixture-inputs.json');input.names=names;input.locations=Object.keys(lock.packages).filter(Boolean);write('/work/fixture-inputs.json',input);
 if(s.cache==='warm'){
  const cache='/work/home/.cache/pkgxray/npm-tarballs';fs.mkdirSync(cache,{recursive:true});
  for(const name of names){const p=data[name],bytes=fs.readFileSync('/registry/archives/'+name+'.tgz');if('sha512-'+crypto.createHash('sha512').update(bytes).digest('base64')!==p.dist.integrity)throw Error('Warm fixture integrity mismatch');fs.writeFileSync(path.join(cache,p.dist.integrity.replace(/[^A-Za-z0-9._-]/g,'_')+'.tgz'),bytes);}
  input.warmCacheVerified=true;write('/work/fixture-inputs.json',input);
 }
}else if(phase==='operator'){
 const p=read('/work/operator/policy.json');if(s.capability)p.dependencyModel='npm-required-peers-v1';write('/work/operator/policy.json',p);
}else if(phase==='mutate'){
 if(s.mutation==='remove-capability'||s.mutation==='unknown-capability'){
  const p=read('/work/operator/policy.json');if(s.mutation==='remove-capability')delete p.dependencyModel;else p.dependencyModel='not-implemented';write('/work/operator/policy.json',p);
 }else if(s.mutation==='signature-altered'){
  const p=read('/work/bundle/manifest.json');p.body.dependencyModel='not-implemented';write('/work/bundle/manifest.json',p);
 }else if(s.mutation==='receipt-revoked'){
  const p=read('/work/operator/policy.json'),b=read('/work/bundle/manifest.json');p.revokedArtifacts.push(b.body.dependencies[0].archiveSha256);write('/work/operator/policy.json',p);
 }else if(s.mutation==='archive-missing'||s.mutation==='archive-altered'){
  const b=read('/work/bundle/manifest.json'),file='/work/bundle/archives/'+b.body.dependencies[0].archiveSha256+'.tgz';if(s.mutation==='archive-missing')fs.unlinkSync(file);else fs.appendFileSync(file,'inert alteration');
 }
}

'use strict';
// Trusted, inert fixture construction only. Not a product policy or test bypass.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),zlib=require('node:zlib'),{execFileSync}=require('node:child_process');
const read=f=>JSON.parse(fs.readFileSync(f)),write=(f,v)=>fs.writeFileSync(f,JSON.stringify(v));
const c=read('/control/scenario.json'),kind=c.fixture,phase=process.argv[2];
if(phase==='setup'){
 const p=n=>({name:n,version:'1.0.0',main:'index.js',license:'MIT',dependencies:{},scripts:{postinstall:'node install.js'}}),data={};
 let manifest={name:'inert-project',version:'1.0.0',scripts:{preinstall:'node install.js'}},locations={};
 function add(name,location='node_modules/'+name,flags={}){data[name]??=p(name);locations[location]={name,...flags};return data[name];}
 const parent='fixture-parent',middle='fixture-middle',leaf='fixture-leaf';
 if(kind==='scoped'){add('@fixture/leaf',undefined,{optional:true});manifest.optionalDependencies={'@fixture/leaf':'1.0.0'};}
 else if(['transitive','denied-transitive-optional'].includes(kind)){add(parent);add(middle,undefined,{optional:true});add(leaf,undefined,{optional:true});data[parent].optionalDependencies={[middle]:'1.0.0'};data[middle].optionalDependencies={[leaf]:'1.0.0'};manifest.dependencies={[parent]:'1.0.0'};}
 else if(kind==='nested'){add(parent);add(middle,'node_modules/'+parent+'/node_modules/'+middle,{optional:true});add(leaf,'node_modules/'+parent+'/node_modules/'+middle+'/node_modules/'+leaf,{optional:true});data[parent].optionalDependencies={[middle]:'1.0.0'};data[middle].dependencies={[leaf]:'1.0.0'};manifest.dependencies={[parent]:'1.0.0'};}
 else if(['optional-parent-required-child','cyclic','archive-lock-optional-mismatch'].includes(kind)){add(parent,undefined,{optional:true});add(leaf,undefined,{optional:true});data[parent].dependencies={[leaf]:'1.0.0'};if(kind==='cyclic')data[leaf].dependencies={[parent]:'1.0.0'};if(kind==='archive-lock-optional-mismatch'){data[parent].dependencies={};data[parent].optionalDependencies={[leaf]:'1.0.0'};}manifest.optionalDependencies={[parent]:'1.0.0'};}
 else if(['shared-required-and-optional','wrong-optional-flags'].includes(kind)){add(parent);add(leaf);data[parent].optionalDependencies={[leaf]:'1.0.0'};manifest.dependencies={[parent]:'1.0.0',[leaf]:'1.0.0'};}
 else if(kind==='dev-optional'){add(parent,undefined,{optional:true});add(leaf,undefined,{devOptional:true});data[parent].dependencies={[leaf]:'1.0.0'};manifest.devDependencies={[leaf]:'1.0.0'};manifest.optionalDependencies={[parent]:'1.0.0'};}
 else{add(leaf,undefined,{optional:true});manifest.optionalDependencies={[leaf]:'1.0.0'};}
 if(kind==='unreachable-optional-orphan')add('fixture-orphan',undefined,{optional:true});
 const fileMaps={};
 for(const [name,pkg]of Object.entries(data)){
  const dir='/tmp/optional-pack/'+name+'/package';fs.mkdirSync(dir,{recursive:true});
  const files={'package.json':JSON.stringify(pkg),'index.js':'module.exports = 42;\n','install.js':"require('fs').writeFileSync('/work/LIFECYCLE-RAN','inert');\n"};fileMaps[name]=Object.fromEntries(Object.entries(files).map(([f,b])=>[f,crypto.createHash('sha256').update(b).digest('hex')]));for(const [file,bytes]of Object.entries(files))fs.writeFileSync(path.join(dir,file),bytes);
  const tar=execFileSync('tar',['--sort=name','--mtime=@0','--owner=0','--group=0','--numeric-owner','-cf','-','-C',path.dirname(dir),'package']),bytes=zlib.gzipSync(tar);
  const archive='/registry/archives/'+name+'.tgz';fs.mkdirSync(path.dirname(archive),{recursive:true});fs.writeFileSync(archive,bytes);pkg.dist={tarball:`https://registry.fixture:8443/${name}/-/${name.split('/').at(-1)}-1.0.0.tgz`,integrity:'sha512-'+crypto.createHash('sha512').update(bytes).digest('base64')};
 }
 const lock={name:manifest.name,version:manifest.version,lockfileVersion:3,packages:{'':structuredClone(manifest)}};
 for(const [location,role]of Object.entries(locations)){const pkg=data[role.name],{dist,...metadata}=pkg;lock.packages[location]={version:pkg.version,resolved:dist.tarball,integrity:dist.integrity,...(Object.keys(pkg.dependencies).length?{dependencies:pkg.dependencies}:{}),...(pkg.optionalDependencies?{optionalDependencies:pkg.optionalDependencies}:{}),...Object.fromEntries(Object.entries(role).filter(([k])=>k!=='name')),hasInstallScript:true};}
 if(kind==='root-lock-optional-mismatch')lock.packages[''].optionalDependencies[leaf]='^2.0.0';
 if(kind==='archive-lock-optional-mismatch')lock.packages['node_modules/'+parent].optionalDependencies[leaf]='^1.0.0';
 if(kind==='wrong-optional-flags')lock.packages['node_modules/'+leaf].optional=true;
 if(kind==='dependency-optional-overlap'){manifest.dependencies={[leaf]:'1.0.0'};lock.packages[''].dependencies=manifest.dependencies;}
 if(kind==='dev-optional-overlap'){manifest.devDependencies={[leaf]:'1.0.0'};lock.packages[''].devDependencies=manifest.devDependencies;}
 if(kind==='required-peer-intersection')lock.packages['node_modules/'+leaf].peerDependencies={'fixture-host':'1.0.0'};
 if(kind==='optional-peer-metadata')lock.packages['node_modules/'+leaf].peerDependenciesMeta={'fixture-host':{optional:true}};
 if(kind==='platform-os-defined')lock.packages['node_modules/'+leaf].os=['linux'];
 if(kind==='workspace-defined'){manifest.workspaces=['packages/*'];lock.packages[''].workspaces=manifest.workspaces;}
 fs.mkdirSync('/work/project/node_modules',{recursive:true});fs.mkdirSync('/work/home',{recursive:true});fs.writeFileSync('/work/project/node_modules/PREVIOUS','previous install sentinel\n');
 write('/work/project/package.json',manifest);write('/work/project/package-lock.json',lock);write('/work/project/.pkgxray.json',{policy:'allow-review'});write('/work/scenario.json',c);write('/registry/packages.json',data);fs.writeFileSync('/registry/requests.jsonl','');
 write('/work/fixture-inputs.json',{locations:Object.keys(locations),fileMaps:Object.fromEntries(Object.entries(locations).map(([loc,p])=>[loc,fileMaps[p.name]])),cache:c.cache,warmArchives:[]});
 const now=new Date(Date.now()-10000).toISOString(),future=new Date(Date.now()+3600000).toISOString(),cfg=require('/scanner/src/config').loadConfig({cwd:'/work/project'}).config;
 const policy={schemaVersion:1,version:'optional-fixture-v1',issuedAt:now,validUntil:future,allowedRegistries:['https://registry.fixture:8443'],scannerBuilds:[require('/scanner/src/artifact').BUILD_ID],deniedNames:kind==='denied-transitive-optional'?[leaf]:[],revokedArtifacts:[],approvalMaxAgeSeconds:1800,scannerConfig:cfg,dependencyModel:c.capability};
 const evidence={schemaVersion:1,issuedAt:now,validUntil:kind==='stale-evidence'?'2000-01-01T00:00:00Z':future,packages:Object.fromEntries(Object.keys(data).map(n=>[n+'@1.0.0',{issuedAt:now,validUntil:future,vulnerabilities:[]}]))};
 fs.mkdirSync('/work/operator',{recursive:true});write('/work/operator/policy.json',policy);write('/work/operator/evidence.json',evidence);write('/work/operator/trust.json',{schemaVersion:1,issuedAt:now,validUntil:future,signers:{fixture:{status:'active',issuedAt:now,validUntil:future,publicKey:fs.readFileSync('/control/signer.pub','utf8')}},revokedBundles:[]});write('/work/operator/runner.json',{schemaVersion:1,buildArgs:['/optional/build-fixture.js']});fs.copyFileSync('/control/signing.key','/work/operator/signing.key');fs.chmodSync('/work/operator/signing.key',0o600);
 if(c.cache==='warm'){const cache='/work/home/.cache/pkgxray/npm-tarballs';fs.mkdirSync(cache,{recursive:true});const input=read('/work/fixture-inputs.json');for(const [name,pkg]of Object.entries(data)){const archive='/registry/archives/'+name+'.tgz',bytes=fs.readFileSync(archive),key=pkg.dist.integrity.replace(/[^A-Za-z0-9._-]/g,'_');fs.writeFileSync(cache+'/'+key+'.tgz',bytes);execFileSync('/usr/local/bin/npm',['cache','add',archive,'--offline','--ignore-scripts','--cache','/work/home/.npm'],{stdio:'ignore'});input.warmArchives.push({name,sha256:crypto.createHash('sha256').update(bytes).digest('hex'),npmCachePopulated:true,scannerCachePopulated:true});}write('/work/fixture-inputs.json',input);}
 function own(dir){fs.chownSync(dir,1000,1000);if(fs.lstatSync(dir).isDirectory())for(const name of fs.readdirSync(dir))own(path.join(dir,name));}own('/work');
 // Both /operator and the writable /work alias must deny config mutation.
 fs.chownSync('/work/operator',0,0);fs.chmodSync('/work/operator',0o755);
 for(const file of ['policy.json','trust.json','evidence.json','runner.json']){fs.chownSync('/work/operator/'+file,0,0);fs.chmodSync('/work/operator/'+file,0o444);}
 fs.chownSync('/work/operator/signing.key',1000,1000);fs.chmodSync('/work/operator/signing.key',0o600);
}else if(phase==='fault'){
 fs.mkdirSync('/work/fault-node',{recursive:true});fs.mkdirSync('/work/fault-npm/bin',{recursive:true});fs.copyFileSync('/usr/local/bin/node','/work/fault-node/node');fs.chmodSync('/work/fault-node/node',0o555);write('/work/fault-npm/package.json',{name:'npm',version:'10.9.9-fixture'});fs.symlinkSync('/fault-npm/bin/npm-cli.js','/work/fault-node/npm');
 fs.writeFileSync('/work/fault-npm/bin/npm-cli.js',`'use strict';const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');const cli='/usr/local/lib/node_modules/npm/bin/npm-cli.js';const r=spawnSync(process.execPath,[cli,...process.argv.slice(2)],{env:process.env,encoding:'utf8'});if(r.stdout)process.stdout.write(r.stdout);if(r.stderr)process.stderr.write(r.stderr);const lock=JSON.parse(fs.readFileSync('package-lock.json')),locations=Object.keys(lock.packages).filter(Boolean),target=locations.find(loc=>lock.packages[loc].optional===true);const proof={realNpmCliSha256:crypto.createHash('sha256').update(fs.readFileSync(cli)).digest('hex'),realNpmExit:r.status,selectedBefore:locations.map(loc=>({location:loc,present:fs.existsSync(loc)})),removed:target??null};if(r.status===0&&target){fs.rmSync(path.resolve(target),{recursive:true,force:true});proof.missingAfter=!fs.existsSync(target);proof.selectedAfter=locations.map(loc=>({location:loc,present:fs.existsSync(loc)}));}fs.writeFileSync('/work/npm-fault-proof.json',JSON.stringify(proof));process.exitCode=r.status??1;`);
 function own(dir){fs.chownSync(dir,1000,1000);if(fs.lstatSync(dir).isDirectory())for(const n of fs.readdirSync(dir))if(!fs.lstatSync(path.join(dir,n)).isSymbolicLink())own(path.join(dir,n));}own('/work/fault-node');own('/work/fault-npm');
}else if(phase==='mutate'){
 const e=read('/work/bundle/manifest.json'),p=read('/work/operator/policy.json'),d=e.body.dependencies.find(x=>x.name==='fixture-leaf')||e.body.dependencies.at(-1),archive='/work/bundle/archives/'+d.archiveSha256+'.tgz';
 if(kind==='missing-archive-warm-cache')fs.unlinkSync(archive);if(kind==='altered-archive-warm-cache')fs.appendFileSync(archive,'inert alteration');if(kind==='revoked-approval'){p.revokedArtifacts=[d.archiveSha256];fs.chmodSync('/work/operator/policy.json',0o644);try{write('/work/operator/policy.json',p);}finally{fs.chmodSync('/work/operator/policy.json',0o444);}}
 fs.unlinkSync('/work/operator/signing.key');
}

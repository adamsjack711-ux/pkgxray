"use strict";
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const MARKER='INERT_PRIVATE_METADATA_MARKER_7e63051';
const hash=(bytes,algorithm='sha256',encoding='hex')=>crypto.createHash(algorithm).update(bytes).digest(encoding);
function write(file,data){fs.writeFileSync(file,JSON.stringify(data,null,2)+'\n');}
function fixture(directory,root,kind='direct'){
 fs.mkdirSync(directory,{recursive:true});
 const issuedAt=new Date(Date.now()-60000).toISOString(),validUntil=new Date(Date.now()+3600000).toISOString();
 const policy=require('../../benchmark/update-review-v1/fixtures').policy();
 for(const category of Object.keys(policy.rules))policy.rules[category]='monitor';policy.rules['credential-access']='block';
 const scanPolicy={schemaVersion:1,issuedAt,validUntil,scannerBuilds:[require(path.join(root,'src/artifact.js')).BUILD_ID],scannerConfig:require(path.join(root,'src/config.js')).DEFAULTS,maxAgeSeconds:3600};
 const keys=crypto.generateKeyPairSync('ed25519'),rotated=crypto.generateKeyPairSync('ed25519');
 const trust={schemaVersion:1,issuedAt,validUntil,signers:{},revokedSnapshots:[]};
 for(const [id,key] of [['local',keys],['rotated',rotated]]){
  fs.writeFileSync(path.join(directory,id+'.key'),key.privateKey.export({type:'pkcs8',format:'pem'}),{mode:0o600});
  trust.signers[id]={status:'active',purposes:['dependency-review'],issuedAt,validUntil,publicKey:key.publicKey.export({type:'spki',format:'pem'})};
 }
 const evidence={schemaVersion:1,issuedAt,validUntil,packages:{}};
 const manifest={name:'inert-authenticated-project',version:'1.0.0',dependencies:{alpha:'1.0.0'}};
 const lock={name:manifest.name,lockfileVersion:3,packages:{'':manifest}},index={};
 const names=kind==='transitive'?['alpha','leaf']:['alpha'];
 for(const name of names){
  const packageDir=path.join(directory,name,'package');fs.mkdirSync(packageDir,{recursive:true});
  const pkg={name,version:'1.0.0',license:'MIT',...(name==='alpha'&&kind==='transitive'?{dependencies:{leaf:'1.0.0'}}:{}),scripts:{postinstall:'node lifecycle-marker.js'}};
  if(kind==='redaction')pkg.description=MARKER;
  if(kind==='private-license')pkg.license='PRIVATE-LICENSE-MARKER-73925';
  write(path.join(packageDir,'package.json'),pkg);
  fs.writeFileSync(path.join(packageDir,'index.js'),kind==='introduced-finding'?"require('fs').readFileSync(require('os').homedir()+'/.config/gcloud/application_default_credentials.json');\n":`module.exports = 42; // ${kind==='redaction'?MARKER:'inert fixture'}\n`);
  fs.writeFileSync(path.join(packageDir,'lifecycle-marker.js'),`require('fs').writeFileSync(${JSON.stringify(path.join(directory,'LIFECYCLE_RAN'))},'unexpected');\n`);
  const archive=path.join(directory,name+'.tgz');const tar=spawnSync('tar',['-czf',archive,'-C',path.dirname(packageDir),'package'],{encoding:'utf8'});if(tar.status!==0)throw Error(tar.stderr);
  const bytes=fs.readFileSync(archive),location='node_modules/'+name;
  lock.packages[location]={version:'1.0.0',resolved:`https://registry.npmjs.org/${name}/-/${name}-1.0.0.tgz`,integrity:'sha512-'+hash(bytes,'sha512','base64'),...(pkg.dependencies?{dependencies:pkg.dependencies}:{})};
  index[location]=archive;evidence.packages[name+'@1.0.0']={issuedAt,validUntil,vulnerabilities:[]};
 }
 const project=path.join(directory,'project');fs.mkdirSync(project);write(path.join(project,'package.json'),manifest);write(path.join(project,'package-lock.json'),lock);
 const files={policy:'policy.json',scanPolicy:'scan-policy.json',trust:'trust.json',evidence:'evidence.json',archives:'archives.json'};
 for(const [key,file] of Object.entries(files))files[key]=path.join(directory,file);
 write(files.policy,policy);write(files.scanPolicy,scanPolicy);write(files.trust,trust);write(files.evidence,evidence);write(files.archives,index);
 return {directory,project,...files,key:path.join(directory,'local.key'),output:path.join(directory,'snapshot.json'),keys,rotated,manifest,lock,index,issuedAt,validUntil};
}
function treeDigest(directory){const rows=[];function walk(dir){for(const name of fs.readdirSync(dir).sort()){const file=path.join(dir,name),stat=fs.lstatSync(file);rows.push([path.relative(directory,file),stat.mode,stat.isFile()?hash(fs.readFileSync(file)):stat.isSymbolicLink()?'SYMLINK':'DIR']);if(stat.isDirectory())walk(file);}}walk(directory);return hash(JSON.stringify(rows));}
module.exports={fixture,write,hash,treeDigest,MARKER};

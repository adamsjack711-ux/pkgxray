'use strict';
// Harmless deterministic fixtures only. No production resolver or differ is
// imported here; physical edge targets come from the frozen declarative models.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),zlib=require('node:zlib');
const hash=(b,algorithm='sha256',encoding='hex')=>crypto.createHash(algorithm).update(b).digest(encoding);
const canonical=v=>Array.isArray(v)?'['+v.map(canonical).join(',')+']':v&&typeof v==='object'?'{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+canonical(v[k])).join(',')+'}':JSON.stringify(v);
const write=(p,v)=>fs.writeFileSync(p,JSON.stringify(v,null,2)+'\n',{flag:'wx',mode:0o600});
function tar(files){
 const parts=[];
 for(const[name,value]of Object.entries(files)){
  const bytes=Buffer.from(value),header=Buffer.alloc(512);if(Buffer.byteLength(name)>99)throw Error('Fixture tar name');
  header.write(name,0,100,'utf8');header.write('0000644\0',100,8,'ascii');header.write('0000000\0',108,8,'ascii');header.write('0000000\0',116,8,'ascii');
  header.write(bytes.length.toString(8).padStart(11,'0')+'\0',124,12,'ascii');header.write('00000000000\0',136,12,'ascii');header.fill(32,148,156);header[156]=48;header.write('ustar\0',257,6,'ascii');header.write('00',263,2,'ascii');
  header.write([...header].reduce((a,b)=>a+b,0).toString(8).padStart(6,'0')+'\0 ',148,8,'ascii');parts.push(header,bytes,Buffer.alloc((512-bytes.length%512)%512));
 }
 parts.push(Buffer.alloc(1024));return zlib.gzipSync(Buffer.concat(parts),{level:9,mtime:0});
}
function materializeModel(model,project,store,projectName){
 fs.mkdirSync(project,{mode:0o700});const manifest={name:projectName,version:'1.0.0',dependencies:{}};
 for(const[field,links]of Object.entries(model.roots))manifest[field]=Object.fromEntries(Object.entries(links).map(([name,b])=>[name,b.spec]));
 const lock={name:projectName,lockfileVersion:3,packages:{'':manifest}},index={},artifacts=[];
 for(const[location,node]of Object.entries(model.nodes)){
  const dependencies=Object.fromEntries(Object.entries(node.dependencies).map(([name,b])=>[name,b.spec]));
  const pkg={name:node.name,version:node.version,license:'MIT',main:'index.js',scripts:{postinstall:'node lifecycle-marker.js'},...(Object.keys(dependencies).length?{dependencies}:{})};
  const files={'package/package.json':JSON.stringify(pkg,null,2)+'\n','package/index.js':'module.exports = 42;\n','package/lifecycle-marker.js':"require('node:fs').writeFileSync('/output/GRAPH_LIFECYCLE_RAN','unexpected');\n"};
  const bytes=tar(files),digest=hash(bytes),archive=path.join(store,digest+'.tgz');
  try{fs.writeFileSync(archive,bytes,{flag:'wx',mode:0o444});}catch(e){if(e.code!=='EEXIST'||!fs.readFileSync(archive).equals(bytes))throw e;}
  const integrity='sha512-'+hash(bytes,'sha512','base64'),resolved='https://registry.npmjs.org/'+node.name+'/-/'+node.name.split('/').at(-1)+'-'+node.version+'.tgz';
  lock.packages[location]={version:node.version,resolved,integrity,...(Object.keys(dependencies).length?{dependencies}:{})};index[location]=archive;
  artifacts.push({location,name:node.name,version:node.version,archive,archiveSha256:digest,integrity,files:Object.fromEntries(Object.entries(files).map(([name,text])=>[name,hash(text)]))});
 }
 write(path.join(project,'package.json'),manifest);write(path.join(project,'package-lock.json'),lock);
 return {project,manifest,lock,index,artifacts};
}
const rules=Object.fromEntries(['dependency-added','dependency-removed','dependency-updated','dependency-source-change','dependency-integrity-change','lifecycle-script-change','license-change','ownership-change','provenance-change','network-access','credential-access','install-hook','missing-metadata','supply-chain-signal'].map(k=>[k,'monitor']));
function materializeCase(item,directory,store,privateRoot,runtimeRoot){
 fs.mkdirSync(directory,{mode:0o700});fs.mkdirSync(store,{recursive:true,mode:0o700});const keyDir=path.join(privateRoot,item.id);fs.mkdirSync(keyDir,{recursive:true,mode:0o700});
 const pair=crypto.generateKeyPairSync('ed25519'),key=path.join(keyDir,'fixture.key');fs.writeFileSync(key,pair.privateKey.export({type:'pkcs8',format:'pem'}),{mode:0o600,flag:'wx'});
 const issuedAt=new Date(Date.now()-1000).toISOString(),validUntil=new Date(Date.now()+3600000).toISOString();
 const policy={schemaVersion:1,allowedRegistries:['https://registry.npmjs.org'],requiredEvidence:['source','vulnerabilities'],rules};
 const scanPolicy={schemaVersion:1,issuedAt,validUntil,scannerBuilds:[require(path.join(runtimeRoot,'src/artifact')).BUILD_ID],scannerConfig:require(path.join(runtimeRoot,'src/config')).DEFAULTS,maxAgeSeconds:3600};
 const trust={schemaVersion:1,issuedAt,validUntil,signers:{'graph-fixture':{status:'active',purposes:['dependency-review'],issuedAt,validUntil,publicKey:pair.publicKey.export({type:'spki',format:'pem'})}},revokedSnapshots:[]};
 const before=materializeModel(item.before,path.join(directory,'before-project'),store,'inert-'+item.id.toLowerCase()),after=materializeModel(item.after,path.join(directory,'after-project'),store,'inert-'+item.id.toLowerCase());
 const evidence={schemaVersion:1,issuedAt,validUntil,packages:{}};
 for(const a of [...before.artifacts,...after.artifacts])evidence.packages[a.name+'@'+a.version]={issuedAt,validUntil,vulnerabilities:[]};
 for(const[name,value]of Object.entries({policy,'scan-policy':scanPolicy,trust,evidence,'before-archives':before.index,'after-archives':after.index}))write(path.join(directory,name+'.json'),value);
 write(path.join(directory,'fixture-inputs.json'),{schemaVersion:1,id:item.id,before:{manifest:before.manifest,lock:before.lock,artifacts:before.artifacts},after:{manifest:after.manifest,lock:after.lock,artifacts:after.artifacts},keyMaterialRetained:false});
 return {directory,before,after,key,policy:path.join(directory,'policy.json'),scanPolicy:path.join(directory,'scan-policy.json'),trust:path.join(directory,'trust.json'),evidence:path.join(directory,'evidence.json'),beforeArchives:path.join(directory,'before-archives.json'),afterArchives:path.join(directory,'after-archives.json')};
}
module.exports={hash,canonical,write,tar,materializeModel,materializeCase};

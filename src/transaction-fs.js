'use strict';
// Controller-owned filesystem primitives. Hashes bind data; directory ownership
// and independently supplied expected context provide authority.
const fs=require('node:fs/promises'),{constants}=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {canonical,readBound}=require('./npm-composition');
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const fingerprint=v=>sha(Buffer.from(canonical(v)));
const fail=(reason,detailCode)=>{const e=new Error(reason);e.reason=reason;if(detailCode)e.detailCode=detailCode;throw e;};
function exact(v,keys,reason='TX_CONTEXT_INVALID'){if(!v||typeof v!=='object'||Array.isArray(v)||canonical(Object.keys(v).sort())!==canonical([...keys].sort()))fail(reason);}
function relative(value){if(typeof value!=='string'||!value||value.length>4096||value.startsWith('/')||value.includes('\\')||/[\x00-\x1f\x7f]/.test(value)||value.split('/').some(p=>!p||p==='.'||p==='..'))fail('TX_CONTEXT_INVALID');return value;}
function rootPath(value){relative(value);if(path.posix.basename(value)!=='node_modules'||value.split('/').slice(0,-1).includes('node_modules'))fail('TX_CONTEXT_INVALID');return value;}
function disjoint(paths){for(let a=0;a<paths.length;a++)for(let b=a+1;b<paths.length;b++)if(paths[a]===paths[b]||paths[a].startsWith(paths[b]+'/')||paths[b].startsWith(paths[a]+'/'))fail('TX_CONTEXT_INVALID');}
async function identity(file){const s=await fs.lstat(file,{bigint:true});if(!s.isDirectory()||s.isSymbolicLink()||await fs.realpath(file)!==path.resolve(file))fail('TX_CONTEXT_INVALID');return{device:String(s.dev),inode:String(s.ino),ownerUid:Number(s.uid),mode:Number(s.mode&0o7777n)};}
async function ownedDirectory(file,mode=0o700){const s=await fs.lstat(file);if(!s.isDirectory()||s.isSymbolicLink()||s.uid!==process.getuid()||(s.mode&0o7777)!==mode||await fs.realpath(file)!==path.resolve(file))fail('TX_CONTEXT_INVALID');}
async function ensureOwned(file){try{await fs.mkdir(file,{mode:0o700});}catch(e){if(e.code!=='EEXIST')throw e;}await ownedDirectory(file);}
async function syncDirectory(file){const fd=await fs.open(file,constants.O_RDONLY|constants.O_DIRECTORY|constants.O_NOFOLLOW);try{await fd.sync();}finally{await fd.close();}}
async function readJson(file){try{return require('./change-snapshot').parseJson(await readBound(file));}catch{fail('INSTALL_RECOVERY_REQUIRED','INVALID_JSON');}}
function hashed(v,key){const payload={...v};delete payload[key];return fingerprint(payload);}
function matchSchema(value,schema){
 if(schema.anyOf)return schema.anyOf.some(s=>matchSchema(value,s));
 if(schema.const!==undefined&&value!==schema.const)return false;
 if(schema.enum&&!schema.enum.some(v=>v===value))return false;
 if(schema.type==='null')return value===null;
 if(schema.type==='string'){if(typeof value!=='string'||schema.minLength!==undefined&&value.length<schema.minLength||schema.maxLength!==undefined&&value.length>schema.maxLength)return false;if(schema.pattern){const m=new RegExp(schema.pattern).exec(value);if(!m||m[0]!==value)return false;}if(schema.format==='date-time'){if(!Number.isFinite(Date.parse(value))||new Date(value).toISOString()!==value)return false;}}
 if(schema.type==='integer'&&(!Number.isSafeInteger(value)||schema.minimum!==undefined&&value<schema.minimum))return false;
 if(schema.type==='boolean'&&typeof value!=='boolean')return false;
 if(schema.type==='array'){if(!Array.isArray(value)||schema.minItems!==undefined&&value.length<schema.minItems||schema.maxItems!==undefined&&value.length>schema.maxItems)return false;return value.every(v=>matchSchema(v,schema.items));}
 if(schema.type==='object'){if(!value||typeof value!=='object'||Array.isArray(value))return false;if((schema.required||[]).some(k=>!Object.hasOwn(value,k)))return false;if(schema.additionalProperties===false&&Object.keys(value).some(k=>!Object.hasOwn(schema.properties,k)))return false;return Object.entries(value).every(([k,v])=>!schema.properties[k]||matchSchema(v,schema.properties[k]));}
 return true;
}
async function snapshot(root,{projectRoot=root,logicalRoot=null}={}){
 const initial=await identity(root),entries={};let count=0,total=0;
 async function walk(relativePath=''){for(const e of (await fs.readdir(path.join(root,relativePath),{withFileTypes:true})).sort((a,b)=>a.name.localeCompare(b.name))){const name=relativePath?relativePath+'/'+e.name:e.name;relative(name);if(++count>100000)fail('TX_CONTEXT_INVALID');const full=path.join(root,name),s=await fs.lstat(full);
  if(e.isDirectory()){entries[name]={type:'directory',mode:s.mode&0o7777};await walk(name);}
  else if(e.isFile()){if(s.nlink!==1)fail('TX_CONTEXT_INVALID');const b=await readBound(full,64*1024*1024);total+=b.length;if(total>512*1024*1024)fail('TX_CONTEXT_INVALID');entries[name]={type:'regular',mode:s.mode&0o7777,bytes:b.length,sha256:sha(b)};}
  else if(e.isSymbolicLink()){const text=await fs.readlink(full);if(path.isAbsolute(text)||text.includes('\\')||/[\x00-\x1f\x7f]/.test(text))fail('TX_CONTEXT_INVALID');const logical=logicalRoot===null?full:path.join(projectRoot,logicalRoot,name);const resolved=path.resolve(path.dirname(logical),text),rel=path.relative(projectRoot,resolved);if(rel==='..'||rel.startsWith('..'+path.sep))fail('TX_CONTEXT_INVALID');entries[name]={type:'symlink',linkText:text};}
  else fail('TX_CONTEXT_INVALID');
 }}
 await walk();return{rootMode:initial.mode,entries};
}
async function present(file){try{await fs.lstat(file);return true;}catch(e){if(e.code==='ENOENT')return false;throw e;}}
async function inspect(file,projectRoot,logicalRoot=null){if(!await present(file))return null;const id=await identity(file),inventory=await snapshot(file,{projectRoot,logicalRoot});return{identity:{device:id.device,inode:id.inode},inventory,sha256:fingerprint(inventory)};}
async function writeDurable(file,value,broker){if(!broker||typeof broker.renameNoReplace!=='function')fail('TX_CONTEXT_INVALID');const parent=path.dirname(file);await ownedDirectory(parent);const temp=path.join(parent,'.tmp-'+crypto.randomUUID()+'.json'),bytes=Buffer.from(canonical(value)+'\n'),fd=await fs.open(temp,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);try{await fd.writeFile(bytes);await fd.sync();}finally{await fd.close();}await broker.renameNoReplace(temp,file);await syncDirectory(parent);}
async function storeObject(stateRoot,value,broker){const digest=fingerprint(value),objects=path.join(stateRoot,'objects');await ensureOwned(objects);const directory=path.join(objects,'sha256');await ensureOwned(directory);const file=path.join(directory,digest+'.json');if(await present(file)){if(fingerprint(await readJson(file))!==digest)fail('INSTALL_RECOVERY_REQUIRED','OBJECT_CHANGED');}else await writeDurable(file,value,broker);return digest;}
async function loadObject(stateRoot,digest){if(!/^[a-f0-9]{64}$/.test(digest||''))fail('INSTALL_RECOVERY_REQUIRED','OBJECT_ID');const value=await readJson(path.join(stateRoot,'objects','sha256',digest+'.json'));if(fingerprint(value)!==digest)fail('INSTALL_RECOVERY_REQUIRED','OBJECT_CHANGED');return value;}
module.exports={fs,path,sha,fingerprint,canonical,fail,exact,relative,rootPath,disjoint,identity,ownedDirectory,ensureOwned,syncDirectory,readJson,readBound,hashed,matchSchema,snapshot,present,inspect,writeDurable,storeObject,loadObject};

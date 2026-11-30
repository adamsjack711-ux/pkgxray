'use strict';
const fs=require('node:fs/promises'),path=require('node:path'),crypto=require('node:crypto'),os=require('node:os');
const fail=reason=>{const error=new Error(reason);error.reason=reason;throw error;};
const hash=b=>crypto.createHash('sha256').update(b).digest('hex');
async function createRenameBroker({executable,expectedSha256}={}) {
 if(!path.isAbsolute(executable||'')||!/^[a-f0-9]{64}$/.test(expectedSha256||''))fail('TX_CONTEXT_INVALID');
 async function tool(){let stat;try{stat=await fs.lstat(executable);}catch{fail('TX_CONTEXT_INVALID');}if(!stat.isFile()||stat.isSymbolicLink()||stat.nlink!==1||stat.mode&0o022||hash(await require('./npm-composition').readBound(executable,8*1024*1024))!==expectedSha256)fail('TX_CONTEXT_INVALID');}
 await tool();
 async function renameNoReplace(source,target) {
  await tool();
  for(const name of [source,target])if(!path.isAbsolute(name)||name.includes('\\')||name.split('/').some(p=>p==='.'||p==='..')||/[\x00-\x1f\x7f]/.test(name))fail('TX_CONTEXT_INVALID');
  const stat=await fs.lstat(source,{bigint:true});
  const args=[path.dirname(source),path.basename(source),path.dirname(target),path.basename(target),String(stat.dev),String(stat.ino)];
  let text;
  try{text=await require('./bounded-process').runCapture(executable,args,{timeoutMs:10000,maxBytes:4096,maxLines:4,spawnOptions:{env:{PATH:'/usr/bin:/bin',LANG:'C',LC_ALL:'C'}}});}
  catch(error){const match=/ERRNO=(\d+)/.exec(error.message||'');if(!match)fail('TX_RENAME_FAILED');const errno=Number(match[1]),code=Object.entries(os.constants.errno).find(([,value])=>value===errno)?.[0]||'EIO';const result=new Error(code);result.reason='TX_RENAME_FAILED';result.code=code;result.errno=errno;throw result;}
  let result;try{result=JSON.parse(text);}catch{fail('TX_RENAME_FAILED');}if(result.ok!==true||result.device!==String(stat.dev)||result.inode!==String(stat.ino))fail('TX_RENAME_FAILED');return result;
 }
 return Object.freeze({renameNoReplace,executableSha256:expectedSha256});
}
module.exports={createRenameBroker};

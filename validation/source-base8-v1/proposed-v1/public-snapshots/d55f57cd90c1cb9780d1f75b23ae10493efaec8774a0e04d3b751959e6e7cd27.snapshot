import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
const hash=b=>crypto.createHash('sha256').update(b).digest('hex');
export function tracker(roots){
 const files=new Map(),dirs=new Map();
 const allowed=p=>roots.some(r=>p===r||p.startsWith(r+path.sep));
 const need=(v,m)=>{if(!v)throw Error(m);};
 async function read(file,options){file=path.resolve(file);need(allowed(file),'Read outside explicit roots');const st=await fs.lstat(file);need(st.isFile()&&!st.isSymbolicLink()&&st.size<=32*1024*1024,'Unsafe public input');need(await fs.realpath(file)===file,'Symlinked public input');const bytes=await fs.readFile(file);need(!/-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END/.test(bytes.toString()),'Private keys are not public evidence');need(!files.has(file)||files.get(file).equals(bytes),'Input changed');files.set(file,bytes);const encoding=typeof options==='string'?options:options?.encoding;return encoding?bytes.toString(encoding):bytes;}
 async function readdir(file,options){file=path.resolve(file);need(allowed(file),'Directory outside explicit roots');const entries=await fs.readdir(file,{withFileTypes:true}),state=entries.map(e=>({name:e.name,file:e.isFile(),directory:e.isDirectory(),symlink:e.isSymbolicLink()})).sort((a,b)=>a.name.localeCompare(b.name));need(!dirs.has(file)||JSON.stringify(dirs.get(file))===JSON.stringify(state),'Directory changed');dirs.set(file,state);return options?.withFileTypes?entries:entries.map(e=>e.name);}
 async function end(){for(const[file,bytes]of files)need(hash(await fs.readFile(file))===hash(bytes),'Material input changed at end');for(const dir of dirs.keys())await readdir(dir,{withFileTypes:true});}
 async function publish(directory){await end();await fs.mkdir(directory,{recursive:false});await fs.writeFile(path.join(directory,'.gitattributes'),'* -text\n');const rows=[];for(const[file,bytes]of files){const sha=hash(bytes),snapshot=path.join(directory,sha+'.snapshot');try{const b=await fs.readFile(snapshot);need(b.equals(bytes),'Snapshot conflict');}catch(e){if(e.code!=='ENOENT')throw e;await fs.writeFile(snapshot,bytes,{flag:'wx'});}rows.push({originalPath:file,snapshot,sha256:sha,bytes:bytes.length});}const data={schemaVersion:1,files:rows,directories:Object.fromEntries(dirs),privateKeysRead:false};await fs.writeFile(path.join(directory,'readset.json'),JSON.stringify(data,null,2)+'\n');await end();return data;}
 return{read,readdir,end,publish};
}

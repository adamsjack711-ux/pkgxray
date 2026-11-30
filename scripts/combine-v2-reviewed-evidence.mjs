// Combine only maintainer-reviewed, registered fixture measurements. This never
// approves datasets, alters expectations or authorizes a release by itself.
import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {createRequire} from 'node:module';
import {evaluate} from './v2-readiness.mjs';
const root=fileURLToPath(new URL('../',import.meta.url)),require=createRequire(import.meta.url);
const hash=b=>crypto.createHash('sha256').update(b).digest('hex');
const need=(v,m)=>{if(!v)throw Error(m);};
export async function combine(output,indices){
 need(Array.isArray(indices)&&indices.length>0,'Explicit evidence indices required');
 output=path.resolve(output);need(output.startsWith(root),'Output outside checkout');
 try{await fs.lstat(output);throw Error('Refuse existing output');}catch(e){if(e.code!=='ENOENT')throw e;}
 const inputs=new Map();
 async function read(file,json=true){const actual=await fs.realpath(file);need(actual.startsWith(root),'Evidence outside checkout');const st=await fs.lstat(actual);need(st.isFile()&&!st.isSymbolicLink()&&st.size<=32*1024*1024,'Invalid evidence file');const bytes=await fs.readFile(actual);inputs.set(actual,bytes);return{actual,bytes,data:json?JSON.parse(bytes):undefined};}
 const catalog=await read(path.join(root,'ci/v2-readiness-v1/approved-datasets.json'));
 const build=require('../src/artifact').computeBuildId(root),records=new Map(),reviewSnapshots=new Map();
 const catalogueSnapshot=path.relative(root,path.join(output,'catalogue-at-review.json'));
 for(const index of indices){
  const input=await read(path.resolve(index));
  need(input.data?.schemaVersion===1&&input.data.contractId==='pkgxray-2.0-readiness-v1'&&Array.isArray(input.data.metrics)&&input.data.metrics.length>0,'Invalid evidence index');
  const assessed=await evaluate(input.data,{evidenceRoot:path.dirname(input.actual),sourceBuildId:build});
  for(const item of input.data.metrics){
   need(!records.has(item.id),'Duplicate metric across indices');
   const assessment=assessed.metrics.find(m=>m.id===item.id);need(assessment?.passed===true,'Unapproved/incomplete measurement: '+item.id+' '+assessment?.reason);
   const record=await read(path.resolve(path.dirname(input.actual),item.artifact));need(hash(record.bytes)===item.sha256&&record.data.sourceBuildId===build,'Record digest/source mismatch');
   const approved=catalog.data.datasets[item.id];need(approved,'Dataset not registered');
   const manifest=await read(path.resolve(root,approved.caseFile));need(hash(manifest.bytes)===approved.sha256,'Registered cases changed');
   const authority=[{file:catalogueSnapshot,sha256:hash(catalog.bytes)}];
   if(approved.review){const review=await read(path.resolve(root,approved.review));const name='review-record-'+hash(review.bytes)+'.json';reviewSnapshots.set(name,review.bytes);authority.push({file:path.relative(root,path.join(output,name)),sha256:hash(review.bytes)});}
   need(Array.isArray(record.data.attachments)&&record.data.attachments.length>0,'Missing proof attachments');
   for(const attachment of record.data.attachments){need(typeof attachment.file==='string'&&/^[a-f0-9]{64}$/.test(attachment.sha256||''),'Invalid attachment');const a=await read(path.resolve(root,attachment.file),false);need(hash(a.bytes)===attachment.sha256,'Proof attachment changed');}
   const promoted={...record.data,datasetApproved:true,readinessGateClaim:true,reviewedCombination:{sourceRecord:path.relative(root,record.actual),sourceRecordSha256:hash(record.bytes),registeredCases:approved.caseFile,registeredCasesSha256:approved.sha256,scope:approved.scope,authority},attachments:[...record.data.attachments,{file:path.relative(root,record.actual),sha256:hash(record.bytes)},{file:approved.caseFile,sha256:approved.sha256},...authority]};
   records.set(item.id,promoted);
  }
 }
 for(const[file,bytes]of inputs)need(hash(await fs.readFile(file))===hash(bytes),'Input changed during combination');
 need(require('../src/artifact').computeBuildId(root)===build,'Runtime changed during combination');
 await fs.mkdir(output,{recursive:false});const combined={schemaVersion:1,contractId:'pkgxray-2.0-readiness-v1',metrics:[]};
 await fs.writeFile(path.join(output,'catalogue-at-review.json'),catalog.bytes,{flag:'wx'});
 for(const[name,bytes]of reviewSnapshots)await fs.writeFile(path.join(output,name),bytes,{flag:'wx'});
 for(const[id,record]of records){const name=id+'.json',bytes=JSON.stringify(record,null,2)+'\n';await fs.writeFile(path.join(output,name),bytes,{flag:'wx'});combined.metrics.push({id,artifact:name,sha256:hash(bytes)});}
 await fs.writeFile(path.join(output,'evidence.json'),JSON.stringify(combined,null,2)+'\n',{flag:'wx'});
 return{sourceBuildId:build,metrics:records.size,index:path.relative(root,path.join(output,'evidence.json')),scope:'Registered measurements only; full readiness still requires all34 gates.'};
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url))combine(process.argv[2],process.argv.slice(3)).then(x=>console.log(JSON.stringify(x))).catch(e=>{console.error('Reviewed evidence combination refused: '+e.message);process.exitCode=1;});

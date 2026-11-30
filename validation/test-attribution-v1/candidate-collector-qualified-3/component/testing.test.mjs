import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { createLedger, forwardTest } from './testing.mjs';
async function setup(t) {const root=await fs.mkdtemp(path.join(os.tmpdir(),'pkgxray-test-counts-'));t.after(()=>fs.rm(root,{recursive:true,force:true}));const file=path.join(root,'testing.json');return {file,tracker:createLedger(file)};}
function response() {return {writeHead(status,headers){this.status=status;this.headers=headers;},end(body){this.body=body;}};}
test('manual tests record only local daily counts with private file permissions, including concurrent updates',async t=>{
  const {file,tracker}=await setup(t);const now=new Date();
  assert.equal((await tracker.summary()).since,null);
  await Promise.all(Array.from({length:10},()=>tracker.record('attempts',now)));
  await Promise.all(Array.from({length:10},()=>tracker.record('responses',now)));
  assert.equal((await tracker.summary()).today.responses,10);
  const saved=JSON.parse(await fs.readFile(file));assert.deepEqual(Object.keys(saved).sort(),['createdAt','days','version']);
  if(process.platform!=='win32')assert.equal((await fs.stat(file)).mode&0o077,0);
});
test('test proxy has a fixed destination, never forwards credentials and never persists submitted text',async t=>{
  const {file,tracker}=await setup(t);const req=Readable.from([Buffer.from('{"secret":"never-retain-this"}')]);req.headers={'content-type':'application/json',authorization:'Bearer do-not-forward',cookie:'do-not-forward'};const res=response();
  await forwardTest(req,res,{tracker,fetcher:async(url,options)=>{assert.equal(url,'https://mcp.pkgxray.ca/mcp');assert.equal(options.headers.authorization,undefined);assert.equal(options.headers.cookie,undefined);return Response.json({jsonrpc:'2.0',id:1,result:{}});}});
  assert.equal(res.status,200);assert.equal(res.headers['x-pkgxray-test-recorded'],'yes');assert.doesNotMatch(await fs.readFile(file,'utf8'),/secret|retain|Bearer|cookie/);
});
test('an unavailable upstream is recorded as an attempt, not a received request or real user',async t=>{
  const {tracker}=await setup(t);const req=Readable.from([Buffer.from('{}')]);req.headers={};const res=response();
  await forwardTest(req,res,{tracker,fetcher:async()=>{throw Error('offline');}});
  const counts=await tracker.summary();assert.equal(res.status,503);assert.equal(counts.today.attempts,1);assert.equal(counts.today.responses,0);
});
test('oversized submitted evidence is not forwarded or counted as a hosted response',async t=>{
  const {tracker}=await setup(t);const req=Readable.from([Buffer.alloc(25*1024)]);req.headers={};const res=response();
  await forwardTest(req,res,{tracker,fetcher:async()=>assert.fail('oversized body forwarded')});
  assert.equal(res.status,413);assert.equal((await tracker.summary()).since,null);
});
test('oversized upstream response remains a failed attempt and its text is never persisted',async t=>{
  const {file,tracker}=await setup(t);const req=Readable.from([Buffer.from('{}')]);req.headers={};const res=response();
  await forwardTest(req,res,{tracker,fetcher:async()=>new Response('z'.repeat(300*1024))});
  assert.equal(res.status,503);assert.equal((await tracker.summary()).today.responses,0);assert.doesNotMatch(await fs.readFile(file,'utf8'),/zzzz/);
});

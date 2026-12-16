"use strict";
const test=require("node:test"),assert=require("node:assert/strict");
const fs=require("node:fs/promises"),os=require("node:os"),path=require("node:path"),vm=require("node:vm");
const {EventEmitter}=require("node:events"),{PassThrough}=require("node:stream");
const {normalizeTreePermissions}=require("../src/quarantine");
const {runCapture}=require("../src/bounded-process");
async function workspace(t){const root=await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(),"pkgxray-permissions-")));t.after(()=>fs.rm(root,{recursive:true,force:true}));return root;}
function capturedModule(source,platform,spawn){const module={exports:{}};vm.runInNewContext(source,{module,exports:module.exports,require:name=>name==="node:child_process"?{spawn}:require(name),process:{platform,env:{}},setTimeout,clearTimeout,Buffer});return module.exports;}
test("chmod uses a fixed POSIX executable and minimal environment while preserving bounds signal",async()=>{
 const source=await fs.readFile(path.resolve(__dirname,"../src/bounded-process.js"),"utf8");let observed;
 const signal=new AbortController().signal;
 const bounded=capturedModule(source,"darwin",(command,args,options)=>{observed={command,args,options};const child=new EventEmitter();child.stdout=new PassThrough();child.stderr=new PassThrough();child.kill=()=>true;process.nextTick(()=>child.emit("close",0));return child;});
 await bounded.runCapture("chmod",["-R","u+rX","/inert/source"],{timeoutMs:200,spawnOptions:{signal,env:{PATH:"/untrusted",LD_PRELOAD:"inert",DYLD_INSERT_LIBRARIES:"inert"}}});
 assert.equal(observed.command,"/bin/chmod");assert.deepEqual(observed.args,["-R","u+rX","/inert/source"]);
 assert.deepEqual({...observed.options.env},{PATH:"/usr/bin:/bin",LANG:"C",LC_ALL:"C"});assert.equal(observed.options.signal,signal);
 const unsupported=capturedModule(source,"win32",()=>assert.fail("unsupported platform resolved PATH executable"));
 await assert.rejects(unsupported.runCapture("chmod",[]),/unavailable/);
});
test("permission normalization ignores malicious PATH chmod and preserves owner read/traverse behavior",{skip:process.platform==="win32"},async t=>{
 const parent=await workspace(t),bin=path.join(parent,"bin"),root=path.join(parent,"source"),nested=path.join(root,"nested"),sentinel=path.join(parent,"fake-chmod-ran");
 await fs.mkdir(bin);await fs.mkdir(nested,{recursive:true});
 await fs.writeFile(path.join(bin,"chmod"),`#!/bin/sh\nprintf ran > '${sentinel}'\n`,{mode:0o700});
 const regular=path.join(nested,"regular"),executable=path.join(nested,"executable");
 await fs.writeFile(regular,"inert",{mode:0o200});await fs.writeFile(executable,"inert",{mode:0o100});
 await fs.chmod(nested,0o400);await fs.chmod(root,0o300);
 const previous=process.env.PATH;process.env.PATH=bin;
 try {
  await normalizeTreePermissions(root,{timeoutMs:2000});
  await assert.rejects(fs.access(sentinel),{code:"ENOENT"});
  assert.equal((await fs.stat(root)).mode&0o700,0o700);assert.equal((await fs.stat(nested)).mode&0o500,0o500);
  assert.equal((await fs.stat(regular)).mode&0o400,0o400);assert.equal((await fs.stat(regular)).mode&0o111,0);
  assert.equal((await fs.stat(executable)).mode&0o500,0o500);
 } finally {if(previous===undefined)delete process.env.PATH;else process.env.PATH=previous;await fs.chmod(root,0o700);await fs.chmod(nested,0o700);}
});
test("normalization forwards the POSIX caller's deadline budget and cancellation signal",{skip:process.platform==="win32"},async()=>{
 const bounded=require("../src/bounded-process"),original=bounded.runCapture,signal=new AbortController().signal;let call;
 bounded.runCapture=async(...args)=>{call=args;return "";};
 try {await normalizeTreePermissions("/inert/source",{timeoutMs:37,signal});
  assert.deepEqual(call.slice(0,2),["chmod",["-R","u+rX","/inert/source"]]);assert.equal(call[2].timeoutMs,37);assert.equal(call[2].spawnOptions.signal,signal);
 } finally {bounded.runCapture=original;}
});
test("aborting a trusted SIGTERM-ignoring child hard-kills and reaps before runCapture settles",{skip:process.platform==="win32"},async t=>{
 const parent=await workspace(t),pidFile=path.join(parent,"pid"),controller=new AbortController();let pid;
 const script='process.on("SIGTERM",()=>{});require("node:fs").writeFileSync(process.argv[1],String(process.pid));setInterval(()=>{},1000);';
 const running=runCapture(process.execPath,["-e",script,pidFile],{timeoutMs:5000,spawnOptions:{signal:controller.signal}});
 // Attach a rejection handler before aborting so this remains deterministic.
 const rejected=assert.rejects(running,error=>error.name==="AbortError");
 try {
  const deadline=Date.now()+3000;
  while(Date.now()<deadline){try{pid=Number(await fs.readFile(pidFile,"utf8"));break;}catch{await new Promise(resolve=>setTimeout(resolve,5));}}
  assert.ok(Number.isSafeInteger(pid)&&pid>0,"trusted fixture started");controller.abort();await rejected;
  assert.throws(()=>process.kill(pid,0),{code:"ESRCH"},"aborted child is reaped before rejection");
 } finally {controller.abort();if(pid)try{process.kill(pid,"SIGKILL");}catch{}}
});
test("spawn failures still settle promptly after close",async()=>{
 await assert.rejects(runCapture(path.join(os.tmpdir(),"pkgxray-nonexistent-trusted-command-442961"),[],{timeoutMs:200}),error=>error.code==="ENOENT");
});
test("failed capture closes inherited output pipes without waiting for descendant self-exit",{skip:process.platform==="win32",timeout:15000},async t=>{
 const parent=await workspace(t),ready=path.join(parent,"ready.json"),done=path.join(parent,"done.json"),nonce=require("node:crypto").randomBytes(16).toString("hex"),controller=new AbortController();let pids,completion;
 const descendant=`const fs=require("node:fs"),nonce=process.argv[4];
 function atomic(file,value){const temporary=file+".pending";fs.writeFileSync(temporary,JSON.stringify(value));fs.renameSync(temporary,file);}
 function finish(reason){atomic(process.argv[2],{nonce,direct:Number(process.argv[3]),descendant:process.pid,reason});process.exit(0);}
 process.stdout.on("error",error=>finish(error.code));process.stderr.on("error",error=>finish(error.code));
 atomic(process.argv[1],{nonce,direct:Number(process.argv[3]),descendant:process.pid});
 setInterval(()=>{process.stdout.write("inert\\n");process.stderr.write("inert\\n");},20);setTimeout(()=>finish("bounded-self-exit"),10000);`;
 const direct=`require("node:child_process").spawn(process.execPath,["-e",${JSON.stringify(descendant)},process.argv[1],process.argv[2],String(process.pid),process.argv[3]],{stdio:["ignore","inherit","inherit"]});setInterval(()=>{},1000);`;
 const rejected=assert.rejects(runCapture(process.execPath,["-e",direct,ready,done,nonce],{timeoutMs:12000,spawnOptions:{signal:controller.signal}}),error=>error.name==="AbortError");
 // Preserve eventual assertion failure without an unhandled rejection while
 // waiting for fixture readiness; the original promise is awaited below.
 rejected.catch(()=>{});
 try {
  const deadline=Date.now()+5000;
  while(Date.now()<deadline){try{pids=JSON.parse(await fs.readFile(ready,"utf8"));break;}catch{await new Promise(resolve=>setTimeout(resolve,5));}}
  assert.equal(pids?.nonce,nonce,"trusted descendant readiness nonce matches");
  assert.ok(Number.isSafeInteger(pids?.direct)&&pids.direct>0&&Number.isSafeInteger(pids?.descendant)&&pids.descendant>0,"trusted descendant inherited both capture pipes");
  assert.doesNotThrow(()=>process.kill(pids.direct,0),"direct fixture is alive before failure");
  assert.doesNotThrow(()=>process.kill(pids.descendant,0),"descendant fixture is alive before failure");
  await assert.rejects(fs.access(done),{code:"ENOENT"},"descendant has not completed before the requested failure");
  controller.abort();await rejected;assert.throws(()=>process.kill(pids.direct,0),{code:"ESRCH"});
  const cleanupDeadline=Date.now()+5000;
  while(Date.now()<cleanupDeadline){try{completion=JSON.parse(await fs.readFile(done,"utf8"));break;}catch{await new Promise(resolve=>setTimeout(resolve,5));}}
  assert.deepEqual(completion&&{nonce:completion.nonce,direct:completion.direct,descendant:completion.descendant},{nonce,direct:pids.direct,descendant:pids.descendant},`completion identity: ${JSON.stringify(completion)}`);
  assert.ok(["EPIPE","ECONNRESET"].includes(completion.reason),`local pipe readers must close before bounded fallback; actual completion: ${JSON.stringify(completion)}`);
  t.diagnostic(`inherited-pipe completion reason: ${completion.reason}`);
 } finally {
  controller.abort();
  // This is direct-child teardown, not process-tree containment. Retain an
  // independent bounded descendant fallback and explicit fixture cleanup.
  if(!pids)try{pids=JSON.parse(await fs.readFile(ready,"utf8"));}catch{}
  for(const pid of [pids?.direct,pids?.descendant])if(Number.isSafeInteger(pid)&&pid>0)try{process.kill(pid,"SIGKILL");}catch{}
  await rejected;
 }
});
test("successful capture still drains complete output",async()=>{
 const expected="inert\n".repeat(20000);
 assert.equal(await runCapture(process.execPath,["-e","process.stdout.write('inert\\n'.repeat(20000))"]),expected);
});

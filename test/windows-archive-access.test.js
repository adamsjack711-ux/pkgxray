"use strict";
const test=require("node:test"),assert=require("node:assert/strict"),fs=require("node:fs/promises"),nativeFs=require("node:fs"),path=require("node:path"),os=require("node:os"),vm=require("node:vm");
const {EventEmitter}=require("node:events"),{PassThrough}=require("node:stream");
async function windowsNormalizer(overrides={},cap=20000,clock=Date) {
 const source=await fs.readFile(path.join(__dirname,"../src/quarantine.js"),"utf8");
 const start=source.indexOf("async function normalizeTreePermissions("),end=source.indexOf("// Validate a `tar -tvzf`",start);
 assert.ok(start>0&&end>start);
 return vm.runInNewContext(source.slice(start,end)+"\nnormalizeTreePermissions",{process:{platform:"win32"},fsp:{...fs,...overrides},fs:nativeFs,path,Date:clock,Buffer,DEFAULT_TARBALL_MAX_ENTRIES:cap,assertNoControlChars:(value)=>assert.doesNotMatch(value,/[\x00-\x1f\x7f-\x9f]/),runCapture:()=>assert.fail("Windows access must not spawn chmod")});
}
async function fixture(t) {
 const root=await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(),"pkgxray-win-access-")));
 t.after(()=>fs.rm(root,{recursive:true,force:true}));
 await fs.mkdir(path.join(root,"nested"));await fs.writeFile(path.join(root,"nested","inert.txt"),"authored inert data");return root;
}
test("Windows normalization enumerates, opens, reads and closes without permission mutation",async t=>{
 const root=await fixture(t);let opens=0,reads=0,closes=0;
 const normalize=await windowsNormalizer({chmod:()=>assert.fail("no ACL mutation"),access:()=>assert.fail("advisory access is insufficient"),open:async(...args)=>{opens++;assert.equal(args[1]&3,nativeFs.constants.O_RDONLY);const h=await fs.open(...args);return {stat:()=>h.stat(),read:async(...a)=>{reads++;return h.read(...a);},close:async()=>{closes++;await h.close();}};}});
 await normalize(root,{timeoutMs:2000});assert.equal(opens,1);assert.equal(reads,1);assert.equal(closes,1);
});
test("Windows ACL open and actual read errors remain failures and opened files close",async t=>{
 const root=await fixture(t);
 const denied=Object.assign(new Error("inert ACL denied"),{code:"EACCES"});
 await assert.rejects((await windowsNormalizer({open:async()=>{throw denied;}}))(root,{timeoutMs:2000}),e=>e===denied);
 let closed=false;
 await assert.rejects((await windowsNormalizer({open:async(...a)=>{const h=await fs.open(...a);return {stat:()=>h.stat(),read:async()=>{throw denied;},close:async()=>{closed=true;await h.close();}};}}))(root,{timeoutMs:2000}),e=>e===denied);assert.equal(closed,true);
});
test("Windows actual reads reject unexpected EOF and directory enumeration errors",async t=>{
 const root=await fixture(t);let closed=false;
 await assert.rejects((await windowsNormalizer({open:async(...a)=>{const h=await fs.open(...a);return {stat:()=>h.stat(),read:async()=>({bytesRead:0}),close:async()=>{closed=true;await h.close();}};}}))(root,{timeoutMs:2000}),/changed/);assert.equal(closed,true);
 const denied=Object.assign(new Error("inert directory ACL denied"),{code:"EACCES"});
 await assert.rejects((await windowsNormalizer({opendir:async()=>{throw denied;}}))(root,{timeoutMs:2000}),error=>error===denied);
});
test("Windows access rejects links, hardlinks and a directory root alias",async t=>{
 const root=await fixture(t),file=path.join(root,"nested","inert.txt"),alias=path.join(root,"alias");
 const normalize=await windowsNormalizer();
 await fs.link(file,alias);await assert.rejects(normalize(root,{timeoutMs:2000}),/links/);await fs.unlink(alias);
 // Model a file reparse point without requiring the Windows symlink privilege.
 const symbolic=await windowsNormalizer({lstat:async value=>{const stat=await fs.lstat(value);if(value===file)stat.isSymbolicLink=()=>true;return stat;}});
 await assert.rejects(symbolic(root,{timeoutMs:2000}),/links/);
 await fs.symlink(path.join(root,"nested"),alias,process.platform==="win32"?"junction":"dir");await assert.rejects(normalize(alias,{timeoutMs:2000}),/links/);
});
test("Windows access detects real POSIX named replacement after open and closes its descriptor",{skip:process.platform==="win32"},async t=>{
 const root=await fixture(t);let closed=false;
 const normalize=await windowsNormalizer({open:async(...args)=>{const h=await fs.open(...args);return {stat:()=>h.stat(),read:async(...a)=>{const result=await h.read(...a);await fs.rename(args[0],args[0]+".held");await fs.writeFile(args[0],"replacement");return result;},close:async()=>{closed=true;await h.close();}};}});
 await assert.rejects(normalize(root,{timeoutMs:2000}),/changed/);assert.equal(closed,true);
});
test("Windows access detects modeled named identity replacement after read on every host",async t=>{
 const root=await fixture(t);let changed=false,closed=false;
 // Windows file IDs can exceed Number's exact integer range: adding one may
 // leave the observed value unchanged. Guarantee a distinct modeled identity.
 const normalize=await windowsNormalizer({lstat:async value=>{const stat=await fs.lstat(value);if(changed&&value.endsWith("inert.txt")){const before=stat.ino;stat.ino=before===0?1:0;assert.notEqual(stat.ino,before);}return stat;},open:async(...args)=>{const h=await fs.open(...args);return {stat:()=>h.stat(),read:async(...a)=>{const result=await h.read(...a);changed=true;return result;},close:async()=>{closed=true;await h.close();}};}});
 await assert.rejects(normalize(root,{timeoutMs:2000}),/changed/);assert.equal(closed,true);
});
test("Windows access enforces cancellation, cooperative deadline and entry budget",async t=>{
 const root=await fixture(t),controller=new AbortController();controller.abort();
 await assert.rejects((await windowsNormalizer())(root,{timeoutMs:2000,signal:controller.signal}),{name:"AbortError"});
 await assert.rejects((await windowsNormalizer({},1))(root,{timeoutMs:2000}),/entry limit/);
 let tick=0;await assert.rejects((await windowsNormalizer({},20000,{now:()=>tick++}))(root,{timeoutMs:1}),/timed out/);
 await assert.rejects((await windowsNormalizer())(root,{timeoutMs:0}),/deadline/);
 let opened=0;const second=new AbortController();const normalize=await windowsNormalizer({open:async(...a)=>{opened++;const h=await fs.open(...a);second.abort();return h;}});
 await assert.rejects(normalize(root,{timeoutMs:2000,signal:second.signal}),{name:"AbortError"});assert.equal(opened,1);
});
function launcher(env,fsMock,spawn) {
 const module={exports:{}};const source=nativeFs.readFileSync(path.join(__dirname,"../src/bounded-process.js"),"utf8");
 vm.runInNewContext(source,{module,exports:module.exports,require:n=>n==="node:child_process"?{spawn}:n==="node:fs"?fsMock:require(n),process:{platform:"win32",env},Buffer,setTimeout,clearTimeout});return module.exports;
}
test("Windows tar uses canonical System32 executable and minimal environment, never project PATH",async()=>{
 const root="C:\\Windows",exe="C:\\Windows\\System32\\tar.exe";let observed;
 const fsMock={realpathSync:{native:x=>x},lstatSync:x=>({isDirectory:()=>x===root,isFile:()=>x===exe,isSymbolicLink:()=>false})};
 const signal=new AbortController().signal;
 const bounded=launcher({SystemRoot:root,PATH:"project-bin",NODE_OPTIONS:"inert",TAR_OPTIONS:"inert"},fsMock,(command,args,options)=>{observed={command,args,options};const c=new EventEmitter();c.stdout=new PassThrough();c.stderr=new PassThrough();c.kill=()=>true;process.nextTick(()=>c.emit("close",0));return c;});
 await bounded.runCapture("tar",["-tvzf","inert.tgz"],{spawnOptions:{signal,env:{PATH:"project-bin",NODE_OPTIONS:"inert",TAR_OPTIONS:"inert"}}});
 assert.equal(observed.command,exe);assert.equal(observed.options.signal,signal);assert.deepEqual({...observed.options.env},{SystemRoot:root,WINDIR:root,PATH:"C:\\Windows\\System32",LANG:"C",LC_ALL:"C"});
});
test("Windows tar fails closed for missing, relative, traversal, aliased and symlink tool roots",async()=>{
 const spawn=()=>assert.fail("untrusted tool must not spawn");
 for(const root of [undefined,"Windows","C:\\Windows\\..\\Windows","\\\\server\\share"])await assert.rejects(launcher({SystemRoot:root},{},spawn).runCapture("tar",[]),/unavailable/);
 const root="C:\\Windows";
 for(const mock of [{realpathSync:{native:()=>"C:\\elsewhere"}},{realpathSync:{native:x=>x},lstatSync:()=>({isDirectory:()=>true,isFile:()=>true,isSymbolicLink:()=>true})}])await assert.rejects(launcher({SystemRoot:root},mock,spawn).runCapture("tar",[]),/unavailable/);
});
test("Windows tar accepts a SystemRoot whose case differs from the on-disk path (C:\\WINDOWS vs C:\\Windows)",async()=>{
 const root="C:\\WINDOWS",exe="C:\\WINDOWS\\System32\\tar.exe";let observed;
 const canonical=x=>x.replace(/^C:\\WINDOWS/i,"C:\\Windows");
 const fsMock={realpathSync:{native:canonical},lstatSync:x=>({isDirectory:()=>x===root,isFile:()=>x===exe,isSymbolicLink:()=>false})};
 const bounded=launcher({SystemRoot:root},fsMock,(command,args,options)=>{observed={command,options};const c=new EventEmitter();c.stdout=new PassThrough();c.stderr=new PassThrough();c.kill=()=>true;process.nextTick(()=>c.emit("close",0));return c;});
 await bounded.runCapture("tar",["-tvzf","inert.tgz"]);
 assert.equal(observed.command,exe);
});
const {guardExtension}=require("../src/quarantine");
const offline={vulnerabilityCheck:false,githubMetadata:false,githubDiff:false,provenance:false};
test("guard staging canonicalizes an owned temp parent alias before archive normalization",async t=>{
 const root=await fixture(t),actual=path.join(root,"actual-stage-root"),alias=path.join(root,"short-stage-root");
 await fs.mkdir(actual);await fs.symlink(actual,alias,process.platform==="win32"?"junction":"dir");
 const source=path.join(root,"package");await fs.mkdir(source);await fs.writeFile(path.join(source,"package.json"),JSON.stringify({name:"inert-alias-demo",version:"1.0.0"}));await fs.writeFile(path.join(source,"index.js"),"exports.inert = 1;\n");
 const archive=path.join(root,"inert.tgz");require("node:child_process").execFileSync("tar",["-czf",archive,"-C",root,"package"]);
 const bytes=await fs.readFile(archive),integrity="sha512-"+require("node:crypto").createHash("sha512").update(bytes).digest("base64");
 const result=await guardExtension("npm:inert-alias-demo@1.0.0",{...offline,quarantineRoot:alias,keepStaging:true,artifact:{archivePath:archive,integrity}});
 assert.equal(result.quarantinePath,await fs.realpath(result.quarantinePath));
 assert.equal(path.dirname(result.quarantinePath),await fs.realpath(actual));
 assert.equal(result.stagedPath,path.join(result.quarantinePath,"package"));
 assert.equal(result.approval.sourceComplete,true);assert.equal(result.approval.artifactSha256,require("node:crypto").createHash("sha256").update(bytes).digest("hex"));
 await fs.rm(result.quarantinePath,{recursive:true});assert.deepEqual(await fs.readdir(actual),[]);
 const reaped=await guardExtension(source,{...offline,quarantineRoot:alias});assert.equal(reaped.quarantinePath,null);assert.deepEqual(await fs.readdir(actual),[]);
});
test("guard staging refuses canonicalization identity drift and cleans only the created directory",async t=>{
 const root=await fixture(t),quarantineRoot=path.join(root,"quarantine"),source=path.join(root,"source");await fs.mkdir(source);await fs.writeFile(path.join(source,"package.json"),'{"name":"inert","version":"1.0.0"}');
 const original=fs.realpath;
 fs.realpath=async value=>{if(path.basename(value).startsWith("stage-"))return source;return original(value);};
 try {await assert.rejects(guardExtension(source,{...offline,quarantineRoot}),/workspace changed/);}
 finally {fs.realpath=original;}
 assert.deepEqual(await fs.readdir(quarantineRoot),[]);assert.ok((await fs.stat(source)).isDirectory());
});
test("guard staging canonicalization failure remains an error and reaps the known created workspace",async t=>{
 const root=await fixture(t),quarantineRoot=path.join(root,"quarantine"),source=path.join(root,"source");await fs.mkdir(source);await fs.writeFile(path.join(source,"package.json"),'{"name":"inert","version":"1.0.0"}');
 const original=fs.realpath;fs.realpath=async value=>{if(path.basename(value).startsWith("stage-"))throw new Error("inert realpath failure");return original(value);};
 try {await assert.rejects(guardExtension(source,{...offline,quarantineRoot}),/inert realpath failure/);}
 finally {fs.realpath=original;}
 assert.deepEqual(await fs.readdir(quarantineRoot),[]);
});

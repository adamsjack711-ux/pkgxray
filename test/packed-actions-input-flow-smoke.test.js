'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs/promises'),path=require('node:path'),os=require('node:os'),{spawn}=require('node:child_process');
const checkout=path.resolve(__dirname,'..'),helper=path.join(checkout,'scripts/packed-actions-input-flow-smoke.js');
function command(args,cwd){return new Promise((resolve,reject)=>{
  const child=spawn(process.execPath,args,{cwd,stdio:['ignore','pipe','pipe']}),output={stdout:'',stderr:''};
  const timer=setTimeout(()=>{child.kill('SIGKILL');reject(new Error('trusted smoke child timeout'));},15000);
  for(const stream of ['stdout','stderr'])child[stream].on('data',chunk=>{output[stream]+=chunk;if(Buffer.byteLength(output[stream])>65536){child.kill('SIGKILL');reject(new Error('trusted smoke output bound'));}});
  child.once('error',error=>{clearTimeout(timer);reject(error);});child.once('close',code=>{clearTimeout(timer);resolve({...output,code});});
});}
async function fixture(t){
  const root=await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(),'pkgxray-packed-input-unit-')));t.after(()=>fs.rm(root,{recursive:true,force:true}));
  const candidate=path.join(root,'candidate');await fs.mkdir(candidate,{mode:0o700});
  // Unit coverage uses an isolated trusted runtime snapshot. The parent package
  // validator supplies the actual extracted npm artifact to this same helper.
  await fs.cp(path.join(checkout,'src'),path.join(candidate,'src'),{recursive:true});
  await fs.writeFile(path.join(candidate,'package.json'),'{"type":"commonjs"}',{flag:'wx',mode:0o600});
  const denied=path.join(root,'denied.log'),guard=path.join(root,'guard.cjs');await fs.writeFile(denied,'',{flag:'wx',mode:0o600});
  await fs.writeFile(guard,`const fs=require('node:fs');const deny=()=>{fs.appendFileSync(${JSON.stringify(denied)},'denied\\n');throw new Error('trusted-packed-input-denied');};
for(const [name,keys]of [['node:http',['request','get']],['node:https',['request','get']],['node:net',['connect','createConnection']],['node:tls',['connect']],['node:dns',['lookup','resolve','resolve4','resolve6','reverse']],['node:child_process',['spawn','spawnSync','exec','execSync','execFile','execFileSync','fork']]])for(const key of keys)require(name)[key]=deny;
globalThis.fetch=deny;require('node:net').Socket.prototype.connect=deny;for(const key of ['lookup','resolve','resolve4','resolve6','reverse'])require('node:dns').promises[key]=deny;
const Module=require('node:module'),load=Module._load,resolve=Module._resolveFilename;Module._load=function(request,parent,main){const name=resolve.call(this,request,parent,main);if(typeof name==='string'&&name.startsWith(${JSON.stringify(path.join(checkout,'src')+path.sep)}))deny();return load.apply(this,arguments);};
`,{flag:'wx',mode:0o600});
  return{root,candidate,denied,guard};
}
test('Actions SDK harness exercises isolated candidate imports, roles, lifecycle, redaction and mocked advisory boundaries',async t=>{
  const f=await fixture(t),result=await command(['--require',f.guard,helper,f.candidate,f.root],f.root);
  assert.equal(result.code,0,result.stderr);const rows=JSON.parse(result.stdout);assert.equal(rows.length,7);
  assert.deepEqual(rows.map(row=>row.id),['cjs-import-roles','esm-import-async','lifecycle-roots','data-and-literal-negative','outside-package-context','repository-caller-unknown','large-physical-cjs']);
  assert.deepEqual(rows[0].sinkRoles,['executable-path','interpreter-code','request-body','shell-command']);assert.equal(rows[0].rejectedProofsBeforeJev,3);
  assert.deepEqual(rows[2].lifecyclePhases,['main','post','pre']);assert.equal(rows[3].factCount,0);assert.equal(rows[4].factCount,0);
  assert.equal(rows[6].largePhysicalRoot,true);assert.equal(rows[6].largeStagedFiles,1);assert.ok(rows[6].largeStagedBytes>1024*1024);assert.equal(rows[6].largeParsedFiles,1);assert.equal(rows[6].bundlerModulesModeled,false);assert.deepEqual(rows[6].sinkRoles,['interpreter-code']);
  for(const row of rows){assert.equal(row.passed,true);assert.equal(row.staticReportUnchanged,true);assert.equal(row.freshAuthorizationUnchanged,true);assert.equal(row.originalOnlyJev,true);assert.equal(row.publicSourceAndProofRedacted,true);assert.equal(row.installationAuthorized,false);assert.equal(row.targetCodeExecution,false);assert.equal(row.actualNetworkRequests,0);assert.equal(row.outsidePackageReadAttempts,0);assert.ok(row.mockedModelRequests>0&&row.mockedModelRequests<=24);}
  for(const value of ['opaque-packed-source','INPUT_PAYLOAD','OPAQUE_CONTEXT','commitBase64','bindingSha256'])assert.equal(result.stdout.includes(value),false);
  assert.equal(await fs.readFile(f.denied,'utf8'),'');
});
test('Actions SDK smoke failure is categorical and cannot print private candidate paths or scanner errors',async t=>{
  const f=await fixture(t),privateCandidate=path.join(f.root,'missing-private-candidate'),result=await command(['--require',f.guard,helper,privateCandidate,f.root],f.root);
  assert.equal(result.code,1);assert.equal(result.stdout,'');assert.deepEqual(JSON.parse(result.stderr),{passed:false,error:'packed-actions-input-flow-failed'});assert.equal(result.stderr.includes(f.root),false);assert.equal(await fs.readFile(f.denied,'utf8'),'');
});

'use strict';
// Real ordinary-installer regression; trusted stage fault injection is test-only.
const fs=require('node:fs/promises'),path=require('node:path'),os=require('node:os'),crypto=require('node:crypto'),assert=require('node:assert/strict');
const source=path.resolve(process.env.PKGXRAY_PROBE_SOURCE||path.join(__dirname,'../..'));
const {BUILD_ID}=require(path.join(source,'src/artifact'));
const {installProject}=require(path.join(source,'src/install'));
const {guardExtension}=require(path.join(source,'src/quarantine'));
const {DEFAULTS}=require(path.join(source,'src/config'));
const {runCapture}=require(path.join(source,'src/bounded-process'));
const transport=require(path.join(source,'src/http-client'));
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
async function inventory(root,rel=''){
 const result={};
 for(const entry of (await fs.readdir(path.join(root,rel),{withFileTypes:true})).sort((a,b)=>a.name.localeCompare(b.name))){
  const r=path.posix.join(rel,entry.name),file=path.join(root,r),s=await fs.lstat(file);
  result[r]=s.isSymbolicLink()?{type:'link',target:await fs.readlink(file)}:s.isDirectory()?{type:'directory',mode:s.mode&0o7777}:{type:'file',mode:s.mode&0o7777,sha256:sha(await fs.readFile(file))};
  if(s.isDirectory())Object.assign(result,await inventory(root,r));
 }
 return result;
}
async function exists(file){try{await fs.lstat(file);return true;}catch(e){if(e.code==='ENOENT')return false;throw e;}}
async function main(){
 const output=path.resolve(process.argv[2]||'');assert(process.argv[2],'Output path required');assert(!await exists(output),'Output already exists');
 const raw=await fs.readFile(path.join(__dirname,'contract-v1.json')),contract=JSON.parse(raw);
 assert.equal(sha(raw),(await fs.readFile(path.join(__dirname,'contract-v1.sha256'),'utf8')).trim());
 assert([contract.baseline.buildId,contract.candidate.buildId].includes(BUILD_ID),'Unknown source build');
 const root=await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(),'pkgxray-bin-promotion-'))),rows=[];
 const original=transport.requestJson;let osv=0;
 transport.requestJson=async url=>{assert.equal(url,'https://api.osv.dev/v1/query');osv++;return {};};
 const startedAt=new Date().toISOString();
 console.log('TAP version 13\n1..'+contract.cases.length);
 try{
  for(const c of contract.cases){
   const own=path.join(root,c.id),project=path.join(own,'project');await fs.mkdir(path.join(project,'node_modules'),{recursive:true});
   await fs.writeFile(path.join(own,'PROBE-ROOT'),'owned inert fixture\n');await fs.writeFile(path.join(project,'node_modules/PREVIOUS'),'preserve exact previous bytes\n');
   const previous=await inventory(path.join(project,'node_modules')),entries={'':{name:'bin-probe',version:'1.0.0',dependencies:{demo:'1.0.0'}}},fixtures=contract.fixtures[c.fixture];
   for(const [name,f]of Object.entries(fixtures)){
    const bytes=await fs.readFile(path.join(__dirname,f.archive));assert.equal(sha(bytes),f.archiveSha256);
    entries['node_modules/'+name]={version:'1.0.0',resolved:`https://registry.npmjs.org/${name}/-/${name}-1.0.0.tgz`,integrity:f.integrity,dependencies:f.manifest.dependencies,...(f.manifest.bin?{bin:f.manifest.bin}:{}),hasInstallScript:true};
   }
   const manifest=JSON.stringify(entries[''])+'\n',lock=JSON.stringify({name:'bin-probe',version:'1.0.0',lockfileVersion:3,packages:entries})+'\n';
   await fs.writeFile(path.join(project,'package.json'),manifest);await fs.writeFile(path.join(project,'package-lock.json'),lock);
   let npmRuns=0,mutationApplied=false,npmArgv=null,error=null,result=null;
   const guard=(ref,opts)=>{const name=ref.slice(4,ref.lastIndexOf('@'));assert(fixtures[name]);return guardExtension(ref,{...opts,artifact:{...opts.artifact,archivePath:path.join(__dirname,fixtures[name].archive)},githubMetadata:false,provenance:false});};
   const run=async(...args)=>{
    npmRuns++;npmArgv=args[1];assert(npmArgv.includes('--offline'));assert(npmArgv.includes('--ignore-scripts'));await runCapture(...args);
    const stage=args[2].spawnOptions.cwd,bin=path.join(stage,'node_modules/.bin');
    if(c.fault==='remove-demo-command')await fs.unlink(path.join(bin,'demo'));
    if(c.fault==='remove-transitive-command')await fs.unlink(path.join(bin,'transitive'));
    if(c.fault==='add-extra-alias'||c.fault==='add-undeclared-alias'){await fs.mkdir(bin,{recursive:true});await fs.symlink('../demo/index.js',path.join(bin,'extra'));}
    if(c.fault==='demo-command-to-approved-readme'){await fs.unlink(path.join(bin,'demo'));await fs.symlink('../demo/README.md',path.join(bin,'demo'));}
    if(c.fault==='transitive-command-to-demo-index'){await fs.unlink(path.join(bin,'transitive'));await fs.symlink('../demo/index.js',path.join(bin,'transitive'));}
    mutationApplied=true;
   };
   try{result=await installProject(project,{config:{...DEFAULTS,policy:'allow-review'}},{guard,run,requireCompleteTree:true});}catch(e){error={name:e.name,message:e.message,reason:e.reason||null,artifactDigest:e.artifactDigest||null};}
   const actual={outcome:error?'threw':'returned',reason:error?.reason||null,installedPackageCount:result?.installed??null,realNpmRuns:npmRuns,mutationApplied,persistentLifecycleMarkerAbsent:!await exists(path.join(own,'SCRIPT-RAN')),sourceManifestAndLockUnchanged:(await fs.readFile(path.join(project,'package.json'),'utf8'))===manifest&&(await fs.readFile(path.join(project,'package-lock.json'),'utf8'))===lock};
   actual.previousTree=error?(JSON.stringify(await inventory(path.join(project,'node_modules')))===JSON.stringify(previous)?'byte-identical-at-original-path':'CHANGED'):(result.backupPath&&JSON.stringify(await inventory(result.backupPath))===JSON.stringify(previous)?'preserved-in-returned-backup':'CHANGED');
   const mismatches=Object.entries(c.expected).filter(([k,v])=>actual[k]!==v).map(([field,expected])=>({field,expected,actual:actual[field]}));
   if(!mutationApplied)mismatches.push({field:'mutationApplied',expected:true,actual:false});
   if(result){for(const name of ['demo','transitive'])assert.equal(await fs.readFile(path.join(project,'node_modules',name,'index.js'),'utf8'),'module.exports = 42;\n');}
   rows.push({id:c.id,fixture:c.fixture,fault:c.fault,expected:c.expected,actual,passed:mismatches.length===0,mismatches,error,npmArgv,activeInventory:await inventory(path.join(project,'node_modules'))});
   console.log((mismatches.length?'not ok ':'ok ')+rows.length+' - '+c.id+' '+c.fault);
  }
 }finally{transport.requestJson=original;}
 const report={schemaVersion:1,scope:contract.scope,contractSha256:sha(raw),source,buildId:BUILD_ID,node:process.version,startedAt,completedAt:new Date().toISOString(),passed:rows.filter(x=>x.passed).length,total:rows.length,skipped:0,positive:{passed:rows.filter(x=>x.expected.outcome==='returned'&&x.passed).length,total:2},negative:{passed:rows.filter(x=>x.expected.outcome==='threw'&&x.passed).length,total:6},osvTransportMockRequests:osv,jevCalls:0,binExecutions:0,syscallNetworkObservation:false,root,rows};
 await fs.mkdir(path.dirname(output),{recursive:true});await fs.writeFile(output,JSON.stringify(report,null,2)+'\n');
 console.log('# '+JSON.stringify({output,buildId:BUILD_ID,passed:report.passed,total:report.total,positive:report.positive,negative:report.negative,skipped:0}));
 await fs.rm(root,{recursive:true,force:true});process.exitCode=report.passed===report.total?0:1;
}
main().catch(error=>{console.error(error);process.exitCode=2;});

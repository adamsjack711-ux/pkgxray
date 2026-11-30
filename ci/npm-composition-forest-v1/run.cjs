'use strict';
const fs=require('node:fs/promises'),path=require('node:path'),os=require('node:os'),crypto=require('node:crypto'),assert=require('node:assert/strict');
const install=require('../../src/install'),bundle=require('../../src/bundle');
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const here=path.resolve(__dirname,'../npm-composition-stage-v1'),fixture=require('../npm-composition-stage-v1/fixtures-v1.json'),contract=require('./contract-v1.json');
async function write(p,b){await fs.mkdir(path.dirname(p),{recursive:true});await fs.writeFile(p,b);}
async function setup(base){const input=structuredClone(fixture),project=path.join(base,'project'),stage=path.join(base,'stage');await fs.mkdir(project);async function save(){await write(path.join(project,'package.json'),JSON.stringify(input.manifest));await write(path.join(project,'package-lock.json'),JSON.stringify(input.lock));for(const [p,m]of Object.entries(input.members))await write(path.join(project,p,'package.json'),JSON.stringify(m));for(const [p,b]of Object.entries(input.binFiles))await write(path.join(project,p),b);}await save();await write(path.join(project,'node_modules/PREVIOUS'),'EXACT_PREVIOUS_STAGE_TEST\n');const policy={dependencyModel:'npm-workspace-composition-v1',target:input.target,allowedRegistries:['https://registry.fixture']};const archives=Object.fromEntries(input.archives.map(a=>[a.location,{path:path.join(here,a.file),sha256:a.sha256}]));return{input,project,stage,save,policy,archives};}
async function installed(f,p){for(const a of f.input.archives.filter(a=>p.input.composition.selected.includes(a.location)))for(const [name,file]of Object.entries(a.files))await write(path.join(f.stage,a.location,name),file.bytesUtf8);for(const [name,target]of Object.entries(f.input.oracle.workspaceLinks)){await fs.mkdir(path.dirname(path.join(f.stage,name)),{recursive:true});await fs.symlink(path.posix.relative(path.posix.dirname(name),target),path.join(f.stage,name));}for(const [name,targets]of Object.entries(f.input.oracle.binTargets)){let target=targets[0];for(const [link,member]of Object.entries(f.input.oracle.workspaceLinks))if(target.startsWith(member+'/'))target=link+target.slice(member.length);await fs.mkdir(path.dirname(path.join(f.stage,name)),{recursive:true});await fs.symlink(path.posix.relative(path.posix.dirname(name),target),path.join(f.stage,name));}}
function inventories(f,p){return f.input.archives.map(a=>({...p.input.packages.find(p=>p.location===a.location),artifactSha256:a.sha256,files:new Map(Object.entries(a.files).map(([n,v])=>[n,v.sha256]))}));}
async function verify(f,p){return install.verifyCompositionTree(f.stage,p,inventories(f,p));}
async function mutateLink(file,target){await fs.rm(file,{force:true});await fs.symlink(target,file);}
(async()=>{assert.equal(process.argv.length,6);assert.equal(process.argv[2],'--label');assert.equal(process.argv[4],'--output');const label=process.argv[3],output=path.resolve(process.argv[5]);await assert.rejects(fs.lstat(output),{code:'ENOENT'});for(const [file,digest]of Object.entries(contract.archiveSha256))assert.equal(sha(await fs.readFile(path.join(here,file))),digest);assert.equal(sha(await fs.readFile(path.join(here,'fixtures-v1.json'))),contract.fixturesSha256);const work=await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(),'composition-stage-'))),rows=[];
try{for(const c of contract.cases){const base=path.join(work,c.id);await fs.mkdir(base);const f=await setup(base);let actual,details={};try{if(typeof install.stageCompositionInputs!=='function'){await install.installProject(f.project,f.policy);throw new Error('UNEXPECTED_INSTALL');}
if(c.id==='CS016'){f.input.members['packages/app'].bin.leaf='cli.js';f.input.lock.packages['packages/app'].bin.leaf='cli.js';await f.save();}
if(c.id==='CS017')delete f.archives['node_modules/off'];
if(c.id==='CS018'){const file=path.join(base,'altered.tgz');await write(file,Buffer.concat([await fs.readFile(f.archives['node_modules/off'].path),Buffer.from('INERT_MUTATION')]));f.archives['node_modules/off'].path=file;}
if(c.id==='CS019'){const captured=await bundle.inputs(f.project,f.policy);f.input.members['packages/app'].description='INERT_CHANGED';await f.save();await install.stageCompositionInputs(f.project,f.stage,f.policy,f.archives,{captured});}
if(c.id==='CS020'){await fs.mkdir(f.stage);await write(path.join(f.stage,'KEEP'),'EXACT_KEEP');}
if(c.id==='CS021'){const outside=path.join(base,'outside');await fs.mkdir(outside);await fs.symlink(outside,path.join(base,'alias'));f.stage=path.join(base,'alias/stage');}
const p=await install.stageCompositionInputs(f.project,f.stage,f.policy,f.archives);actual=p.reason;
if(c.id==='CS001'){for(const input of p.input.composition.inputs)assert.equal(sha(await fs.readFile(path.join(f.stage,input.path))),input.sha256);const lock=JSON.parse(await fs.readFile(path.join(f.stage,'package-lock.json')));assert.equal(p.archives.length,4);for(const a of p.archives)assert.equal(lock.packages[a.location].resolved,require('node:url').pathToFileURL(a.path).href);}
else{await installed(f,p);
if(c.id==='CF001')await write(path.join(f.stage,'packages/unlisted/node_modules/denied/package.json'),JSON.stringify({name:'denied',version:'1.0.0'}));
if(c.id==='CF002')await fs.mkdir(path.join(f.stage,'packages/unlisted/node_modules'),{recursive:true});
if(c.id==='CF003'){await fs.mkdir(path.join(f.stage,'packages/unlisted/node_modules/.bin'),{recursive:true});await fs.symlink('../../../../app/cli.js',path.join(f.stage,'packages/unlisted/node_modules/.bin/alias'));}
if(c.id==='CS003')await fs.appendFile(path.join(f.stage,'packages/app/package.json'),' ');
if(c.id==='CS004')await fs.appendFile(path.join(f.stage,'packages/app/cli.js'),'// changed');
if(c.id==='CS005')await fs.appendFile(path.join(f.stage,'node_modules/leaf/index.js'),'// changed');
if(c.id==='CS006')await fs.rm(path.join(f.stage,'node_modules/leaf'),{recursive:true});
if(c.id==='CS007'){const a=f.input.archives.find(a=>a.location==='node_modules/off');for(const [n,v]of Object.entries(a.files))await write(path.join(f.stage,a.location,n),v.bytesUtf8);}
if(c.id==='CS008')await fs.rm(path.join(f.stage,'packages/app/node_modules/leaf'),{recursive:true});
if(c.id==='CS009')await write(path.join(f.stage,'node_modules/leaf/extra.js'),'INERT');
if(c.id==='CS010')await fs.unlink(path.join(f.stage,'node_modules/fixture-app'));
if(c.id==='CS011')await mutateLink(path.join(f.stage,'node_modules/fixture-app'),'../../outside');
if(c.id==='CS012')await fs.symlink('../packages/app',path.join(f.stage,'node_modules/extra'));
if(c.id==='CS013'){await fs.symlink('../packages/app',path.join(f.stage,'node_modules/indirect'));await mutateLink(path.join(f.stage,'node_modules/fixture-app'),'indirect');}
if(c.id==='CS014')await fs.unlink(path.join(f.stage,'node_modules/.bin/fixture-cli'));
if(c.id==='CS015')await mutateLink(path.join(f.stage,'node_modules/.bin/leaf'),'../leaf/index.js');
if(c.id==='CS022')for(const root of ['node_modules','packages/app/node_modules'])await write(path.join(f.stage,root,'.package-lock.json'),JSON.stringify({lockfileVersion:3,packages:{}}));
if(c.id==='CS023'){await write(path.join(base,'OUTSIDE'),'EXACT_OUTSIDE');await fs.symlink(path.join(base,'OUTSIDE'),path.join(f.stage,'node_modules/.package-lock.json'));}
const v=await verify(f,p);actual=v.reason;details={installed:v.installed,installationApproved:v.installationApproved};assert.equal(v.installationApproved,false);
if(c.id==='CS016'){await mutateLink(path.join(f.stage,'node_modules/.bin/leaf'),'../fixture-app/cli.js');assert.equal((await verify(f,p)).reason,'TREE_VALID');}
if(c.id==='CS022')for(const root of ['node_modules','packages/app/node_modules'])await assert.rejects(fs.lstat(path.join(f.stage,root,'.package-lock.json')),{code:'ENOENT'});
}
}catch(e){actual=e.reason||e.message;}
assert.equal(await fs.readFile(path.join(f.project,'node_modules/PREVIOUS'),'utf8'),'EXACT_PREVIOUS_STAGE_TEST\n');assert.deepEqual(await fs.readdir(path.join(f.project,'node_modules')),['PREVIOUS']);const unsupported=label==='baseline'&&actual==='WORKSPACE_INSTALL_NOT_READY';rows.push({id:c.id,expected:c.expectedReason,actual,passed:!unsupported&&actual===c.expectedReason,unsupported,skipped:false,activePreviousExact:true,packageExecutions:0,...details});}}
finally{await fs.rm(work,{recursive:true,force:true});}
const report={schemaVersion:1,label,scope:contract.scope,fixtureSha256:contract.fixturesSha256,contractSha256:sha(await fs.readFile(path.join(__dirname,'contract-v1.json'))),hostNode:process.version,hostPlatform:process.platform,passed:rows.filter(r=>r.passed).length,total:rows.length,unsupported:rows.filter(r=>r.unsupported).length,skipped:0,packageExecutions:0,rows};await fs.mkdir(path.dirname(output),{recursive:true});await fs.writeFile(output,JSON.stringify(report,null,2)+'\n',{flag:'wx'});console.log(JSON.stringify({label,passed:report.passed,total:report.total,unsupported:report.unsupported}));if(label!=='baseline'&&report.passed!==report.total)process.exitCode=1;
})().catch(e=>{console.error(e);process.exitCode=1;});

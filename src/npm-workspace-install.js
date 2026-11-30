'use strict';
// Cooperating-developer integration only. Current bundle proof is closed over
// each transaction callback. This does not implement protected publication.
const F=require('./transaction-fs'),{fs,path,fail,canonical,fingerprint}=F;
const crypto=require('node:crypto');
const HEX=/^[a-f0-9]{64}(?![\s\S])/,ID=/^[a-f0-9]{32}(?![\s\S])/;
const digest=value=>typeof value==='string'&&HEX.test(value);
const identifier=value=>typeof value==='string'&&ID.test(value);
function invalid(){fail('WORKSPACE_CONTEXT_INVALID');}
function inside(root,file){const r=path.relative(root,file);return !r||r!=='..'&&!r.startsWith('..'+path.sep)&&!path.isAbsolute(r);}
async function privateFile(file){
 if(!path.isAbsolute(file||'')||path.resolve(file)!==file)invalid();
 let s;try{s=await fs.lstat(file);const p=await F.identity(path.dirname(file));if(p.ownerUid!==process.getuid()||p.mode!==0o700||!s.isFile()||s.isSymbolicLink()||s.nlink!==1||s.uid!==process.getuid()||(s.mode&0o177)!==0)invalid();return await F.readBound(file);}catch(error){if(error.reason)throw error;invalid();}
}
async function context(options){
 const bytes=await privateFile(options.workspaceConfig);let config;try{config=require('./change-snapshot').parseJson(bytes);}catch{invalid();}
 if(config?.mode==='protected-complete-generation')fail('PROTECTED_PUBLICATION_UNAVAILABLE');
 F.exact(config,['schemaVersion','mode','projectId','project','workRoot','stateRoot','broker','source','expectedBundleSha256'],'WORKSPACE_CONTEXT_INVALID');
 if(config.schemaVersion!==1||config.mode!=='developer-in-place'||!identifier(config.projectId)||!digest(config.expectedBundleSha256)||path.resolve(options.project)!==config.project)invalid();
 F.exact(config.broker,['executable','sha256'],'WORKSPACE_CONTEXT_INVALID');
 if(!digest(config.broker.sha256)||typeof config.broker.executable!=='string'||!path.isAbsolute(config.broker.executable))invalid();
 for(const p of [config.project,config.workRoot,config.stateRoot])if(!path.isAbsolute(p||'')||path.resolve(p)!==p)invalid();
 F.disjoint([config.project,config.workRoot,config.stateRoot,path.resolve(options.bundle)]);
 if([config.project,config.workRoot,config.stateRoot,path.resolve(options.bundle)].some(p=>inside(p,options.workspaceConfig))||options.audit&&inside(config.project,path.resolve(options.audit)))invalid();
 await F.identity(config.project);await F.ownedDirectory(config.workRoot);await F.ownedDirectory(config.stateRoot);
 return {config,configSha256:F.sha(bytes),async recheck(){if(F.sha(await privateFile(options.workspaceConfig))!==F.sha(bytes))fail('WORKSPACE_CONTEXT_CHANGED');}};
}
function roots(input){return ['node_modules',...input.composition.members.map(m=>m.location+'/node_modules')].sort();}
async function checkSource(project,source,exclude){if(canonical(await require('./npm-generation').sourceSnapshot(project,exclude))!==canonical(source))fail('GENERATION_INPUT_MISMATCH');}
async function epoch(options){return fingerprint({policy:F.sha(await F.readBound(options.policy)),trust:F.sha(await F.readBound(options.trust))});}
async function inventory(project,paths){const result={};for(const p of paths)result[p]=(await F.inspect(path.join(project,p),project,p))?.inventory||null;return result;}
async function processIdentity(){if(process.platform==='linux'){const stat=await fs.readFile('/proc/self/stat','utf8');return stat.slice(stat.lastIndexOf(')')+2).split(' ')[19];}return null;}
async function writerStopped(owner){if(!owner||!Number.isSafeInteger(owner.pid)||owner.pid<1||!(owner.startTime===null||typeof owner.startTime==='string'))invalid();try{process.kill(owner.pid,0);}catch(e){if(e.code==='ESRCH')return true;fail('TX_PENDING');}if(process.platform==='linux'&&owner.startTime!==null){let stat;try{stat=await fs.readFile('/proc/'+owner.pid+'/stat','utf8');}catch{fail('TX_PENDING');}if(stat.slice(stat.lastIndexOf(')')+2).split(' ')[19]!==owner.startTime)return true;}fail('TX_PENDING');}
async function install(options){
 const c=await context(options),config=c.config,bundle=require('./bundle'),checked=await bundle.verify(options);
 if(checked.bundleSha256!==config.expectedBundleSha256)fail('DEPENDENCY_SET_MISMATCH');
 const input=await bundle.inputs(config.project,checked.policy),managed=roots(input);await checkSource(config.project,config.source,managed);
 const transactionId=crypto.randomBytes(16).toString('hex'),stagePath=path.join(config.workRoot,transactionId);
 const broker=await require('./transaction-broker').createRenameBroker({executable:config.broker.executable,expectedSha256:config.broker.sha256});
 const detail=await bundle.stageForTransaction({...options,stage:stagePath});
 await c.recheck();await checkSource(config.project,config.source,managed);
 const authorityEpochSha256=await epoch(options),bindings={scannerBuildId:require('./artifact').BUILD_ID,bundleSha256:checked.bundleSha256,projectInputSetSha256:fingerprint({manifest:input.manifestSha256,lock:input.lockfileSha256,proof:input.composition.proof}),targetPlanSha256:fingerprint({target:input.composition.target,selected:input.composition.selected,excluded:input.composition.excluded}),authorityEpochSha256,authorizationDeadline:detail.safe.dispatchAuthority.validUntil};
 const expectedOld=await inventory(config.project,managed),expectedNew=await inventory(stagePath,managed);
 async function current(){await c.recheck();const a=await detail.authorize();if(await epoch(options)!==authorityEpochSha256)fail('WORKSPACE_CONTEXT_CHANGED');await checkSource(config.project,config.source,managed);return {...a,projectId:config.projectId,transactionId,authorityEpochSha256};}
 async function verifyNew(project){await c.recheck();await checkSource(config.project,config.source,managed);const p={...detail.verification.prepared,stage:project,rewrittenLockSha256:project===stagePath?detail.verification.prepared.rewrittenLockSha256:F.sha(input.lockBytes)};await require('./npm-composition-stage').verifyTree(project,p,detail.verification.packages);}
 const sessions=path.join(config.stateRoot,'sessions');await F.ensureOwned(sessions);
 const session={schemaVersion:1,mode:config.mode,projectId:config.projectId,transactionId,configSha256:c.configSha256,stage:stagePath,bindings,owner:{pid:process.pid,startTime:await processIdentity()}};
 await F.writeDurable(path.join(sessions,transactionId+'.json'),session,broker);
 const result=await require('./npm-transaction').runTransaction({mode:config.mode,project:config.project,stage:stagePath,stateRoot:config.stateRoot,projectId:config.projectId,transactionId,broker,bindings,expectedOld,expectedNew,authorize:current,verifyInputs:current,verifyNew});
 if(result.reason!=='TX_COMMITTED')return {...result,installationApproved:false};
 await current();await verifyNew(config.project);
 await options.onDecision?.({decision:'allow',reason:'INSTALL_AUTHORIZED',artifactSha256:checked.bundleSha256,inputSha256:input.lockfileSha256});
 return {reason:'INSTALL_APPROVED',mode:config.mode,transactionId,inputSha256:input.lockfileSha256,bundleSha256:checked.bundleSha256,installed:detail.safe.installed,installationApproved:true,protectedRunnerEligible:false};
}
async function recover(options){
 const c=await context(options),config=c.config;if(!identifier(options.transactionId))invalid();
 const file=path.join(config.stateRoot,'sessions',options.transactionId+'.json'),session=await F.readJson(file);
 F.exact(session,['schemaVersion','mode','projectId','transactionId','configSha256','stage','bindings','owner'],'WORKSPACE_CONTEXT_INVALID');
 if(session.schemaVersion!==1||session.configSha256!==c.configSha256||session.mode!==config.mode||session.projectId!==config.projectId||session.transactionId!==options.transactionId||session.stage!==path.join(config.workRoot,options.transactionId))invalid();
 await writerStopped(session.owner);await c.recheck();
 const broker=await require('./transaction-broker').createRenameBroker({executable:config.broker.executable,expectedSha256:config.broker.sha256});
 const result=await require('./npm-transaction').recover({mode:config.mode,project:config.project,stage:session.stage,stateRoot:config.stateRoot,projectId:config.projectId,transactionId:options.transactionId,broker,bindings:session.bindings,storageAuthority:async()=>{await c.recheck();await writerStopped(session.owner);return {projectId:config.projectId,transactionId:options.transactionId,writerStopped:true};}});
 // recover() has validated this binding against the retained plan/journal.
 // Attribute the storage receipt without granting fresh install/build authority.
 return {...result,bundleSha256:session.bindings.bundleSha256,installationApproved:false,buildAuthorized:false};
}
async function authorizeBuild(options,result){
 const c=await context(options),config=c.config;if(!identifier(result.transactionId))invalid();
 const bundle=require('./bundle'),checked=await bundle.verify(options);if(checked.bundleSha256!==config.expectedBundleSha256||checked.bundleSha256!==result.bundleSha256)fail('DEPENDENCY_SET_MISMATCH');
 const input=await bundle.inputs(config.project,checked.policy);await checkSource(config.project,config.source,roots(input));
 const base=path.join(config.stateRoot,'projects',config.projectId),plan=require('./npm-transaction').validatePlan(await F.readJson(path.join(base,'transactions',result.transactionId,'plan.json')));
 if(plan.transactionId!==result.transactionId||plan.projectId!==config.projectId||plan.bundleSha256!==checked.bundleSha256||plan.scannerBuildId!==require('./artifact').BUILD_ID)invalid();
 const pointer=await F.readJson(path.join(base,'current-ledger.json'));F.exact(pointer,['schemaVersion','projectId','transactionId','ledgerSha256','planSha256','selectionSha256'],'WORKSPACE_CONTEXT_INVALID');
 if(pointer.schemaVersion!==1||pointer.projectId!==config.projectId||pointer.transactionId!==result.transactionId||pointer.ledgerSha256!==plan.newLedgerSha256||pointer.planSha256!==plan.planSha256||pointer.selectionSha256!==F.hashed(pointer,'selectionSha256'))invalid();
 if(await F.present(path.join(base,'.lease'))||await F.present(path.join(base,'recovery-required.json')))fail('TX_PENDING');
 const ledger=await F.loadObject(config.stateRoot,plan.newLedgerSha256);if(canonical(Object.keys(ledger).sort())!==canonical(roots(input)))invalid();
 if(canonical(await inventory(config.project,roots(input)))!==canonical(ledger))fail('INSTALL_TREE_MISMATCH');
 await c.recheck();return {reason:'BUILD_AUTHORIZED',protectedRunnerEligible:false};
}
module.exports={context,install,recover,authorizeBuild};

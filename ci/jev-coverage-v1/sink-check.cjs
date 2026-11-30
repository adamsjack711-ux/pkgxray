'use strict';
// Actual advisory IfStatement in a VM. Only scanner/FS/transport result standins.
const fs=require('node:fs'),vm=require('node:vm'),crypto=require('node:crypto'),acorn=require('../../src/vendor/acorn/acorn'),A=require('../../src/bundle-advice');
function block(source){const ast=acorn.parse(source,{ecmaVersion:'latest'}),found=[];function visit(v){if(!v||typeof v!=='object')return;if(v.type==='IfStatement'&&v.test?.type==='MemberExpression'&&v.test.object?.name==='options'&&v.test.property?.name==='jev')found.push(v);for(const x of Object.values(v))if(Array.isArray(x))x.forEach(visit);else if(x&&typeof x==='object')visit(x);}visit(ast);if(found.length!==1)throw Error('ADVISORY_CALLSITE_NOT_UNIQUE');const emitter=ast.body.find(n=>n.type==='FunctionDeclaration'&&n.id.name==='emitAdvice');return {selected:source.slice(found[0].start,found[0].end),emitter:emitter?source.slice(emitter.start,emitter.end):''};}
async function check(filename){const source=fs.readFileSync(filename,'utf8'),parts=block(source),selected=parts.selected,rows=[];
 for(const id of['SK01','SK02','SK03','SK04','SK05']){let calls=0,getters=0,attached=0,returned=null;const nativeThen=Promise.prototype.then;let options={jev:true,onAdvice:()=>{calls++;throw Error('INERT_SINK_FAILURE');}};
  if(id==='SK02'){returned=Promise.reject(Error('INERT_REJECTION'));nativeThen.call(returned,undefined,()=>{});options.onAdvice=()=>{calls++;return returned;};}
  if(id==='SK03'){returned=new Promise(()=>{});options.onAdvice=()=>{calls++;return returned;};}
  if(id==='SK04')Object.defineProperty(options,'onAdvice',{get(){getters++;throw Error('INERT_GETTER_FAILURE');}});
  const context={Promise,isPromise:require('node:util').types.isPromise,require:name=>{if(name==='./bundle-advice-source')return{collectAdviceSource:async()=>({sourceFiles:{}})};if(name==='./bundle-advice')return{advice:async()=>{if(id==='SK05')throw Error('INERT_PROVIDER_FAILURE');return{reason:'ADVISORY_ONLY',status:'completed'};},emitAdvice:A.emitAdvice};throw Error('UNAPPROVED_MODULE');}};
  Promise.prototype.then=function(...args){if(this===returned)attached++;return nativeThen.apply(this,args);};
  const phase=vm.runInNewContext('const advicePromiseThen=Promise.prototype.then;'+parts.emitter+'; (async function(options,scan){'+selected+';return {reason:"PREPARE_APPROVED",receipt:"UNCHANGED"};})',context,{timeout:1000});let actual=null,error=null,timer;
  try{actual=await Promise.race([phase(options,{report:{}}),new Promise(resolve=>{timer=setTimeout(()=>resolve({reason:'OPERATOR_PROMISE_AWAITED'}),100);})]);await Promise.resolve();}
  catch(e){error=e.message;}
  finally{clearTimeout(timer);Promise.prototype.then=nativeThen;}
  const prepared=actual?.reason==='PREPARE_APPROVED'&&actual?.receipt==='UNCHANGED';const passed=prepared&&(id!=='SK02'||attached>=1)&&(id==='SK04'?getters===1:calls===1);
  rows.push({id,passed,skipped:false,prepareContinuationUnchanged:prepared,callbackInvocations:calls,getterInvocations:getters,producerRejectionHandlers:attached,error,operatorPromiseAwaited:actual?.reason==='OPERATOR_PROMISE_AWAITED'});
 }
 return {schemaVersion:1,scope:'Actual source callsite control-flow only, real prepare/scanner/provider/FS/approval replaced',sourceSha256:crypto.createHash('sha256').update(source).digest('hex'),passed:rows.filter(r=>r.passed).length,total:rows.length,skipped:0,actualProviderOrKeyOrPackageOrDockerCalls:0,qualified:false,rows};}
module.exports={check};if(require.main===module)check(process.argv[2]).then(r=>{fs.writeFileSync(process.argv[3],JSON.stringify(r,null,2)+'\n',{flag:'wx'});console.log(JSON.stringify(r));process.exitCode=r.passed===r.total?0:1;}).catch(()=>{process.exitCode=2;});

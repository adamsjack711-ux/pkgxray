"use strict";
const test=require('node:test');
const path=require('node:path');
const {execFileSync}=require('node:child_process');

for(const scenario of ['declared-size','streamed-size','http-error','interrupted','success']) {
  test(`external corpus downloader contains ${scenario} response events`, () => {
    // Isolate the HTTPS mock from other tests and use native IncomingMessage
    // response event ordering without network access.
    const script=`
      const assert=require('node:assert/strict');
      const https=require('node:https');
      const {IncomingMessage}=require('node:http');
      const {EventEmitter}=require('node:events');
      const scenario=${JSON.stringify(scenario)};
      let response;
      https.get=(_target,_options,callback)=>{
        const request=new EventEmitter();
        request.destroy=error=>{if(error)request.emit('error',error);request.emit('close');};
        setImmediate(()=>{
          response=new IncomingMessage(null);
          response._read=()=>{};
          response.statusCode=scenario==='http-error'?503:200;
          response.headers={'content-length':scenario==='declared-size'?'9':'4'};
          response.once('close',()=>request.emit('close'));
          callback(response);
          if(scenario==='declared-size')return;
          if(scenario==='http-error')setImmediate(()=>response.destroy(new Error('late response failure')));
          else if(scenario==='interrupted'){response.emit('aborted');response.destroy(new Error('stream reset'));}
          else {response.push(scenario==='streamed-size'?'123456789':'data');response.complete=true;response.push(null);}
        });
        return request;
      };
      const {downloadOnce,isTransientDownloadError}=require(${JSON.stringify(path.resolve(__dirname,'../scripts/validate-external-corpus'))});
      (async()=>{
        let timer;
        const result=Promise.race([
          downloadOnce('https://registry.npmjs.org/inert-fixture',8),
          new Promise((_resolve,reject)=>{timer=setTimeout(()=>reject(Error('download promise never settled')),1000);})
        ]).finally(()=>clearTimeout(timer));
        if(scenario==='success')assert.equal((await result).toString(),'data');
        else if(scenario==='declared-size'||scenario==='streamed-size')await assert.rejects(result,error=>{
          assert.match(error.message,/size limit/);assert.equal(isTransientDownloadError(error),false);return true;
        });
        else await assert.rejects(result,scenario==='http-error'?{statusCode:503}:/interrupted/);
        await new Promise(resolve=>setTimeout(resolve,15));
        assert.equal(response.destroyed,true);
      })().catch(error=>{console.error(error);process.exitCode=1;});
    `;
    execFileSync(process.execPath,['-e',script],{stdio:'pipe',timeout:5000});
  });
}

import test from 'node:test';
import assert from 'node:assert/strict';
import { period, summarize } from './monitoring.mjs';
const reviewed = 'a'.repeat(40), unknown = 'b'.repeat(40);
const window = { start:'2026-11-22',end:'2026-11-28' };
const run = extra => ({ id:1, head_sha:reviewed,status:'completed', conclusion:'success',run_attempt:1,run_started_at:'2026-11-23T12:00:00Z',updated_at:'2026-11-23T12:01:00Z',...extra });
test('only verified completed monitor runs are counted, within the same UTC period and once per run', () => {
  const result = summarize([run({}),run({}),run({id:2,head_sha:unknown}),run({id:3,conclusion:'failure'}),run({id:4,run_attempt:2}),run({id:5,run_started_at:'2026-11-29T12:00:00Z',updated_at:'2026-11-29T12:01:00Z'})],new Set([reviewed]),window);
  assert.equal(result.requests,14);assert.equal(result.confirmedRuns,1);assert.equal(result.unclassifiedRuns,3);
});
test('a run crossing midnight is unclassified, and incomplete history is explicitly labelled', () => {
  const result = summarize([run({updated_at:'2026-11-24T00:00:00Z'})],new Set([reviewed]),window,false);
  assert.equal(result.requests,0);assert.equal(result.unclassifiedRuns,1);assert.equal(result.complete,false);
  assert.deepEqual(period(new Date('2026-11-29T21:00:00Z')),window);
});

test('the reviewed monitor actually performs 14 MCP exchanges and one website exchange', async () => {
  const {runSmoke}=await import('../../services/public-mcp/test/smoke.mjs');
  const {readFile}=await import('node:fs/promises');const {createHash}=await import('node:crypto');
  const bytes=await readFile(new URL('../../services/public-mcp/test/smoke.mjs',import.meta.url));
  assert.equal(createHash('sha1').update(`blob ${bytes.length}\0`).update(bytes).digest('hex'),'b49a96306d78a9da99151418d229c82b6d82caab');
  let mcp=0,website=0;
  const names=['audit_agent_extension_supply_chain','check_npm_package_metadata'];
  const response=(value,status=200)=>new Response(value===null?null:JSON.stringify(value),{status,headers:{'cache-control':'no-store','content-type':'application/json'}});
  const report=await runSmoke('https://mcp.example.test/mcp',{website:'https://website.example.test/',fetcher:async(url,options)=>{
    if(url.startsWith('https://website.')){website++;return new Response('<code id="mcp-url">https://mcp.pkgxray.ca/mcp</code><button data-copy-target="mcp-url"></button>');}
    mcp++;
    if(url.endsWith('/health'))return response({status:'ok',executionEnabled:false,tools:names});
    if(!options.method)return response({},405);
    if(options.headers.origin)return response({},403);
    if(options.headers['mcp-protocol-version']==='unsupported')return response({},400);
    if(options.body.length>24000)return response({},413);
    let body;try{body=JSON.parse(options.body);}catch{return response({},400);}
    if(!body.id)return response(null,202);
    if(body.params?.name==='run_vm')return response({id:body.id,error:{code:-32602}});
    let result;
    if(body.method==='initialize')result={protocolVersion:'2025-11-25',serverInfo:{name:'pkgxray-public'}};
    else if(body.method==='tools/list')result={tools:names.map(name=>({name}))};
    else if(body.params.name===names[0])result={structuredContent:{verdict:JSON.stringify(body.params.arguments).includes('.npmrc')?'block':'review',installationApproved:false,coverage:{executed:false}}};
    else result={structuredContent:{checks:{registry:'completed',vulnerabilities:'completed'},verdict:body.params.arguments.name==='lodash'?'block':'review',advisories:body.params.arguments.name==='lodash'?[{id:'inert-test'}]:[],installationApproved:false}};
    return response({id:body.id,result});
  }});
  assert.equal(report.passed,true,JSON.stringify(report.checks.filter(c=>!c.passed)));assert.equal(mcp,14);assert.equal(website,1);
});

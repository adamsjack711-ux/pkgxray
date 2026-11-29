"use strict";
// Trusted fixture scaffolding only. Real worker scripts and observations remain
// the original legacy suite; no submitted package code executes in this launcher.
const {fork,spawnSync}=require("node:child_process");
const mode=process.argv[2],entry=process.argv[3],id=process.argv[4],online=["main","entry"].includes(mode);
if(!["main","entry","offline","protected"].includes(mode)||!/^[a-f0-9]+$/.test(id)||(mode==="entry"&&!["/suite/prepare-bundle.js","/suite/prepare-timing-baseline.js"].includes(entry)))throw Error("Invalid legacy fixture command");
const priv=["--reuid=node","--regid=node","--init-groups","--bounding-set=-all","--inh-caps=-all","--ambient-caps=-all","--no-new-privs","--reset-env"];
function probe(when){const result=spawnSync("/usr/bin/setpriv",[...priv,"/usr/bin/strace","-f","-e","trace=chmod,fchmod,fchmodat","-o",`/work/legacy-boundary-${id}-${when}.trace`,"/usr/local/bin/node","/legacy/legacy-boundary.js",`/work/legacy-boundary-${id}-${when}.json`,String(online)],{stdio:"inherit"});if(result.status!==0)throw Error("Immutable operator boundary refused");}
async function main(){
 const server=online?fork("/legacy/legacy-registry.js",[],{stdio:["ignore","ignore","inherit","ipc"]}):null;
 try{
  if(server)await new Promise((resolve,reject)=>{const timer=setTimeout(()=>reject(Error("Legacy fixture unavailable")),5000);server.on("message",value=>{if(value==="ready"){clearTimeout(timer);resolve();}});server.on("exit",()=>{clearTimeout(timer);reject(Error("Legacy fixture exited"));});});
  probe("before");
  let result;
  if(mode!=="entry")result=spawnSync("/bin/sh",[mode==="protected"?"/suite/protected-entrypoint.sh":"/suite/entrypoint.sh"],{stdio:"inherit"});
  else result=spawnSync("/usr/bin/setpriv",["--reuid=node","--regid=node","--init-groups","--bounding-set=-all","--inh-caps=-all","--ambient-caps=-all","--no-new-privs","--reset-env","env","NODE_EXTRA_CA_CERTS=/control/ca.pem","PKGXRAY_TARBALL_HOSTS=registry.fixture","PKGXRAY_JEV_REVIEW=0","/usr/local/bin/node",entry],{stdio:"inherit"});
  probe("after");process.exitCode=result.status??1;
 }finally{server?.kill();}
}
main().catch(()=>{process.stderr.write("Trusted legacy fixture unavailable\n");process.exitCode=1;});

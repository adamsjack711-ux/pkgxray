"use strict";
const {fixtures}=require('./fixtures');const contract=require('./contract-v1.3.json');
function cases(now=Date.now()){return contract.cases.map(([id,verdict,exitCode,reason])=>{
 const item=fixtures(now).find(c=>c.id==='no-change');item.id=id;item.expected={verdict,exitCode,reason};
 const project=item.after.manifest,root=item.after.lock.packages[''],pkg=item.after.lock.packages['node_modules/alpha'];
 switch(id){
  case 'project-os-constraint':project.os=['win32'];break;
  case 'lock-root-cpu-constraint':root.cpu=['x64'];break;
  case 'locked-package-libc-constraint':pkg.libc=['glibc'];break;
  case 'locked-package-os-empty':pkg.os=[];break;
  case 'locked-package-cpu-null':pkg.cpu=null;break;
  case 'project-libc-wrong-type':project.libc='glibc';break;
  case 'lock-root-os-null':root.os=null;break;
  case 'lock-root-libc-empty':root.libc=[];break;
  case 'locked-package-cpu-empty':pkg.cpu=[];break;
 }
 return item;
});}
module.exports={cases};

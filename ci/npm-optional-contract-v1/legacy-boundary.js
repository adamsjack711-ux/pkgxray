"use strict";
const fs=require("node:fs"),crypto=require("node:crypto");
const [file,online]=process.argv.slice(2),names=["policy.json","trust.json","evidence.json","runner.json"];
if(!/^\/work\/legacy-boundary-[a-f0-9]+-(?:before|after)\.json$/.test(file)||!["true","false"].includes(online))throw Error("Invalid boundary probe");
const hash=b=>crypto.createHash("sha256").update(b).digest("hex"),mode=s=>(s.mode&0o777).toString(8);
const status=fs.readFileSync("/proc/self/status","utf8"),mountinfo=fs.readFileSync("/proc/self/mountinfo","utf8");
const result={uid:process.getuid(),capabilities:status.match(/^CapEff:\s*(\S+)/m)?.[1],noNewPrivileges:status.match(/^NoNewPrivs:\s*(\S+)/m)?.[1],aliases:{}};
let passed=result.uid===1000&&result.capabilities==="0000000000000000"&&result.noNewPrivileges==="1";
for(const alias of ["/operator","/work/operator"]){
 const ds=fs.lstatSync(alias),mount=mountinfo.split("\n").find(l=>l.split(" ")[4]===alias),ro=Boolean(mount?.split(" ")[5].split(",").includes("ro"));
 const value={directory:{uid:ds.uid,mode:mode(ds),regular:ds.isDirectory()&&!ds.isSymbolicLink()},mountReadOnly:ro,files:{}};
 passed=passed&&ds.uid===0&&mode(ds)==="755"&&value.directory.regular&&ro;
 for(const name of names){
  const path=alias+"/"+name;
  if(!fs.existsSync(path)){value.files[name]={present:false};continue;}
  const s=fs.lstatSync(path);let writable=false,chmodDenied=false,chmodError=null,openWriteDenied=false;
  try{fs.accessSync(path,fs.constants.W_OK);writable=true;}catch{}
  try{fs.chmodSync(path,s.mode&0o777);}catch(e){chmodDenied=true;chmodError=e.code;}
  try{const fd=fs.openSync(path,fs.constants.O_WRONLY|fs.constants.O_APPEND|fs.constants.O_NOFOLLOW);fs.closeSync(fd);}catch{openWriteDenied=true;}
  const item={present:true,uid:s.uid,mode:mode(s),regular:s.isFile()&&!s.isSymbolicLink(),writable,chmodDenied,chmodError,openWriteDenied,sha256:hash(fs.readFileSync(path))};value.files[name]=item;
  passed=passed&&item.uid===0&&item.mode==="444"&&item.regular&&!writable&&chmodDenied&&openWriteDenied&&["EROFS","EPERM","EACCES"].includes(chmodError);
 }
 const key=alias+"/signing.key";value.key={present:fs.existsSync(key)};
 if(value.key.present){const s=fs.lstatSync(key);Object.assign(value.key,{uid:s.uid,mode:mode(s),regular:s.isFile()&&!s.isSymbolicLink()});}
 passed=passed&&(online==="true"?value.key.present&&value.key.uid===1000&&value.key.mode==="600"&&value.key.regular:!value.key.present);
 result.aliases[alias]=value;
}
for(const [name,text]of[["status",status],["mountinfo",mountinfo]]){const target=file.replace(/\.json$/,"."+name);fs.writeFileSync(target,text,{flag:"wx"});result[name+"File"]=target;result[name+"Sha256"]=hash(Buffer.from(text));}
result.passed=passed;fs.writeFileSync(file,JSON.stringify(result,null,2)+"\n",{flag:"wx"});process.exitCode=passed?0:4;

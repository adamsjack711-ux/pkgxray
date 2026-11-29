"use strict";
// Comparator only: real baseline scan receipts supplied through installProject's
// existing trusted guard seam. This is not a baseline bundle implementation.
const fs=require("node:fs/promises"),path=require("node:path");
const {guardExtension}=require("/scanner/src/quarantine");
const {requestText,downloadFile}=require("/scanner/src/http-client");
const cfg=require("/scanner/src/config");
async function main(){
 const lock=JSON.parse(await fs.readFile("/work/project/package-lock.json"));
 await fs.mkdir("/work/preapproved",{recursive:true});const scans=[];const started=Date.now();
 for(const [location,e]of Object.entries(lock.packages)){
  if(!location)continue;const name=location.slice('node_modules/'.length);
  const archive=`/work/preapproved/${name}.tgz`;
  await downloadFile(e.resolved,archive,{validate:value=>{const url=new URL(value);if(url.origin!=="https://registry.fixture")throw new Error("Unapproved fixture");return{url};}});
  const s=await guardExtension(`npm:${name}@${e.version}`,{artifact:{archivePath:archive,resolved:e.resolved,integrity:e.integrity},quarantineRoot:"/work/preapproved/quarantine",keepStaging:true,config:cfg.loadConfig({cwd:"/work/project"}).config,provenance:false,githubMetadata:false,githubDiff:false,sourceScan:true,vulnerabilityCheck:true});
  if(s.decision!=="allow")throw new Error("Baseline fixture not approved");
  scans.push({ref:`npm:${name}@${e.version}`,approval:s.approval,decision:s.decision,stagedPath:s.stagedPath});
 }
 await fs.writeFile("/work/preapproved.json",JSON.stringify(scans));
 await fs.writeFile("/work/prepared.json",JSON.stringify({reason:"PREAPPROVED_BASELINE_FIXTURE",elapsedMs:Date.now()-started}));
 await fs.rm("/operator/signing.key").catch(()=>{});
}
main().catch(()=>process.exitCode=3);

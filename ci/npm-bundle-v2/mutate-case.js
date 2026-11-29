"use strict";
const fs=require("node:fs");
const s=JSON.parse(fs.readFileSync("/work/scenario.json"));
if(s.mutation==="bundle-missing")fs.rmSync("/work/bundle",{recursive:true});
if(s.mutation==="archive-altered"){
 const e=JSON.parse(fs.readFileSync("/work/bundle/manifest.json"));
 const d=e.body.dependencies.find(d=>d.name==="fixture-leaf");
 fs.appendFileSync(`/work/bundle/archives/${d.archiveSha256}.tgz`,"inert corruption marker");
}

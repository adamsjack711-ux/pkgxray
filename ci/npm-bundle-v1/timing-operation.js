"use strict";
const fs=require("node:fs");
const {installProject}=require("/scanner/src/install");
const scans=JSON.parse(fs.readFileSync("/work/preapproved.json"));
installProject("/work/project",{}, {guard:async ref=>{const scan=scans.find(s=>s.ref===ref);if(!scan)throw new Error("Unknown fixture");return scan;}})
 .then(r=>console.log(JSON.stringify({reason:"INSTALL_APPROVED",installed:r.installed})))
 .catch(()=>process.exitCode=3);

"use strict";
const fs=require("node:fs"),path=require("node:path"),crypto=require("node:crypto");
const SECURITY_FILES=Object.freeze(["ci/protected-pr-v1/job.js","ci/protected-pr-v1/pr-inputs.js","ci/protected-pr-v1/entrypoint.sh","ci/protected-pr-v1/identity.js",".github/action/protected-pr.js"].sort());
function bytesAt(root,relative){const file=path.join(root,relative),s=fs.lstatSync(file);if(!s.isFile()||s.isSymbolicLink()||s.size>64*1024*1024)throw Error("Untrusted component entry");return fs.readFileSync(file);}
function digestFiles(root,files){const h=crypto.createHash("sha256");let total=0;for(const f of [...files].sort()){const bytes=bytesAt(root,f);total+=bytes.length;if(total>128*1024*1024)throw Error("Component budget exceeded");h.update(`${f}\0${bytes.length}\0`);h.update(bytes);}return h.digest("hex");}
function controllerBuildId(root){return digestFiles(root,SECURITY_FILES);}
// Deliberately independent of scanner execution. Verify its bytes BEFORE import.
function scannerBuildId(root){
 const files=["package.json"];
 function walk(relative){for(const entry of fs.readdirSync(path.join(root,relative),{withFileTypes:true})){const file=`${relative}/${entry.name}`;if(files.length>10000)throw Error("Scanner budget exceeded");if(entry.isDirectory())walk(file);else if(entry.isFile())files.push(file);else throw Error("Nonregular scanner entry");}}
 walk("src");walk("bin");
 if(fs.existsSync(path.join(root,"components/compose"))){walk("components/compose/src");walk("components/compose/bin");files.push("components/compose/package.json","components/compose/LICENSE");}
 return digestFiles(root,files);
}
function canonical(v){if(Array.isArray(v))return`[${v.map(canonical).join(",")}]`;if(v&&typeof v==="object")return`{${Object.keys(v).sort().map(k=>`${JSON.stringify(k)}:${canonical(v[k])}`).join(",")}}`;return JSON.stringify(v);}
function decisionIdentity(receipt){const {decisionSha256,...value}=receipt;return crypto.createHash("sha256").update(canonical(value)).digest("hex");}
module.exports={SECURITY_FILES,controllerBuildId,scannerBuildId,canonical,decisionIdentity};

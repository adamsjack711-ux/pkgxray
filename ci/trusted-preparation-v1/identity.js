"use strict";
const fs=require("node:fs"),path=require("node:path"),crypto=require("node:crypto");
const previous=require("../protected-pr-v1/identity");
const FILES=Object.freeze(["identity.js","prepare.js","public-documents.js","job.js","entrypoint.sh"].map(name=>"ci/trusted-preparation-v1/"+name).sort());
function preparerBuildId(root){const h=crypto.createHash("sha256");let total=0;for(const relative of FILES){let file=root;const base=fs.lstatSync(root);if(!base.isDirectory()||base.isSymbolicLink())throw Error("Invalid preparer root");const parts=relative.split("/");for(let i=0;i<parts.length;i++){file=path.join(file,parts[i]);const s=fs.lstatSync(file);if(s.isSymbolicLink()||(i===parts.length-1?!s.isFile()||s.nlink!==1||s.size>8*1024*1024:!s.isDirectory()))throw Error("Invalid preparer source");}const b=fs.readFileSync(file);total+=b.length;if(total>32*1024*1024)throw Error("Preparer budget exceeded");h.update(`${relative}\0${b.length}\0`);h.update(b);}return h.digest("hex");}
function preparationReceiptIdentity(receipt){const {receiptSha256,...data}=receipt;return crypto.createHash("sha256").update(previous.canonical(data)).digest("hex");}
module.exports={preparerBuildId,preparationReceiptIdentity,scannerBuildId:previous.scannerBuildId,controllerBuildId:previous.controllerBuildId,canonical:previous.canonical,FILES};

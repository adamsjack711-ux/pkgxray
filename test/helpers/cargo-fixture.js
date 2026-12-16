"use strict";
const assert=require("node:assert/strict");
const fs=require("node:fs/promises");
const path=require("node:path");
const os=require("node:os");
const crypto=require("node:crypto");
const execFile=require("node:util").promisify(require("node:child_process").execFile);
async function crate(t,options={}) {
  const parent = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(),"pkgxray-crate-fixture-")));
  t.after(()=>fs.rm(parent,{recursive:true,force:true}));
  const name=options.name||"sample", version=options.version||"1.2.3", prefix=options.prefix||`${name}-${version}`;
  const root=path.join(parent,prefix);await fs.mkdir(root);
  const files={"Cargo.toml":`[package]\nname = "${options.manifestName||name}"\nversion = "${version}"\n`,"src/lib.rs":"pub const VALUE: usize = 1;\n",...options.files};
  for(const [file,source] of Object.entries(files)){await fs.mkdir(path.dirname(path.join(root,file)),{recursive:true});await fs.writeFile(path.join(root,file),source);}
  if(options.link)await fs.symlink(options.link,path.join(root,"source-link"));
  const archive=path.join(parent,"fixture.crate");
  const tar = process.platform === "win32" ? path.win32.join(process.env.SystemRoot||"C:\\Windows","System32","tar.exe") : "/usr/bin/tar";
  await execFile(tar,["-czf",archive,"-C",parent,prefix]);
  const bytes=await fs.readFile(archive),checksum=crypto.createHash("sha256").update(bytes).digest("hex");
  const dep={ecosystem:"crates.io",name,version,source:"registry+https://github.com/rust-lang/crates.io-index",checksum,manifest:"Cargo.lock"};
  const calls=[];
  const downloadFile=async(url,destination,options)=>{calls.push({url,destination,options});options.validate(url);assert.equal(options.maxRedirects,2);await fs.copyFile(archive,destination);};
  return{dep,bytes,downloadFile,calls,parent,archive};
}
module.exports={crate};

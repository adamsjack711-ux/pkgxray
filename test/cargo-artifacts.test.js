"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const path = require("node:path");
const os = require("node:os");
const { verifyCargoArtifacts, validateDownload, manifestIdentity, LIMITS } = require("../src/cargo-artifacts");
const { crate } = require("./helpers/cargo-fixture");

test("Cargo artifact fetch verifies checksum and manifest identity before collecting namespaced text",async t=>{
  const f=await crate(t,{files:{"build.rs":"fn main() {}\n","README.md":"Inert crate fixture docs\n",".cargo/config.toml":"[build]\ntarget=\"inert-target\"\n"}});
  const result=await verifyCargoArtifacts([f.dep],{downloadFile:f.downloadFile});
  assert.equal(result.coverage.complete,true);assert.equal(result.coverage.verified,1);
  assert.equal(result.artifacts[0].checksumStatus,"verified");assert.equal(result.artifacts[0].identityStatus,"matched");
  assert.equal(result.artifacts[0].publisherAuthenticated,false);
  assert.ok(result.sourceFiles["cargo/sample@1.2.3/src/lib.rs"]);
  assert.ok(result.sourceFiles["cargo/sample@1.2.3/build.rs"]);
  assert.ok(result.sourceFiles["cargo/sample@1.2.3/.cargo/config.toml"]);
  assert.equal(result.coverage.goChecksumsVerified,false);assert.equal(result.coverage.nativeBehaviorModeled,false);
  assert.equal(f.calls.length,1);assert.equal(f.calls[0].url,"https://crates.io/api/v1/crates/sample/1.2.3/download");
  await assert.rejects(fs.access(path.dirname(f.calls[0].destination)));
});
test("crate checksum mismatch preserves a BLOCK finding without extracting or returning source",async t=>{
  const f=await crate(t);
  const result=await verifyCargoArtifacts([{...f.dep,checksum:"0".repeat(64)}],{downloadFile:f.downloadFile});
  assert.equal(result.coverage.complete,false);assert.equal(result.artifacts[0].checksumStatus,"mismatch");
  assert.equal(result.findings[0].severity,"high");assert.equal(result.findings[0].category,"artifact-integrity-mismatch");
  assert.deepEqual(Object.keys(result.sourceFiles),[]);await assert.rejects(fs.access(path.dirname(f.calls[0].destination)));
});
test("missing checksum, private registries and Go candidates do not trigger artifact downloads",async()=>{
  const downloadFile=()=>assert.fail("unexpected artifact download");
  const pin={ecosystem:"crates.io",name:"sample",version:"1.0.0",source:"registry+https://github.com/rust-lang/crates.io-index"};
  for(const dep of [pin,{...pin,checksum:"short"},{...pin,checksum:"0".repeat(64),source:"registry+https://private.invalid"}]){
    const result=await verifyCargoArtifacts([dep],{downloadFile});assert.equal(result.coverage.complete,false);assert.match(result.artifacts[0].reason,/identity|SHA-256/);
  }
  const go=await verifyCargoArtifacts([{ecosystem:"Go",name:"example.com/a",version:"v1.0.0"}],{downloadFile});
  assert.equal(go.coverage.complete,false);assert.equal(go.artifacts.length,0);assert.match(go.coverage.reasons.join(" "),/Go.*not verified/);
});
test("crate archive links, wrong roots and mismatched/ambiguous manifest identities fail closed",async t=>{
  for(const options of [...(process.platform === "win32" ? [] : [{link:"/etc/passwd"}]),{prefix:"wrong-9.9.9"},{manifestName:"different"},{files:{"Cargo.toml":"[package]\nname='other'\nname=\"sample\"\nversion=\"1.2.3\"\n"}}]){
    const f=await crate(t,options),result=await verifyCargoArtifacts([f.dep],{downloadFile:f.downloadFile});
    assert.equal(result.coverage.complete,false);assert.equal(result.artifacts[0].checksumStatus,"verified");assert.equal(result.artifacts[0].status,"review");
    assert.deepEqual(Object.keys(result.sourceFiles),[]);await assert.rejects(fs.access(path.dirname(f.calls[0].destination)));
  }
  assert.equal(manifestIdentity('[package]\nname="sample"\nversion="1.2.3"\n',{name:"sample",version:"1.2.3"}),true);
  assert.equal(manifestIdentity('[package]\nname="sample"\nname="sample"\nversion="1.2.3"\n',{name:"sample",version:"1.2.3"}),false);
});
test("artifact archive, expanded bytes, entry counts and source budgets are bounded",async t=>{
  const f=await crate(t,{files:{"src/big.rs":"// inert padding\n".repeat(100)}});
  for(const options of [{maxArchiveBytes:32},{maxExpandedBytes:32},{maxEntries:1}]){
    const result=await verifyCargoArtifacts([f.dep],{...options,downloadFile:f.downloadFile});assert.equal(result.coverage.complete,false);assert.equal(Object.keys(result.sourceFiles).length,0);
  }
  for(const options of [{maxSourceFileBytes:128},{maxSourceFiles:1},{maxSourceBytes:128}]){
    const result=await verifyCargoArtifacts([f.dep],{...options,downloadFile:f.downloadFile});assert.equal(result.coverage.complete,false);assert.ok(result.coverage.reasons.length);
  }
  const count=await verifyCargoArtifacts([f.dep,f.dep],{maxArtifacts:1,downloadFile:f.downloadFile});
  assert.equal(count.artifacts.length,1);assert.equal(count.coverage.omitted,1);assert.equal(count.coverage.complete,false);
  for(const key of Object.keys(LIMITS)) await assert.rejects(verifyCargoArtifacts([f.dep],{[key]:LIMITS[key]+1,downloadFile:()=>assert.fail("called")}),/must be an integer/);
});
test("artifact inspection is static-only and ignores executable package code",async t=>{
  const temp=await fs.mkdtemp(path.join(os.tmpdir(),"pkgxray-crate-sentinel-"));t.after(()=>fs.rm(temp,{recursive:true,force:true}));
  const sentinel=path.join(temp,"executed");
  const f=await crate(t,{files:{"build.rs":`fn main() { panic!("must never run"); }\n`,"script.sh":`#!/bin/sh\nprintf executed > '${sentinel}'\n`}});
  const result=await verifyCargoArtifacts([f.dep],{downloadFile:f.downloadFile});
  assert.ok(result.sourceFiles["cargo/sample@1.2.3/script.sh"]);await assert.rejects(fs.access(sentinel));
});
test("artifact deadlines and cancellation stop work and reap private staging",async t=>{
  const f=await crate(t);
  const timed=await verifyCargoArtifacts([f.dep],{timeoutMs:1,downloadFile:async(url,destination,options)=>{await new Promise(r=>setTimeout(r,8));return f.downloadFile(url,destination,options);}});
  assert.equal(timed.coverage.complete,false);
  const pre=new AbortController();pre.abort();await assert.rejects(verifyCargoArtifacts([f.dep],{signal:pre.signal,downloadFile:()=>assert.fail("called")}));
  const active=new AbortController();let stage;
  await assert.rejects(verifyCargoArtifacts([f.dep],{signal:active.signal,downloadFile:async(url,destination,options)=>{stage=path.dirname(destination);await f.downloadFile(url,destination,options);active.abort();}}));
  await assert.rejects(fs.access(stage));
});
test("download failures redact external errors and preserve visible review limitations",async()=>{
  const result=await verifyCargoArtifacts([{ecosystem:"crates.io",name:"sample",version:"1.0.0",source:"sparse+https://index.crates.io/",checksum:"0".repeat(64)}],{downloadFile:async()=>{throw Error("private token error body");}});
  assert.equal(result.coverage.complete,false);assert.equal(result.artifacts[0].status,"review");assert.ok(!JSON.stringify(result).includes("private token"));
});
test("crate URL policy pins HTTPS origins, exact identity paths and public socket DNS",async()=>{
  const dep={ecosystem:"crates.io",name:"sample",version:"1.2.3",source:"sparse+https://index.crates.io/"};
  for(const url of ["https://crates.io/api/v1/crates/sample/1.2.3/download","https://static.crates.io/crates/sample/sample-1.2.3.crate","https://static.crates.io/crates/sample/1.2.3/download"])assert.ok(validateDownload(url,dep).lookup);
  for(const url of ["http://crates.io/api/v1/crates/sample/1.2.3/download","https://evil.invalid/fixture","https://static.crates.io/crates/other/other-1.2.3.crate","https://crates.io:444/api/v1/crates/sample/1.2.3/download","https://user:pass@crates.io/api/v1/crates/sample/1.2.3/download","https://crates.io/api/v1/crates/sample/1.2.3/download?token=secret","https://127.0.0.1/fixture"])assert.throws(()=>validateDownload(url,dep),/policy/);
  const checked=validateDownload("https://static.crates.io/crates/sample/sample-1.2.3.crate",dep,(_,options,callback)=>callback(null,[{address:"127.0.0.1",family:4}]));
  await assert.rejects(new Promise((resolve,reject)=>checked.lookup("static.crates.io",{},(error,value)=>error?reject(error):resolve(value))),/non-public/);
});

function tarBytes(entries) {
  const chunks = [];
  for (const [name,body,type = "file"] of entries) {
    const data = Buffer.from(body),header = Buffer.alloc(512);
    if (Buffer.byteLength(name) > 100) throw Error("Fixture name too long");
    header.write(name,0,100,"utf8");header.write("0000644\0",100,8,"ascii");
    header.write("0000000\0",108,8,"ascii");header.write("0000000\0",116,8,"ascii");
    header.write(data.length.toString(8).padStart(11,"0")+"\0",124,12,"ascii");
    header.write("00000000000\0",136,12,"ascii");header.fill(32,148,156);header[156]=type === "directory" ? 53 : 48;
    header.write("ustar\0",257,6,"ascii");header.write("00",263,2,"ascii");
    let sum=0;for(const byte of header)sum+=byte;
    header.write(sum.toString(8).padStart(6,"0")+"\0 ",148,8,"ascii");
    chunks.push(header,data,Buffer.alloc((512-data.length%512)%512));
  }
  return require("node:zlib").gzipSync(Buffer.concat([...chunks,Buffer.alloc(1024)]));
}
test("Cargo portable paths reject Windows aliases, controls and dot/empty components",()=>{
  const {assertPortableMemberPath}=require("../src/cargo-artifacts");
  for (const name of ["sample-1.2.3/src/lib.rs","sample-1.2.3/.cargo/config.toml","sample-1.2.3/"]) assert.ok(assertPortableMemberPath(name));
  for (const name of ["sample-1.2.3/a\\b.rs","sample-1.2.3/a:stream","sample-1.2.3/CON.rs","sample-1.2.3/CONOUT$","sample-1.2.3/COM¹.rs","sample-1.2.3/lpt1.txt","sample-1.2.3/dir./file.rs","sample-1.2.3/trailing ","sample-1.2.3/trailing.","sample-1.2.3//a","sample-1.2.3/./a","sample-1.2.3/../a","sample-1.2.3/a\tfile","sample-1.2.3/a\u0085file","sample-1.2.3/a?b"]){
    assert.throws(()=>assertPortableMemberPath(name),/portable path subset/,JSON.stringify(name));
  }
});
test("hostile portable member names are rejected from inert tar bytes before extraction",async()=>{
  const prefix="sample-1.2.3",manifest='[package]\nname="sample"\nversion="1.2.3"\n';
  for(const suffix of ["a\\b.rs","a:stream","CON.rs","dir./file.rs","trailing ","trailing.","dir//file.rs","./file.rs","a\tfile.rs"]){
    const bytes=tarBytes([[prefix+"/Cargo.toml",manifest],[prefix+"/"+suffix,"inert source bytes"]]);
    const dep={ecosystem:"crates.io",name:"sample",version:"1.2.3",source:"sparse+https://index.crates.io/",checksum:require("node:crypto").createHash("sha256").update(bytes).digest("hex")};
    const result=await verifyCargoArtifacts([dep],{downloadFile:async(url,destination,options)=>{options.validate(url);await fs.writeFile(destination,bytes);}});
    assert.equal(result.coverage.complete,false,suffix);assert.equal(result.artifacts[0].checksumStatus,"verified",suffix);
    assert.equal(result.artifacts[0].sourceStatus,"not-inspected",suffix);assert.deepEqual(Object.keys(result.sourceFiles),[],suffix);
  }
});
test("multiline TOML metadata cannot impersonate package identity declarations",()=>{
  const fake=`package.name = "wrong"\npackage.version = "9.9.9"\ndescription = '''\n[package]\nname="sample"\nversion="1.2.3"\n'''\n`;
  assert.equal(manifestIdentity(fake,{name:"sample",version:"1.2.3"}),false);
  const basic='[package]\nname="sample"\nversion="1.2.3"\ndescription = """multiline example"""\n';
  assert.equal(manifestIdentity(basic,{name:"sample",version:"1.2.3"}),true);
});

test("Cargo identity ignores valid literal/basic multiline values and comments without reading their fake declarations",()=>{
  const dep={name:"sample",version:"1.2.3"};
  for (const quoted of [
    '"""\n[package]\nname="wrong"\nversion="9.9.9"\n"""',
    "'''\n[package]\nname='wrong'\nversion='9.9.9'\n'''",
    '"""Escaped delimiter: \\""" still inside\n[package]\nname="wrong"\n"""',
    '"""line ending \\\n  continuation with # and [package]"""',
    '""""quoted edges""""', "''''quoted edges''''"
  ]) {
    const content=`# Fake delimiter: ''' and """\n[package]\ndescription = ${quoted}\nname="sample" # '''\nversion="1.2.3"\n`;
    assert.equal(manifestIdentity(content,dep),true,quoted);
  }
  const containers='[package]\nname="sample"\nversion="1.2.3"\nkeywords=["[package]", "name=wrong",\n """multiline\nversion="9.9.9"\n""",]\nmetadata={ nested=["[package]"], example="name=wrong" }\n';
  assert.equal(manifestIdentity(containers,dep),true);
});

test("Cargo identity abstains on aliases, inheritance, duplicate package declarations and malformed value tails",()=>{
  const dep={name:"sample",version:"1.2.3"}, valid='[package]\nname="sample"\nversion="1.2.3"\n';
  for (const content of [
    valid+'[package]\n', valid+'["package"]\n', valid+'[[package]]\n',
    valid+'[package.name]\nvalue="other"\n', valid+'[package."version"]\nvalue="other"\n',
    'package.name="wrong"\n'+valid, '"package"={name="wrong"}\n'+valid,
    '[package]\n"name"="sample"\nversion="1.2.3"\n',
    '[package]\n"na\\u006de"="sample"\nversion="1.2.3"\n',
    '[package]\nname="sample"\nversion.workspace=true\n',
    '[package]\nname="sample"\nversion="1.2.3"\nversion.workspace=true\n',
    '[package]\nname="sample"\nversion="""1.2.3"""\n',
    '[package]\nname="sample"\nversion=\'1.2.3\'\n',
    valid+'name="sample"\n', valid+'"name"="sample"\n',
    valid+'description="ok" unexpected\n', valid+'description="""ok""" trailing\n',
    valid+'description="""unterminated\n', valid+"description='''unterminated\n",
    valid+'description="not a valid \\q escape"\n', valid+'description="not a scalar \\uD800"\n',
    valid+'description="newline\ninside"\n', valid+'description="""bad \\ tail"""\n',
    valid+'metadata=["ok"\n[package]\nname="other"\n',
    valid+'metadata={name="ok",}\n', valid+'metadata={name="ok",name="other"}\n',
    valid+'metadata='+"[".repeat(34)+'true'+"]".repeat(34)+'\n',
    valid+'# invalid control \u0001\n', valid+'description="ok"\rname="other"\n',
    'description="""\n'+valid+'"""\n',
    '[package]\ndescription="""\nname="sample"\nversion="1.2.3"\n"""\nname="wrong"\nversion="9.9.9"\n',
    "[package]\ndescription='''\nname=\"sample\"\nversion=\"1.2.3\"\n'''\nname=\"wrong\"\nversion=\"9.9.9\"\n",
    valid+'description="""bad quote run""""""\n',
    valid+'description="""bad unicode \\U00110000"""\n'
  ]) assert.equal(manifestIdentity(content,dep),false,JSON.stringify(content));
  assert.equal(manifestIdentity(valid+"#".repeat(256*1024),dep),false);
  assert.equal(manifestIdentity(valid+"#"+"é".repeat(128*1024),dep),false);
});

test("Cargo identity reads only supported single-line identity strings and ordinary generated tables",()=>{
  const content='[package]\nname="sa\\u006dple"\nversion="1.2.3"\ndescription="""\nA normal generated description.\n"""\n[dependencies.other]\nversion="0.1"\ndefault-features=false\n[target.\'cfg(unix)\'.dependencies.other]\nversion="0.2"\n[[bin]]\nname="one"\n[[bin]]\nname="two"\n';
  assert.equal(manifestIdentity(content,{name:"sample",version:"1.2.3"}),true);
  assert.equal(manifestIdentity(content,{name:"other",version:"1.2.3"}),false);
});

test("verified crate with multiline description reaches identity inspection and bounded source collection",async t=>{
  const manifest='[package]\nname="sample"\nversion="1.2.3"\ndescription="""\nAn ordinary multiline description.\n"""\n';
  const f=await crate(t,{files:{"Cargo.toml":manifest}});
  const result=await verifyCargoArtifacts([f.dep],{downloadFile:f.downloadFile});
  assert.equal(result.artifacts[0].checksumStatus,"verified");
  assert.equal(result.artifacts[0].identityStatus,"matched");
  assert.equal(result.coverage.complete,true);
  assert.equal(result.sourceFiles["cargo/sample@1.2.3/Cargo.toml"],manifest);
});

async function inspectRawCargoLayout(entries, options = {}, listingBytes) {
  const bytes = tarBytes(entries), cp = require('node:child_process');
  const original = cp.ChildProcess.prototype.spawn;
  let extractionCommands = 0, listingByteCount = 0, retainedListingBytes = 0;
  const listingChunks = [], listingDiagnosticLimit = 4096;
  cp.ChildProcess.prototype.spawn = function (settings) {
    if (settings.args.includes('-xzf')) extractionCommands++;
    if (listingBytes && settings.args.includes('-tvzf')) {
      // Exercise the actual bounded stdout decoder with authored bytes, without
      // depending on the host tar locale or permitting an extraction override.
      settings = { ...settings, file: process.execPath, args: [process.execPath, '-e',
        `process.stdout.write(Buffer.from(${JSON.stringify(listingBytes.toString('base64'))},'base64'))`] };
    }
    const spawned = original.call(this, settings);
    if (settings.args.includes('-tvzf') || listingBytes && settings.file === process.execPath) {
      this.stdout.on('data', chunk => {
        listingByteCount += chunk.length;
        const retained = chunk.subarray(0, listingDiagnosticLimit - retainedListingBytes);
        listingChunks.push(Buffer.from(retained)); retainedListingBytes += retained.length;
      });
    }
    return spawned;
  };
  try {
    const dep = { ecosystem: 'crates.io', name: 'sample', version: '1.2.3', source: 'sparse+https://index.crates.io/',
      checksum: require('node:crypto').createHash('sha256').update(bytes).digest('hex') };
    const result = await verifyCargoArtifacts([dep], { ...options, downloadFile: async (url, destination, config) => {
      config.validate(url); await fs.writeFile(destination, bytes, { flag: 'wx', mode: 0o600 });
    } });
    const listing = Buffer.concat(listingChunks);
    return { result, extractionCommands, listingDiagnostic: JSON.stringify({ byteCount: listingByteCount,
      retainedBytes: listing.length, truncated: listingByteCount > listing.length, hex: listing.toString('hex'), decodedUtf8: listing.toString('utf8') }) };
  } finally { cp.ChildProcess.prototype.spawn = original; }
}

test('Cargo materialized entry budget includes implicit directories before extraction', async () => {
  const prefix = 'sample-1.2.3', manifest = '[package]\nname="sample"\nversion="1.2.3"\n';
  const entries = [[prefix + '/Cargo.toml', manifest], [prefix + '/a/b/payload.rs', '// inert\n']];
  const { result, extractionCommands } = await inspectRawCargoLayout(entries, { maxEntries: 3 });
  assert.equal(extractionCommands, 0);
  assert.equal(result.artifacts[0].checksumStatus, 'verified');
  assert.equal(result.artifacts[0].sourceStatus, 'not-inspected');
  assert.equal(result.artifacts[0].status, 'review');
  assert.match(result.artifacts[0].reason, /materialized namespace exceeds the entry limit/);
  assert.equal(result.coverage.complete, false);
  assert.deepEqual(Object.keys(result.sourceFiles), []);
});

test('Cargo fixed and reduced path depths are checked before extraction', async () => {
  const prefix = 'sample-1.2.3', manifest = '[package]\nname="sample"\nversion="1.2.3"\n';
  assert.equal(LIMITS.maxPathDepth, 32);
  for (const [relative, options] of [['a/b/payload.rs', { maxPathDepth: 2 }], ['a/'.repeat(32) + 'x.rs', {}]]) {
    const { result, extractionCommands } = await inspectRawCargoLayout([[prefix + '/Cargo.toml', manifest], [prefix + '/' + relative, '// inert\n']], options);
    assert.equal(extractionCommands, 0);
    assert.match(result.artifacts[0].reason, /path exceeds the depth limit/);
    assert.equal(result.coverage.limits.maxPathDepth, options.maxPathDepth || 32);
    assert.equal(result.coverage.complete, false);
    assert.deepEqual(Object.keys(result.sourceFiles), []);
  }
});

test('Cargo implicit and explicit namespace aliases and file parents fail before extraction', async () => {
  const prefix = 'sample-1.2.3', manifest = '[package]\nname="sample"\nversion="1.2.3"\n';
  const layouts = [
    [['A/x.rs', '// inert'], ['a/y.rs', '// inert']],
    [['A/', '', 'directory'], ['a/x.rs', '// inert']],
    [['a/x.rs', '// inert'], ['A/', '', 'directory']],
    [['parent', '// inert'], ['parent/child.rs', '// inert']],
    [['parent/child.rs', '// inert'], ['parent', '// inert']],
    [['parent/', '', 'directory'], ['parent', '// inert']]
  ];
  for (const layout of layouts) {
    const entries = [[prefix + '/Cargo.toml', manifest], ...layout.map(([relative, text, type]) => [prefix + '/' + relative, text, type])];
    const { result, extractionCommands } = await inspectRawCargoLayout(entries);
    assert.equal(extractionCommands, 0, JSON.stringify(layout));
    assert.equal(result.artifacts[0].sourceStatus, 'not-inspected');
    assert.equal(result.artifacts[0].status, 'review');
    assert.match(result.artifacts[0].reason, /aliases or file\/parent conflicts|ambiguous duplicate member paths/);
    assert.equal(result.coverage.complete, false);
    assert.deepEqual(Object.keys(result.sourceFiles), []);
  }
});

test('Cargo Unicode parent aliases or escaped listings are refused before extraction', async () => {
  const prefix = 'sample-1.2.3', manifest = '[package]\nname="sample"\nversion="1.2.3"\n';
  const { result, extractionCommands, listingDiagnostic } = await inspectRawCargoLayout([[prefix + '/Cargo.toml', manifest],
    [prefix + '/e\u0301/x.rs', '// inert'], [prefix + '/\u00e9/y.rs', '// inert']]);
  // The trusted tar may escape Unicode under its pinned C locale. An
  // unsupported listing or a raw NFC alias must both fail before extraction.
  assert.equal(extractionCommands, 0, listingDiagnostic);
  assert.equal(result.artifacts[0].status, 'review');
  assert.equal(result.artifacts[0].sourceStatus, 'not-inspected');
  assert.equal(result.coverage.complete, false);
  assert.deepEqual(Object.keys(result.sourceFiles), []);
});

test('Cargo ordinary nested namespace and matching explicit parents share one entry budget', async () => {
  const prefix = 'sample-1.2.3', manifest = '[package]\nname="sample"\nversion="1.2.3"\n';
  for (const parents of [[], [[prefix + '/a/', '', 'directory'], [prefix + '/a/b/', '', 'directory']]]) {
    const entries = [[prefix + '/Cargo.toml', manifest], [prefix + '/a/b/payload.rs', '// inert\n'], ...parents];
    const { result, extractionCommands } = await inspectRawCargoLayout(entries, { maxEntries: 4, maxPathDepth: 3 });
    assert.equal(extractionCommands, 1);
    assert.equal(result.coverage.complete, true);
    assert.equal(result.artifacts[0].status, 'verified');
    assert.equal(result.artifacts[0].sourceCoverage.inventoryEntries, 4);
    assert.equal(result.sourceFiles['cargo/sample@1.2.3/a/b/payload.rs'], '// inert\n');
  }
});


test('Cargo raw Unicode aliases and unsupported decoded listing bytes fail before extraction', async () => {
  const prefix = 'sample-1.2.3', manifest = '[package]\nname="sample"\nversion="1.2.3"\n';
  const entries = [[prefix + '/Cargo.toml', manifest], [prefix + '/e\u0301/x.rs', '// inert'], [prefix + '/\u00e9/y.rs', '// inert']];
  const line = name => `-rw-r--r-- 0 inert inert 1 Jan 1 2000 ${prefix}/${name}\n`;
  const manifestLine = Buffer.from(line('Cargo.toml'));
  const listings = [
    Buffer.from(line('e\u0301/x.rs') + line('\u00e9/y.rs')),
    // A legacy single-byte pathname is invalid UTF-8: Buffer.toString replaces
    // it, so the resulting display cannot certify the raw archive namespace.
    Buffer.concat([Buffer.from(line('e/x.rs')), Buffer.from(line('é/y.rs'), 'latin1')]),
    Buffer.from(line('e\\314\\201/x.rs') + line('\\303\\251/y.rs'))
  ];
  for (const [index, listing] of listings.entries()) {
    const { result, extractionCommands, listingDiagnostic } = await inspectRawCargoLayout(entries, {}, Buffer.concat([manifestLine, listing]));
    assert.equal(extractionCommands, 0, listingDiagnostic);
    assert.equal(result.artifacts[0].checksumStatus, 'verified');
    assert.equal(result.artifacts[0].status, 'review');
    assert.equal(result.artifacts[0].sourceStatus, 'not-inspected');
    if (index === 0) assert.match(result.artifacts[0].reason, /aliases or file\/parent conflicts/, listingDiagnostic);
    else assert.equal(result.artifacts[0].reason, "Crate download, archive validation or source inspection did not complete safely", listingDiagnostic);
    assert.equal(result.coverage.complete, false);
    assert.deepEqual(Object.keys(result.sourceFiles), []);
  }
});


test('bounded capture strict UTF-8 is opt-in and preserves valid Unicode bytes', async () => {
  const { runCapture } = require('../src/bounded-process');
  const command = bytes => ['-e', `process.stdout.write(Buffer.from(${JSON.stringify(bytes.toString('base64'))},'base64'))`];
  const invalid = Buffer.from([0x65, 0xe9, 0x0a]);
  await assert.rejects(runCapture(process.execPath, command(invalid), { strictUtf8: true }), /output is not valid UTF-8/);
  assert.equal(await runCapture(process.execPath, command(invalid)), invalid.toString('utf8'));
  const valid = Buffer.from('\ufeffe\u0301/\u00e9/\ufffd\r\n');
  assert.equal(await runCapture(process.execPath, command(valid), { strictUtf8: true }), valid.toString('utf8'));
});


test('strict capture does not require the later Node 18 buffer.isUtf8 API', async () => {
  const buffer = require('node:buffer'), descriptor = Object.getOwnPropertyDescriptor(buffer, 'isUtf8');
  const { runCapture } = require('../src/bounded-process');
  const command = bytes => ['-e', `process.stdout.write(Buffer.from(${JSON.stringify(bytes.toString('base64'))},'base64'))`];
  delete buffer.isUtf8;
  try {
    assert.equal(buffer.isUtf8, undefined);
    const valid = Buffer.from('\ufeffe\u0301/\u00e9/\ufffd\r\n');
    assert.equal(await runCapture(process.execPath, command(valid), { strictUtf8: true }), valid.toString('utf8'));
    await assert.rejects(runCapture(process.execPath, command(Buffer.from([0xe9])), { strictUtf8: true }), /output is not valid UTF-8/);
  } finally {
    if (descriptor) Object.defineProperty(buffer, 'isUtf8', descriptor);
    else delete buffer.isUtf8;
  }
});

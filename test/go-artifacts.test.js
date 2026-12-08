"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { zip } = require("./helpers/vsix-fixture");
const { verifyGoArtifacts, inspectZip, validateDownload, downloadUrl, moduleIdentity, LIMITS } = require("../src/go-artifacts");
const { scanRustGo, parseGoSum } = require("../src/rust-go-scan");
const { MODEL } = require("../src/jev-review");
// Constants independently calculated with Python hashlib from the official
// Go Hash1 summary formula. No expected checksum calls the implementation.
const H1 = "h1:hCg+TcEAGA0mRnW44IaeSfAV/FAofZdNu0HHQHmzS9o=";
const MOD_H1 = "h1:EIlIPeK+gH8jgThocK+XfcZMMInCLWwXFhffcbIVMGQ=";
const BAD = "h1:" + "A".repeat(43) + "=";
const prefix = "example.com/mod@v1.2.3/";
const files = { [prefix + "go.mod"]: "module example.com/mod\n\ngo 1.20\n", [prefix + "main.go"]: "package mod\n", [prefix + "README.md"]: "inert\n" };
const dep = { ecosystem: "Go", name: "example.com/mod", version: "v1.2.3", manifest: "go.sum", archiveChecksum: H1, goModChecksum: MOD_H1 };
const supply = bytes => async (url, target, options) => { options.validate(url); assert.equal(options.maxRedirects, 0); await fs.writeFile(target, bytes); };
async function project(t, content) {
  const root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-go-artifact-test-")));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  for (const [name, body] of Object.entries(content)) await fs.writeFile(path.join(root, name), body);
  return root;
}
test("Go h1 golden vector is invariant to ZIP entry order and compression", () => {
  for (const bytes of [zip(files), zip(Object.fromEntries(Object.entries(files).reverse()), { deflate: true })]) assert.equal(inspectZip(bytes, dep).h1, H1);
  assert.equal(moduleIdentity(files[prefix + "go.mod"], dep), true);
  assert.equal(moduleIdentity("module wrong.example/mod\n", dep), false);
  assert.equal(moduleIdentity("module example.com/mod\nmodule example.com/mod\n", dep), false);
});
test("Go proxy URL escapes uppercase and pins public HTTPS origin/path/socket addresses", async () => {
  assert.equal(downloadUrl({ ...dep, name: "example.com/Upper/Module", version: "v1.2.3-RC.1" }), "https://proxy.golang.org/example.com/!upper/!module/@v/v1.2.3-!r!c.1.zip");
  const url = downloadUrl(dep);
  for(const name of ["example.com/mod/v0","example.com/mod/v01","example.com/CON","example.com/.hidden","example.com/foo~1","example.com/foo~1.bar","example.com/v1.2","gopkg.in/x","gopkg.in/foo.v0-unstable"]) assert.throws(()=>downloadUrl({...dep,name}));
  for (const wrong of [url.replace("https:", "http:"), url + "?key=secret", url + "#fragment", url.replace("proxy.golang.org", "user:pass@proxy.golang.org"), url.replace("v1.2.3", "v9.9.9"), "https://storage.googleapis.com/other/file.zip", "https://127.0.0.1/file.zip"]) assert.throws(() => validateDownload(wrong, dep));
  const checked = validateDownload(url, dep, (_, options, callback) => callback(null, [{ address: "127.0.0.1", family: 4 }]));
  await assert.rejects(new Promise((resolve, reject) => checked.lookup("proxy.golang.org", {}, (error, value) => error ? reject(error) : resolve(value))), /non-public/);
});
test("Go sum preserves archive and metadata hashes independently and rejects conflicting/noncanonical assertions", () => {
  const parsed = parseGoSum(`example.com/mod v1.2.3 ${H1}\nexample.com/mod v1.2.3/go.mod ${MOD_H1}\nexample.com/mod v1.2.3 ${H1}\n`);
  assert.equal(parsed.dependencies[0].archiveChecksum, H1); assert.equal(parsed.dependencies[0].goModChecksum, MOD_H1);
  for (const suffix of [`example.com/mod v1.2.3 ${BAD}`, `example.com/mod v1.2.3/go.mod ${BAD}`]) {
    const conflict = parseGoSum(`example.com/mod v1.2.3 ${H1}\nexample.com/mod v1.2.3/go.mod ${MOD_H1}\n${suffix}\n`);
    assert.equal(conflict.dependencies.length, 0); assert.equal(conflict.mappingComplete, false);
  }
  assert.equal(parseGoSum("#".repeat(256 * 1024 + 1)).mappingComplete, false);
  assert.equal(parseGoSum("example.com/mod v1.2.3 h1:" + "A".repeat(42) + "B=").dependencies.length, 0);
});
test("valid module content and root go.mod h1 verify before text is accepted", async () => {
  const result = await verifyGoArtifacts([dep], { downloadFile: supply(zip(files)) });
  assert.equal(result.coverage.complete, true); assert.equal(result.coverage.goChecksumsVerified, true);
  assert.equal(result.artifacts[0].h1, H1); assert.equal(result.artifacts[0].goModH1, MOD_H1);
  assert.equal(result.artifacts[0].goModChecksumStatus, "verified"); assert.equal(result.artifacts[0].identityStatus, "matched");
  assert.equal(result.artifacts[0].checksumDatabaseVerified, false); assert.equal(result.artifacts[0].publisherAuthenticated, false);
  assert.equal(Object.keys(result.sourceFiles).length, 3);
});
test("archive or metadata mismatch creates BLOCK evidence and withholds all artifact source", async () => {
  for (const record of [{ ...dep, archiveChecksum: BAD }, { ...dep, goModChecksum: BAD }]) {
    const result = await verifyGoArtifacts([record], { downloadFile: supply(zip(files)) });
    assert.equal(result.coverage.complete, false); assert.equal(result.coverage.goChecksumsVerified, false);
    assert.ok(result.findings.some(row => row.category === "artifact-integrity-mismatch" && row.severity === "high"));
    assert.deepEqual(Object.keys(result.sourceFiles), []);
  }
});
test("missing archive h1, unsupported identity and metadata-only records never download", async () => {
  let calls = 0;
  const invalid=[{ ...dep, archiveChecksum: null }, ...["../private","example.com/.hidden","example.com/foo~1","example.com/v1.2","gopkg.in/x"].map(name=>({...dep,name}))];
  const result = await verifyGoArtifacts(invalid, { downloadFile: () => { calls++; } });
  assert.equal(calls, 0); assert.equal(result.coverage.complete, false); assert.equal(result.artifacts.length, 5);
});
test("unsafe roots, aliases, nested manifests, directories and corrupt CRC fail before source acceptance", async () => {
  const bytes = zip(files), badCrc = Buffer.from(bytes); badCrc[30 + Buffer.byteLength(prefix + "go.mod")] ^= 1;
  const archives = [zip({ "wrong.example/mod@v1.2.3/go.mod": "module example.com/mod\n" }),
    zip({ ...files, [prefix + "sub/go.mod"]: "module example.com/mod/sub\n" }),
    zip({ ...files, [prefix + "GO.MOD"]: "module example.com/mod\n" }),
    zip({ ...files, [prefix + "CON.rs"]: "inert" }),
    zip({ ...files, [prefix + "a/"]: { data: "", mode: 0o040755 } }), badCrc];
  for (const bytes of archives) {
    const result = await verifyGoArtifacts([dep], { downloadFile: supply(bytes) });
    assert.equal(result.coverage.complete, false); assert.deepEqual(Object.keys(result.sourceFiles), []);
    assert.ok(result.artifacts[0].sha256); assert.ok(!JSON.stringify(result).includes("Error:"));
  }
});
test("source and artifact budgets remain visible and have hard ceilings", async () => {
  const result = await verifyGoArtifacts([dep, dep], { downloadFile: supply(zip(files)), maxArtifacts: 1, maxSourceFiles: 1 });
  assert.equal(result.coverage.complete, false); assert.equal(result.coverage.omitted, 1);
  assert.equal(result.coverage.sourceFiles, 1); assert.equal(result.artifacts[0].sourceStatus, "partial");
  for (const [key, cap] of Object.entries(LIMITS)) await assert.rejects(verifyGoArtifacts([dep], { [key]: cap + 1 }));
  assert.throws(()=>inspectZip(zip(files),dep,{maxArchiveBytes:LIMITS.maxArchiveBytes+1}));
});
test("lowered expanded/member budgets reject before ZIP inflation", () => {
  const zlib=require("node:zlib"),original=zlib.inflateRawSync;
  let inflations=0;
  const bytes=zip(files,{deflate:true});
  zlib.inflateRawSync=(...args)=>{inflations++;return original(...args);};
  try {
    assert.throws(()=>inspectZip(bytes,dep,{...LIMITS,maxEntries:1}));
    assert.throws(()=>inspectZip(bytes,dep,{...LIMITS,maxExpandedBytes:1}));
    assert.equal(inflations,0);
  } finally {zlib.inflateRawSync=original;}
});
test("Go sum opt-in acquisition integrates without clearing native or graph holds", async t => {
  const root = await project(t, { "go.sum": `example.com/mod v1.2.3 ${H1}\nexample.com/mod v1.2.3/go.mod ${MOD_H1}\n` });
  let calls = 0;
  const result = await scanRustGo(root, { vulnerabilityCheck: false, verifyArtifacts: true, artifactOptions: { downloadFile: async (...args) => { calls++; await supply(zip(files))(...args); } }, jevReview: "preview" });
  assert.equal(calls, 1); assert.equal(result.artifacts[0].ecosystem, "Go"); assert.equal(result.artifactCoverage.complete, true);
  assert.equal(result.goInventory.mode, "checksum-inventory"); assert.equal(result.dependencyCoverage.graphResolved, false);
  assert.equal(result.decision, "review"); assert.equal(result.installationApproval, false);
  assert.ok(result.sourceFiles["go/example.com/mod@v1.2.3/main.go"]);
  assert.ok(result.jevReview.request.state.excerpts.some(row => row.file.startsWith("go/example.com/mod@v1.2.3/")));
});
test("go.mod fetches only matching requirements, never replaced/excluded/workspace identities", async t => {
  for (const modifier of ["replace example.com/mod => ../replacement\n", "exclude example.com/mod v1.2.3\n", "workspace"]) {
    const root = await project(t, { "go.mod": "module example.com/app\nrequire example.com/mod v1.2.3\n" + (modifier === "workspace" ? "" : modifier), "go.sum": `example.com/mod v1.2.3 ${H1}\n`, ...(modifier === "workspace" ? { "go.work": "go 1.20\nuse .\n" } : {}) });
    const result = await scanRustGo(root, { vulnerabilityCheck: false, verifyArtifacts: true, artifactOptions: { downloadFile: () => assert.fail("unresolved requirement downloaded") } });
    assert.equal(result.decision, "review"); assert.equal(result.artifactCoverage.complete, false);
  }
  const root = await project(t, { "go.mod": "module example.com/app\nrequire example.com/mod v1.2.3\n", "go.sum": `example.com/mod v1.2.3 ${H1}\n` });
  const result = await scanRustGo(root, { vulnerabilityCheck: false, verifyArtifacts: true, artifactOptions: { downloadFile: supply(zip(files)) } });
  assert.equal(result.artifacts[0].candidateScope, "minimum-requirement"); assert.equal(result.artifacts[0].checksumStatus, "verified");
});
test("integrity BLOCK survives advisory failure and mocked Jev extremes", async t => {
  const root = await project(t, { "go.sum": `example.com/mod v1.2.3 ${BAD}\n` });
  for (const probability of [0, 1]) {
    const result = await scanRustGo(root, { verifyArtifacts: true, osvRequest: async () => { throw Error("private-error-body"); }, artifactOptions: { downloadFile: supply(zip(files)) }, jevReview: "live", jevOptions: { apiKey: "mock-only", request: async (_, options) => {
      const body = JSON.parse(options.body); return { model: MODEL, answers: Object.fromEntries(Object.keys(body.questions).map(id => [id, { type: "noul", noul: probability }])), usage: { input_tokens: 1, output_tokens: 1 } };
    } } });
    assert.equal(result.decision, "block"); assert.equal(result.installationApproval, false);
    assert.ok(!Object.keys(result.sourceFiles).some(name => name.startsWith("go/"))); assert.ok(!JSON.stringify(result).includes("private-error-body"));
  }
});
test("artifact deadline retains later candidates and never claims a partial pass", async () => {
  let calls=0;
  const result=await verifyGoArtifacts([dep,dep],{timeoutMs:1,downloadFile:async(_,target)=>{
    calls++; await new Promise(resolve=>setTimeout(resolve,5)); await fs.writeFile(target,zip(files));
  }});
  assert.ok(calls<=1); assert.equal(result.artifacts.length,2);
  assert.equal(result.coverage.complete,false); assert.equal(result.coverage.goChecksumsVerified,false);
  assert.deepEqual(Object.keys(result.sourceFiles),[]);
});
test("Go artifact namespaces cannot overwrite local source evidence", async t => {
  const root=await project(t,{"go.sum":`example.com/mod v1.2.3 ${H1}\n`});
  await fs.mkdir(path.join(root,"go/example.com/mod@v1.2.3"),{recursive:true});
  await fs.writeFile(path.join(root,"go/example.com/mod@v1.2.3/main.go"),"local-source-marker-83291");
  const result=await scanRustGo(root,{vulnerabilityCheck:false,verifyArtifacts:true,artifactOptions:{downloadFile:supply(zip(files))}});
  assert.equal(result.sourceFiles["go/example.com/mod@v1.2.3/main.go"],"local-source-marker-83291");
  assert.equal(result.sourceCoverage.artifactNamespaces.go,"go-artifacts-1");
  assert.equal(result.sourceFiles["go-artifacts-1/example.com/mod@v1.2.3/main.go"],"package mod\n");
});
test("mixed Cargo and Go requests share the artifact count budget", async t => {
  const root=await project(t,{"Cargo.lock":'version = 3\n\n[[package]]\nname = "inert"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "'+"0".repeat(64)+'"\n',
    "go.sum":`example.com/mod v1.2.3 ${H1}\n`});
  const requests=[];
  const result=await scanRustGo(root,{vulnerabilityCheck:false,verifyArtifacts:true,artifactOptions:{maxArtifacts:1,downloadFile:async(url,target)=>{requests.push(url);await fs.writeFile(target,"inert checksum mismatch");}}});
  assert.equal(requests.length,1); assert.ok(requests[0].startsWith("https://crates.io/"));
  assert.equal(result.artifactCoverage.selected,1); assert.equal(result.artifactCoverage.omitted,1);
  assert.equal(result.artifactCoverage.perEcosystem.go.selected,0); assert.equal(result.artifactCoverage.complete,false);
});

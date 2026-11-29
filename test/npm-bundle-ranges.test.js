"use strict";
const test=require("node:test"),assert=require("node:assert/strict");
const fs=require("node:fs/promises"),path=require("node:path"),os=require("node:os"),crypto=require("node:crypto");
const range=require("../src/npm-range");
const {inputs}=require("../src/bundle");
// Fixed examples reflect npm's documented caret, zero-major, tilde, comparator,
// union, hyphen and prerelease rules; expected booleans do not come from the implementation.
const examples=[
 ["1.9.0","^1.2.3",true],["2.0.0","^1.2.3",false],
 ["0.2.9","^0.2.3",true],["0.3.0","^0.2.3",false],["0.0.4","^0.0.3",false],
 ["1.2.9","~1.2.3",true],["1.3.0","~1.2.3",false],
 ["1.2.0","1.2.x",true],["1.5.0",">=1 <2",true],
 ["2.0.0","^1 || ^3",false],["3.2.0","^1 || ^3",true],
 ["2.3.4","1.2.3 - 2.3.4",true],["2.3.5","1.2.3 - 2.3.4",false],
 ["1.0.0-beta.1","*",false],["1.3.0-beta.1","^1.2.3",false],
 ["1.2.3-beta.2","^1.2.3-beta.1",true],["1.3.0-beta.1","^1.2.3-beta.1",false],
 ["1.0.0+build2","1.0.0+build1",true],["1.01.0","*",false]
];
for(const [version,spec,expected]of examples)test(`locked version ${version} satisfies ${spec}: ${expected}`,()=>assert.equal(range.satisfies(version,spec),expected));
test("tags, aliases, URLs, malformed and over-budget declarations remain unsupported",()=>{
 for(const s of [""," ","latest","npm:other@^1","file:../pkg","git+https://example.invalid/p","https://example.invalid/p.tgz","=>1.0.0","1.0.0 || nope","1\u0000",">=1 ".repeat(1025)])assert.equal(range.validRange(s),false,s);
 assert.equal(range.validRange("^1.0.0-beta.1"),true);
 assert.equal(range.validVersion("1.0.0-beta.01"),false);
});
test("nearest locked version must satisfy the range; never fall through to a satisfying ancestor",async t=>{
 const dir=await fs.mkdtemp(path.join(os.tmpdir(),"bundle-nearest-"));t.after(()=>fs.rm(dir,{recursive:true,force:true}));
 // The root ancestor remains required independently of the nested edge.
 const manifest={name:"root",version:"1.0.0",dependencies:{parent:"^1.0.0"},devDependencies:{leaf:"1.2.3"}};
 const e=v=>({version:v,resolved:"https://registry.fixture/archive.tgz",integrity:`sha512-${Buffer.alloc(64).toString("base64")}`});
 const lock={lockfileVersion:3,packages:{"":manifest,"node_modules/parent":{...e("1.0.0"),dependencies:{leaf:"^1.0.0"}},"node_modules/leaf":e("1.2.3"),"node_modules/parent/node_modules/leaf":e("2.0.0")}};
 const write=async()=>{await fs.writeFile(path.join(dir,"package.json"),JSON.stringify(manifest));await fs.writeFile(path.join(dir,"package-lock.json"),JSON.stringify(lock));};
 await write();await assert.rejects(inputs(dir,{allowedRegistries:["https://registry.fixture"]}),{reason:"DEPENDENCY_SET_MISMATCH"});
 lock.packages["node_modules/parent/node_modules/leaf"].version="1.5.0";await write();assert.equal((await inputs(dir,{allowedRegistries:["https://registry.fixture"]})).packages.length,3);
});
test("scoped and dev edges use the pinned locked versions without resolution",async t=>{
 const dir=await fs.mkdtemp(path.join(os.tmpdir(),"bundle-scoped-"));t.after(()=>fs.rm(dir,{recursive:true,force:true}));
 const manifest={name:"root",version:"1.0.0",dependencies:{"@scope/parent":"^1.0.0"},devDependencies:{dev:"~2.3.0"}};
 const e=v=>({version:v,resolved:"https://registry.fixture/archive.tgz",integrity:`sha512-${Buffer.alloc(64).toString("base64")}`});
 const lock={lockfileVersion:3,packages:{"":manifest,"node_modules/@scope/parent":{...e("1.1.0"),dependencies:{"@scope/leaf":"~1.0.0"}},"node_modules/@scope/leaf":e("1.0.7"),"node_modules/dev":e("2.3.4")}};
 await fs.writeFile(path.join(dir,"package.json"),JSON.stringify(manifest));await fs.writeFile(path.join(dir,"package-lock.json"),JSON.stringify(lock));
 assert.equal((await inputs(dir,{allowedRegistries:["https://registry.fixture"]})).packages.length,3);
});
test("vendored npm parser matches the pinned file-digest inventory",async()=>{
 const root=path.resolve(__dirname,"../src/vendor/semver"),manifest=JSON.parse(await fs.readFile(path.join(root,"UPSTREAM.json")));
 assert.equal(manifest.version,"7.8.5");assert.equal(manifest.license,"ISC");
 for(const [name,digest]of Object.entries(manifest.files))assert.equal(crypto.createHash("sha256").update(await fs.readFile(path.join(root,name))).digest("hex"),digest,name);
 assert.equal(Object.keys(require("../package.json").dependencies||{}).length,0);
});

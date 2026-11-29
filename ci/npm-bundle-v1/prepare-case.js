"use strict";
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const scenario = JSON.parse(fs.readFileSync("/control/scenario.json"));
const data = JSON.parse(fs.readFileSync("/registry/packages.json"));
const tree = scenario.tree !== "direct";
const names = tree ? ["fixture-parent", "fixture-middle", "fixture-leaf"] : ["fixture-direct"];
fs.mkdirSync("/work/project", { recursive: true }); fs.mkdirSync("/work/home", { recursive: true });
const dependencies = { [names[0]]: scenario.rootSpec || "1.0.0" };
const manifest = { name: "fixture-project", version: "1.0.0", dependencies, scripts: { preinstall: "node -e \"require('fs').writeFileSync('/work/LIFECYCLE-RAN','root')\"" } };
const lock = { name: manifest.name, version: manifest.version, lockfileVersion: 3, packages: { "": { ...manifest } } };
for (const name of names) lock.packages[`node_modules/${name}`] = { version: "1.0.0", resolved: data[name].dist.tarball, integrity: data[name].dist.integrity,
  dependencies: data[name].dependencies, hasInstallScript: true };
const bytes = v => Buffer.from(JSON.stringify(v));
const digest = v => crypto.createHash("sha256").update(v).digest("hex");
const baselineInput = { manifestSha256: digest(bytes(manifest)), lockfileSha256: digest(bytes(lock)) };
if (scenario.mutation === "manifest-mismatch") manifest.description = "changed input";
if (scenario.mutation === "incomplete-tree") delete lock.packages["node_modules/fixture-leaf"];
if (scenario.mutation === "unapproved-source") lock.packages[`node_modules/${names.at(-1)}`].resolved = "https://rogue.fixture/unapproved.tgz";
const manifestBytes = bytes(manifest), lockBytes = Buffer.concat([bytes(lock), scenario.mutation === "lockfile-mismatch" ? Buffer.from("\n ") : Buffer.alloc(0)]);
fs.writeFileSync("/work/project/package.json", manifestBytes); fs.writeFileSync("/work/project/package-lock.json", lockBytes);
fs.writeFileSync("/work/project/.pkgxray.json", JSON.stringify({ policy: "allow-review" }));
fs.writeFileSync("/work/scenario.json", JSON.stringify(scenario));
fs.writeFileSync("/work/fixture-inputs.json", JSON.stringify({ ...baselineInput, actualManifestSha256: digest(manifestBytes), actualLockfileSha256: digest(lockBytes), names }));
if (scenario.cache === "warm") {
  const cache = "/work/home/.cache/pkgxray/npm-tarballs"; fs.mkdirSync(cache, { recursive: true });
  for (const name of names) {
    const key = data[name].dist.integrity.replace(/[^A-Za-z0-9._-]/g, "_");
    const source = fs.readFileSync(`/registry/${scenario.v2 ? "archives-ranges" : "archives"}/${name}.tgz`);
    if (`sha512-${crypto.createHash("sha512").update(source).digest("base64")}` !== data[name].dist.integrity) throw new Error("Warm fixture cache bytes do not match lock integrity");
    fs.writeFileSync(`${cache}/${key}.tgz`, scenario.mutation === "digest-mismatch" ? Buffer.concat([source, Buffer.from("corrupt")]) : source);
  }
}
if (scenario.cache === "warm") { const input = JSON.parse(fs.readFileSync("/work/fixture-inputs.json")); input.warmCacheVerified = true; fs.writeFileSync("/work/fixture-inputs.json", JSON.stringify(input)); }
fs.writeFileSync("/registry/state.json", JSON.stringify({ registryOutage: scenario.mutation === "registry-outage", evidenceOutage: scenario.mutation === "evidence-outage", corruptArchive: scenario.mutation === "digest-mismatch" }));
fs.writeFileSync("/registry/requests.jsonl", "");
function own(root) { fs.chownSync(root, 1000, 1000); if (fs.statSync(root).isDirectory()) for (const f of fs.readdirSync(root)) own(path.join(root, f)); }
own("/work");

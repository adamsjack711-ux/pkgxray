"use strict";
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const zlib = require("node:zlib");
const { execFileSync } = require("node:child_process");
fs.mkdirSync("/registry/archives", { recursive: true });
const packages = {};
for (const [name, dependencies, value] of [["fixture-direct", {}, "42"], ["fixture-parent", { "fixture-middle": "1.0.0" }, "require('fixture-middle')"],
  ["fixture-middle", { "fixture-leaf": "1.0.0" }, "require('fixture-leaf')"], ["fixture-leaf", {}, "42"]]) {
  const dir = `/tmp/${name}/package`; fs.mkdirSync(dir, { recursive: true });
  const manifest = { name, version: "1.0.0", main: "index.js", license: "MIT", dependencies, scripts: { postinstall: "node install.js" } };
  fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify(manifest));
  fs.writeFileSync(path.join(dir, "index.js"), `module.exports = ${value};\n`);
  fs.writeFileSync(path.join(dir, "install.js"), "require('fs').writeFileSync('/work/LIFECYCLE-RAN', 'inert marker');\n");
  fs.writeFileSync(path.join(dir, "README.md"), "Inert package for the local npm bundle acceptance suite.\n");
  const tar = execFileSync("tar", ["--sort=name", "--mtime=@0", "--owner=0", "--group=0", "--numeric-owner", "-cf", "-", "-C", path.dirname(dir), "package"]);
  const bytes = zlib.gzipSync(tar, { level: 6 });
  fs.writeFileSync(`/registry/archives/${name}.tgz`, bytes);
  packages[name] = { ...manifest, maintainers: [{ name: "local-fixture" }], dist: { tarball: `https://registry.fixture/${name}/-/${name}-1.0.0.tgz`,
    integrity: `sha512-${crypto.createHash("sha512").update(bytes).digest("base64")}` } };
}
fs.writeFileSync("/registry/packages.json", JSON.stringify(packages));
fs.writeFileSync("/registry/state.json", "{}"); fs.writeFileSync("/registry/requests.jsonl", "");
execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "/registry/server.key", "-out", "/registry/server.pem", "-days", "2",
  "-subj", "/CN=registry.fixture", "-addext", "subjectAltName=DNS:registry.fixture,DNS:registry.npmjs.org,DNS:api.osv.dev,DNS:rogue.fixture"], { stdio: "ignore" });
fs.copyFileSync("/registry/server.pem", "/control/ca.pem");
const keys = crypto.generateKeyPairSync("ed25519");
fs.writeFileSync("/control/signing.key", keys.privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
fs.writeFileSync("/control/signer.pub", keys.publicKey.export({ type: "spki", format: "pem" }));
console.log(JSON.stringify({ packages: Object.keys(packages), registry: "local fixture only", credentials: "ephemeral fixture key" }));

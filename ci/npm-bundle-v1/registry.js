"use strict";
const https = require("node:https");
const fs = require("node:fs");
const path = require("node:path");
const root = "/registry";

https.createServer({ key: fs.readFileSync(path.join(root, "server.key")), cert: fs.readFileSync(path.join(root, "server.pem")) }, (req, res) => {
  const data = JSON.parse(fs.readFileSync(path.join(root, "packages.json")));
  const state = JSON.parse(fs.readFileSync(path.join(root, "state.json")));
  const url = new URL(req.url, "https://registry.fixture");
  fs.appendFileSync(path.join(root, "requests.jsonl"), JSON.stringify({ method: req.method, path: url.pathname, host: req.headers.host }) + "\n");
  const json = (status, value) => { res.writeHead(status, { "content-type": "application/json" }); res.end(JSON.stringify(value)); };
  if (url.pathname === "/v1/query") { req.resume(); return json(state.evidenceOutage ? 503 : 200, state.evidenceOutage ? { error: "fixture unavailable" } : { vulns: [] }); }
  if (url.pathname.includes("/attestations/")) return json(404, {});
  const archive = Object.values(data).find(p => new URL(p.dist.tarball).pathname === url.pathname);
  if (archive) {
    if (state.registryOutage) return json(503, {});
    const bytes = fs.readFileSync(path.join(root, url.pathname.startsWith("/ranges/") ? "archives-ranges" : "archives", `${archive.name}.tgz`));
    res.writeHead(200, { "content-type": "application/octet-stream" });
    return res.end(state.corruptArchive ? Buffer.concat([bytes, Buffer.from("fixture-corruption")]) : bytes);
  }
  const name = decodeURIComponent(url.pathname.split("/")[1] || "");
  if (data[name]) return json(state.registryOutage ? 503 : 200, state.registryOutage ? {} : data[name]);
  return json(404, {});
}).listen(443, "0.0.0.0", () => console.log("fixture registry ready"));

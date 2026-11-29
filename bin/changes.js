#!/usr/bin/env node
"use strict";
const fs = require("node:fs/promises");
const constants = require("node:fs").constants;
const { compareDependencyChanges } = require("../src/dependency-changes");
const { sanitizeForTerminal } = require("../src/lockfile");
async function readJson(file) {
  const initial = await fs.lstat(file);
  if (!initial.isFile() || initial.isSymbolicLink()) throw new Error("Expected regular JSON");
  const handle = await fs.open(file, constants.O_RDONLY | (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0));
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > 8 * 1024 * 1024) throw new Error("Expected regular JSON under 8 MiB");
    const chunks = []; let total = 0;
    while (true) {
      const buffer = Buffer.alloc(65536), { bytesRead } = await handle.read(buffer,0,buffer.length,null);
      if (!bytesRead) break;
      total += bytesRead; if (total > 8 * 1024 * 1024) throw new Error("JSON exceeds limit");
      chunks.push(buffer.subarray(0,bytesRead));
    }
    return JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(Buffer.concat(chunks)));
  } finally { await handle.close(); }
}

function render(result) {
  return [`Dependency change review: ${result.verdict.toUpperCase()} (${result.reason})`,
    "Offline comparison only. No package code ran; no installation is approved.",
    `Evidence: ${result.evidenceTrust}`, ...result.changes.map(item => `- ${item.type}: ${sanitizeForTerminal(item.location)} (${item.before?.version || "absent"} -> ${item.after?.version || "absent"})`),
    ...result.facts.map(item => `- ${item.action || "unknown"}: ${item.category} (${item.change}, ${item.count}). Evidence: ${sanitizeForTerminal(item.reference)}`),
    ...result.limitations.map(item => `- Required review: ${item.code}${item.reference ? ` at ${sanitizeForTerminal(item.reference)}` : ""}`), ""].join("\n");
}
async function main(argv) {
  if (argv.length === 1 && ["--help","-h"].includes(argv[0])) {
    process.stdout.write("Usage: pkgxray changes --before SNAPSHOT.json --after SNAPSHOT.json --policy POLICY.json [--format json|markdown]\nOffline npm lockfile v3 update review; supplied observations, no acquisition or installation approval.\nExit: 0 policy pass, 2 policy block, 3 incomplete or review.\n"); return;
  }
  const options = { format: "markdown" }, seen = new Set();
  for (let i=0; i<argv.length; i+=2) {
    const name = argv[i];
    if (!["--before","--after","--policy","--format"].includes(name) || seen.has(name) || !argv[i+1] || argv[i+1].startsWith("--")) throw new Error("Invalid changes arguments; use changes --help");
    seen.add(name); options[name.slice(2)] = argv[i+1];
  }
  if (!options.before || !options.after || !["json","markdown"].includes(options.format)) throw new Error("Changes requires before/after snapshots and a supported output format");
  let result;
  try {
    const [before,after] = await Promise.all([readJson(options.before),readJson(options.after)]);
    let policy = null;
    if (options.policy) { try { policy = await readJson(options.policy); } catch { /* Missing/malformed policy stays unavailable, never a default. */ } }
    result = compareDependencyChanges(before,after,policy);
  } catch {
    result = { schemaVersion:1,status:"unavailable",verdict:"review",reason:"UPDATE_INPUT_UNSUPPORTED",advisoryOnly:true,installationApproved:false,evidenceTrust:"Input unavailable; no comparison completed.",changes:[],facts:[],limitations:[{code:"UPDATE_INPUT_UNSUPPORTED"}] };
  }
  process.stdout.write(options.format === "json" ? JSON.stringify(result,null,2)+"\n" : render(result));
  process.exitCode = result.verdict === "block" ? 2 : result.verdict === "review" ? 3 : 0;
}
if (require.main === module) main(process.argv.slice(2)).catch(() => { process.stderr.write("pkgxray changes: invalid invocation; use --help\n"); process.exitCode=3; });
module.exports = { main, readJson, render };

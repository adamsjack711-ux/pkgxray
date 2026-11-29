#!/usr/bin/env node
"use strict";

// Interactive developer setup only. Never echo the key or accept it in argv.
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const { Writable } = require("node:stream");
const target = path.join(os.homedir(), ".config", "pkgxray", "typesafe-api-key");
if (!process.stdin.isTTY) throw new Error("Run in an interactive terminal; the key must not be passed as an argument.");
if (fs.existsSync(target)) { console.log("A key file already exists; leaving it unchanged."); process.exit(0); }
process.stdout.write("Paste your TypeSafe key (hidden), then press Enter: ");
const silent = new Writable({ write(chunk, encoding, callback) { callback(); } });
const rl = require("node:readline").createInterface({ input: process.stdin, output: silent, terminal: true });
rl.on("SIGINT", () => { rl.close(); process.stdout.write("\nCancelled.\n"); process.exitCode = 1; });
rl.question("", value => {
  rl.close();
  const key = value.trim();
  if (!key || key.length > 8192 || /\s/.test(key)) { console.error("\nInvalid key; nothing saved."); process.exitCode = 1; return; }
  fs.mkdirSync(path.dirname(target), { recursive: true, mode: 0o700 });
  fs.writeFileSync(target, key + "\n", { flag: "wx", mode: 0o600 });
  console.log("\nSaved a private key file. The key was not printed or added to shell history.");
});

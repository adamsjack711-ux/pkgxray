"use strict";

const { spawn } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const { TextDecoder } = require("node:util");

// Archive listing validation must not require buffering unlimited output first.
function runCapture(command, args, { timeoutMs = 30000, maxBytes = 8 * 1024 * 1024, maxLines = 20000, strictUtf8 = false, spawnOptions = {} } = {}) {
  // Package-manager scripts can prepend project node_modules/.bin to PATH.
  // Archive inspection and permission normalization must not execute a project
  // binary or inherit loader/tool environment options.
  if(command==="chmod"&&process.platform==="win32")return Promise.reject(new Error("Trusted POSIX permission normalization is unavailable"));
  if (command === "tar" && process.platform === "win32") {
    const root=process.env.SystemRoot;
    if(typeof root!=="string" || !/^[A-Za-z]:[\\/]/.test(root) || path.win32.normalize(root)!==root || path.win32.resolve(root)!==root) {
      return Promise.reject(new Error("Trusted Windows tar path is unavailable"));
    }
    const executable=path.win32.join(root,"System32","tar.exe");
    // Windows paths are case-insensitive: SystemRoot is often `C:\WINDOWS`
    // while realpath reports the on-disk `C:\Windows`. Compare without case;
    // the link checks below still reject redirection.
    const samePath=(a,b)=>a.toLowerCase()===b.toLowerCase();
    try {
      if(!samePath(fs.realpathSync.native(root),root) || !fs.lstatSync(root).isDirectory() || fs.lstatSync(root).isSymbolicLink() ||
        !fs.lstatSync(executable).isFile() || fs.lstatSync(executable).isSymbolicLink() || !samePath(fs.realpathSync.native(executable),executable)) {
        throw new Error("noncanonical Windows tar");
      }
    } catch {return Promise.reject(new Error("Trusted Windows tar path is unavailable"));}
    command=executable;
    spawnOptions={...spawnOptions,env:{SystemRoot:root,WINDIR:root,PATH:path.win32.join(root,"System32"),LANG:"C",LC_ALL:"C"}};
  }
  if ((command === "tar"||command==="chmod") && process.platform !== "win32") {
    command = command==="tar"?"/usr/bin/tar":"/bin/chmod";
    spawnOptions = { ...spawnOptions, env: { PATH: "/usr/bin:/bin", LANG: "C", LC_ALL: "C" } };
  }
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { ...spawnOptions, stdio: ["ignore", "pipe", "pipe"] });
    const chunks = [];
    let bytes = 0;
    let lines = 0;
    let stderr = "";
    let failure;
    let killRequested=false;
    const stop = (error) => {
      if (!failure) failure = error;
      if(killRequested)return;
      killRequested=true;
      // AbortError may arrive before the child closes, including when it ignores
      // the signal option's default SIGTERM. Settle only after close/reaping.
      try { child.kill("SIGKILL"); } catch { /* close/error still owns settlement */ }
      // An unrelated descendant can inherit the pipe write ends. Close our
      // readers on failure so its open descriptors cannot delay child.close.
      // This is direct-child teardown, not process-tree containment.
      child.stdout.destroy();
      child.stderr.destroy();
    };
    const timer = setTimeout(() => stop(new Error(`${command} timed out`)), timeoutMs);
    child.stdout.on("data", (chunk) => {
      if (failure) return;
      bytes += chunk.length;
      for (const byte of chunk) if (byte === 10) lines += 1;
      if (bytes > maxBytes || lines > maxLines) return stop(new Error(`${command} output exceeded resource limit`));
      chunks.push(chunk);
    });
    child.stderr.on("data", (chunk) => { stderr = (stderr + chunk.toString()).slice(-8192); });
    child.on("error", (error) => stop(error));
    child.on("close", (code) => {
      clearTimeout(timer);
      if (failure) reject(failure);
      else if (code !== 0) reject(new Error(`${command} exited with ${code}: ${stderr.trim()}`));
      else {
        const output = Buffer.concat(chunks);
        // Callers validating archive names must not certify a namespace after
        // malformed bytes have silently become replacement characters.
        if (!strictUtf8) resolve(output.toString("utf8"));
        else {
          try {
            // ignoreBOM retains an initial BOM, matching Buffer.toString. This
            // fatal decoder is available throughout the supported Node 18 line.
            resolve(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(output));
          } catch {
            reject(new Error(`${command} output is not valid UTF-8`));
          }
        }
      }
    });
  });
}

module.exports = { runCapture };

"use strict";

const { execFile } = require("node:child_process");
const { isAbsolute } = require("node:path");
const { auditEvidence } = require("../../src/auditor");

function rustEvidence(binary, raw, typosquat) {
  const args = ["engine", "--file", "-", "--format", "json"];
  if (typosquat) args.push("--typosquat");
  // Hosted review is handled by the parent after the static report is selected.
  const env = { ...process.env };
  delete env.TYPESAFE_API_KEY;
  delete env.PKGXRAY_JEV_KEY_FILE;
  return new Promise((resolve) => {
    const child = execFile(binary, args, { env, timeout: 10000, killSignal: "SIGKILL", maxBuffer: 16 * 1024 * 1024 },
      (error, stdout) => {
        if (error) return resolve({ reason: "Rust engine could not finish the evidence audit" });
        try {
          resolve({ report: JSON.parse(stdout) });
        } catch {
          resolve({ reason: "Rust engine returned invalid JSON" });
        }
      });
    // If the child exits before reading the evidence, execFile reports the result.
    child.stdin.on("error", () => {});
    child.stdin.end(raw);
  });
}

async function auditCliEvidence(evidence, raw, options) {
  if (process.env.PKGXRAY_ENGINE !== "rust") return auditEvidence(evidence, options);
  const binary = process.env.PKGXRAY_RUST_BIN;
  let reason;
  if (process.platform !== "darwin" && process.platform !== "linux") {
    reason = "Rust evidence preview is unavailable on this platform";
  } else if (!binary || !isAbsolute(binary)) {
    reason = "set PKGXRAY_RUST_BIN to the absolute path to a trusted pkgxray-rs binary";
  } else if (options.typosquat && options.typosquat !== true) {
    reason = "Rust evidence preview does not support custom typosquat settings";
  }

  if (reason) {
    process.stderr.write(`pkgxray: ${reason}; using the JavaScript engine\n`);
    return auditEvidence(evidence, options);
  }

  // Keep the current engine authoritative until the Rust port targets the
  // merged JavaScript release. Compare with JavaScript's own JSON serialization.
  const candidate = rustEvidence(binary, raw, options.typosquat);
  const reference = auditEvidence(evidence, options);
  const { report, reason: failure } = await candidate;
  if (!failure && JSON.stringify(report) === JSON.stringify(reference)) return report;

  const detail = failure || "Rust report differs from the JavaScript report";
  process.stderr.write(`pkgxray: ${detail}; using the JavaScript engine\n`);
  return reference;
}

module.exports = { auditCliEvidence };

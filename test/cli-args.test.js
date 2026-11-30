"use strict";

// Behaviors of the table-driven argument parser that are easy to lose when the
// tables are edited: refusal of unlisted names, the MCP server-argument
// boundary, and commands with their own fixed rules.
const test = require("node:test");
const assert = require("node:assert/strict");
const { parseArgs } = require("../bin/cli/args");

test("names that are not listed flags are refused, including Object prototype keys", () => {
  for (const name of ["--bogus", "constructor", "__proto__", "toString", "hasOwnProperty"]) {
    assert.throws(() => parseArgs([name]), { message: `Unknown argument: ${name}` });
    assert.throws(() => parseArgs(["guard", "npm:x@1.0.0", name]), { message: `Unknown argument: ${name}` });
  }
  assert.throws(() => parseArgs(["mcp", "--constructor"]), { message: "Unknown mcp argument: --constructor" });
  assert.throws(() => parseArgs(["mcp-proxy", "--bogus"]), { message: "Unknown mcp-proxy argument: --bogus" });
  assert.throws(() => parseArgs(["install", "--bogus"]), { message: "Unsupported install option: --bogus" });
});

test("mcp and mcp-proxy hand everything after the target to the server", () => {
  assert.deepEqual(parseArgs(["mcp", "--pin", "node", "server.js", "--pin", "--format", "x"]).mcpTarget,
    { command: "node", args: ["server.js", "--pin", "--format", "x"] });
  assert.deepEqual(parseArgs(["mcp-proxy", "--timing", "--", "--server-flag", "a"]).mcpTarget,
    { command: "--server-flag", args: ["a"] });
  assert.throws(() => parseArgs(["mcp", "https://x.test", "extra"]), /HTTP MCP target takes no further arguments/);
  assert.throws(() => parseArgs(["mcp", "--sandbox", "https://x.test"]), /stdio targets only/);
  assert.throws(() => parseArgs(["mcp", "--sandbox-read", "/tmp", "node"]), /Sandbox grants require --sandbox/);
});

test("commands with fixed rules keep them", () => {
  assert.equal(parseArgs(["--version", "--bogus"]).command, "version", "arguments after --version are ignored");
  assert.throws(() => parseArgs(["vm-setup", "x"]), /vm-setup takes no arguments/);
  assert.equal(parseArgs(["install"]).project, ".");
  assert.throws(() => parseArgs(["install", "--format", "xml"]), /Unsupported install option: --format/);
  assert.equal(parseArgs(["triage", "--resume"]).lockfilePath, undefined);
  assert.equal(parseArgs(["triage", "package-lock.json", "--resume"]).lockfilePath, "package-lock.json");
  assert.throws(() => parseArgs(["guard", "npm:x@1.0.0", "--vm-profile", "ci"]), /requires vm-scan/);
  assert.throws(() => parseArgs(["--format"]), /--format must be json or markdown/, "a missing value fails validation");
  assert.throws(() => parseArgs(["canary", "npm:x@1.0.0", "--jev-review"]), /supported only for guard and evidence scans/);
});

test("flags that set several fields set all of them", () => {
  assert.deepEqual(
    { ...parseArgs(["guard", "npm:x@1.0.0", "--no-github", "--deep-all", "--archive", "a.tgz", "--integrity", "sha512-x"]) },
    { command: "guard", format: "markdown", file: null, reference: "npm:x@1.0.0", githubMetadata: false, githubDiff: false,
      deep: true, deepAll: true, artifact: { archivePath: "a.tgz", integrity: "sha512-x" } }
  );
});

"use strict";

const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { resolve } = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");

const ROOT = resolve(__dirname, "..");
const pkg = JSON.parse(readFileSync(resolve(ROOT, "package.json"), "utf8"));
const server = JSON.parse(readFileSync(resolve(ROOT, "server.json"), "utf8"));

test("MCP Registry and npm ownership metadata agree", () => {
  assert.equal(pkg.mcpName, server.name);
  assert.equal(server.name, "io.github.adamsjack711-ux/pkgxray");
  const nextPatch = pkg.version.replace(/\.(\d+)$/, (_, patch) => `.${Number(patch) + 1}`);
  assert.ok(server.version === pkg.version || new RegExp(`^${nextPatch.replaceAll(".", "\\.")}-registry\\.[1-9]\\d*$`).test(server.version));
  assert.equal(server.description.length <= 100, true);
  assert.equal(server.repository.id, "1276320499");
  assert.equal(server.packages.length, 1);

  const npmPackage = server.packages[0];
  assert.equal(npmPackage.registryType, "npm");
  assert.equal(npmPackage.registryBaseUrl, "https://registry.npmjs.org");
  assert.equal(npmPackage.identifier, pkg.name);
  assert.equal(npmPackage.version, pkg.version);
  assert.deepEqual(npmPackage.transport, { type: "stdio" });
  assert.deepEqual(npmPackage.packageArguments, [
    { type: "positional", value: "mcp-server" },
  ]);
  assert.ok(pkg.files.includes("server.json"));
});

test("registry launch entry point performs an MCP initialize handshake", () => {
  const request = JSON.stringify({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: { protocolVersion: "2024-11-05" },
  });
  const result = spawnSync(
    process.execPath,
    [resolve(ROOT, "bin", "audit.js"), "mcp-server"],
    {
      cwd: ROOT,
      encoding: "utf8",
      input: `${request}\n`,
    }
  );
  assert.equal(result.status, 0, result.stderr);
  const response = JSON.parse(result.stdout.trim());
  assert.equal(response.id, 1);
  assert.equal(response.result.serverInfo.name, "pkgxray");
  assert.equal(response.result.serverInfo.version, pkg.version);
});

test("registry checklist states the launcher ships in the published release", () => {
  const guide = readFileSync(resolve(ROOT, "docs", "mcp-registry.md"), "utf8");
  // The Registry is in preview and resets data; the doc must stay honest that a
  // live lookup may return nothing and the entry may need re-submission, rather
  // than overclaiming a permanent listing.
  assert.match(guide, /preview/i);
  assert.match(guide, /resets its data/i);
  assert.match(guide, /live lookup can come\s+back empty/i);
  assert.match(guide, /submit the entry again/i);
  assert.match(guide, /Published `pkgxray@\d+\.\d+\.\d+` already carries `mcpName`/);
  assert.match(guide, /mcp-publisher login github/);
  assert.match(guide, /mcp-publisher publish/);
});

test("public setup keeps a pinned README scan and configures the released Rust MCP", () => {
  const readme = readFileSync(resolve(ROOT, "README.md"), "utf8");
  assert.match(readme, /npx --yes pkgxray@\d+\.\d+\.\d+ guard /);

  const mcpGuide = readFileSync(resolve(ROOT, "docs", "mcp.md"), "utf8");
  const example = mcpGuide.match(/```json\s*\n([\s\S]*?)\n```/);
  assert.ok(example, "The MCP guide must include a JSON configuration example");
  const localMcp = JSON.parse(example[1]).mcpServers.pkgxray;
  assert.equal(localMcp.command, "npx");
  assert.deepEqual(localMcp.args, ["--yes", "--ignore-scripts", "--package=pkgxray@1.6.0", "--", "pkgxray-mcp"]);
  assert.equal(localMcp.env.PKGXRAY_MCP_ALLOWED_ROOTS, "/absolute/path/to/project");
  assert.match(mcpGuide, /On Windows, use `pkgxray@1\.5\.3`/);
});

test("registry advertises the deployed public Streamable HTTP endpoint", () => {
  assert.deepEqual(server.remotes, [{ type: "streamable-http", url: "https://mcp.pkgxray.ca/mcp" }]);
});

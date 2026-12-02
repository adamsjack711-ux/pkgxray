import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { createRequire } from "node:module";
import { fixture } from "./fixture.mjs";
import { securityScenarios } from "./security-scenarios.mjs";
import {
  PROTOCOL, canonicalRequest, canonicalResponse, signHmac, verifyHmac, readBounded
} from "../src/protocol.js";

const require = createRequire(import.meta.url);
const { runRemoteSandbox } = require("../../../src/remote-sandbox-client.js");
const hash = bytes => crypto.createHash("sha256").update(bytes).digest("hex");
const endpoint = new URL(process.env.PKGXRAY_STAGING_URL || "https://resolver-staging.pkgxray.ca/v1/resolve");
// Keep this destructive-fixture test explicitly restricted to the staging host.
assert.equal(endpoint.href, "https://resolver-staging.pkgxray.ca/v1/resolve", "use the dedicated staging endpoint");
const tokenFile = process.env.PKGXRAY_STAGING_TOKEN_FILE;
assert.ok(tokenFile, "Set PKGXRAY_STAGING_TOKEN_FILE to the staging-only secret file");
const token = (await fs.readFile(tokenFile, "utf8")).trim();
assert.ok(Buffer.byteLength(token) >= 32, "staging secret must contain at least 32 bytes");
const scannerBuildId = hash(await fs.readFile(new URL("../../../src/remote-sandbox-client.js", import.meta.url)));
const policySha256 = hash("pkgxray-staging-security-tests-v1");
const root = await fs.mkdtemp(path.join(process.cwd(), ".staging-smoke-"));
const report = { startedAt: new Date().toISOString(), endpoint: endpoint.href, scannerBuildId, policySha256,
  node: process.version, checks: [], images: [], status: "running" };

async function check(name, run) {
  const started = Date.now();
  try {
    await run();
    report.checks.push({ name, status: "passed", durationMs: Date.now() - started });
    console.log(`PASS ${name}`);
  } catch (error) {
    report.checks.push({ name, status: "failed", durationMs: Date.now() - started, error: String(error.message).slice(0, 1000) });
    throw error;
  }
}

async function requestFor(artifact, overrides = {}) {
  const body = await fs.readFile(artifact.archive);
  const binding = { requestId: crypto.randomUUID(), timestamp: Date.now(), contentLength: body.length,
    artifactSha256: artifact.sha256, scannerBuildId, policySha256, scenarioVersion: "npm-install-v2", ...overrides };
  const headers = {
    "content-type": "application/vnd.pkgxray.artifact+gzip", "content-length": String(binding.contentLength),
    "x-pkgxray-protocol": PROTOCOL, "x-pkgxray-request-id": binding.requestId,
    "x-pkgxray-timestamp": String(binding.timestamp), "x-pkgxray-artifact-sha256": binding.artifactSha256,
    "x-pkgxray-scanner-build": binding.scannerBuildId, "x-pkgxray-policy-sha256": binding.policySha256,
    "x-pkgxray-scenario-version": binding.scenarioVersion,
    "x-pkgxray-signature": await signHmac(token, canonicalRequest(binding))
  };
  return { binding, body, headers };
}

async function send(value, headerOverrides = {}) {
  const response = await fetch(endpoint, { method: "POST", redirect: "error", signal: AbortSignal.timeout(120_000),
    headers: { ...value.headers, ...headerOverrides }, body: value.body });
  const body = Buffer.from(await readBounded(response.body));
  return { status: response.status, headers: response.headers, body };
}

async function authenticated(response, requestId) {
  assert.equal(response.headers.get("x-pkgxray-protocol"), PROTOCOL);
  assert.equal(response.headers.get("cache-control"), "no-store");
  assert.equal(await verifyHmac(token, canonicalResponse({ requestId, status: response.status,
    bodySha256: hash(response.body) }), response.headers.get("x-pkgxray-response-signature")), true,
  "response status, request ID and exact bytes must be authenticated");
  const value = JSON.parse(response.body.toString("utf8"));
  assert.equal(value.requestId, requestId);
  return value;
}

function clientOptions(artifact) {
  return { url: endpoint.href, token, archivePath: artifact.archive, artifactSha256: artifact.sha256,
    scannerBuildId, policySha256, timeoutMs: 120_000 };
}

try {
  const benign = await fixture(root, "admission", { postinstall: "node probe.js" }, { "probe.js": securityScenarios[0].code });
  await check("method and route restrictions", async () => {
    for (const [url, status] of [[endpoint, 405], [new URL("/not-a-route", endpoint), 404]]) {
      const response = await fetch(url, { redirect: "error", signal: AbortSignal.timeout(15_000) });
      assert.equal(response.status, status); await response.body?.cancel();
    }
  });
  await check("missing and invalid signatures rejected", async () => {
    const request = await requestFor(benign);
    for (const signature of ["", "0".repeat(64)]) {
      assert.equal((await send(request, { "x-pkgxray-signature": signature })).status, 401);
    }
  });
  await check("request binding tampering rejected", async () => {
    const request = await requestFor(benign);
    assert.equal((await send(request, { "x-pkgxray-policy-sha256": "f".repeat(64) })).status, 401);
  });
  await check("stale timestamps and unsupported scenarios rejected", async () => {
    assert.equal((await send(await requestFor(benign, { timestamp: Date.now() - 600_000 }))).status, 400);
    assert.equal((await send(await requestFor(benign, { scenarioVersion: "arbitrary-command" }))).status, 400);
  });

  const original = await requestFor(benign);
  let originalResponse;
  await check("live signed benign execution", async () => {
    originalResponse = await send(original);
    assert.equal(originalResponse.status, 200);
    const value = await authenticated(originalResponse, original.binding.requestId);
    for (const key of ["artifactSha256", "scannerBuildId", "policySha256", "scenarioVersion"]) {
      assert.equal(value.binding[key], original.binding[key]);
    }
    assert.equal(value.behavioral.isolation, "remote-vm");
    assert.equal(value.behavioral.netConfined, true);
    assert.equal(value.behavioral.resourceLimited, true);
    assert.ok(value.binding.sandboxImage);
    report.images.push(value.binding.sandboxImage);
    securityScenarios[0].check(value.behavioral);
  });
  await check("request replay rejected", async () => {
    const replay = await send(original);
    await authenticated(replay, original.binding.requestId);
    assert.equal(replay.status, 409);
  });
  await check("old signed response rejected by real client", async () => {
    await assert.rejects(runRemoteSandbox({ ...clientOptions(benign), fetch: async () =>
      new Response(originalResponse.body, { status: 200, headers: originalResponse.headers }) }), /signature/);
  });
  await check("live response cannot be modified without invalidating signature", async () => {
    const signature = originalResponse.headers.get("x-pkgxray-response-signature");
    for (const change of [{ status: 201, body: originalResponse.body },
      { status: 200, body: Buffer.concat([originalResponse.body, Buffer.from(" ")]) }]) {
      assert.equal(await verifyHmac(token, canonicalResponse({ requestId: original.binding.requestId,
        status: change.status, bodySha256: hash(change.body) }), signature), false);
    }
  });
  await check("authenticated rate limit enforced without new executions", async () => {
    for (let i = 0; i < 20; i++) {
      // Reuse the claimed ID: admitted requests are rejected by the DO and
      // never allocate additional containers while testing the edge limiter.
      const response = await send(original);
      await authenticated(response, original.binding.requestId);
      if (response.status === 429) return;
      assert.equal(response.status, 409);
    }
    assert.fail("rate limiter never rejected the bounded replay burst");
  });
  for (let left = 65; left > 0; left -= 15) {
    console.log(`Waiting for rate-limit window (${left}s remaining)`);
    await delay(Math.min(left, 15) * 1000);
  }

  await check("artifact digest mismatch rejected", async () => {
    const request = await requestFor(benign, { artifactSha256: "0".repeat(64) });
    const response = await send(request);
    const value = await authenticated(response, request.binding.requestId);
    assert.equal(response.status, 422); assert.match(value.error, /digest/);
  });
  await delay(7000);
  await check("archive symlink escape rejected", async () => {
    const linked = await fixture(root, "linked", {}, { escape: { symlink: "/etc/passwd" } });
    const request = await requestFor(linked);
    const response = await send(request);
    await authenticated(response, request.binding.requestId);
    assert.equal(response.status, 422);
  });
  for (const scenario of securityScenarios) {
    await delay(7000);
    await check(`sandbox ${scenario.name}`, async () => {
      const artifact = await fixture(root, scenario.name, { postinstall: "node probe.js" }, { "probe.js": scenario.code });
      // Exercise the production client's DNS-bound transport and verification.
      const behavior = await runRemoteSandbox(clientOptions(artifact));
      assert.equal(behavior.remoteEvidence.authenticated, true);
      scenario.check(behavior);
      report.images.push(behavior.remoteEvidence.sandboxImage);
    });
  }
  report.status = "passed";
} catch (error) {
  report.status = "failed";
  console.error(`Staging security check failed: ${String(error.message).slice(0, 1000)}`);
  process.exitCode = 1;
} finally {
  report.finishedAt = new Date().toISOString();
  report.images = [...new Set(report.images)];
  await fs.writeFile("staging-results.json", JSON.stringify(report, null, 2) + "\n", { mode: 0o600 });
  await fs.rm(root, { recursive: true, force: true });
  console.log(`Staging ${report.status}; ${report.checks.filter(item => item.status === "passed").length} checks passed. Report: staging-results.json`);
}

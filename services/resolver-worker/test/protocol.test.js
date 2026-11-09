import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";
import {
  PROTOCOL,
  ROUTE,
  canonicalRequest,
  canonicalResponse,
  enforceExactStreamLength,
  parseRequestHeaders,
  readBounded,
  signHmac,
  signedJson,
  verifyHmac
} from "../src/protocol.js";

const TOKEN = "worker-protocol-test-token-over-thirty-two-bytes";
const NOW = 1_800_000_000_000;

function requestValue(overrides = {}) {
  return {
    requestId: "123e4567-e89b-12d3-a456-426614174000",
    timestamp: NOW,
    contentLength: 1234,
    artifactSha256: "a".repeat(64),
    scannerBuildId: "b".repeat(64),
    policySha256: "c".repeat(64),
    scenarioVersion: "npm-install-v1",
    ...overrides
  };
}

function headersFor(value) {
  return new Headers({
    "content-length": String(value.contentLength),
    "x-pkgxray-protocol": PROTOCOL,
    "x-pkgxray-request-id": value.requestId,
    "x-pkgxray-timestamp": String(value.timestamp),
    "x-pkgxray-artifact-sha256": value.artifactSha256,
    "x-pkgxray-scanner-build": value.scannerBuildId,
    "x-pkgxray-policy-sha256": value.policySha256,
    "x-pkgxray-scenario-version": value.scenarioVersion
  });
}

test("request parser accepts only a fresh, bounded, fully bound request", () => {
  const value = requestValue();
  assert.deepEqual(parseRequestHeaders(headersFor(value), NOW), value);
  assert.throws(() => parseRequestHeaders(headersFor({ ...value, timestamp: NOW - 400_000 }), NOW), /stale/);
  assert.throws(() => parseRequestHeaders(headersFor({ ...value, contentLength: 70 * 1024 * 1024 }), NOW), /content length/);
  assert.throws(() => parseRequestHeaders(headersFor({ ...value, scenarioVersion: "arbitrary-command" }), NOW), /unsupported/);
});

test("request HMAC is bound to every security-relevant field", async () => {
  const value = requestValue();
  const canonical = canonicalRequest(value);
  const signature = await signHmac(TOKEN, canonical);
  assert.equal(await verifyHmac(TOKEN, canonical, signature), true);
  assert.equal(await verifyHmac(TOKEN, canonicalRequest({ ...value, policySha256: "d".repeat(64) }), signature), false);
  assert.equal(await verifyHmac(TOKEN, canonical, "0".repeat(64)), false);
  assert.match(canonical, new RegExp(`^${PROTOCOL}\\nPOST\\n${ROUTE}`));
});

test("artifact stream stops at the authenticated content length", async () => {
  const body = value => new Blob([value]).stream();
  const exact = await readBounded(enforceExactStreamLength(body("test"), 4));
  assert.equal(Buffer.from(exact).toString("utf8"), "test");

  await assert.rejects(
    readBounded(enforceExactStreamLength(body("oversized"), 4)),
    /exceeds its authenticated content length/
  );
  await assert.rejects(
    readBounded(enforceExactStreamLength(body("short"), 6)),
    /does not match its authenticated content length/
  );
});

test("signed JSON authenticates status, request and exact response bytes", async () => {
  const requestId = requestValue().requestId;
  const response = await signedJson(TOKEN, requestId, 422, { error: "denied" });
  const body = new Uint8Array(await response.arrayBuffer());
  const bodySha256 = crypto.createHash("sha256").update(body).digest("hex");
  const signature = response.headers.get("x-pkgxray-response-signature");
  assert.equal(await verifyHmac(TOKEN, canonicalResponse({ requestId, status: 422, bodySha256 }), signature), true);
  assert.equal(await verifyHmac(TOKEN, canonicalResponse({ requestId, status: 200, bodySha256 }), signature), false);
});

"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { PassThrough } = require("node:stream");
const test = require("node:test");
const {
  PROTOCOL,
  canonicalResponse,
  normalizeResolverUrl,
  resolverEndpoint,
  runRemoteSandbox
} = require("../src/remote-sandbox-client");

const TOKEN = "resolver-test-token-which-is-at-least-32-bytes-long";
const BUILD = "b".repeat(64);
const POLICY = "c".repeat(64);

function digest(bytes) {
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

async function archiveFixture(t, bytes = Buffer.from("fixture artifact")) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-remote-"));
  const archivePath = path.join(root, "package.tgz");
  await fs.writeFile(archivePath, bytes);
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  return archivePath;
}

function signedResponse(request, bodyValue, status = 200, token = TOKEN) {
  const body = Buffer.from(JSON.stringify(bodyValue));
  const requestId = request.headers.get("x-pkgxray-request-id");
  const bodySha256 = crypto.createHash("sha256").update(body).digest("hex");
  const signature = crypto.createHmac("sha256", token)
    .update(canonicalResponse({ requestId, status, bodySha256 })).digest("hex");
  return new Response(body, {
    status,
    headers: { "content-type": "application/json", "x-pkgxray-response-signature": signature }
  });
}

function payloadFor(request, overrides = {}) {
  const requestId = request.headers.get("x-pkgxray-request-id");
  return {
    schemaVersion: 1,
    requestId,
    binding: {
      artifactSha256: request.headers.get("x-pkgxray-artifact-sha256"),
      scannerBuildId: BUILD,
      policySha256: POLICY,
      scenarioVersion: "npm-install-v2",
      sandboxImage: "pkgxray-resolver@sha256:fixture"
    },
    behavioral: {
      isolation: "remote-vm",
      netConfined: true,
      resourceLimited: true,
      verdict: "not-observed",
      findings: [],
      executed: { ran: [], importPhase: { attempted: true, exitCode: 0, timedOut: false } }
    },
    ...overrides
  };
}

test("remote resolver uploads the exact archive with authenticated scan bindings", async t => {
  const bytes = Buffer.from("exact tgz bytes");
  const artifactSha256 = digest(bytes);
  const archivePath = await archiveFixture(t, bytes);
  let captured;
  const behavioral = await runRemoteSandbox({
    url: "https://resolver.example/v1/resolve",
    token: TOKEN,
    archivePath,
    artifactSha256,
    scannerBuildId: BUILD,
    policySha256: POLICY,
    fetch: async (url, init) => {
      const chunks = [];
      for await (const chunk of init.body) chunks.push(Buffer.from(chunk));
      captured = { url: String(url), init, body: Buffer.concat(chunks) };
      return signedResponse(new Request(url, { headers: init.headers }), payloadFor(new Request(url, { headers: init.headers })));
    }
  });
  assert.equal(captured.url, "https://resolver.example/v1/resolve");
  assert.equal(captured.init.redirect, "error");
  assert.equal(captured.init.headers["content-length"], String(bytes.length));
  assert.equal(captured.init.headers["x-pkgxray-protocol"], PROTOCOL);
  assert.equal(captured.init.headers["x-pkgxray-artifact-sha256"], artifactSha256);
  assert.ok(/^[a-f0-9]{64}$/.test(captured.init.headers["x-pkgxray-signature"]));
  assert.deepEqual(captured.body, bytes);
  assert.equal(behavioral.remoteEvidence.authenticated, true);
});

test("remote resolver production transport streams the archive through its validated socket", async t => {
  const bytes = Buffer.from("production transport tgz bytes");
  const artifactSha256 = digest(bytes);
  const archivePath = await archiveFixture(t, bytes);
  let uploaded;
  let lookups = 0;
  const transport = {
    request(url, options, callback) {
      const request = new PassThrough();
      const chunks = [];
      request.on("data", chunk => chunks.push(Buffer.from(chunk)));
      request.on("finish", () => {
        options.lookup("resolver.example", { all: true }, async (error) => {
          if (error) return request.emit("error", error);
          uploaded = Buffer.concat(chunks);
          const requestView = new Request(url, { headers: options.headers });
          const webResponse = signedResponse(requestView, payloadFor(requestView));
          const response = new PassThrough();
          response.statusCode = webResponse.status;
          response.headers = Object.fromEntries(webResponse.headers);
          callback(response);
          response.end(Buffer.from(await webResponse.arrayBuffer()));
        });
      });
      return request;
    }
  };

  const result = await runRemoteSandbox({
    url: "https://resolver.example/v1/resolve",
    token: TOKEN,
    archivePath,
    artifactSha256,
    scannerBuildId: BUILD,
    policySha256: POLICY,
    transport,
    lookup: (_host, _options, callback) => {
      lookups += 1;
      callback(null, [{ address: "8.8.8.8", family: 4 }]);
    }
  });
  assert.deepEqual(uploaded, bytes);
  assert.equal(lookups, 1);
  assert.equal(result.remoteEvidence.authenticated, true);
});

test("remote resolver rejects unsigned, tampered and mismatched responses", async t => {
  const archivePath = await archiveFixture(t);
  const artifactSha256 = digest(Buffer.from("fixture artifact"));
  const common = { url: "https://resolver.example", token: TOKEN, archivePath,
    artifactSha256, scannerBuildId: BUILD, policySha256: POLICY };

  await assert.rejects(runRemoteSandbox({ ...common, fetch: async () => new Response("{}") }), /signature/);
  await assert.rejects(runRemoteSandbox({ ...common, fetch: async (url, init) => {
    const request = new Request(url, { headers: init.headers });
    const payload = payloadFor(request);
    payload.binding.artifactSha256 = "d".repeat(64);
    return signedResponse(request, payload);
  } }), /binding/);
});

test("remote resolver rejects unsafe endpoints and oversized inputs", async t => {
  assert.throws(() => normalizeResolverUrl("http://resolver.example"), /HTTPS/);
  assert.throws(() => normalizeResolverUrl("https://127.0.0.1/v1/resolve"), /public DNS/);
  assert.throws(() => normalizeResolverUrl("https://resolver.example/other"), /path/);

  const archivePath = await archiveFixture(t, Buffer.alloc(32));
  await assert.rejects(runRemoteSandbox({
    url: "https://resolver.example",
    token: TOKEN,
    archivePath,
    artifactSha256: digest(Buffer.alloc(32)),
    scannerBuildId: BUILD,
    policySha256: POLICY,
    maxArtifactBytes: 16,
    fetch: async () => { throw new Error("must not fetch"); }
  }), /size limit/);
});

test("remote resolver binds public-address validation to the socket lookup", async () => {
  for (const addresses of [["127.0.0.1"], ["169.254.169.254"], ["8.8.8.8", "10.0.0.1"]]) {
    const endpoint = resolverEndpoint("https://resolver.example/v1/resolve", (_host, _options, callback) => {
      callback(null, addresses.map(address => ({ address, family: 4 })));
    });
    await assert.rejects(new Promise((resolve, reject) => {
      endpoint.lookup("resolver.example", { all: true }, (error, records) => error ? reject(error) : resolve(records));
    }), /non-public/);
  }

  const records = [{ address: "8.8.8.8", family: 4 }];
  let lookups = 0;
  const endpoint = resolverEndpoint("https://resolver.example/v1/resolve", (_host, _options, callback) => {
    lookups += 1;
    callback(null, records);
  });
  const resolved = await new Promise((resolve, reject) => {
    endpoint.lookup("resolver.example", { all: true }, (error, value) => error ? reject(error) : resolve(value));
  });
  assert.deepEqual(resolved, records);
  assert.equal(lookups, 1);
});

test("remote resolver refuses an archive whose bytes do not match the scanned digest", async t => {
  const archivePath = await archiveFixture(t);
  let fetched = false;
  await assert.rejects(runRemoteSandbox({
    url: "https://resolver.example",
    token: TOKEN,
    archivePath,
    artifactSha256: "a".repeat(64),
    scannerBuildId: BUILD,
    policySha256: POLICY,
    fetch: async () => { fetched = true; }
  }), /does not match/);
  assert.equal(fetched, false);
});

test("resolve CLI accepts a resolver URL without accepting a token flag", () => {
  const { parseArgs } = require("../bin/audit");
  const options = parseArgs(["resolve", "npm:demo@1.0.0", "--resolver-url", "https://resolver.example/v1/resolve"]);
  assert.equal(options.resolverUrl, "https://resolver.example/v1/resolve");
  assert.throws(() => parseArgs(["resolve", "npm:demo@1.0.0", "--resolver-token", "secret"]), /Unknown argument/);
});

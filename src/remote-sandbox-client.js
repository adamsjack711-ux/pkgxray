"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const https = require("node:https");
const { createUpstreamPolicy } = require("./cache-upstream-policy");

const PROTOCOL = "pkgxray-resolver-v1";
const DEFAULT_SCENARIO_VERSION = "npm-install-v2";
const DEFAULT_TIMEOUT_MS = 90_000;
const MAX_ARTIFACT_BYTES = 64 * 1024 * 1024;
const MAX_RESPONSE_BYTES = 1024 * 1024;

function requireHexSha256(value, label) {
  if (!/^[a-f0-9]{64}$/.test(String(value || ""))) {
    throw new Error(`${label} must be a lowercase SHA-256 hex digest`);
  }
  return String(value);
}

function normalizeResolverUrl(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new Error("Resolver URL is invalid");
  }
  if (url.protocol !== "https:") throw new Error("Resolver URL must use HTTPS");
  if (url.username || url.password) throw new Error("Resolver URL must not contain credentials");
  if (url.search || url.hash) throw new Error("Resolver URL must not contain a query or fragment");
  if (url.port && url.port !== "443") throw new Error("Resolver URL must use the default HTTPS port");

  const hostname = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (hostname === "localhost" || hostname.endsWith(".localhost") || hostname.endsWith(".local") ||
      /^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname) || hostname.includes(":")) {
    throw new Error("Resolver URL must use a public DNS hostname");
  }
  if (url.pathname === "/" || url.pathname === "") url.pathname = "/v1/resolve";
  if (url.pathname !== "/v1/resolve") throw new Error("Resolver URL path must be /v1/resolve");
  return url;
}

function resolverEndpoint(value, lookup) {
  const url = normalizeResolverUrl(value);
  // Return the DNS validator as the socket's lookup function. This keeps the
  // address we checked and the address we connect to identical, so a hostname
  // cannot pass a preflight lookup and then rebind to loopback or RFC1918 space.
  return createUpstreamPolicy(url.origin, { lookup })(url);
}

function postArtifact({ url, headers, archivePath, signal, lookup, transport = https }) {
  const endpoint = resolverEndpoint(url, lookup);
  return new Promise((resolve, reject) => {
    let settled = false;
    let request;
    const body = fs.createReadStream(archivePath);
    const finish = (error, response) => {
      if (settled) {
        if (response?.destroy) response.destroy();
        return;
      }
      settled = true;
      body.removeListener("error", fail);
      request?.removeListener("error", fail);
      if (error) {
        body.destroy();
        request?.destroy();
        reject(error);
      } else {
        resolve(response);
      }
    };
    const fail = error => finish(error);
    try {
      request = transport.request(endpoint.url, {
        method: "POST",
        headers,
        lookup: endpoint.lookup,
        agent: false,
        signal
      }, response => finish(null, response));
      request.on("error", fail);
      body.on("error", fail);
      body.pipe(request);
    } catch (error) {
      finish(error);
    }
  });
}

function headerValue(headers, name) {
  return typeof headers?.get === "function" ? headers.get(name) : headers?.[name.toLowerCase()];
}

function requireToken(token) {
  if (typeof token !== "string" || Buffer.byteLength(token) < 32) {
    throw new Error("Resolver token must contain at least 32 bytes");
  }
  return token;
}

function canonicalRequest({ pathname, requestId, timestamp, contentLength, artifactSha256,
  scannerBuildId, policySha256, scenarioVersion }) {
  return [
    PROTOCOL,
    "POST",
    pathname,
    requestId,
    String(timestamp),
    String(contentLength),
    artifactSha256,
    scannerBuildId,
    policySha256,
    scenarioVersion
  ].join("\n");
}

function canonicalResponse({ requestId, status, bodySha256 }) {
  return [PROTOCOL, requestId, String(status), bodySha256].join("\n");
}

function sign(token, value) {
  return crypto.createHmac("sha256", token).update(value).digest("hex");
}

function signaturesEqual(expected, actual) {
  if (!/^[a-f0-9]{64}$/.test(String(actual || ""))) return false;
  const left = Buffer.from(expected, "hex");
  const right = Buffer.from(actual, "hex");
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}

async function readBoundedResponse(response, limit = MAX_RESPONSE_BYTES) {
  const declared = Number(headerValue(response.headers, "content-length"));
  if (Number.isFinite(declared) && declared > limit) throw new Error("Resolver response exceeds size limit");
  const chunks = [];
  let total = 0;
  // Fetch responses expose an async-iterable `body`; Node's IncomingMessage is
  // itself the async iterable. Supporting both keeps the injected test client
  // and the DNS-bound production transport on the same verification path.
  const source = response.body || response;
  if (!source || typeof source[Symbol.asyncIterator] !== "function") return Buffer.alloc(0);
  for await (const raw of source) {
    const chunk = Buffer.from(raw);
    total += chunk.length;
    if (total > limit) throw new Error("Resolver response exceeds size limit");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, total);
}

async function hashFileSha256(file, limit) {
  const hash = crypto.createHash("sha256");
  let total = 0;
  for await (const chunk of fs.createReadStream(file)) {
    total += chunk.length;
    if (total > limit) throw new Error("Remote sandbox artifact exceeds size limit");
    hash.update(chunk);
  }
  return { bytes: total, sha256: hash.digest("hex") };
}

function verifyBinding(payload, expected) {
  const binding = payload?.binding;
  if (!binding || binding.artifactSha256 !== expected.artifactSha256 ||
      binding.scannerBuildId !== expected.scannerBuildId ||
      binding.policySha256 !== expected.policySha256 ||
      binding.scenarioVersion !== expected.scenarioVersion) {
    throw new Error("Resolver response evidence binding does not match this scan");
  }
  if (payload.requestId !== expected.requestId) throw new Error("Resolver response request ID mismatch");
  if (!binding.sandboxImage || typeof binding.sandboxImage !== "string") {
    throw new Error("Resolver response omitted the sandbox image identity");
  }
  const behavioral = payload.behavioral;
  if (!behavioral || behavioral.isolation !== "remote-vm" || behavioral.netConfined !== true ||
      behavioral.resourceLimited !== true) {
    throw new Error("Resolver response does not prove required sandbox isolation");
  }
  return behavioral;
}

async function runRemoteSandbox(options) {
  const url = normalizeResolverUrl(options.url);
  const token = requireToken(options.token);
  const artifactSha256 = requireHexSha256(options.artifactSha256, "Artifact identity");
  const scannerBuildId = requireHexSha256(options.scannerBuildId, "Scanner build identity");
  const policySha256 = requireHexSha256(options.policySha256, "Policy identity");
  const scenarioVersion = options.scenarioVersion || DEFAULT_SCENARIO_VERSION;
  if (!/^[a-z0-9][a-z0-9._-]{0,63}$/i.test(scenarioVersion)) throw new Error("Scenario version is invalid");

  const stat = await fs.promises.lstat(options.archivePath);
  if (!stat.isFile()) throw new Error("Remote sandbox artifact must be a regular file");
  const maxArtifactBytes = options.maxArtifactBytes || MAX_ARTIFACT_BYTES;
  if (stat.size <= 0 || stat.size > maxArtifactBytes) {
    throw new Error("Remote sandbox artifact exceeds size limit");
  }
  const verified = await hashFileSha256(options.archivePath, maxArtifactBytes);
  if (verified.bytes !== stat.size) throw new Error("Remote sandbox artifact changed while being read");
  if (verified.sha256 !== artifactSha256) throw new Error("Remote sandbox artifact does not match the scanned SHA-256");

  const requestId = crypto.randomUUID();
  const timestamp = Date.now();
  const requestBinding = {
    pathname: url.pathname,
    requestId,
    timestamp,
    contentLength: stat.size,
    artifactSha256,
    scannerBuildId,
    policySha256,
    scenarioVersion
  };
  const signature = sign(token, canonicalRequest(requestBinding));
  const controller = new AbortController();
  const timeoutMs = Math.min(Math.max(Number(options.timeoutMs) || DEFAULT_TIMEOUT_MS, 1_000), 120_000);
  const timer = setTimeout(() => controller.abort(new Error("Resolver request timed out")), timeoutMs);
  timer.unref?.();

  let response;
  try {
    const headers = {
      "content-type": "application/vnd.pkgxray.artifact+gzip",
      "content-length": String(stat.size),
      "x-pkgxray-protocol": PROTOCOL,
      "x-pkgxray-request-id": requestId,
      "x-pkgxray-timestamp": String(timestamp),
      "x-pkgxray-artifact-sha256": artifactSha256,
      "x-pkgxray-scanner-build": scannerBuildId,
      "x-pkgxray-policy-sha256": policySha256,
      "x-pkgxray-scenario-version": scenarioVersion,
      "x-pkgxray-signature": signature
    };
    if (options.fetch) {
      response = await options.fetch(url, {
        method: "POST",
        redirect: "error",
        signal: controller.signal,
        headers,
        body: fs.createReadStream(options.archivePath),
        duplex: "half"
      });
    } else {
      response = await postArtifact({
        url,
        headers,
        archivePath: options.archivePath,
        signal: controller.signal,
        lookup: options.lookup,
        transport: options.transport
      });
    }
  } catch (error) {
    clearTimeout(timer);
    if (controller.signal.aborted) throw new Error("Resolver request timed out");
    throw error;
  }

  let body;
  try {
    body = await readBoundedResponse(response, options.maxResponseBytes || MAX_RESPONSE_BYTES);
  } catch (error) {
    if (controller.signal.aborted) throw new Error("Resolver request timed out");
    throw error;
  } finally {
    clearTimeout(timer);
  }
  const bodySha256 = crypto.createHash("sha256").update(body).digest("hex");
  const status = response.status ?? response.statusCode;
  const responseSignature = headerValue(response.headers, "x-pkgxray-response-signature");
  const expectedSignature = sign(token, canonicalResponse({ requestId, status, bodySha256 }));
  if (!signaturesEqual(expectedSignature, responseSignature)) {
    throw new Error("Resolver response signature is missing or invalid");
  }

  let payload;
  try {
    payload = JSON.parse(body.toString("utf8"));
  } catch {
    throw new Error("Resolver returned invalid JSON");
  }
  const ok = response.ok ?? (status >= 200 && status < 300);
  if (!ok) throw new Error(`Resolver rejected execution: ${payload?.error || `HTTP ${status}`}`);

  const behavioral = verifyBinding(payload, { ...requestBinding, requestId });
  return {
    ...behavioral,
    remoteEvidence: {
      protocol: PROTOCOL,
      requestId,
      artifactSha256,
      scannerBuildId,
      policySha256,
      scenarioVersion,
      sandboxImage: payload.binding.sandboxImage,
      authenticated: true
    }
  };
}

function createRemoteSandboxRunner(options) {
  return async function remoteSandboxRunner(run) {
    const archivePath = run.archivePath || `${run.stagedPath}.tgz`;
    return runRemoteSandbox({
      ...options,
      archivePath,
      artifactSha256: run.artifactSha256,
      scannerBuildId: run.scannerBuildId,
      policySha256: run.policySha256,
      scenarioVersion: run.scenarioVersion,
      timeoutMs: options.timeoutMs || run.timeoutMs
    });
  };
}

module.exports = {
  PROTOCOL,
  DEFAULT_SCENARIO_VERSION,
  DEFAULT_TIMEOUT_MS,
  MAX_ARTIFACT_BYTES,
  MAX_RESPONSE_BYTES,
  hashFileSha256,
  canonicalRequest,
  canonicalResponse,
  normalizeResolverUrl,
  resolverEndpoint,
  runRemoteSandbox,
  createRemoteSandboxRunner
};

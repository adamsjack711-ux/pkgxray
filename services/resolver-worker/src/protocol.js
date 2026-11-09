export const PROTOCOL = "pkgxray-resolver-v1";
export const ROUTE = "/v1/resolve";
export const MAX_ARTIFACT_BYTES = 64 * 1024 * 1024;
export const MAX_RESPONSE_BYTES = 1024 * 1024;
export const MAX_CLOCK_SKEW_MS = 5 * 60 * 1000;
export const SCENARIOS = new Set(["npm-install-v1"]);

const encoder = new TextEncoder();

export function canonicalRequest(value) {
  return [
    PROTOCOL,
    "POST",
    ROUTE,
    value.requestId,
    String(value.timestamp),
    String(value.contentLength),
    value.artifactSha256,
    value.scannerBuildId,
    value.policySha256,
    value.scenarioVersion
  ].join("\n");
}

export function canonicalResponse(value) {
  return [PROTOCOL, value.requestId, String(value.status), value.bodySha256].join("\n");
}

function validToken(token) {
  return typeof token === "string" && encoder.encode(token).byteLength >= 32;
}

function validSha(value) {
  return /^[a-f0-9]{64}$/.test(String(value || ""));
}

function validRequestId(value) {
  return /^[a-f0-9-]{36}$/.test(String(value || ""));
}

function fromHex(value) {
  if (!/^[a-f0-9]{64}$/.test(String(value || ""))) return null;
  return Uint8Array.from(value.match(/../g), pair => Number.parseInt(pair, 16));
}

function toHex(bytes) {
  return [...new Uint8Array(bytes)].map(byte => byte.toString(16).padStart(2, "0")).join("");
}

async function hmacKey(token, usages) {
  if (!validToken(token)) throw new Error("Resolver authentication secret is not configured safely");
  return crypto.subtle.importKey("raw", encoder.encode(token), { name: "HMAC", hash: "SHA-256" }, false, usages);
}

export async function verifyHmac(token, value, supplied) {
  const signature = fromHex(supplied);
  if (!signature) return false;
  const key = await hmacKey(token, ["verify"]);
  return crypto.subtle.verify("HMAC", key, signature, encoder.encode(value));
}

export async function signHmac(token, value) {
  const key = await hmacKey(token, ["sign"]);
  return toHex(await crypto.subtle.sign("HMAC", key, encoder.encode(value)));
}

export async function sha256Hex(bytes) {
  return toHex(await crypto.subtle.digest("SHA-256", bytes));
}

export function parseRequestHeaders(headers, now = Date.now()) {
  if (headers.get("x-pkgxray-protocol") !== PROTOCOL) throw new Error("Unsupported resolver protocol");
  const contentLength = Number(headers.get("content-length"));
  if (!Number.isSafeInteger(contentLength) || contentLength <= 0 || contentLength > MAX_ARTIFACT_BYTES) {
    throw new Error("Artifact content length is missing or outside the allowed range");
  }
  const value = {
    requestId: headers.get("x-pkgxray-request-id"),
    timestamp: Number(headers.get("x-pkgxray-timestamp")),
    contentLength,
    artifactSha256: headers.get("x-pkgxray-artifact-sha256"),
    scannerBuildId: headers.get("x-pkgxray-scanner-build"),
    policySha256: headers.get("x-pkgxray-policy-sha256"),
    scenarioVersion: headers.get("x-pkgxray-scenario-version")
  };
  if (!validRequestId(value.requestId)) throw new Error("Request ID is invalid");
  if (!Number.isSafeInteger(value.timestamp) || Math.abs(now - value.timestamp) > MAX_CLOCK_SKEW_MS) {
    throw new Error("Request timestamp is stale or invalid");
  }
  if (![value.artifactSha256, value.scannerBuildId, value.policySha256].every(validSha)) {
    throw new Error("Request evidence binding is invalid");
  }
  if (!SCENARIOS.has(value.scenarioVersion)) throw new Error("Scenario is unsupported");
  return value;
}

export function enforceExactStreamLength(stream, expectedLength, limit = MAX_ARTIFACT_BYTES) {
  if (!stream || typeof stream.pipeThrough !== "function") throw new Error("Artifact body is missing");
  if (!Number.isSafeInteger(expectedLength) || expectedLength <= 0 || expectedLength > limit) {
    throw new Error("Artifact length is outside the allowed range");
  }
  let received = 0;
  return stream.pipeThrough(new TransformStream({
    transform(chunk, controller) {
      const bytes = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
      received += bytes.byteLength;
      if (received > expectedLength || received > limit) {
        throw new Error("Artifact body exceeds its authenticated content length");
      }
      controller.enqueue(bytes);
    },
    flush() {
      if (received !== expectedLength) {
        throw new Error("Artifact body does not match its authenticated content length");
      }
    }
  }));
}

export async function signedJson(token, requestId, status, value) {
  const body = encoder.encode(JSON.stringify(value));
  const bodySha256 = await sha256Hex(body);
  const signature = await signHmac(token, canonicalResponse({ requestId, status, bodySha256 }));
  return new Response(body, {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "content-length": String(body.byteLength),
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      "x-pkgxray-protocol": PROTOCOL,
      "x-pkgxray-response-signature": signature
    }
  });
}

export async function readBounded(stream, limit = MAX_RESPONSE_BYTES) {
  if (!stream) return new Uint8Array();
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > limit) throw new Error("Response exceeds size limit");
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const joined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    joined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return joined;
}

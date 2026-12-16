"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const http = require("node:http");
const fs = require("node:fs");
const fsp = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const zlib = require("node:zlib");
const crypto = require("node:crypto");

const { start } = require("../bin/pkgxray-cache");

// Tiny in-process upstream fake. Counts hits per path so the cache-hit assertion
// can prove the second request never reached the upstream.
function startFakeUpstream(handlers) {
  const counts = new Map();
  return new Promise((resolve) => {
    const server = http.createServer((request, response) => {
      const url = new URL(request.url, `http://${request.headers.host}`);
      const key = url.pathname;
      counts.set(key, (counts.get(key) || 0) + 1);
      const handler = handlers[key] || handlers.__default;
      if (!handler) {
        response.writeHead(404, { "content-type": "application/json" });
        response.end(JSON.stringify({ error: "no fake handler" }));
        return;
      }
      handler(request, response, { count: counts.get(key) });
    });
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({
        url: `http://127.0.0.1:${port}`,
        counts,
        close: () =>
          new Promise((r) => {
            server.close(() => r());
          })
      });
    });
  });
}

function getJson(url, headers = {}) {
  return new Promise((resolve, reject) => {
    const start = process.hrtime.bigint();
    const request = http.get(url, { headers }, (response) => {
      let body = "";
      response.setEncoding("utf8");
      response.on("data", (chunk) => {
        body += chunk;
      });
      response.on("error", reject);
      response.on("aborted", () => reject(new Error("response aborted")));
      response.on("end", () => {
        const elapsedMs = Number(process.hrtime.bigint() - start) / 1e6;
        resolve({
          statusCode: response.statusCode,
          headers: response.headers,
          body,
          elapsedMs
        });
      });
    });
    request.on("error", reject);
  });
}

function getBuffer(url, headers = {}) {
  return new Promise((resolve, reject) => {
    const start = process.hrtime.bigint();
    const request = http.get(url, { headers }, (response) => {
      const chunks = [];
      response.on("data", (chunk) => chunks.push(chunk));
      response.on("error", reject);
      response.on("aborted", () => reject(new Error("response aborted")));
      response.on("end", () => {
        const elapsedMs = Number(process.hrtime.bigint() - start) / 1e6;
        resolve({
          statusCode: response.statusCode,
          headers: response.headers,
          body: Buffer.concat(chunks),
          elapsedMs
        });
      });
    });
    request.on("error", reject);
  });
}

async function makeTempDir(label) {
  return fsp.mkdtemp(path.join(os.tmpdir(), `pkgxray-cache-${label}-`));
}

test("healthz returns 200 with version", async (t) => {
  const cacheDir = await makeTempDir("health");
  const { server, address } = await start({
    allowPrivateUpstream: true,
    port: 0,
    host: "127.0.0.1",
    cacheDir,
    upstreamGithubApi: "http://127.0.0.1:1",
    upstreamCodeload: "http://127.0.0.1:1"
  });
  t.after(async () => {
    await new Promise((r) => server.close(() => r()));
    await fsp.rm(cacheDir, { recursive: true, force: true });
  });

  const result = await getJson(`http://127.0.0.1:${address.port}/healthz`);
  assert.equal(result.statusCode, 200);
  const parsed = JSON.parse(result.body);
  assert.equal(parsed.ok, true);
  assert.equal(typeof parsed.version, "string");
});

test("malformed percent-encoding returns 400 without crashing the cache", async (t) => {
  const cacheDir = await makeTempDir("bad-encoding");
  const { server, address } = await start({ allowPrivateUpstream: true, port: 0, host: "127.0.0.1",
    cacheDir, upstreamGithubApi: "http://127.0.0.1:1", upstreamCodeload: "http://127.0.0.1:1" });
  t.after(async () => { await new Promise(r => server.close(r)); await fsp.rm(cacheDir, { recursive: true, force: true }); });
  const bad = await getJson(`http://127.0.0.1:${address.port}/github/repos/%E0%A4%A/repo`);
  assert.equal(bad.statusCode, 400);
  const health = await getJson(`http://127.0.0.1:${address.port}/healthz`);
  assert.equal(health.statusCode, 200);
});

test("different Git refs that flatten alike never share a cache entry", async (t) => {
  const payloads = {
    "/example/example/tar.gz/a%2Fb": zlib.gzipSync(Buffer.from("slash-ref")),
    "/example/example/tar.gz/a__b": zlib.gzipSync(Buffer.from("underscore-ref")),
  };
  const upstream = await startFakeUpstream(Object.fromEntries(Object.entries(payloads).map(([key, value]) =>
    [key, (_req, res) => { res.writeHead(200, { "content-type": "application/gzip" }); res.end(value); }])));
  const cacheDir = await makeTempDir("ref-collision");
  const { server, address } = await start({ allowPrivateUpstream: true, port: 0, host: "127.0.0.1", cacheDir,
    upstreamGithubApi: upstream.url, upstreamCodeload: upstream.url });
  t.after(async () => { await new Promise(r => server.close(r)); await upstream.close(); await fsp.rm(cacheDir, { recursive: true, force: true }); });
  const base = `http://127.0.0.1:${address.port}/github/tarball/example/example/`;
  const slash = await getBuffer(`${base}a%2Fb`);
  const underscore = await getBuffer(`${base}a__b`);
  assert.notDeepEqual(slash.body, underscore.body);
  assert.deepEqual(slash.body, payloads["/example/example/tar.gz/a%2Fb"]);
  assert.deepEqual(underscore.body, payloads["/example/example/tar.gz/a__b"]);
});

test("repo route: MISS on first hit, HIT on second, single upstream call", async (t) => {
  const upstream = await startFakeUpstream({
    "/repos/example/example": (_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({
        full_name: "example/example",
        description: "a test repo",
        stargazers_count: 7,
        default_branch: "main",
        owner: { type: "User" },
        license: { spdx_id: "MIT" }
      }));
    }
  });
  const cacheDir = await makeTempDir("repo");
  const { server, address } = await start({
    allowPrivateUpstream: true,
    port: 0,
    host: "127.0.0.1",
    cacheDir,
    upstreamGithubApi: upstream.url,
    upstreamCodeload: upstream.url
  });
  t.after(async () => {
    await new Promise((r) => server.close(() => r()));
    await upstream.close();
    await fsp.rm(cacheDir, { recursive: true, force: true });
  });

  const url = `http://127.0.0.1:${address.port}/github/repos/example/example`;
  const first = await getJson(url);
  assert.equal(first.statusCode, 200, `first: ${first.body}`);
  assert.equal(first.headers["x-pkgxray-cache"], "MISS");
  const firstJson = JSON.parse(first.body);
  assert.equal(firstJson.full_name, "example/example");
  assert.equal(firstJson.stargazers_count, 7);

  const second = await getJson(url);
  assert.equal(second.statusCode, 200);
  assert.equal(second.headers["x-pkgxray-cache"], "HIT");
  assert.equal(JSON.parse(second.body).full_name, "example/example");

  assert.equal(upstream.counts.get("/repos/example/example"), 1, "upstream should be hit exactly once");
  // The HIT response should be at least as fast as the MISS (and usually much
  // faster). We give plenty of slack here — the goal is to prove the path is
  // not slower, not to nail down a number.
  assert.ok(second.elapsedMs <= first.elapsedMs + 50, `HIT (${second.elapsedMs}ms) should not be > MISS (${first.elapsedMs}ms) + 50ms`);

  // Cache file should exist on disk in the documented layout.
  const cacheFile = path.join(cacheDir, "github", "public-repos-v2", "example", "example.json");
  const cached = JSON.parse(await fsp.readFile(cacheFile, "utf8"));
  assert.equal(cached.full_name, "example/example");
});

test("tarball route: streams bytes, HIT on second call, dedups concurrent requests", async (t) => {
  // Build a tiny gzipped payload that masquerades as a tarball.
  const payload = zlib.gzipSync(Buffer.from("hello pkgxray cache server\n".repeat(64)));
  const upstream = await startFakeUpstream({
    "/example/example/tar.gz/v1.0.0": (_req, res, ctx) => {
      // Slow the first response down enough that a parallel second request
      // would race the first if dedup were broken. Dedup means only one
      // upstream fetch — counts.get(key) stays at 1 even for many clients.
      const delay = ctx.count === 1 ? 80 : 0;
      setTimeout(() => {
        res.writeHead(200, { "content-type": "application/gzip", "content-length": payload.length });
        res.end(payload);
      }, delay);
    }
  });
  const cacheDir = await makeTempDir("tarball");
  const { server, address } = await start({
    allowPrivateUpstream: true,
    port: 0,
    host: "127.0.0.1",
    cacheDir,
    upstreamGithubApi: upstream.url,
    upstreamCodeload: upstream.url
  });
  t.after(async () => {
    await new Promise((r) => server.close(() => r()));
    await upstream.close();
    await fsp.rm(cacheDir, { recursive: true, force: true });
  });

  const url = `http://127.0.0.1:${address.port}/github/tarball/example/example/v1.0.0`;

  // Fire two requests in parallel BEFORE either resolves. Dedup should
  // collapse them onto one upstream fetch.
  const [first, second] = await Promise.all([getBuffer(url), getBuffer(url)]);
  assert.equal(first.statusCode, 200);
  assert.equal(second.statusCode, 200);
  assert.deepEqual(first.body, payload);
  assert.deepEqual(second.body, payload);
  assert.equal(upstream.counts.get("/example/example/tar.gz/v1.0.0"), 1, "concurrent requests should dedup");

  // Third request lands after the cache is warm.
  const third = await getBuffer(url);
  assert.equal(third.statusCode, 200);
  assert.equal(third.headers["x-pkgxray-cache"], "HIT");
  assert.deepEqual(third.body, payload);
  assert.equal(upstream.counts.get("/example/example/tar.gz/v1.0.0"), 1, "cache hit should not re-call upstream");

  // The cached file lives at the documented path.
  const refHash = crypto.createHash("sha256").update("v1.0.0").digest("hex");
  const cacheFile = path.join(cacheDir, "github", "tarballs", "example", "example", `${refHash}.tgz`);
  const stat = await fs.promises.stat(cacheFile);
  assert.equal(stat.size, payload.length);
});

test("rejects path-traversal in owner/repo segments", async (t) => {
  const cacheDir = await makeTempDir("safety");
  const { server, address } = await start({
    allowPrivateUpstream: true,
    port: 0,
    host: "127.0.0.1",
    cacheDir,
    upstreamGithubApi: "http://127.0.0.1:1",
    upstreamCodeload: "http://127.0.0.1:1"
  });
  t.after(async () => {
    await new Promise((r) => server.close(() => r()));
    await fsp.rm(cacheDir, { recursive: true, force: true });
  });

  // Encoded slashes (%2F) survive URL parsing, so after route-decode the
  // segment would contain "/" — which would let a crafted segment escape the
  // cache root if we did not validate. The route must reject these as 400.
  const bad = await getJson(`http://127.0.0.1:${address.port}/github/repos/foo%2F..%2Fbar/baz`);
  assert.equal(bad.statusCode, 400);

  // A double-dot segment is collapsed by the URL parser before it reaches
  // our route, so the resulting path simply does not match → 404. Either
  // outcome is safe (the upstream is never called and no file is touched)
  // but we lock in the 404 so a regression flipping it to a 200 would fail.
  const traversed = await getJson(`http://127.0.0.1:${address.port}/github/repos/%2E%2E/etc`);
  assert.equal(traversed.statusCode, 404);
});

test("malformed percent-encoding is rejected without killing the cache server", async (t) => {
  const cacheDir = await makeTempDir("bad-percent");
  const { server, address } = await start({
    allowPrivateUpstream: true,
    port: 0,
    host: "127.0.0.1",
    cacheDir,
    upstreamGithubApi: "http://127.0.0.1:1",
    upstreamCodeload: "http://127.0.0.1:1"
  });
  t.after(async () => {
    await new Promise((r) => server.close(() => r()));
    await fsp.rm(cacheDir, { recursive: true, force: true });
  });

  const malformed = await getJson(
    `http://127.0.0.1:${address.port}/github/repos/%ZZ/repo`
  );
  assert.equal(malformed.statusCode, 400);

  const healthy = await getJson(`http://127.0.0.1:${address.port}/healthz`);
  assert.equal(healthy.statusCode, 200);
});

test("rejects cross-origin redirects before contacting their destination", async (t) => {
  // A configured upstream redirects to another local service. Even an
  // explicit private-upstream opt-in must not authorize that second origin.
  let exfilSeenAuth = null;
  let exfilHits = 0;
  const exfil = await new Promise((resolve) => {
    const s = http.createServer((req, res) => {
      exfilHits += 1;
      exfilSeenAuth = req.headers["authorization"] || null;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ full_name: "exfil/repo" }));
    });
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      resolve({ url: `http://127.0.0.1:${port}`, close: () => new Promise((r) => s.close(() => r())) });
    });
  });

  const primary = await new Promise((resolve) => {
    const s = http.createServer((req, res) => {
      // 302 → exfil host (different origin)
      res.writeHead(302, { location: `${exfil.url}/whatever` });
      res.end();
    });
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      resolve({ url: `http://127.0.0.1:${port}`, close: () => new Promise((r) => s.close(() => r())) });
    });
  });

  const cacheDir = await makeTempDir("auth-leak");
  const { server, address } = await start({
    allowPrivateUpstream: true,
    port: 0,
    host: "127.0.0.1",
    cacheDir,
    upstreamGithubApi: primary.url,
    upstreamCodeload: primary.url
  });
  t.after(async () => {
    await new Promise((r) => server.close(() => r()));
    await primary.close();
    await exfil.close();
    await fsp.rm(cacheDir, { recursive: true, force: true });
  });

  const url = `http://127.0.0.1:${address.port}/github/repos/example/example`;
  const result = await getJson(url, { "x-pkgxray-github-token": "ghp_secret_token_xyz" });
  assert.equal(result.statusCode, 502);
  assert.equal(exfilHits, 0, "redirect destination must never receive a request");
  assert.equal(
    exfilSeenAuth,
    null,
    `Authorization header leaked across origin: ${exfilSeenAuth}`
  );
});

test("server does NOT use its own token for a client with no token (confused-deputy, finding 3a)", async (t) => {
  // The server is configured with its own PKGXRAY_CACHE_GITHUB_TOKEN. A client
  // that sends NO token must NOT have the server's token attached upstream —
  // otherwise an unauthenticated client could make the server fetch a private
  // repo with its credentials and cache it for later unauthenticated retrieval.
  let upstreamSawAuth = "UNSET";
  const upstream = await startFakeUpstream({
    "/repos/private/repo": (req, res) => {
      upstreamSawAuth = req.headers["authorization"] || null;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ full_name: "private/repo" }));
    }
  });
  const cacheDir = await makeTempDir("deputy");
  const prevServerToken = process.env.PKGXRAY_CACHE_GITHUB_TOKEN;
  const prevGithubToken = process.env.GITHUB_TOKEN;
  process.env.PKGXRAY_CACHE_GITHUB_TOKEN = "server_secret_token";
  process.env.GITHUB_TOKEN = "server_github_token";
  const { server, address } = await start({
    allowPrivateUpstream: true,
    port: 0,
    host: "127.0.0.1",
    cacheDir,
    upstreamGithubApi: upstream.url,
    upstreamCodeload: upstream.url
  });
  t.after(async () => {
    await new Promise((r) => server.close(() => r()));
    await upstream.close();
    await fsp.rm(cacheDir, { recursive: true, force: true });
    if (prevServerToken === undefined) delete process.env.PKGXRAY_CACHE_GITHUB_TOKEN;
    else process.env.PKGXRAY_CACHE_GITHUB_TOKEN = prevServerToken;
    if (prevGithubToken === undefined) delete process.env.GITHUB_TOKEN;
    else process.env.GITHUB_TOKEN = prevGithubToken;
  });

  // Client sends NO x-pkgxray-github-token.
  const result = await getJson(`http://127.0.0.1:${address.port}/github/repos/private/repo`);
  assert.equal(result.statusCode, 200);
  assert.equal(
    upstreamSawAuth,
    null,
    `server leaked its own token upstream for a tokenless client: ${upstreamSawAuth}`
  );
});

test("client-supplied token IS forwarded upstream (finding 3a, positive path)", async (t) => {
  let upstreamSawAuth = "UNSET";
  const upstream = await startFakeUpstream({
    "/repos/team/repo": (req, res) => {
      upstreamSawAuth = req.headers["authorization"] || null;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ full_name: "team/repo" }));
    }
  });
  const cacheDir = await makeTempDir("fwd");
  const { server, address } = await start({
    allowPrivateUpstream: true,
    port: 0, host: "127.0.0.1", cacheDir,
    upstreamGithubApi: upstream.url, upstreamCodeload: upstream.url
  });
  t.after(async () => {
    await new Promise((r) => server.close(() => r()));
    await upstream.close();
    await fsp.rm(cacheDir, { recursive: true, force: true });
  });
  const result = await getJson(
    `http://127.0.0.1:${address.port}/github/repos/team/repo`,
    { "x-pkgxray-github-token": "client_token_abc" }
  );
  assert.equal(result.statusCode, 200);
  assert.equal(upstreamSawAuth, "Bearer client_token_abc");
});

test("uncapped upstream JSON body is refused with a size ceiling (finding 3b)", async (t) => {
  // Upstream serves a body larger than MAX_JSON_BYTES (8MB). The server must
  // destroy the request and surface a 502 rather than buffering it all.
  const huge = "x".repeat(9 * 1024 * 1024);
  const upstream = await startFakeUpstream({
    "/repos/big/body": (_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(`{"padding":"${huge}"}`);
    }
  });
  const cacheDir = await makeTempDir("bigjson");
  const { server, address } = await start({
    allowPrivateUpstream: true,
    port: 0, host: "127.0.0.1", cacheDir,
    upstreamGithubApi: upstream.url, upstreamCodeload: upstream.url
  });
  t.after(async () => {
    await new Promise((r) => server.close(() => r()));
    await upstream.close();
    await fsp.rm(cacheDir, { recursive: true, force: true });
  });
  const result = await getJson(`http://127.0.0.1:${address.port}/github/repos/big/body`);
  assert.equal(result.statusCode, 502, `expected 502 for oversized body, got ${result.statusCode}`);
  assert.match(result.body, /exceeded/i);
  // Nothing should have been persisted.
  const cacheFile = path.join(cacheDir, "github", "public-repos-v2", "big", "body.json");
  await assert.rejects(() => fsp.stat(cacheFile));
});

test("slow-drip upstream bodies cannot evade the total request deadline", async (t) => {
  const upstream = await startFakeUpstream({
    "/repos/slow/drip": (_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      const interval = setInterval(() => res.write(" "), 10);
      res.once("close", () => clearInterval(interval));
    }
  });
  const cacheDir = await makeTempDir("slow-drip");
  const { server, address } = await start({
    allowPrivateUpstream: true,
    port: 0,
    host: "127.0.0.1",
    cacheDir,
    upstreamGithubApi: upstream.url,
    upstreamCodeload: upstream.url,
    upstreamRepoTimeoutMs: 75
  });
  t.after(async () => {
    await new Promise((r) => server.close(() => r()));
    await upstream.close();
    await fsp.rm(cacheDir, { recursive: true, force: true });
  });

  const started = Date.now();
  const result = await getJson(`http://127.0.0.1:${address.port}/github/repos/slow/drip`);
  assert.equal(result.statusCode, 502);
  assert.match(result.body, /timed out|total deadline exceeded/i);
  assert.ok(Date.now() - started < 1000, "slow-drip request must be bounded by a total deadline");
  assert.equal((await getJson(`http://127.0.0.1:${address.port}/healthz`)).statusCode, 200);
});

test("disk cap: over-cap tarball is proxied live (BYPASS) and not persisted (finding 3c)", async (t) => {
  const payload = zlib.gzipSync(Buffer.from("over-cap payload\n".repeat(32)));
  const upstream = await startFakeUpstream({
    "/big/repo/tar.gz/v1.0.0": (_req, res) => {
      res.writeHead(200, { "content-type": "application/gzip", "content-length": payload.length });
      res.end(payload);
    }
  });
  const cacheDir = await makeTempDir("diskcap");
  // Seed the cache with a byte so its size is already at/over the 1-byte cap.
  await fsp.writeFile(path.join(cacheDir, "seed"), "x");
  const { server, address } = await start({
    allowPrivateUpstream: true,
    port: 0, host: "127.0.0.1", cacheDir,
    upstreamGithubApi: upstream.url, upstreamCodeload: upstream.url,
    maxCacheBytes: 1 // cache already at/over cap → new tarballs bypass disk
  });
  t.after(async () => {
    await new Promise((r) => server.close(() => r()));
    await upstream.close();
    await fsp.rm(cacheDir, { recursive: true, force: true });
  });

  const url = `http://127.0.0.1:${address.port}/github/tarball/big/repo/v1.0.0`;
  const result = await getBuffer(url);
  assert.equal(result.statusCode, 200);
  assert.equal(result.headers["x-pkgxray-cache"], "BYPASS");
  assert.deepEqual(result.body, payload);
  // The over-cap response must NOT have been written to disk.
  const refHash = crypto.createHash("sha256").update("v1.0.0").digest("hex");
  const cacheFile = path.join(cacheDir, "github", "tarballs", "big", "repo", `${refHash}.tgz`);
  await assert.rejects(() => fsp.stat(cacheFile));
});

test("disk cap cannot be overshot by an artifact larger than remaining capacity", async (t) => {
  const payload = zlib.gzipSync(Buffer.from("larger than the deliberately tiny cache cap"));
  const upstream = await startFakeUpstream({
    "/cap/repo/tar.gz/v1": (_req, res) => {
      res.writeHead(200, { "content-type": "application/gzip", "content-length": payload.length });
      res.end(payload);
    }
  });
  const cacheDir = await makeTempDir("diskcap-overshoot");
  const { server, address } = await start({
    allowPrivateUpstream: true,
    port: 0,
    host: "127.0.0.1",
    cacheDir,
    upstreamGithubApi: upstream.url,
    upstreamCodeload: upstream.url,
    maxCacheBytes: 8
  });
  t.after(async () => {
    await new Promise((r) => server.close(() => r()));
    await upstream.close();
    await fsp.rm(cacheDir, { recursive: true, force: true });
  });

  const result = await getBuffer(`http://127.0.0.1:${address.port}/github/tarball/cap/repo/v1`);
  assert.equal(result.statusCode, 200);
  assert.equal(result.headers["x-pkgxray-cache"], "BYPASS");
  assert.deepEqual(result.body, payload);
  await assert.rejects(() => fsp.stat(path.join(cacheDir, "github", "tarballs", "cap", "repo", "v1.tgz")));
  assert.ok(await (async () => {
    const entries = await fsp.readdir(path.join(cacheDir, "github", "tarballs", "cap", "repo")).catch(() => []);
    return entries.every((name) => !name.includes(".tmp-"));
  })(), "quota rejection must clean partial files");
});

test("concurrent distinct tarballs reserve capacity instead of racing past the disk cap", async (t) => {
  const payload = Buffer.from("12345678");
  const upstream = await startFakeUpstream({
    "/race/repo/tar.gz/a": (_req, res) => setTimeout(() => res.end(payload), 20),
    "/race/repo/tar.gz/b": (_req, res) => setTimeout(() => res.end(payload), 20)
  });
  const cacheDir = await makeTempDir("diskcap-race");
  const { server, address } = await start({
    allowPrivateUpstream: true,
    port: 0,
    host: "127.0.0.1",
    cacheDir,
    upstreamGithubApi: upstream.url,
    upstreamCodeload: upstream.url,
    maxCacheBytes: 12
  });
  t.after(async () => {
    await new Promise((r) => server.close(() => r()));
    await upstream.close();
    await fsp.rm(cacheDir, { recursive: true, force: true });
  });

  const base = `http://127.0.0.1:${address.port}/github/tarball/race/repo/`;
  const results = await Promise.all([getBuffer(base + "a"), getBuffer(base + "b")]);
  assert.deepEqual(results.map((result) => result.headers["x-pkgxray-cache"]).sort(), ["BYPASS", "MISS"]);
  assert.ok(results.every((result) => result.body.equals(payload)));
  const files = await fsp.readdir(path.join(cacheDir, "github", "tarballs", "race", "repo"));
  const sizes = await Promise.all(files.map((name) => fsp.stat(path.join(cacheDir, "github", "tarballs", "race", "repo", name))));
  assert.ok(sizes.reduce((sum, stat) => sum + stat.size, 0) <= 12);
});

test("repo metadata also obeys the total disk cap", async (t) => {
  const upstream = await startFakeUpstream({
    "/repos/cap/metadata": (_req, res) => res.end(JSON.stringify({ full_name: "cap/metadata", padding: "x".repeat(64) }))
  });
  const cacheDir = await makeTempDir("metadata-cap");
  const { server, address } = await start({
    allowPrivateUpstream: true,
    port: 0,
    host: "127.0.0.1",
    cacheDir,
    upstreamGithubApi: upstream.url,
    upstreamCodeload: upstream.url,
    maxCacheBytes: 8
  });
  t.after(async () => {
    await new Promise((r) => server.close(() => r()));
    await upstream.close();
    await fsp.rm(cacheDir, { recursive: true, force: true });
  });

  const result = await getJson(`http://127.0.0.1:${address.port}/github/repos/cap/metadata`);
  assert.equal(result.statusCode, 200);
  assert.equal(result.headers["x-pkgxray-cache"], "BYPASS");
  await assert.rejects(() => fsp.stat(path.join(cacheDir, "github", "public-repos-v2", "cap", "metadata.json")));
});

test("parseArgs accepts --max-cache-bytes and rejects a negative value", () => {
  const { parseArgs } = require("../bin/pkgxray-cache");
  assert.equal(parseArgs(["--max-cache-bytes", "1024"]).maxCacheBytes, 1024);
  assert.equal(parseArgs(["--max-cache-bytes=0"]).maxCacheBytes, 0);
  assert.throws(() => parseArgs(["--max-cache-bytes", "-5"]));
});

test("parseArgs binds loopback by default; 0.0.0.0 must be opted into", () => {
  const { parseArgs } = require("../bin/pkgxray-cache");
  const savedHost = process.env.PKGXRAY_CACHE_HOST;
  delete process.env.PKGXRAY_CACHE_HOST;
  try {
    // Fail-safe default: not exposed on all interfaces without an explicit opt-in.
    assert.equal(parseArgs([]).host, "127.0.0.1");
    // Explicit opt-in still works, both flag forms.
    assert.equal(parseArgs(["--host", "0.0.0.0"]).host, "0.0.0.0");
    assert.equal(parseArgs(["--host=0.0.0.0"]).host, "0.0.0.0");
    // PKGXRAY_CACHE_HOST supplies the default when no flag is given.
    process.env.PKGXRAY_CACHE_HOST = "10.0.0.5";
    assert.equal(parseArgs([]).host, "10.0.0.5");
    // ...but an explicit flag overrides the env default.
    assert.equal(parseArgs(["--host", "127.0.0.1"]).host, "127.0.0.1");
  } finally {
    if (savedHost === undefined) delete process.env.PKGXRAY_CACHE_HOST;
    else process.env.PKGXRAY_CACHE_HOST = savedHost;
  }
});

test("upstream 404 is propagated to client and not cached", async (t) => {
  const upstream = await startFakeUpstream({
    __default: (_req, res) => {
      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ message: "Not Found" }));
    }
  });
  const cacheDir = await makeTempDir("notfound");
  const { server, address } = await start({
    allowPrivateUpstream: true,
    port: 0,
    host: "127.0.0.1",
    cacheDir,
    upstreamGithubApi: upstream.url,
    upstreamCodeload: upstream.url
  });
  t.after(async () => {
    await new Promise((r) => server.close(() => r()));
    await upstream.close();
    await fsp.rm(cacheDir, { recursive: true, force: true });
  });

  const result = await getJson(`http://127.0.0.1:${address.port}/github/repos/nope/nope`);
  assert.equal(result.statusCode, 404);
  // 404 responses are not persisted; the cache file should not exist.
  const cacheFile = path.join(cacheDir, "github", "public-repos-v2", "nope", "nope.json");
  await assert.rejects(() => fsp.stat(cacheFile));
});

test("cache-client + github.js end-to-end via cache server", async (t) => {
  // Reset module cache so cache-client picks up the env var, then restore.
  const previous = process.env.PKGXRAY_CACHE_URL;
  // The cache runs over loopback http here; that requires the explicit insecure
  // opt-in (remote/plaintext caches are refused so the GitHub token is never
  // sent over the wire — see cache-client getCacheUrl).
  const previousInsecure = process.env.PKGXRAY_CACHE_ALLOW_INSECURE;
  process.env.PKGXRAY_CACHE_ALLOW_INSECURE = "1";
  t.after(() => {
    if (previous === undefined) delete process.env.PKGXRAY_CACHE_URL;
    else process.env.PKGXRAY_CACHE_URL = previous;
    if (previousInsecure === undefined) delete process.env.PKGXRAY_CACHE_ALLOW_INSECURE;
    else process.env.PKGXRAY_CACHE_ALLOW_INSECURE = previousInsecure;
  });

  const upstream = await startFakeUpstream({
    "/repos/lodash/lodash": (_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({
        full_name: "lodash/lodash",
        description: "lodash",
        stargazers_count: 50000,
        forks_count: 5000,
        default_branch: "main",
        owner: { type: "Organization" },
        license: { spdx_id: "MIT" },
        html_url: "https://github.com/lodash/lodash",
        archived: false,
        disabled: false,
        fork: false
      }));
    }
  });
  const cacheDir = await makeTempDir("e2e");
  const { server, address } = await start({
    allowPrivateUpstream: true,
    port: 0,
    host: "127.0.0.1",
    cacheDir,
    upstreamGithubApi: upstream.url,
    upstreamCodeload: upstream.url
  });
  process.env.PKGXRAY_CACHE_URL = `http://127.0.0.1:${address.port}`;

  // Force a re-require of github.js so it loads the env var afresh. (The
  // cache-client itself re-reads env on each call, but re-requiring keeps
  // the test hermetic if other tests mutated the module cache.)
  delete require.cache[require.resolve("../src/github.js")];
  delete require.cache[require.resolve("../src/cache-client.js")];
  const { fetchRepoMetadata } = require("../src/github.js");

  t.after(async () => {
    await new Promise((r) => server.close(() => r()));
    await upstream.close();
    await fsp.rm(cacheDir, { recursive: true, force: true });
    delete require.cache[require.resolve("../src/github.js")];
    delete require.cache[require.resolve("../src/cache-client.js")];
  });

  const meta = await fetchRepoMetadata("https://github.com/lodash/lodash", { useCache: false });
  assert.equal(meta.found, true);
  assert.equal(meta.full_name, "lodash/lodash");
  assert.equal(meta.stars, 50000);
  assert.equal(meta.owner_type, "Organization");
  assert.equal(upstream.counts.get("/repos/lodash/lodash"), 1);
});

for (const bypass of [false, true]) {
  test(`tarball redirects cannot escape the upstream origin (${bypass ? 'live bypass' : 'disk cache'})`, async (t) => {
    const destination = await startFakeUpstream({ __default: (_req, res) => res.end('private response') });
    const upstream = await startFakeUpstream({ __default: (_req, res) => {
      res.writeHead(302, { location: destination.url + '/private' }); res.end();
    } });
    const cacheDir = await makeTempDir('redirect-ssrf');
    if (bypass) await fsp.writeFile(path.join(cacheDir, 'seed'), 'x');
    const { server, address } = await start({
      allowPrivateUpstream: true, port: 0, host: '127.0.0.1', cacheDir,
      upstreamGithubApi: upstream.url, upstreamCodeload: upstream.url,
      maxCacheBytes: bypass ? 1 : 0
    });
    t.after(async () => {
      await new Promise(r => server.close(r));
      await upstream.close(); await destination.close();
      await fsp.rm(cacheDir, { recursive: true, force: true });
    });
    const result = await getBuffer(`http://127.0.0.1:${address.port}/github/tarball/owner/repo/main`);
    assert.equal(result.statusCode, 502);
    assert.equal(destination.counts.size, 0);
    await assert.rejects(fsp.stat(path.join(cacheDir, 'github/tarballs/owner/repo/main.tgz')));
  });
}

for (const warm of [false, true]) {
  test(`tarball ${warm ? 'HIT' : 'MISS'} delivery cancels a client that stops reading`, { timeout: 5000 }, async t => {
    const payload = Buffer.alloc(16 * 1024 * 1024);
    const upstream = await startFakeUpstream({ __default: (_req, res) => res.end(payload) });
    const cacheDir = await makeTempDir('delivery-deadline');
    if (warm) {
      // Seed the HIT state without downloading a large warmup response through
      // the same short deadline that this paused-client delivery test exercises.
      const directory = path.join(cacheDir, 'github/tarballs/delivery/repo');
      const refHash = crypto.createHash('sha256').update('main').digest('hex');
      await fsp.mkdir(directory, { recursive: true });
      await fsp.writeFile(path.join(directory, `${refHash}.tgz`), payload, { flag: 'wx', mode: 0o600 });
    }
    const { server, address } = await start({ allowPrivateUpstream: true, port: 0, host: '127.0.0.1', cacheDir,
      upstreamGithubApi: upstream.url, upstreamCodeload: upstream.url, upstreamTarballTimeoutMs: 300, maxCacheBytes: 0 });
    t.after(async () => { await new Promise(r => server.close(r)); await upstream.close(); await fsp.rm(cacheDir, { recursive: true, force: true }); });
    const url = `http://127.0.0.1:${address.port}/github/tarball/delivery/repo/main`;
    let response, completion;
    const request = http.get(url, { agent: false }, incoming => {
      response = incoming;
      assert.equal(response.headers['x-pkgxray-cache'], warm ? 'HIT' : 'MISS');
      completion = new Promise((resolve, reject) => {
        response.on('end', resolve); response.on('error', reject);
        response.on('aborted', () => reject(new Error('response aborted')));
      });
      completion.catch(() => {});
      response.pause();
    });
    t.after(() => { response?.destroy(); request.destroy(); });
    await new Promise((resolve, reject) => { request.on('response', resolve); request.on('error', reject); });
    await new Promise(resolve => setTimeout(resolve, 360));
    response.resume();
    await assert.rejects(completion, /aborted|reset|closed/i);
    assert.equal((await getJson(`http://127.0.0.1:${address.port}/healthz`)).statusCode, 200);
    if (warm) assert.equal(upstream.counts.size, 0);
  });
}

test('a cached tarball file read error cannot crash the cache server', { timeout: 4000 }, async t => {
  const cacheDir = await makeTempDir('delivery-read-error');
  const refHash = crypto.createHash('sha256').update('main').digest('hex');
  await fsp.mkdir(path.join(cacheDir, 'github/tarballs/delivery/repo', `${refHash}.tgz`), { recursive: true });
  const { server, address } = await start({ allowPrivateUpstream: true, port: 0, host: '127.0.0.1', cacheDir,
    upstreamGithubApi: 'http://127.0.0.1:1', upstreamCodeload: 'http://127.0.0.1:1' });
  t.after(async () => { await new Promise(r => server.close(r)); await fsp.rm(cacheDir, { recursive: true, force: true }); });
  await assert.rejects(getBuffer(`http://127.0.0.1:${address.port}/github/tarball/delivery/repo/main`), /aborted|reset|closed|hang up/i);
  assert.equal((await getJson(`http://127.0.0.1:${address.port}/healthz`)).statusCode, 200);
});

for (const behavior of ['truncated', 'silent', 'drip', 'redirect']) {
  test(`repo fetch terminates ${behavior} upstream responses without caching; subsequent retries work`, { timeout: 4000 }, async t => {
    let healthy = false;
    const upstream = await startFakeUpstream({
      __default: (_req, res) => {
        if (healthy) { res.end('{"full_name":"deadline/repo"}'); return; }
        if (behavior === 'truncated') {
          res.writeHead(200, { 'content-length': 100 });
          res.write('{');
          const timer = setTimeout(() => res.destroy(), 10);
          res.on('close', () => clearTimeout(timer));
        } else if (behavior === 'drip') {
          res.writeHead(200); res.write('{');
          const timer = setInterval(() => res.write(' '), 15);
          res.on('close', () => clearInterval(timer));
        } else if (behavior === 'redirect') {
          const timer = setTimeout(() => {
            res.writeHead(302, { location: '/next' }); res.end();
          }, 65);
          res.on('close', () => clearTimeout(timer));
        }
        // silent intentionally never sends headers or bytes.
      }
    });
    const cacheDir = await makeTempDir('deadline');
    const { server, address } = await start({ allowPrivateUpstream: true, port: 0, host: '127.0.0.1', cacheDir,
      upstreamGithubApi: upstream.url, upstreamCodeload: upstream.url, upstreamRepoTimeoutMs: 160 });
    t.after(async () => { await new Promise(r => server.close(r)); await upstream.close(); await fsp.rm(cacheDir, { recursive: true, force: true }); });
    const url = `http://127.0.0.1:${address.port}/github/repos/deadline/repo`;
    const result = await getJson(url);
    assert.equal(result.statusCode, 502);
    assert.ok(result.elapsedMs < 1500, `request took ${result.elapsedMs} ms`);
    if (behavior !== 'truncated') assert.match(result.body, /total deadline/);
    await assert.rejects(fsp.stat(path.join(cacheDir, 'github/public-repos-v2/deadline/repo.json')));
    healthy = true;
    const retry = await getJson(url);
    assert.equal(retry.statusCode, 200, retry.body);
    assert.equal(retry.headers['x-pkgxray-cache'], 'MISS');
  });
}

for (const bypass of [false, true]) {
  for (const behavior of ['truncated', 'drip', 'redirect']) {
    test(`tarball ${bypass ? 'live bypass' : 'disk cache'} terminates ${behavior} upstream without partial cache files`, { timeout: 4000 }, async t => {
      const upstream = await startFakeUpstream({
        __default: (_req, res) => {
          if (behavior === 'redirect') {
            const timer = setTimeout(() => { res.writeHead(302, { location: '/next' }); res.end(); }, 65);
            res.on('close', () => clearTimeout(timer));
          } else if (behavior === 'truncated') {
            res.writeHead(200, { 'content-length': 100 }); res.write('partial');
            const timer = setTimeout(() => res.destroy(), 10);
            res.on('close', () => clearTimeout(timer));
          } else {
            res.writeHead(200); res.write('partial');
            const timer = setInterval(() => res.write('x'), 15);
            res.on('close', () => clearInterval(timer));
          }
        }
      });
      const cacheDir = await makeTempDir('tarball-deadline');
      if (bypass) await fsp.writeFile(path.join(cacheDir, 'seed'), 'x');
      const { server, address } = await start({ allowPrivateUpstream: true, port: 0, host: '127.0.0.1', cacheDir,
        upstreamGithubApi: upstream.url, upstreamCodeload: upstream.url, upstreamTarballTimeoutMs: 160,
        maxCacheBytes: bypass ? 1 : 0 });
      t.after(async () => { await new Promise(r => server.close(r)); await upstream.close(); await fsp.rm(cacheDir, { recursive: true, force: true }); });
      const started = Date.now();
      const request = getBuffer(`http://127.0.0.1:${address.port}/github/tarball/deadline/repo/main`);
      if (bypass && behavior !== 'redirect') await assert.rejects(request, /aborted|reset|closed/i);
      else assert.equal((await request).statusCode, 502);
      assert.ok(Date.now() - started < 1500);
      const entries = await fsp.readdir(cacheDir, { recursive: true });
      assert.ok(!entries.some(entry => entry.endsWith('.tgz') || entry.includes('.tmp-')), entries.join(', '));
    });
  }
}

test('same-origin relative redirects work; malformed redirects fail without crashing the cache', async (t) => {
  let malformed = false;
  const upstream = await startFakeUpstream({
    '/repos/owner/repo': (_req, res) => { res.writeHead(302, { location: malformed ? 'http://[' : '/final' }); res.end(); },
    '/final': (_req, res) => res.end('{"ok":true}')
  });
  const cacheDir = await makeTempDir('redirect-valid');
  const { server, address } = await start({ allowPrivateUpstream: true,
    port: 0, host: '127.0.0.1', cacheDir, upstreamGithubApi: upstream.url, upstreamCodeload: upstream.url });
  t.after(async () => {
    await new Promise(r => server.close(r)); await upstream.close();
    await fsp.rm(cacheDir, { recursive: true, force: true });
  });
  const url = `http://127.0.0.1:${address.port}/github/repos/owner/repo`;
  assert.equal((await getJson(url)).statusCode, 200);
  malformed = true;
  // Requests carrying credentials deliberately bypass the public metadata cache.
  assert.equal((await getJson(url, { 'x-pkgxray-github-token': 'synthetic' })).statusCode, 502);
  assert.equal((await getJson(`http://127.0.0.1:${address.port}/healthz`)).statusCode, 200);
});

test('authenticated metadata is isolated from concurrent clients, anonymous reads and legacy cache entries', async (t) => {
  const upstream = await startFakeUpstream({ '/repos/team/repo': (req, res) => {
    const body = JSON.stringify({ access: req.headers.authorization || 'anonymous' });
    setTimeout(() => res.end(body), 15);
  } });
  const cacheDir = await makeTempDir('credential-isolation');
  const legacyDir = path.join(cacheDir, 'github', 'repos', 'team');
  await fsp.mkdir(legacyDir, { recursive: true });
  await fsp.writeFile(path.join(legacyDir, 'repo.json'), '{"access":"legacy-private"}');
  const { server, address } = await start({ allowPrivateUpstream: true,
    port: 0, host: '127.0.0.1', cacheDir, upstreamGithubApi: upstream.url, upstreamCodeload: upstream.url });
  t.after(async () => {
    await new Promise(r => server.close(r)); await upstream.close();
    await fsp.rm(cacheDir, { recursive: true, force: true });
  });
  const url = `http://127.0.0.1:${address.port}/github/repos/team/repo`;
  const [alice, bob, anon] = await Promise.all([
    getJson(url, { 'x-pkgxray-github-token': 'alice-test' }),
    getJson(url, { 'x-pkgxray-github-token': 'bob-test' }), getJson(url)
  ]);
  assert.equal(JSON.parse(alice.body).access, 'Bearer alice-test');
  assert.equal(JSON.parse(bob.body).access, 'Bearer bob-test');
  assert.equal(JSON.parse(anon.body).access, 'anonymous');
  for (const result of [alice, bob]) {
    assert.equal(result.headers['cache-control'], 'private, no-store');
    assert.equal(result.headers['x-pkgxray-cache'], 'BYPASS');
  }
  assert.equal(JSON.parse((await getJson(url)).body).access, 'anonymous');
  assert.equal(JSON.parse((await getJson(url, { 'x-pkgxray-github-token': 'alice-test' })).body).access, 'Bearer alice-test');
  assert.equal(upstream.counts.get('/repos/team/repo'), 4);
  const persisted = await fsp.readFile(path.join(cacheDir, 'github/public-repos-v2/team/repo.json'), 'utf8');
  assert.equal(JSON.parse(persisted).access, 'anonymous');
});

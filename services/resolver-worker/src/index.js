import { DurableObject } from "cloudflare:workers";
import { Files } from "@cloudflare/sandbox";
import {
  ROUTE,
  canonicalRequest,
  enforceExactStreamLength,
  parseRequestHeaders,
  readBounded,
  signedJson,
  verifyHmac
} from "./protocol.js";

const CONTAINER_DEADLINE_SECONDS = 50;
const INACTIVITY_TIMEOUT_MS = 90_000;
const REPLAY_WINDOW_MS = 10 * 60 * 1000;
const decoder = new TextDecoder();

function errorMessage(error) {
  return String(error?.message || error || "unknown error").slice(0, 300);
}

export class ResolverSandbox extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    if (!ctx.container) throw new Error("Resolver container binding is unavailable");
    this.files = new Files(ctx.container);
  }

  async fetch(request) {
    if (request.method !== "POST" || new URL(request.url).pathname !== "/run") {
      return Response.json({ error: "not found" }, { status: 404 });
    }
    const binding = JSON.parse(request.headers.get("x-pkgxray-binding") || "null");
    if (!binding || !request.body) return Response.json({ error: "invalid internal request" }, { status: 400 });

    const prior = await this.ctx.storage.get("request-claimed");
    if (prior) return Response.json({ requestId: binding.requestId, error: "Request ID was already used" }, { status: 409 });
    await this.ctx.storage.put("request-claimed", { requestId: binding.requestId, claimedAt: Date.now() });
    await this.ctx.storage.setAlarm(Date.now() + REPLAY_WINDOW_MS);

    const container = this.ctx.container;
    let started = false;
    try {
      if (container.running) await container.destroy("stale-container-before-run");
      container.start({
        image: container.images.resolver,
        entrypoint: ["sleep", "infinity"],
        enableInternet: false,
        instance: "lite"
      });
      started = true;
      await container.setInactivityTimeout(INACTIVITY_TIMEOUT_MS);
      await this.files.mkdir("/work", { recursive: true });
      const authenticatedBody = enforceExactStreamLength(request.body, binding.contentLength);
      await this.files.writeFile("/work/artifact.tgz.partial", authenticatedBody);
      await this.files.rename("/work/artifact.tgz.partial", "/work/artifact.tgz");
      const uploaded = await this.files.stat("/work/artifact.tgz");
      if (uploaded.type !== "file" || Number(uploaded.size) !== binding.contentLength) {
        throw new Error("Uploaded artifact length does not match the authenticated request");
      }

      const digestProcess = await container.exec(["sha256sum", "/work/artifact.tgz"]);
      const digestOutput = await digestProcess.output();
      const actualSha256 = decoder.decode(digestOutput.stdout).trim().split(/\s+/)[0];
      if (digestOutput.exitCode !== 0 || actualSha256 !== binding.artifactSha256) {
        throw new Error("Uploaded artifact digest does not match the scanned artifact");
      }

      const process = await container.exec([
        "/usr/bin/timeout",
        "--signal=TERM",
        "--kill-after=2s",
        `${CONTAINER_DEADLINE_SECONDS}s`,
        "node",
        "/opt/pkgxray/runner.mjs",
        "--artifact", "/work/artifact.tgz",
        "--expected-sha256", binding.artifactSha256,
        "--scenario", binding.scenarioVersion
      ]);
      const output = await process.output();
      if (output.exitCode !== 0) {
        throw new Error(output.exitCode === 124 || output.exitCode === 137
          ? "Sandbox scenario exceeded its hard deadline"
          : `Sandbox scenario failed with exit code ${output.exitCode}`);
      }
      if (output.stdout.byteLength > 512 * 1024) throw new Error("Sandbox scenario output exceeded its limit");
      const scenario = JSON.parse(decoder.decode(output.stdout));
      if (!scenario?.behavioral) throw new Error("Sandbox scenario returned an invalid result");

      return Response.json({
        schemaVersion: 1,
        requestId: binding.requestId,
        binding: {
          artifactSha256: binding.artifactSha256,
          scannerBuildId: binding.scannerBuildId,
          policySha256: binding.policySha256,
          scenarioVersion: binding.scenarioVersion,
          sandboxImage: String(container.images.resolver)
        },
        behavioral: {
          ...scenario.behavioral,
          isolation: "remote-vm",
          netConfined: true,
          resourceLimited: true
        }
      });
    } catch (error) {
      console.error(JSON.stringify({ event: "sandbox_failed", requestId: binding?.requestId, error: errorMessage(error) }));
      return Response.json({ requestId: binding?.requestId, error: errorMessage(error) }, { status: 422 });
    } finally {
      if (started || container.running) {
        await container.destroy("request-complete").catch(error => {
          console.error(JSON.stringify({ event: "sandbox_destroy_failed", requestId: binding?.requestId, error: errorMessage(error) }));
        });
      }
    }
  }

  async alarm() {
    await this.ctx.storage.deleteAll();
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname !== ROUTE) return new Response("Not found", { status: 404 });
    if (request.method !== "POST") return new Response("Method not allowed", { status: 405, headers: { allow: "POST" } });
    if (!env.RESOLVER_AUTH_TOKEN) return new Response("Resolver is not configured", { status: 503 });

    let binding;
    try {
      if (request.headers.get("content-type") !== "application/vnd.pkgxray.artifact+gzip") {
        throw new Error("Artifact content type is invalid");
      }
      binding = parseRequestHeaders(request.headers);
      const authenticated = await verifyHmac(
        env.RESOLVER_AUTH_TOKEN,
        canonicalRequest(binding),
        request.headers.get("x-pkgxray-signature")
      );
      if (!authenticated) return new Response("Unauthorized", { status: 401 });
    } catch (error) {
      return new Response(errorMessage(error), { status: 400 });
    }

    try {
      // Bound authenticated execution requests before allocating a container.
      // Cloudflare counters are per location, not a global spending quota.
      const admission = await env.RESOLVER_RATE_LIMITER.limit({ key: "resolver-executions" });
      if (!admission.success) return signedJson(env.RESOLVER_AUTH_TOKEN, binding.requestId, 429, {
        schemaVersion: 1, requestId: binding.requestId, error: "Resolver capacity exceeded"
      });
      // The authenticated random UUID becomes the Durable Object identity.
      // Replays reach the same object and are atomically rejected there.
      const stub = env.RESOLVER_SANDBOX.getByName(binding.requestId);
      const internalRequest = new Request("https://resolver.internal/run", {
        method: "POST",
        headers: { "x-pkgxray-binding": JSON.stringify(binding) },
        body: request.body,
        signal: request.signal
      });
      const sandboxResponse = await stub.fetch(internalRequest);
      const body = await readBounded(sandboxResponse.body);
      const value = JSON.parse(decoder.decode(body));
      const status = sandboxResponse.status;
      console.log(JSON.stringify({
        event: status === 200 ? "resolution_completed" : "resolution_denied",
        requestId: binding.requestId,
        artifactSha256: binding.artifactSha256,
        status
      }));
      return signedJson(env.RESOLVER_AUTH_TOKEN, binding.requestId, status, value);
    } catch (error) {
      console.error(JSON.stringify({ event: "resolver_failed", requestId: binding.requestId, error: errorMessage(error) }));
      return signedJson(env.RESOLVER_AUTH_TOKEN, binding.requestId, 503, {
        schemaVersion: 1,
        requestId: binding.requestId,
        error: "Resolver sandbox was unavailable"
      });
    }
  }
};

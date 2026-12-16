"use strict";
const test = require("node:test"), assert = require("node:assert/strict");
const fs = require("node:fs/promises"), os = require("node:os"), path = require("node:path");
const { EventEmitter } = require("node:events"), { PassThrough } = require("node:stream");
const { downloadFile } = require("../src/http-client");
async function destination(t) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-download-abort-"));
  t.after(() => fs.rm(root, { recursive: true, force: true })); return path.join(root, "archive.data");
}
function transport(handler) {
  return { get(url, options, receive) {
    const request = new EventEmitter(); request.destroyed = false;
    const onAbort = () => { const error = new Error("inert transport aborted"); error.name = "AbortError"; request.emit("error", error); };
    const cleanup = () => options.signal?.removeEventListener("abort", onAbort);
    request.destroy = () => { request.destroyed = true; cleanup(); };
    request.once("error", cleanup); options.signal?.addEventListener("abort", onAbort, { once: true });
    queueMicrotask(() => { if (!request.destroyed) handler({ url, options, request, receive, cleanup }); });
    return request;
  } };
}
const validate = value => ({ url: new URL(value) });
test("pre-aborted artifact downloads do not validate, open a file or request transport", async t => {
  const file = await destination(t), controller = new AbortController(); controller.abort();
  await assert.rejects(downloadFile("https://example.invalid/inert", file, { signal: controller.signal,
    validate: () => assert.fail("aborted download validated upstream"), transport: { get: () => assert.fail("aborted download requested transport") } }), { name: "AbortError" });
  await assert.rejects(fs.access(file), { code: "ENOENT" });
});
test("streaming download cancellation forwards the same signal and removes a partial artifact", async t => {
  const file = await destination(t), controller = new AbortController(); let response, destroyed = false;
  const task = downloadFile("https://example.invalid/inert", file, { validate, signal: controller.signal,
    transport: transport(({ options, request, receive }) => {
      assert.equal(options.signal, controller.signal);
      response = new PassThrough(); response.statusCode = 200;
      const destroy = request.destroy; request.destroy = () => { destroyed = true; destroy(); };
      receive(response); response.write("inert partial archive"); setImmediate(() => controller.abort());
    }) });
  await assert.rejects(task, { name: "AbortError" });
  assert.equal(destroyed, true); assert.equal(response.destroyed, true);
  await assert.rejects(fs.access(file), { code: "ENOENT" });
});
test("cancellation between redirect hops prevents the next upstream policy/transport call", async t => {
  const file = await destination(t), controller = new AbortController(); let policies = 0, requests = 0;
  await assert.rejects(downloadFile("https://example.invalid/start", file, { signal: controller.signal,
    validate: value => { policies++; return validate(value); },
    transport: transport(({ receive, cleanup }) => {
      requests++; const response = new PassThrough(); response.statusCode = 302; response.headers = { location: "/next" };
      response.once("end", () => { cleanup(); queueMicrotask(() => controller.abort()); });
      receive(response); response.end();
    }) }), { name: "AbortError" });
  assert.equal(policies, 1); assert.equal(requests, 1); await assert.rejects(fs.access(file), { code: "ENOENT" });
});
test("successful bounded downloads preserve exact bytes with or without an un-aborted signal", async t => {
  for (const signal of [undefined, new AbortController().signal]) {
    const file = await destination(t), body = Buffer.from([0, 1, 127, 255]);
    const result = await downloadFile("https://example.invalid/inert", file, { validate, signal, maxBytes: body.length,
      transport: transport(({ options, receive, cleanup }) => {
        assert.equal(options.signal, signal);
        const response = new PassThrough(); response.statusCode = 200; response.once("end", cleanup); receive(response); response.end(body);
      }) });
    assert.equal(result.bytes, body.length); assert.deepEqual(await fs.readFile(file), body);
    if (process.platform !== "win32") assert.equal((await fs.stat(file)).mode & 0o777, 0o600);
  }
});
test("failed exclusive downloads preserve an existing destination", async t => {
  const file = await destination(t), original = "inert original artifact", controller = new AbortController();
  await fs.writeFile(file, original);
  await assert.rejects(downloadFile("https://example.invalid/inert", file, { validate, signal: controller.signal,
    transport: transport(({ receive, cleanup }) => {
      const response = new PassThrough(); response.statusCode = 200; response.once("end", cleanup); receive(response); response.end("inert replacement");
    }) }));
  assert.equal(await fs.readFile(file, "utf8"), original);
});

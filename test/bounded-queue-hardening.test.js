"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const { BoundedQueue } = require("../src/bounded-queue");

test("invalid byte sizes cannot corrupt queue accounting", () => {
  const queue = new BoundedQueue({ concurrency: 0, maxTasks: 4, maxBytes: 8 });
  for (const bytes of [NaN, Infinity, -Infinity, "4", null, -1, 0.5, Number.MAX_SAFE_INTEGER + 1]) {
    assert.equal(queue.enqueue(() => {}, bytes), false, String(bytes));
    assert.equal(queue.count, 0);
    assert.equal(queue.bytes, 0);
  }
  queue.close();
});

test("queue totals remain safe integers even with a larger configured cap", () => {
  const queue = new BoundedQueue({ concurrency: 0, maxTasks: 2, maxBytes: Number.MAX_VALUE });
  assert.equal(queue.enqueue(() => {}, Number.MAX_SAFE_INTEGER), true);
  assert.equal(queue.enqueue(() => {}, 1), false);
  assert.equal(queue.bytes, Number.MAX_SAFE_INTEGER);
  queue.close();
});

test("a failing error reporter does not leak a rejection or strand queued work", () => {
  const modulePath = path.resolve(__dirname, "../src/bounded-queue.js");
  const script = `
    const assert = require("node:assert/strict");
    const { BoundedQueue } = require(${JSON.stringify(modulePath)});
    const unhandled = [];
    process.on("unhandledRejection", error => unhandled.push(error));
    (async () => {
      for (const onError of [() => { throw Error("reporter failed"); }, async () => { throw Error("reporter failed"); }]) {
        const queue = new BoundedQueue({ onError, maxTasks: 2, maxBytes: 2 });
        let progressed = false;
        assert.equal(queue.enqueue(() => { throw Error("task failed"); }, 1), true);
        assert.equal(queue.enqueue(() => { progressed = true; }, 1), true);
        await new Promise(resolve => setTimeout(resolve, 20));
        assert.equal(progressed, true);
        assert.equal(queue.running, 0);
        assert.equal(queue.bytes, 0);
        queue.close();
      }
      assert.equal(unhandled.length, 0);
    })().catch(error => { console.error(error); process.exitCode = 1; });
  `;
  execFileSync(process.execPath, ["-e", script], { timeout: 5000 });
});

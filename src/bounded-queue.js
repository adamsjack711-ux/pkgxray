"use strict";

// Count queued AND executing work. Byte accounting bounds retained frames while
// an asynchronous operation (disk, network, pin storage) is pending.
class BoundedQueue {
  constructor({ concurrency = 1, maxTasks = 128, maxBytes = 8 * 1024 * 1024, onError = () => {} } = {}) {
    Object.assign(this, { concurrency, maxTasks, maxBytes, onError });
    this.tasks = []; this.running = 0; this.count = 0; this.bytes = 0; this.closed = false;
  }
  enqueue(fn, bytes = 0) {
    if (this.closed || this.count >= this.maxTasks || !Number.isSafeInteger(bytes) || bytes < 0 ||
        !Number.isSafeInteger(this.bytes + bytes) || this.bytes + bytes > this.maxBytes) return false;
    this.count++; this.bytes += bytes; this.tasks.push({ fn, bytes }); this.drain(); return true;
  }
  drain() {
    while (!this.closed && this.running < this.concurrency && this.tasks.length) {
      const task = this.tasks.shift(); this.running++;
      Promise.resolve().then(task.fn).catch(async error => {
        // Reporting failure must not leak a rejection or strand queue capacity.
        try { await this.onError(error); } catch { /* Preserve the original task failure. */ }
      }).finally(() => {
        this.running--; this.count--; this.bytes -= task.bytes; this.drain();
      });
    }
  }
  remove(fn) {
    const index = this.tasks.findIndex(task => task.fn === fn);
    if (index < 0) return false;
    const [task] = this.tasks.splice(index, 1);
    this.count--; this.bytes -= task.bytes;
    return true;
  }
  close() {
    this.closed = true;
    for (const task of this.tasks) { this.count--; this.bytes -= task.bytes; }
    this.tasks = [];
  }
}
module.exports = { BoundedQueue };

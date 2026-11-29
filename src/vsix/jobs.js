'use strict';
const { Worker, isMainThread, parentPort, workerData } = require('node:worker_threads');
if (!isMainThread && workerData?.vsixJob) {
  require('./offline').denyExternalEffects();
  const { compareArchives } = require('./compare'), { readZip } = require('./archive');
  compareArchives(readZip(Buffer.from(workerData.before)), readZip(Buffer.from(workerData.after)))
    .then(report => parentPort.postMessage({ report }), error => parentPort.postMessage({ error: error.message }));
}
class Comparisons {
  constructor() { this.active = false; }
  async run(before, after, { signal } = {}) {
    signal?.throwIfAborted();
    if (this.active) throw Error('A comparison is already running. Wait for it to finish.');
    this.active = true;
    try {
      return await new Promise((resolve, reject) => {
        const worker = new Worker(__filename, { workerData: { vsixJob: true, before, after }, resourceLimits: { maxOldGenerationSizeMb: 256, maxYoungGenerationSizeMb: 32 } });
        let done = false;
        const finish = (error, report) => { if (done) return; done = true; clearTimeout(timer); signal?.removeEventListener('abort', abort); void worker.terminate(); error ? reject(error) : resolve(report); };
        const abort = () => finish(Error('Comparison cancelled; nothing approved.'));
        const timer = setTimeout(() => finish(Error('Comparison exceeded 45-second deadline; nothing approved.')), 45000);
        signal?.addEventListener('abort', abort, { once: true });
        if (signal?.aborted) abort();
        worker.once('message', data => finish(data.error ? Error(data.error) : null, data.report));
        worker.once('error', () => finish(Error('Comparison worker failed within resource limits; nothing approved.')));
        worker.once('exit', () => { if (!done) finish(Error('Comparison ended without evidence; nothing approved.')); });
      });
    } finally { this.active = false; }
  }
}
module.exports = { Comparisons };

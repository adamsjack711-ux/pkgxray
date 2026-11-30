"use strict";

// Trusted scanner worker only. Input is source text, never imported/evaluated.
const { Worker, isMainThread, parentPort, workerData } = require("node:worker_threads");
const LARGE_LIMITS = Object.freeze({ maxFileBytes: 4 * 1024 * 1024, maxTotalBytes: 8 * 1024 * 1024,
  maxFiles: 8, timeoutMs: 15000 });
const MAX_REPORT_BYTES = 1024 * 1024;
let active = 0;
function largeOptions(options = {}) {
  if (!options || typeof options !== "object" || Array.isArray(options) || Object.keys(options).some(key => !Object.hasOwn(LARGE_LIMITS, key))) throw new Error("Unsupported large entrypoint limit");
  return Object.fromEntries(Object.entries(LARGE_LIMITS).map(([key, maximum]) => {
    const value = options[key] ?? maximum;
    if (!Number.isSafeInteger(value) || value < 1 || value > maximum) throw new Error(`${key} must be a positive integer within the large entrypoint limit`);
    return [key, value];
  }));
}
if (!isMainThread && workerData?.actionsLargeEntrypoints === true) {
  require("./vsix/offline").denyExternalEffects();
  try {
    const report = require("./auditor").auditEvidence({ packageName: "Large local GitHub Action entrypoints", ecosystem: "npm",
      sourceFiles: workerData.sourceFiles, sourceCoverage: { complete: false, runtimeFiles: Object.keys(workerData.sourceFiles),
        reasons: ["Large entrypoint inspection uses bounded static heuristics; full runtime behavior and dependencies are not modeled"] } });
    // Bound worker-to-host evidence as well as source input. Raw source remains
    // available only to its trusted caller; target exception strings never cross.
    if (Buffer.byteLength(JSON.stringify(report)) > MAX_REPORT_BYTES) parentPort.postMessage({ status: "report-limit" });
    else parentPort.postMessage({ status: "completed", findings: report.findings });
  } catch { parentPort.postMessage({ status: "worker-failed" }); }
}
async function inspectLargeSources(sourceFiles, options = {}) {
  const limits = largeOptions(options.limits), signal = options.signal;
  signal?.throwIfAborted();
  const entries = Object.entries(sourceFiles);
  if (entries.length > limits.maxFiles || entries.some(([file, content]) => typeof content !== "string" || file.length > 1024 || Buffer.byteLength(content) > limits.maxFileBytes) ||
      entries.reduce((sum, [, content]) => sum + Buffer.byteLength(content), 0) > limits.maxTotalBytes) throw new Error("Large entrypoint input exceeds its source budget");
  if (!entries.length) return { status: "not-requested", findings: [] };
  if (active >= 2) return { status: "busy", findings: [] };
  active++;
  try {
    return await new Promise((resolve, reject) => {
      const worker = new Worker(__filename, { workerData: { actionsLargeEntrypoints: true, sourceFiles },
        resourceLimits: { maxOldGenerationSizeMb: 256, maxYoungGenerationSizeMb: 32 } });
      let finished = false;
      const finish = (result, error) => {
        if (finished) return;
        finished = true; clearTimeout(timer); signal?.removeEventListener("abort", abort);
        // Admission stays occupied until termination settles, including abort
        // and deadline paths; finished work cannot leave an uncounted worker.
        void worker.terminate().catch(()=>{}).then(()=>{ error ? reject(error) : resolve(result); });
      };
      const abort = () => finish(null, signal.reason || new Error("Large entrypoint inspection cancelled"));
      const timer = setTimeout(() => finish({ status: "timeout", findings: [] }), limits.timeoutMs);
      signal?.addEventListener("abort", abort, { once: true });
      if (signal?.aborted) abort();
      worker.once("message", result => {
        if (!result || !["completed", "report-limit", "worker-failed"].includes(result.status) ||
            (result.status === "completed" && !Array.isArray(result.findings))) return finish({ status: "worker-failed", findings: [] });
        finish({ status: result.status, findings: result.status === "completed" ? result.findings : [] });
      });
      worker.once("error", () => finish({ status: "worker-failed", findings: [] }));
      worker.once("exit", () => finish({ status: "worker-failed", findings: [] }));
    });
  } finally { active--; }
}
module.exports = { LARGE_LIMITS, largeOptions, inspectLargeSources };

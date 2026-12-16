"use strict";
// Trusted worker boundary. Public analysis accepts an opaque collector context,
// not a serialized profile or a coverage provenance assertion.
const { Worker, isMainThread, parentPort, workerData } = require("node:worker_threads");
const { getCollectedActionContext } = require("./actions-input-bindings");
const LIMITS = Object.freeze({ timeoutMs: 15000, maxSnapshotBytes: 16 * 1024 * 1024, maxSnapshotNodes: 100000, maxResultBytes: 1024 * 1024, maxWorkers: 2 });
let active = 0;
function fail(code) { const error = new Error(`ACTIONS_INPUT_${code}`); error.code = error.message; return error; }
function boundedRecord(record) {
  const stack = [record]; let bytes = 0, nodes = 0;
  while (stack.length) {
    if (++nodes > LIMITS.maxSnapshotNodes) throw fail("SNAPSHOT_BUDGET");
    const value = stack.pop();
    if (typeof value === "string") bytes += Buffer.byteLength(value);
    else if (typeof value === "number" || typeof value === "boolean") bytes += 8;
    else if (value && typeof value === "object") {
      if (!Array.isArray(value) && ![Object.prototype, null].includes(Object.getPrototypeOf(value))) throw fail("SNAPSHOT_SCHEMA");
      for (const key of Object.keys(value)) { bytes += Buffer.byteLength(key); const descriptor = Object.getOwnPropertyDescriptor(value, key); if (!Object.hasOwn(descriptor, "value")) throw fail("SNAPSHOT_SCHEMA"); stack.push(descriptor.value); }
    } else if (!["undefined", "object"].includes(typeof value)) throw fail("SNAPSHOT_SCHEMA");
    if (bytes > LIMITS.maxSnapshotBytes) throw fail("SNAPSHOT_BUDGET");
  }
}
if (!isMainThread && workerData?.actionsInputFlowWorker === true) {
  require("./vsix/offline").denyExternalEffects();
  try {
    boundedRecord(workerData.record);
    const result = workerData.operation === "discover" ? require("./actions-input-discovery").discoverInputImports(workerData.record.sources, workerData.record.discoveryLimits,workerData.record.largeRootFiles)
      : workerData.operation === "analyze" ? require("./actions-input-flows-core").analyzeInputFlowRecord(workerData.record, {limits:{maxNodes:Math.max(1,200000-(workerData.record.discoveryAstNodes||0))},largeRootFiles:workerData.record.largeInputFlowFiles||[]}) : null;
    if (!result) parentPort.postMessage({ status: "worker-failed" });
    else if (Buffer.byteLength(JSON.stringify(result)) > LIMITS.maxResultBytes) parentPort.postMessage({ status: "report-limit" });
    else parentPort.postMessage({ status: "completed", result });
  } catch { parentPort.postMessage({ status: "worker-failed" }); }
}
async function runInputWorker(operation, record, { signal, deadline = Date.now() + LIMITS.timeoutMs } = {}) {
  signal?.throwIfAborted(); boundedRecord(record);
  if (active >= LIMITS.maxWorkers) return { status: "busy" };
  const time = Math.min(LIMITS.timeoutMs, deadline - Date.now()); if (time <= 0) return { status: "timeout" };
  active++;
  try {
    return await new Promise((resolve, reject) => {
      let worker;
      try { worker = new Worker(__filename, { workerData: { actionsInputFlowWorker: true, operation, record }, resourceLimits: { maxOldGenerationSizeMb: 256, maxYoungGenerationSizeMb: 32 } }); }
      catch { resolve({ status: "worker-failed" }); return; }
      let finished = false;
      const finish = (value, error) => {
        if (finished) return; finished = true; clearTimeout(timer); signal?.removeEventListener("abort", abort);
        void worker.terminate().catch(() => {}).then(() => error ? reject(error) : resolve(value));
      };
      const abort = () => finish(null, signal.reason || fail("ABORTED"));
      const timer = setTimeout(() => finish({ status: "timeout" }), time);
      signal?.addEventListener("abort", abort, { once: true }); if (signal?.aborted) abort();
      worker.once("message", result => {
        if (!result || !["completed", "worker-failed", "report-limit"].includes(result.status) || (result.status === "completed" && (!result.result || typeof result.result !== "object"))) finish({ status: "worker-failed" });
        else finish(result);
      });
      worker.once("error", () => finish({ status: "worker-failed" }));
      worker.once("exit", () => finish({ status: "worker-failed" }));
    });
  } finally { active--; }
}
async function discoverActionInputImports(sources, options = {}) { return runInputWorker("discover", { sources, discoveryLimits:options.limits,largeRootFiles:options.largeRootFiles||[] }, options); }
async function analyzeActionInputFlows(context, options) {
  const record = getCollectedActionContext(context); if (!record) throw fail("CAPTURE_CONTEXT");
  if (record.discoveryAstNodes >= 200000) return {status:"budget"};
  try { return await runInputWorker("analyze", record, options); }
  catch(error) { if (error.code==="ACTIONS_INPUT_SNAPSHOT_BUDGET") return {status:"budget"};throw error; }
}
module.exports = { analyzeActionInputFlows, discoverActionInputImports, LIMITS };

// Fixed reporting projection only: this never creates a registered context or
// grants the serialized counters provenance/installation authority.
function publicActionInputFlowCoverage(value) {
  if (!value || typeof value!=="object" || Array.isArray(value)) return undefined;
  const core=require("./actions-input-flows-core"), count=(number,max)=>Number.isSafeInteger(number)&&number>=0&&number<=max?number:null;
  const caps={rootsAnalyzed:480,filesParsed:core.LIMITS.maxFiles,bytesParsed:core.LIMITS.maxSourceBytes,astNodes:core.LIMITS.maxNodes+1,operations:core.LIMITS.maxOperations+1,localCalls:core.LIMITS.maxCalls+1,branchSnapshots:core.LIMITS.maxBranches+1,factCount:core.LIMITS.maxFacts};
  const collectionKinds=["source-budget","source-unavailable","unsupported-runtime-extension","package-namespace-unresolved","package-context-unresolved","outside-root-package-context","module-namespace-unresolved","module-depth","module-unresolved","ast-budget","reference-budget","parse-error","dynamic-loader","shadowed-loader","external-module","invalid-literal-path","discovery-worker-failed","discovery-timeout","discovery-busy","discovery-report-limit","discovery-budget","collection-budget","other"];
  const rawScope=value.importMembershipScope,largeMembership=rawScope==="includes-staged-large-roots";
  const groups=Object.fromEntries(["normalReadFiles","cachedNormalModuleFiles","cachedLargeModuleFiles","normalReadBytes","cachedNormalModuleBytes","cachedLargeModuleBytes"].map(key=>[key,count(value[key],key.endsWith("Files")?(key==="cachedLargeModuleFiles"?8:100):key==="cachedLargeModuleBytes"&&largeMembership?8*1024*1024:4*1024*1024)]));
  const files=count(value.capturedImportFiles,100),bytes=count(value.capturedImportBytes,largeMembership?8*1024*1024:4*1024*1024);
  const completeGroups=Object.values(groups).every(n=>n!==null),validScope=["normal","includes-staged-large-roots"].includes(rawScope),consistent=completeGroups&&validScope&&groups.normalReadBytes+groups.cachedNormalModuleBytes<=4*1024*1024&&["normalRead","cachedNormalModule","cachedLargeModule"].every(prefix=>groups[prefix+"Files"]!==0||groups[prefix+"Bytes"]===0)&&groups.normalReadFiles+groups.cachedNormalModuleFiles+groups.cachedLargeModuleFiles===files&&groups.normalReadBytes+groups.cachedNormalModuleBytes+groups.cachedLargeModuleBytes===bytes&&((groups.cachedLargeModuleFiles>0)===largeMembership)&&((groups.cachedLargeModuleBytes>0)===largeMembership);
  return {scope:"actions-declared-input-ast-value-flow",status:["completed","timeout","busy","budget","worker-failed","report-limit","context-unavailable"].includes(value.status)?value.status:null,complete:false,
    ...Object.fromEntries(Object.entries(caps).map(([key,max])=>[key,count(value[key],max)])),
    parseNotAttempted:Object.fromEntries(["format","size","budget","source"].map(key=>[key,count(value.parseNotAttempted?.[key],250001)])),syntaxErrors:count(value.syntaxErrors,100),
    discoveryParseNotAttempted:Object.fromEntries(["size","budget"].map(key=>[key,count(value.discoveryParseNotAttempted?.[key],250001)])),discoverySyntaxErrors:count(value.discoverySyntaxErrors,100),
    bundlerModulesModeled:false,
    discoveryAstNodes:count(value.discoveryAstNodes,200001),capturedImportFiles:files,capturedImportBytes:validScope?(consistent?bytes:null):bytes,importMembershipScope:consistent?rawScope:null,
    ...Object.fromEntries(Object.entries(groups).map(([key,n])=>[key,consistent?n:null])),
    gapCounts:Object.fromEntries(core.GAP_KINDS.map(kind=>[kind,count(value.gapCounts?.[kind],250001)])),
    collectionGapCounts:Object.fromEntries(collectionKinds.map(kind=>[kind,count(value.collectionGapCounts?.[kind],2048)])),
    limits:Object.fromEntries(Object.entries(core.LIMITS).map(([key,max])=>[key,Number.isSafeInteger(value.limits?.[key])&&value.limits[key]>=1&&value.limits[key]<=max?value.limits[key]:null])),
    actualValuesResolved:false,executionObserved:false,installationAuthorized:false};
}
function collectionGapCounts(gaps) {
  const known=new Set(["source-budget","source-unavailable","unsupported-runtime-extension","package-namespace-unresolved","package-context-unresolved","outside-root-package-context","module-namespace-unresolved","module-depth","module-unresolved","ast-budget","reference-budget","parse-error","dynamic-loader","shadowed-loader","external-module","invalid-literal-path","discovery-worker-failed","discovery-timeout","discovery-busy","discovery-report-limit","discovery-budget","collection-budget"]);
  const counts=Object.fromEntries([...known,"other"].map(key=>[key,0]));for(const gap of gaps){const key=known.has(gap.kind)?gap.kind:"other";counts[key]=Math.min(2048,counts[key]+1);}return counts;
}
module.exports.publicActionInputFlowCoverage=publicActionInputFlowCoverage;
module.exports.collectionGapCounts=collectionGapCounts;

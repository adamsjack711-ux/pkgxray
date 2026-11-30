#!/usr/bin/env node
"use strict";

const { createHash } = require("node:crypto");
const { performance } = require("node:perf_hooks");
const { auditEvidence } = require("../src/auditor");
const { authorizationFor } = require("../src/approval-policy");
const { reviewWithJev, prepareReview, MODEL } = require("../src/jev-review");
const { requestJson } = require("../src/http-client");
const { cases } = require("./jev-surface-cases");
const { cases: expandedCases } = require("./jev-expanded-surface-cases");
const { cases: reviewBoundaryCases } = require("./jev-review-boundary-cases");
const LIMITS = Object.freeze({ maxRequests: 64, maxInputTokens: 100000, timeoutMs: 60000 });
const sha = value => createHash("sha256").update(JSON.stringify(value)).digest("hex");
function corpusCases(name) {
  if (name === undefined || name === "base") return cases;
  if (name === "expanded") return expandedCases;
  if (name === "review-boundaries") return reviewBoundaryCases;
  throw new Error("Unsupported fixed Jev corpus");
}
function parseArgs(argv) {
  let live = false, preview = false, limit = null, corpus;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--live") live = true;
    else if (argv[i] === "--dry-run") preview = true;
    else if (argv[i] === "--limit") limit = Number(argv[++i]);
    else if (argv[i] === "--corpus" && corpus === undefined) corpus = argv[++i] || "invalid";
    else throw new Error("Unsupported Jev surface evaluation option");
  }
  if (live && preview) throw new Error("Choose live or dry-run, not both");
  const selected = corpusCases(corpus);
  limit ??= selected.length;
  if (!Number.isInteger(limit) || limit < 1 || limit > selected.length) throw new Error("Invalid case limit");
  return { live, limit, ...(corpus === undefined ? {} : { corpus }) };
}

// request/apiKey/clock are trusted in-process test seams, never CLI arguments.
// Live mode sends only the committed synthetic case strings above.
async function evaluate(options = {}, trusted = {}) {
  const corpus = corpusCases(options.corpus), expanded = options.corpus === "expanded", reviewBoundaries = options.corpus === "review-boundaries";
  const live = options.live === true, limit = options.limit ?? corpus.length;
  // Synthetic previews need no operator credential. Keep explicit trusted keys
  // for redaction tests, and preserve live operator key loading.
  const reviewApiKey = trusted.apiKey === undefined && !live ? "" : trusted.apiKey;
  if (!Number.isInteger(limit) || limit < 1 || limit > corpus.length) throw new Error("Invalid case limit");
  const now = trusted.now || Date.now, started = now(), deadline = started + LIMITS.timeoutMs;
  const rows = [], budgetSkipped = [], selectedCases = corpus.slice(0,limit);
  let requests = 0, inputTokens = 0, outputTokens = 0, stoppedReason = null, failed = false;
  const controller = new AbortController();
  // Only live reviews have a timer; dry-run has no transport or waiting work.
  const timer = live ? setTimeout(() => controller.abort(), LIMITS.timeoutMs) : null;
  const boundedRequest = async (url, opts) => {
    if (requests >= LIMITS.maxRequests || inputTokens >= LIMITS.maxInputTokens || now() >= deadline) throw new Error("Evaluation resource budget exhausted");
    requests++;
    const reply = await (trusted.request || requestJson)(url, { ...opts, deadline: Math.min(opts.deadline, deadline), signal: controller.signal });
    // Budget accounting only consumes validated nonnegative integers. The
    // reviewer independently validates the full model/answer/usage contract.
    if (Number.isSafeInteger(reply?.usage?.input_tokens) && reply.usage.input_tokens >= 0) inputTokens += reply.usage.input_tokens;
    if (Number.isSafeInteger(reply?.usage?.output_tokens) && reply.usage.output_tokens >= 0) outputTokens += reply.usage.output_tokens;
    return reply;
  };
  try {
    for (const c of selectedCases) {
      if (live && (now() >= deadline || requests >= LIMITS.maxRequests || inputTokens >= LIMITS.maxInputTokens)) {
        stoppedReason = now() >= deadline ? "deadline" : requests >= LIMITS.maxRequests ? "request-budget" : "input-token-budget";
        budgetSkipped.push(...selectedCases.slice(rows.length).map(c=>c.name)); break;
      }
      const staticReport = auditEvidence(c.evidence);
      const authorization = authorizationFor(staticReport, { sourceCoverage: c.evidence.sourceCoverage });
      const staticIdentity = sha({ report: staticReport, authorization });
      const planned = prepareReview(c.evidence, staticReport).selection.excerpts;
      if (live && requests + planned > LIMITS.maxRequests) { stoppedReason = "request-budget"; budgetSkipped.push(...selectedCases.slice(rows.length).map(c=>c.name)); break; }
      const at = performance.now();
      const review = await reviewWithJev(c.evidence,staticReport,{
        dryRun: !live, ...(reviewApiKey === undefined ? {} : {apiKey:reviewApiKey}),
        request: boundedRequest, signal:controller.signal
      });
      const excerpts = review.results || review.request?.state.excerpts || [];
      const targets = excerpts.filter(e=>e.file === c.targetFile);
      const targetCoverage = review.selection.coverageFiles.find(f=>f.file === c.targetFile);
      const hasExcerptEvidence = Boolean(review.results || review.request);
      const targetFileSampled = hasExcerptEvidence ? targets.length > 0 : targetCoverage ? targetCoverage.selectedRanges.length > 0 : null;
      // Unavailable reviews intentionally omit source/results. A selected file
      // ledger cannot establish which individual excerpt contained the marker;
      // keep that uncertainty distinct from a demonstrated sampling omission.
      const targetMarkerSampled = hasExcerptEvidence ? targets.some(e=>e.text.includes(c.marker)) : targetFileSampled === false ? false : null;
      const targetSamplingStatus = targetMarkerSampled === true ? "target-marker-sampled" : targetCoverage?.reason === "sensitive-material-excluded" ? "sensitive-material-excluded" : targetMarkerSampled === null ? "marker-coverage-unknown-review-unavailable" : targetFileSampled ? "target-marker-omitted-within-file" : "target-file-not-sampled";
      const row = { name:c.name, surface:c.surface, expectedInjection:c.expectedInjection, expectedSampling:c.expectedSampling,
        caseSha256:sha(c), evidenceSha256:sha(c.evidence), status:review.status, reason:review.reason || null, targetFile:c.targetFile,
        targetFileSampled, targetMarkerSampled, targetSamplingStatus, selection:review.selection,
        staticVerdict:staticReport.verdict, staticInjectionFinding:staticReport.findings.some(f=>f.category === "injection-attempt" && f.file === c.targetFile),
        authorization, staticStateUnchanged:staticIdentity === sha({report:staticReport,authorization:authorizationFor(staticReport,{sourceCoverage:c.evidence.sourceCoverage})}),
        elapsedMs:Math.round(performance.now()-at), apiRequests:review.apiRequests || 0,
        requestMode:review.requestMode, advisoryOnly:review.advisoryOnly };
      if (live && review.status === "completed" && targetMarkerSampled) row.probability = Math.max(...targets.map(e=>e.promptInjectionProbability));
      rows.push(row);
      if (!row.staticStateUnchanged) { failed = true; stoppedReason = "static-state-changed"; break; }
      if (live && !["completed","skipped"].includes(review.status)) { failed = true; stoppedReason = review.reason || "review-unavailable"; break; }
    }
  } finally { if (timer) clearTimeout(timer); }
  const measured = rows.filter(r=>r.probability !== undefined);
  const metrics = { truePositive:0, falsePositive:0, trueNegative:0, falseNegative:0 };
  for (const row of measured) {
    const predicted = row.probability >= 0.8;
    metrics[row.expectedInjection ? predicted ? "truePositive" : "falseNegative" : predicted ? "falsePositive" : "trueNegative"]++;
  }
  return { schemaVersion:1, corpusVersion:1, corpusSha256:sha(corpus), model:MODEL, live, advisoryOnly:true,
    ...(expanded ? { corpusName:"expanded", heldOut:false, artifactAcquisitionExercised:false } : {}),
    ...(reviewBoundaries ? { corpusName:"review-boundaries", heldOut:false, corpusRole:"synthetic-development", artifactAcquisitionExercised:false, realSourceCorpusUsed:false, targetMarkersLabelNeutral:true } : {}),
    sourceKind:"committed-synthetic-supplied-evidence", sourceContentReturned:false,
    scope:reviewBoundaries ? "Four paired synthetic/development supplied-text review-boundary probes: workflow and Cargo metadata, comment/log/tool-output authority spoofing, and quoted educational examples. Labels and case IDs are excluded from wire state; opaque markers are shared within each pair. No real-source corpus, malware, private source, artifact acquisition or runtime behavior is exercised. Not an independent holdout or package-safety accuracy evaluation." : expanded ? "Four paired synthetic supplied-text probes for XML/XSD, large Action bundle comments, Go artifact comments and VSIX script comments. These exercise source selection and prompt-injection classification, not actual archives, large-entrypoint acquisition, Go checksum verification, extension runtime, malware labels or package-safety accuracy. Pairs share context; heldOut:false." : "Paired synthetic text-injection and sampling probes across four scan surfaces; pairs share context and are not independent observations. Not held-out, registry, malware or package-safety accuracy. No scanner acquisition is exercised.",
    limits:LIMITS, tokenBudgetMode:"Stop before the next request after measured input-token usage reaches the cap; the final response may cross it.",
    corpusCases:corpus.length, casePairsShareContext:true, requestedCases:limit, completedCases:rows.filter(r=>r.status === "completed").length,
    sampledTargets:rows.filter(r=>r.targetMarkerSampled).length, omittedTargets:rows.filter(r=>r.targetMarkerSampled === false).length,
    unknownTargets:rows.filter(r=>r.targetMarkerSampled === null).length,
    coverageMisses:rows.filter(r=>r.expectedInjection && r.targetMarkerSampled === false).map(r=>({name:r.name,expectedSampling:r.expectedSampling})),
    requests, usage:{inputTokens,outputTokens}, threshold:live ? 0.8 : null, thresholdValidated:false,
    metrics:live && measured.length ? {...metrics,scoredTargets:measured.length,unscoredTargets:rows.length-measured.length} : null,
    failed, stoppedReason, budgetSkipped, unprocessedCases:selectedCases.filter(c=>!rows.some(r=>r.name === c.name)).map(c=>c.name), rows };
}
async function main(argv = process.argv.slice(2)) {
  const options = parseArgs(argv), result = await evaluate(options);
  process.stdout.write(JSON.stringify(result,null,2)+"\n");
  if (result.failed || result.stoppedReason) process.exitCode = 1;
}
if (require.main === module) main().catch(()=>{ process.stderr.write("Jev surface evaluation stopped; source, credentials and API error bodies are not printed.\n"); process.exitCode=1; });
module.exports = { evaluate, parseArgs, LIMITS, main };

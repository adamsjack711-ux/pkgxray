"use strict";

const { reviewWithJev, publicJevReview, MODEL } = require("./jev-review");
const GATE = Object.freeze({ version: 1, model: MODEL, threshold: 0.9, action: "review" });

function reviewOptions(options = {}) {
  if (options.jevGate !== undefined && typeof options.jevGate !== "boolean") throw new Error("jevGate must be a boolean");
  const mode = options.jevReview === true ? (options.jevReviewDryRun ? "preview" : "live") : options.jevReview === false ? undefined : options.jevReview ?? (options.jevReviewDryRun ? "preview" : undefined);
  if (mode !== undefined && !["preview", "live"].includes(mode)) throw new Error("jevReview must be preview or live");
  if (options.jevGate && (mode === "preview" || options.jevReviewDryRun)) throw new Error("Jev gating requires live review; preview cannot gate");
  return { mode: mode || (options.jevGate ? "live" : undefined), gate: options.jevGate === true };
}

// Run after local configuration, before any decision, receipt or promotion.
// Keep hosted evidence outside shared static caches. The gate can only tighten.
async function integrateJev(evidence, report, options = {}) {
  const { mode, gate } = reviewOptions(options);
  if (!mode) return report;
  const review = await reviewWithJev(evidence, report, {
    ...options.jevOptions, dryRun: mode === "preview", signal: options.signal
  });
  options.signal?.throwIfAborted();
  report.jevReview = options.jevIncludeSource ? review : publicJevReview(review);
  if (!gate) return report;
  const hits = review.status === "completed" ? review.results.filter(r => r.promptInjectionProbability >= GATE.threshold) : [];
  const reason = review.status !== "completed" ? "jev-review-unavailable" : hits.length ? "jev-prompt-injection" : null;
  report.jevGate = { ...GATE, status: reason ? "held" : "passed", reason, staticVerdict: report.verdict,
    references: hits.map(({ text, ...reference }) => reference) };
  report.jevReview.advisoryOnly = false;
  report.jevReview.gate = report.jevGate;
  if (reason) {
    report.findings = [...(report.findings || []), ...(hits.length ? hits.map(r => ({
      severity: "medium", category: reason, file: r.file, line: r.startLine,
      snippet: `Jev probability ${r.promptInjectionProbability}; excerpt SHA-256 ${r.sha256}`,
      rationale: "The explicitly requested Jev gate requires review of this sampled prompt-injection signal. The threshold is an operator policy, not validated accuracy."
    })) : [{ severity: "medium", category: reason, file: "JEV_REVIEW", snippet: review.reason || review.status,
      rationale: "The explicitly requested hosted check did not complete; approval is held." }])];
    if (report.verdict !== "block") report.verdict = "review";
    report.summary = `${report.summary || ""} Jev gate requires review (${reason}).`.trim();
  }
  return report;
}
// Receipt identity binds classification evidence, excluding transport timing and
// accounting fields so a repeated identical review can retain its review ID.
function receiptEvidence(review) {
  const safe = publicJevReview(review);
  return { status: safe.status, reason: safe.reason, model: safe.model || safe.requestedModel,
    selection: safe.selection, results: safe.results };
}
module.exports = { integrateJev, reviewOptions, receiptEvidence, GATE };

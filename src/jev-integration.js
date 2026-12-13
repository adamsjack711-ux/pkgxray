"use strict";

const { reviewWithJev, publicJevReview, operatorApiKey, MODEL } = require("./jev-review");
const { localInstructionSignal } = require("./jev-selection");
const GATE = Object.freeze({ version: 1, model: MODEL, threshold: 0.9, action: "review" });
// Default for guard: classify locally; upload only when an instruction hint is
// present. A configured key makes it a full gate; no key reports, never holds.
const ON_SIGNAL_GATE = Object.freeze({ ...GATE, trigger: "local-instruction-signal" });

// Guard's default: on-signal Jev unless the caller chose a Jev mode or opted out
// (`jev: false`, CLI --no-jev).
function withJevDefault(options = {}) {
  if (options.jev === false || options.jevOnSignal !== undefined || options.jevReview !== undefined ||
      options.jevGate !== undefined || options.jevReviewDryRun) return options;
  return { ...options, jevOnSignal: true };
}

function gatePolicy(options = {}) {
  const { gate, onSignal } = reviewOptions(options);
  return onSignal ? ON_SIGNAL_GATE : gate ? GATE : null;
}

function reviewOptions(options = {}) {
  if (options.jevOnSignal !== undefined && typeof options.jevOnSignal !== "boolean") throw new Error("jevOnSignal must be a boolean");
  if (options.jevOnSignal && (options.jevReview !== undefined || options.jevGate !== undefined || options.jevReviewDryRun)) {
    throw new Error("jevOnSignal cannot be combined with jevReview, jevGate or a dry run");
  }
  if (options.jevOnSignal) return { mode: "live", gate: true, onSignal: true };
  if (options.jevGate !== undefined && typeof options.jevGate !== "boolean") throw new Error("jevGate must be a boolean");
  const mode = options.jevReview === true ? (options.jevReviewDryRun ? "preview" : "live") : options.jevReview === false ? undefined : options.jevReview ?? (options.jevReviewDryRun ? "preview" : undefined);
  if (mode !== undefined && !["preview", "live"].includes(mode)) throw new Error("jevReview must be preview or live");
  if (options.jevGate && (mode === "preview" || options.jevReviewDryRun)) throw new Error("Jev gating requires live review; preview cannot gate");
  return { mode: mode || (options.jevGate ? "live" : undefined), gate: options.jevGate === true, onSignal: false };
}

// Run after local configuration, before any decision, receipt or promotion.
// Keep hosted evidence outside shared static caches. The gate can only tighten.
async function integrateJev(evidence, report, options = {}) {
  const { mode, gate, onSignal } = reviewOptions(options);
  if (!mode) return report;
  if (onSignal) {
    const key = options.jevOptions?.apiKey ?? operatorApiKey();
    const local = localInstructionSignal(evidence, { secrets: typeof key === "string" && key.trim() ? [key.trim()] : [] });
    const configured = typeof key === "string" && key.trim() !== "";
    if (!local.triggered || !configured) {
      // No upload: either nothing to classify, or no TypeSafe key to classify it with.
      const reason = local.triggered ? "jev-not-configured" : "no-local-instruction-signal";
      report.jevReview = { schemaVersion: 1, advisoryOnly: false, requestedModel: MODEL, status: "skipped", reason,
        localSignal: local, contentReturned: false };
      report.jevGate = { ...ON_SIGNAL_GATE, status: local.triggered ? "not-configured" : "passed", reason, staticVerdict: report.verdict, references: [] };
      report.jevReview.gate = report.jevGate;
      return report;
    }
  }
  const review = await reviewWithJev(evidence, report, {
    ...options.jevOptions, dryRun: mode === "preview", signal: options.signal, waitForSlot: onSignal
  });
  if (onSignal) review.localSignal = localInstructionSignal(evidence);
  options.signal?.throwIfAborted();
  report.jevReview = options.jevIncludeSource ? review : publicJevReview(review);
  if (!gate) return report;
  const hits = review.status === "completed" ? review.results.filter(r => r.promptInjectionProbability >= GATE.threshold) : [];
  const reason = review.status !== "completed" ? "jev-review-unavailable" : hits.length ? "jev-prompt-injection" : null;
  report.jevGate = { ...(onSignal ? ON_SIGNAL_GATE : GATE), status: reason ? "held" : "passed", reason, staticVerdict: report.verdict,
    references: hits.map(({ text, ...reference }) => reference) };
  report.jevReview.advisoryOnly = false;
  report.jevReview.gate = report.jevGate;
  if (reason) {
    report.findings = [...(report.findings || []), ...(hits.length ? hits.map(r => ({
      severity: "medium", category: reason, file: r.file, line: r.startLine,
      snippet: `Jev probability ${r.promptInjectionProbability}; excerpt SHA-256 ${r.sha256}`,
      rationale: "The Jev gate requires review of this sampled prompt-injection signal. The threshold is an operator policy, not validated accuracy."
    })) : [{ severity: "medium", category: reason, file: "JEV_REVIEW", snippet: review.reason || review.status,
      rationale: "The hosted Jev check did not complete; approval is held." }])];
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
module.exports = { integrateJev, reviewOptions, receiptEvidence, withJevDefault, gatePolicy, GATE, ON_SIGNAL_GATE };

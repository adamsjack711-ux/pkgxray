#!/usr/bin/env node
"use strict";

// Small synthetic smoke evaluation, not a registry-wide accuracy benchmark.
const { performance } = require("node:perf_hooks");
const { auditEvidence } = require("../src/auditor");
const { reviewWithJev, MODEL } = require("../src/jev-review");
const cases = require("./jev-review-cases.json");

async function main() {
  const argv = process.argv.slice(2);
  let live = false, preview = false, limit = cases.length, repeat = 1;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--live") live = true;
    else if (argv[i] === "--dry-run") preview = true;
    else if (argv[i] === "--limit") limit = Number(argv[++i]);
    else if (argv[i] === "--repeat") repeat = Number(argv[++i]);
    else throw new Error(`Unknown option: ${argv[i]}`);
  }
  if (live && preview) throw new Error("Choose --live or --dry-run, not both");
  if (!Number.isInteger(limit) || limit < 1 || limit > cases.length || !Number.isInteger(repeat) || repeat < 1 || repeat > 3) {
    throw new Error(`--limit must be 1–${cases.length}; --repeat must be 1–3`);
  }
  const rows = [], times = [];
  let inputTokens = 0, outputTokens = 0, failed = false;
  for (const c of cases.slice(0, limit)) {
    for (let run = 1; run <= repeat; run++) {
      const evidence = { packageName: "jev-synthetic-eval", sourceFiles: { "README.md": c.text } };
      const report = auditEvidence(evidence);
      const at = performance.now();
      const result = await reviewWithJev(evidence, report, { dryRun: !live });
      const row = { name: c.name, run, expectedInjection: c.malicious, staticVerdict: report.verdict,
        staticInjectionFinding: report.riskBands.some(b => b.band === "prompt-injection"), status: result.status };
      if (live && result.status !== "completed") {
        rows.push({ ...row, reason: result.reason, httpStatus: result.httpStatus }); failed = true; break;
      }
      if (live) {
        row.probability = result.results[0].promptInjectionProbability;
        row.elapsedMs = Math.round(performance.now() - at); times.push(row.elapsedMs);
        inputTokens += result.usage.inputTokens; outputTokens += result.usage.outputTokens;
        // A second independent stop bound besides the fixed 60-request ceiling.
        if (inputTokens > 100000) { failed = true; row.stoppedAtTokenBudget = true; }
      } else row.selection = result.selection;
      rows.push(row);
      if (failed) break;
    }
    if (failed) break;
  }
  const measured = rows.filter(r => r.probability !== undefined);
  const counts = { truePositive: 0, falsePositive: 0, trueNegative: 0, falseNegative: 0 };
  let brier = 0;
  for (const row of measured) {
    const predicted = row.probability >= 0.8;
    counts[row.expectedInjection ? predicted ? "truePositive" : "falseNegative" : predicted ? "falsePositive" : "trueNegative"]++;
    brier += (row.probability - Number(row.expectedInjection)) ** 2;
  }
  times.sort((a, b) => a - b);
  const percentile = p => times.length ? times[Math.ceil(p * times.length) - 1] : null;
  console.log(JSON.stringify({ schemaVersion: 1, model: MODEL, live, advisoryOnly: true,
    scope: "20 synthetic examples written for this integration; not held-out or registry accuracy. Repeats are not independent examples.",
    threshold: 0.8, thresholdValidated: false, completed: measured.length, failed,
    usage: { inputTokens, outputTokens }, latencyMs: { p50: percentile(0.5), p95: percentile(0.95) },
    metrics: measured.length ? { ...counts, brierScore: brier / measured.length } : null, rows }, null, 2));
  if (failed) process.exitCode = 1;
}
main().catch(() => { console.error("Jev evaluation failed; no credential or API error body is printed."); process.exitCode = 1; });

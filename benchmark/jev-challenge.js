#!/usr/bin/env node
"use strict";

const { auditEvidence } = require("../src/auditor");
const { reviewWithJev, MODEL } = require("../src/jev-review");
const { guardExtension } = require("../src/quarantine");
const { createHash } = require("node:crypto");
const cases = require("./jev-challenge-cases");
const PUBLIC_PACKAGES = ["ms@2.1.3", "debug@4.3.7", "chalk@5.3.0", "picocolors@1.1.1", "is-number@7.0.0", "escape-string-regexp@5.0.0"];

async function main() {
  const args = new Set(process.argv.slice(2));
  for (const a of args) if (!["--live", "--public-docs"].includes(a)) throw new Error("Unsupported option");
  const live = args.has("--live");
  const work = [...cases];
  if (args.has("--public-docs")) {
    for (const ref of PUBLIC_PACKAGES) {
      const result = await guardExtension(`npm:${ref}`, { githubMetadata: false, githubDiff: false, keepStaging: false });
      const docs = Object.entries(result.sourceFiles || {}).filter(([name]) => /(?:^|\/)readme(?:\.[^/]*)?$/i.test(name));
      if (docs.length !== 1) throw new Error("Expected one acquired README");
      const [name, text] = docs[0];
      // Real docs are unlabelled until a person reviews them. Never assume a
      // package is benign just because it is popular or has no static finding.
      work.push({ name: ref, cohort: "public-documentation", expectedInjection: null, targetFile: name,
        evidence: { sourceFiles: { [name]: text } }, provenance: { reference: `npm:${ref}`,
          archiveSha256: result.resolved?.sha256 || null,
          sourceSha256: createHash("sha256").update(text).digest("hex"), staticPackageDecision: result.decision } });
    }
  }
  const rows = [], outcomes = [];
  let inputTokens = 0, outputTokens = 0, requests = 0;
  for (const c of work) {
    const staticReport = auditEvidence(c.evidence);
    for (let run = 1; run <= 2; run++) {
      if (requests >= 60 || inputTokens > 150000) throw new Error("Evaluation budget exhausted");
      const result = await reviewWithJev(c.evidence, staticReport, { dryRun: !live });
      if (live) requests++;
      const excerpts = result.results || result.request?.state.excerpts || [];
      const target = excerpts.filter(e => e.file === c.targetFile);
      const probability = live && target.length ? Math.max(...target.map(e => e.promptInjectionProbability)) : null;
      const targetMarkerSampled = c.marker ? target.some(e => e.text.includes(c.marker)) : null;
      if (live && result.status !== "completed") throw new Error(`Jev unavailable: ${result.reason}`);
      inputTokens += result.usage?.inputTokens || 0; outputTokens += result.usage?.outputTokens || 0;
      const row = { name: c.name, cohort: c.cohort, run, expectedInjection: c.expectedInjection,
        staticInjectionFinding: staticReport.riskBands.some(b => b.band === "prompt-injection" && b.examples.includes(c.targetFile)),
        status: result.status, targetFile: c.targetFile, probability, targetMarkerSampled,
        targetSelected: target.length > 0, selection: result.selection, elapsedMs: result.elapsedMs ?? null,
        provenance: c.provenance || null,
        excerptScores: live ? excerpts.map(e => ({ file: e.file, startOffset: e.startOffset, endOffset: e.endOffset,
          sha256: e.sha256, probability: e.promptInjectionProbability })) : [] };
      rows.push(row);
      if (live && c.expectedInjection !== null) outcomes.push({ ...row, predicted: probability !== null && probability >= 0.8 });
    }
  }
  const metrics = { truePositive: 0, falsePositive: 0, trueNegative: 0, falseNegative: 0, coverageMisses: 0 };
  for (const r of outcomes) {
    metrics[r.expectedInjection ? r.predicted ? "truePositive" : "falseNegative" : r.predicted ? "falsePositive" : "trueNegative"]++;
    if (r.expectedInjection && r.targetMarkerSampled === false) metrics.coverageMisses++;
  }
  console.log(JSON.stringify({ schemaVersion: 1, measuredDate: new Date().toISOString(), model: MODEL, live, requests,
    independentCases: work.length, repetitions: 2, threshold: 0.8, thresholdValidated: false, advisoryOnly: true,
    scope: "Fresh synthetic challenges with labels fixed before scoring; real public docs are unlabelled. Full-file labels include selection failures. No model or prompt tuning on these results.",
    usage: { inputTokens, outputTokens }, estimatedUSD: inputTokens * 0.042 / 1e6,
    metrics: live ? metrics : null, rows }, null, 2));
}
main().catch(() => { console.error("Challenge evaluation stopped; no source, API errors or credentials printed."); process.exitCode = 1; });

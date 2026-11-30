#!/usr/bin/env node
"use strict";

// Differential check for engine changes that must not change output.
//
//   node scripts/compare-engines.js <baseline-checkout> [candidate-checkout] [--mutations N] [--seed S]
//
// Runs both checkouts' auditEvidence and renderMarkdown over the committed
// calibration, adversarial and holdout corpora plus N deterministic mutations
// of them, and exits 1 on the first input whose report differs. Mutations aim
// at decision boundaries: file location and type, obfuscation the normalizer
// undoes, comment placement, lifecycle wiring, ecosystem, cross-file splits.
// Baseline is typically a `git worktree` of main; candidate defaults to this
// checkout. No package code is executed.

const fs = require("node:fs");
const path = require("node:path");

function parseArgs(argv) {
  const args = { mutations: 3000, seed: 1, roots: [] };
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--mutations") args.mutations = Number(argv[++i]);
    else if (argv[i] === "--seed") args.seed = Number(argv[++i]);
    else args.roots.push(path.resolve(argv[i]));
  }
  if (!args.roots.length || !Number.isInteger(args.mutations) || args.mutations < 0) {
    process.stderr.write("usage: node scripts/compare-engines.js <baseline-checkout> [candidate-checkout] [--mutations N] [--seed S]\n");
    process.exit(2);
  }
  if (args.roots.length === 1) args.roots.push(path.resolve(__dirname, ".."));
  return args;
}

function loadCorpus(root) {
  const cases = [];
  for (const cohort of ["benign", "malicious"]) {
    const dir = path.join(root, "benchmark/corpus", cohort);
    for (const f of fs.readdirSync(dir).filter((x) => x.endsWith(".json")).sort()) {
      const evidence = JSON.parse(fs.readFileSync(path.join(dir, f), "utf8")).evidence;
      if (evidence) cases.push({ id: `corpus/${cohort}/${f}`, evidence });
    }
  }
  for (const f of ["cases.json", "holdout.json"]) {
    const corpus = JSON.parse(fs.readFileSync(path.join(root, "benchmark/adversarial", f), "utf8"));
    corpus.cases.forEach((c, i) => cases.push({ id: `adversarial/${f}#${c.id || i}`, evidence: c.evidence }));
  }
  return cases;
}

function createMutator(seed, cases) {
  let state = seed >>> 0;
  const rand = () => (state = (Math.imul(state, 1664525) + 1013904223) >>> 0) / 2 ** 32;
  const pick = (list) => list[Math.floor(rand() * list.length)];
  const chance = (p) => rand() < p;
  const toList = (sf) => Array.isArray(sf) ? sf.map((x) => ({ path: x.path, content: x.content ?? "" }))
    : Object.entries(sf || {}).map(([p, c]) => ({ path: p, content: typeof c === "string" ? c : c?.content ?? "" }));

  const moves = [
    (p) => `test/${p}`, (p) => `dist/${p}`, (p) => `examples/${p}`, (p) => `build/${p}`, (p) => `__tests__/${p}`,
    (p) => p.replace(/\.[cm]?js$/, ".md"), (p) => p.replace(/\.[cm]?js$/, ".py"), (p) => p.replace(/\.js$/, ".min.js"),
    (p) => p.replace(/\.js$/, ".mjs"), (p) => p.replace(/\.js$/, ".ts"), (p) => p.replace(/\.js$/, ".sh")
  ];
  const literal = /(["'])([A-Za-z0-9._/:-]{4,60})\1/g;
  const noise = [" ", " ", "​", "﻿", "‮", "　", "\t", "\r\n"];
  const edits = [
    (t) => t.replace(literal, (m, q, b) => {
      if (!chance(0.5)) return m;
      const cut = 1 + Math.floor(rand() * (b.length - 1));
      return `${q}${b.slice(0, cut)}${q} + ${q}${b.slice(cut)}${q}`;
    }),
    (t) => t.replace(literal, (m, q, b) => chance(0.3) ? `Buffer.from(${q}${Buffer.from(b).toString("base64")}${q}, ${q}base64${q}).toString()` : m),
    (t) => t.replace(literal, (m, q, b) => chance(0.2) && b.length <= 30 ? `String.fromCharCode(${[...b].map((c) => c.charCodeAt(0)).join(",")})` : m),
    (t) => t.split("\n").map((l) => (chance(0.15) ? `// ${l}` : chance(0.05) ? `/* ${l} */` : l)).join("\n"),
    (t) => [...t].map((ch) => (ch === " " && chance(0.02) ? pick(noise) : ch)).join(""),
    (t) => t.replace(/\n/g, "\r\n"),
    (t) => t.slice(0, Math.floor(rand() * t.length)),
    (t) => t.toUpperCase(),
    (t) => `${t}\n${t}`,
    (t) => `#!/usr/bin/env node\n${t}`,
    (t) => t.replace(/\s+/g, " "),
    (t) => `(function(){${t}\n})();`,
    (t) => `${"A".repeat(240 + Math.floor(rand() * 40))}\n${t}`
  ];
  function withScript(files, hook, command) {
    const existing = files.find((f) => f.path === "package.json");
    let json = {};
    try { json = existing ? JSON.parse(existing.content) : {}; } catch { json = {}; }
    json.name ||= "mutated-package";
    json.version ||= "1.0.0";
    json.scripts = { ...(json.scripts || {}), [hook]: command };
    return [...files.filter((f) => f.path !== "package.json"), { path: "package.json", content: JSON.stringify(json, null, 2) }];
  }

  // Each mutation edits one package in place; any may be a no-op on a package
  // with too few files.
  const mutations = [
    function moveFile(files) { if (files.length) { const f = pick(files); f.path = pick(moves)(f.path); } return files; },
    function editContent(files) { if (files.length) { const f = pick(files); f.content = pick(edits)(f.content); } return files; },
    function editContentAgain(files) { return mutations[1](files); },
    function injectDonorFile(files) {
      const donor = toList(pick(cases).evidence.sourceFiles);
      if (donor.length) { const d = structuredClone(pick(donor)); if (chance(0.5)) d.path = `vendor/${d.path}`; files.push(d); }
      return files;
    },
    function wireLifecycleScript(files) {
      if (!files.length) return files;
      return withScript(files, pick(["postinstall", "preinstall", "install", "prepare", "test", "build"]), `node ${pick(files).path}`);
    },
    function toggleEcosystem(files, evidence) { evidence.ecosystem = chance(0.5) ? "pypi" : "npm"; return files; },
    function concatenateFiles(files) {
      if (files.length < 2) return files;
      const a = pick(files), b = pick(files);
      if (a !== b) { a.content = `${a.content}\n;\n${b.content}`; if (chance(0.5)) files.splice(files.indexOf(b), 1); }
      return files;
    },
    function duplicateFile(files) { if (files.length) { const f = pick(files); files.push({ path: pick(moves)(f.path), content: f.content }); } return files; }
  ];

  return () => {
    const evidence = structuredClone(pick(cases).evidence);
    let files = toList(evidence.sourceFiles);
    for (let step = 1 + Math.floor(rand() * 4); step > 0; step -= 1) files = pick(mutations)(files, evidence);
    evidence.sourceFiles = Array.isArray(evidence.sourceFiles) ? files : Object.fromEntries(files.map((f) => [f.path, f.content]));
    return evidence;
  };
}

function engine(root) {
  const { auditEvidence, renderMarkdown } = require(path.join(root, "src/auditor.js"));
  return (evidence) => {
    try {
      const report = auditEvidence(structuredClone(evidence));
      return { report, text: `${JSON.stringify(report)}\n${renderMarkdown(report)}` };
    } catch (error) {
      return { report: null, text: `threw: ${error && error.message}` };
    }
  };
}

function describeDifference(a, b) {
  if (!a.report || !b.report) return `baseline: ${a.text.slice(0, 200)}\ncandidate: ${b.text.slice(0, 200)}`;
  const key = (f) => JSON.stringify(f);
  const onlyA = a.report.findings.filter((f) => !b.report.findings.some((g) => key(g) === key(f)));
  const onlyB = b.report.findings.filter((f) => !a.report.findings.some((g) => key(g) === key(f)));
  return [
    `verdict ${a.report.verdict} -> ${b.report.verdict}, score ${a.report.score} -> ${b.report.score}`,
    ...onlyA.slice(0, 5).map((f) => `  - baseline only: ${f.severity} ${f.category} ${f.file}`),
    ...onlyB.slice(0, 5).map((f) => `  + candidate only: ${f.severity} ${f.category} ${f.file}`),
    onlyA.length || onlyB.length ? "" : "  (same findings; order, text or markdown differs)"
  ].join("\n");
}

function main() {
  const { roots: [baselineRoot, candidateRoot], mutations, seed } = parseArgs(process.argv.slice(2));
  const baseline = engine(baselineRoot);
  const candidate = engine(candidateRoot);
  // Inputs come from this checkout, so both engines see the same corpus even
  // when a checkout under comparison carries only its src/ tree.
  const cases = loadCorpus(path.resolve(__dirname, ".."));
  const mutate = createMutator(seed, cases);
  const inputs = [...cases, ...Array.from({ length: mutations }, (_, i) => ({ id: `mutation seed=${seed} #${i}`, evidence: mutate() }))];
  const verdicts = {};
  for (const { id, evidence } of inputs) {
    const a = baseline(evidence), b = candidate(evidence);
    if (a.text !== b.text) {
      process.stderr.write(`DIFFERENT on ${id}\n${describeDifference(a, b)}\n`);
      process.exitCode = 1;
      return;
    }
    const verdict = a.report ? a.report.verdict : "threw";
    verdicts[verdict] = (verdicts[verdict] || 0) + 1;
  }
  process.stdout.write(`identical on ${inputs.length} inputs (${cases.length} corpus, ${mutations} mutations, seed ${seed}); verdicts ${JSON.stringify(verdicts)}\n`);
}

main();

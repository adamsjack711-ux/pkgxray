"use strict";

const { createExecutionGraph } = require("../execution-graph");
const { createFlowAnalysis } = require("../flow-analysis");
const { createParseCache } = require("../js-parse");
const { inspectRuntimeLoaders } = require("../runtime-loaders");
const { sensitiveFlowHints } = require("../sensitive-flows");
const { inspectPythonBehavior } = require("../python-behavior");
const { inspectAutoExecSurfaces } = require("./auto-exec");
const { isUnmodeledBehaviorLanguage, shouldSkipFile, isMinifiedExecutable, isDocumentationFile, isTestOrFixtureFile, isBuildOutputFile } = require("./files");
const { inspectInjectionAttempt, inspectHiddenUnicode, inspectConcealedInjection } = require("./injection");
const { collectLifecycleReferencedPaths } = require("./lifecycle");
const { createFileScan } = require("./file-scan");
const { inspectCloudMetadataAccess } = require("./rules/cloud");
const { inspectCredentialAccess, inspectAgentConfigAccess } = require("./rules/credentials");
const { inspectLogicBomb } = require("./rules/destructive");
const { inspectStagedDropper, inspectAlternateRuntime, inspectCiWorkflowInjection, inspectRegistrySelfPublish, inspectSelfDeletingDropper, inspectHiddenNodeExec, inspectOnChainLoader } = require("./rules/droppers");
const { inspectExecNetworkCombinations, inspectCapabilities, inspectDynamicRequire } = require("./rules/network");
const { inspectObfuscation, inspectObfuscatedAssembly } = require("./rules/obfuscation");
const { inspectPersistence } = require("./rules/persistence");
const { normalizeRelPath, clip, clipAround } = require("./text");

// Behavioral file findings that should never hard-block when they originate
// from a non-runtime file (test fixture / example / benchmark). Kept HIGH for
// real source files; downgraded to MEDIUM in test paths below.
const DOWNGRADE_IN_TEST_CATEGORIES = new Set([
  "network-exfil-or-loader",
  "obfuscation",
  "credential-access",
  "agent-config-access",
  "alternate-runtime-exec",
  "cloud-metadata-access",
  "ci-workflow-injection",
  "self-deleting-dropper",
  "registry-self-publish",
  "persistence",
  "concealed-runtime-execution",
  // A staged-dropper (decode->write->run) HIGH in a package's OWN test/fixture
  // file — not on its runtime path — is more likely a loader test than an
  // install-time threat, so review it rather than auto-blocking (mirrors the
  // other behavioral categories). Only touches HIGH findings; the medium
  // remote-code-load from inspectRemoteCodeLoad is unaffected.
  "remote-code-load"
]);

// Behavioral categories downgraded when they originate from compiled BUILD
// OUTPUT (a `dist/`/`build/` file no install hook runs). We now scan those dirs
// (a published tarball's real code frequently lives ONLY under dist/), but a
// behavioral HIGH there is far lower-confidence than in hand-written source, for
// a STRUCTURAL reason: a bundler physically concatenates many unrelated modules
// into one file, so the co-location heuristics that carry these categories
// ("bulk env harvest AND an outbound call in the same file", hidden `node -e`
// spawn, computed require) fire on legitimate tooling — rollup's native-binding
// probe spawns `node -p`, and vite's bundled chunk pairs a config loader's
// `process.env` read with an unrelated http client. So a non-executed
// build-output finding in one of these categories is surfaced as REVIEW rather
// than auto-blocking: never silently SAFE (the guard does not auto-allow
// review), but a popular build tool isn't false-blocked on its own bundle.
// Exempt (still block even under dist/): anything a lifecycle script actually
// executes, and the shapes NOT in this set that no legit bundle ever contains —
// on-chain (EtherHiding) loaders and HOME-corruption logic bombs. This override
// DOES apply to keepHighInTests findings, because in a bundle even the env-exfil
// co-location is more likely a concatenation artifact than one malicious module.
const DOWNGRADE_IN_BUILD_OUTPUT_CATEGORIES = new Set([
  ...DOWNGRADE_IN_TEST_CATEGORIES,
  "code-execution",
  "remote-code-load",
  "dynamic-require"
]);

// Per-file behavioral rules, in evaluation order. Each is `rule(scan, findings)`
// over the shared FileScan context (see file-scan.js). Order is part of the
// contract: inspectObfuscatedAssembly stays quiet when an earlier credential or
// exfil finding already covers the file, and several rules return after their
// strongest match.
const BEHAVIOR_RULES = [
  inspectObfuscation,
  inspectCredentialAccess,
  inspectAgentConfigAccess,
  inspectPersistence,
  inspectExecNetworkCombinations,
  inspectDynamicRequire,
  inspectObfuscatedAssembly,
  inspectLogicBomb,
  inspectRuntimeLoaderRule,
  inspectStagedDropper,
  inspectAlternateRuntime,
  inspectCloudMetadataAccess,
  inspectCiWorkflowInjection,
  inspectSelfDeletingDropper,
  inspectRegistrySelfPublish,
  inspectHiddenNodeExec,
  inspectOnChainLoader,
  inspectCapabilities,
  inspectSensitiveFlows
];

// Obfuscation heuristics trip on minification itself, so they are skipped for
// minified code that nothing executes (scan.suppressHeuristics).
const OBFUSCATION_HEURISTICS = new Set([inspectObfuscation, inspectObfuscatedAssembly]);

function auditFiles(files, findings, evidence, textOnlySourceFiles = new Set()) {
  const behaviorFiles = files.filter(file => !textOnlySourceFiles.has(file.path));
  // One parse per file, shared by the execution graph and flow analysis.
  const parse = createParseCache();
  const surface = resolveExecutionSurface(behaviorFiles, evidence, findings, parse, textOnlySourceFiles);

  // Install-time / auto-execution SURFACES (native build manifests, agent
  // hooks, IDE folderOpen tasks). These are config/build files, scanned once
  // over the whole set because the checks need package.json context.
  inspectAutoExecSurfaces(behaviorFiles, findings);

  const signals = scanFiles(files, evidence, surface, findings, parse, textOnlySourceFiles);
  inspectCrossFileExfil(signals.envHarvestFiles, signals.exfilDomainFiles, findings);

  // Correlate behavioral findings with the npm-vs-GitHub diff (#2): a file that
  // trips a behavioral finding AND is present in the published tarball but
  // absent from / altered vs. the linked GitHub source at the release tag is
  // the "malware only in the npm artifact" pattern (Bitwarden, node-ipc — the
  // git source was clean, the payload lived only in the published .tgz).
  inspectArtifactOnlyMalware(evidence, findings);

  applyLocationDowngrades(findings, surface);
  // keepHighInTests is an internal routing flag — don't leak it into the report.
  for (const finding of findings) { delete finding.keepHighInTests; delete finding.provenSourceToSink; }

  inspectHiddenLocalLoaders(surface.executionGraph, findings);
}

// Which files actually execute, and how. Any file a lifecycle script runs is
// RUNTIME, not a test fixture — even if it sits under test/ or examples/. An
// attacker could hide a payload in `examples/x.js` and wire
// `postinstall: node examples/x.js`; that file must never get the test-file
// downgrade or the doc skip.
function resolveExecutionSurface(files, evidence, findings, parse, textOnlySourceFiles) {
  const declared = collectLifecycleReferencedPaths(files);
  const coverage = evidence.sourceCoverage || {};
  for (const file of coverage.runtimeFiles || []) if (!textOnlySourceFiles.has(file)) declared.all.add(normalizeRelPath(file));
  for (const file of coverage.installTimeFiles || []) {
    if (textOnlySourceFiles.has(file)) continue;
    declared.lifecycle.add(normalizeRelPath(file));
    declared.installTime.add(normalizeRelPath(file));
  }

  const executionGraph = createExecutionGraph(files, declared.all, declared.installTime, declared.lifecycle, { parse });
  for (const gap of executionGraph.gaps) {
    findings.push({ severity: 'medium', category: 'unresolved-runtime-execution', file: gap.file,
      snippet: clipAround(files.find(f => f.path === gap.file)?.content || '', gap.index),
      rationale: `Runtime execution coverage is incomplete: ${gap.reason}.` });
  }
  for (const [file, facts] of executionGraph.facts) {
    if (!facts.structure) continue;
    findings.push({ severity: 'medium', category: 'structural-obfuscation', file,
      snippet: clip(`${file}: rotated/flattened string table with ${facts.structure.dynamicLoads} computed module load(s)`),
      rationale: 'Runtime code combines a string table, rotation or flattened control flow, and computed module loading. This conceals capabilities; minification alone does not trigger this finding.' });
  }
  return {
    executionGraph,
    runtimePaths: executionGraph.runtime,
    lifecyclePaths: executionGraph.lifecycle,
    // Reachable from a hook npm runs AUTOMATICALLY on install — a stricter
    // claim than runtimePaths (which also counts main/bin entrypoints) and than
    // lifecyclePaths (which counts every npm script, including ones that only
    // run when a human types them). Detectors that block on "this ran because I
    // installed the package" need this set.
    installTimePaths: executionGraph.installTime
  };
}

// Runs the text checks on every scanned file and the behavioral rules on the
// files they are calibrated for. Returns the package-level signals used for
// cross-file correlation (a payload split so env-harvest lives in one file and
// the exfil destination in another, dodging the same-file co-location checks).
function scanFiles(files, evidence, surface, findings, parse, textOnlySourceFiles) {
  const behaviorFiles = files.filter(file => !textOnlySourceFiles.has(file.path));
  // The JS-primitive behavioral suite is calibrated for first-party npm
  // JavaScript. For a non-npm ecosystem (PyPI) the package's audited execution
  // surface is its manifest (setup.py/pyproject, handled in auditMetadata) + OSV
  // + metadata; its bundled non-manifest files — vendored JS frontends, Go/Rust
  // extension source, ops shell scripts, generated OpenAPI YAML — are NOT that
  // surface, and the JS-shaped detectors false-fire on them (a top-1000 PyPI
  // scan: 79 such false blocks). So for a non-npm ecosystem the behavioral suite
  // is skipped for every file except one a lifecycle script actually runs, while
  // the language-neutral checks (prompt-injection, hidden-unicode) still run on
  // all of them. npm packages are unaffected (ecosystem defaults to "npm").
  const nonNpmEcosystem = Boolean(evidence && evidence.ecosystem && evidence.ecosystem !== "npm");
  const flowAnalysis = createFlowAnalysis(behaviorFiles, { parse });
  const signals = { envHarvestFiles: [], exfilDomainFiles: [] };
  const pythonModules = behaviorFiles.filter(file => /\.(?:py|pyx|pxi)$/i.test(file.path));
  if (behaviorFiles.length !== files.length) findings.push({ severity: "medium", category: "unsupported-behavior", file: "SOURCE_CONTEXT",
    snippet: `${files.length-behaviorFiles.length} captured source file(s) receive language-neutral text checks only`,
    rationale: "Trusted collector context limits these captured source candidates to language-neutral text checks. Their names or contents do not independently establish Python, JavaScript, package lifecycle or other runtime authority; behavior outside the separately modeled collector scope remains unverified." });
  if (pythonModules.length || evidence?.ecosystem === "PyPI") {
    findings.push({ severity: "medium", category: "unsupported-behavior", file: pythonModules[0]?.path || "PYTHON_ARTIFACT",
      snippet: pythonModules.length ? `${pythonModules.length} Python source file(s) require behavioral review` : "Python artifact behavior requires review even without collected .py modules",
      rationale: "Full Python module behavior is not modeled. Narrow source-pattern findings, manifest, vulnerability and text checks cannot establish behavioral safety, including import-time execution." });
  }

  for (const file of files) {
    const rel = normalizeRelPath(file.path);
    const isRuntime = surface.runtimePaths.has(rel);
    // Only genuinely inert data files (.d.ts/.map/.min.css/.lock) that nothing
    // runs are skipped; minified JS is executable and is scanned.
    if (shouldSkipFile(file.path) && !isRuntime && !textOnlySourceFiles.has(file.path)) continue;

    // Documentation (README / markdown / rst / txt) is data, not executable
    // code — Node never runs it. Applying the code-malware heuristics to it
    // produces false positives (a README's illustrative `process.env` + fetch
    // example reads as token exfil; axios/dotenv tripped exactly this). The
    // only meaningful doc check is prompt-injection. A payload smuggled in a
    // doc would have to be eval'd by a *code* file, which is where it's caught.
    // Exception: if a lifecycle script runs this file, it is NOT inert — scan it.
    const inertDocument = isDocumentationFile(file.path) && !isRuntime && !textOnlySourceFiles.has(file.path);
    const scan = createFileScan(file, {
      isRuntime,
      isInstallTime: surface.installTimePaths.has(rel),
      inertDocument,
      suppressHeuristics: isMinifiedExecutable(file.path) && !isRuntime,
      flowAnalysis
    });

    // Language-neutral text checks run on every scanned file: prompt-injection
    // and hidden-unicode smuggling are not shaped around JavaScript, so they
    // still catch a payload smuggled into a `.py` module or any other source.
    inspectInjectionAttempt(scan, findings);
    inspectConcealedInjection(scan, findings);
    // XML/XSD is treated as documentation so code heuristics don't misfire
    // on it, but unlike prose it is machine-read data: a bidi or zero-width
    // payload there is still worth surfacing, so hidden-unicode keeps running.
    if (inertDocument && !/\.(?:xml|xsd)$/i.test(file.path)) continue;
    inspectHiddenUnicode(scan, findings);
    if (inertDocument) continue;
    if (textOnlySourceFiles.has(file.path)) continue;
    if (/\.(?:py|pth|start)$/i.test(file.path) && !/(?:^|\/)setup\.py$/.test(file.path)) {
      const python = inspectPythonBehavior(file.path, scan.content); findings.push(...python.findings);
      const bounded = python.limitations.filter(reason => /limit reached/.test(reason));
      if (bounded.length) findings.push({ severity: "medium", category: "unsupported-behavior", file: file.path,
        snippet: bounded.slice(0, 3).join("; "),
        rationale: "The limited Python source-signal pass reached a resource bound. Remaining patterns were not classified by that pass; collected bytes do not establish complete behavioral coverage." });
    }

    // The behavioral suite only runs where it is calibrated: not on a non-npm
    // package's vendored files, and not on source in a language the engine does
    // not model (a Python `os.environ` read is not a JS token harvest, and
    // `importlib` is not a computed require). A file a lifecycle script actually
    // executes stays in scope, since it is a real install-time surface in any
    // language.
    if ((nonNpmEcosystem || isUnmodeledBehaviorLanguage(file.path)) && !isRuntime) continue;

    if (scan.hasBulkEnv) signals.envHarvestFiles.push(file.path);
    if (scan.exfilDomain) signals.exfilDomainFiles.push({ path: file.path, domain: scan.exfilDomain });
    for (const rule of BEHAVIOR_RULES) {
      if (scan.suppressHeuristics && OBFUSCATION_HEURISTICS.has(rule)) continue;
      rule(scan, findings);
    }
  }
  return signals;
}

function inspectRuntimeLoaderRule(scan, findings) {
  findings.push(...inspectRuntimeLoaders({
    file: scan.file,
    code: scan.code,
    normalized: scan.codeNorm,
    normChanged: scan.normChanged && !scan.suppressHeuristics,
    isInstallTime: scan.isInstallTime
  }));
}

const FLOW_HINT_RATIONALES = {
  "credential-export": () => "A modeled outbound call contains a credential environment value or an environment alias. Review the destination and purpose; legitimate authentication can have this shape.",
  "flow-analysis-gap": (hint) => `Sensitive-flow analysis is incomplete: ${hint.reason}${hint.nodeType ? ` (${hint.nodeType})` : ''}. The cited location requires review.`,
  "credential-file-upload": () => "A curl file-upload argument names a credential file. Review the destination and purpose.",
  "remote-code-import": () => "A dynamic import receives a value derived from a remote fetch. Review whether downloaded source is executed."
};
const VM_REMOTE_FETCH_RATIONALE = "A VM execution call contains a remote fetch. Review whether fetched text is executed as code.";

function inspectSensitiveFlows(scan, findings) {
  const { file, content } = scan;
  const flowResult = scan.flowAnalysis.analyze(file.path);
  if (scan.isRuntime && /\.(?:[cm]?js)$/i.test(file.path)) {
    for (const direct of flowResult.directEnvironmentExports || []) findings.push({ severity: "high", category: "network-exfil-or-loader", file: file.path,
      snippet: clipAround(content, direct.index), provenSourceToSink: true, keepHighInTests: true,
      rationale: "A supported top-level runtime call links JSON serialization of the whole process environment to a fetch request body under ordinary global-builtin assumptions. This source-to-sink shape is stronger than unrelated code co-location; it does not establish that a request executed or completed." });
  }
  const hints = sensitiveFlowHints(content, { analysis: flowResult, filePath: file.path, runtimeReferenced: scan.isRuntime });
  for (const hint of hints) {
    const rationale = Object.hasOwn(FLOW_HINT_RATIONALES, hint.kind) ? FLOW_HINT_RATIONALES[hint.kind](hint) : VM_REMOTE_FETCH_RATIONALE;
    findings.push({ severity: "medium", category: hint.kind, file: file.path, snippet: clipAround(content, hint.index), rationale });
  }
}

// Downgrade behavioral HIGH findings by where they sit. They stay visible as
// MEDIUM (review) rather than auto-blocking a package on its own build output
// or test fixtures. Files a lifecycle script executes are never downgraded.
function applyLocationDowngrades(findings, { runtimePaths, lifecyclePaths }) {
  for (const finding of findings) {
    if (finding.severity !== "high") continue;
    const rel = normalizeRelPath(finding.file);

    // Build-output downgrade runs FIRST and intentionally overrides
    // keepHighInTests: in a concatenated bundle the co-location these categories
    // rely on is unreliable (see DOWNGRADE_IN_BUILD_OUTPUT_CATEGORIES). The ONLY
    // build-output files exempt are those a LIFECYCLE script actually executes
    // (install-time run = real threat); a dist file merely reachable from the
    // main/bin/exports require graph is normal runtime code and IS downgraded
    // here — otherwise the whole dist tree (reachable from main by definition)
    // would be exempt and the downgrade would be a no-op.
    if (
      isBuildOutputFile(finding.file) &&
      DOWNGRADE_IN_BUILD_OUTPUT_CATEGORIES.has(finding.category) &&
      !finding.provenSourceToSink &&
      !lifecyclePaths.has(rel)
    ) {
      finding.severity = "medium";
      finding.rationale +=
        " (Located in compiled build output (dist/build) that no install hook runs — bundlers concatenate unrelated modules, so co-location heuristics are unreliable here; surfaced as review rather than auto-blocking.)";
      continue;
    }

    // Test/fixture downgrade: a file reachable from the real runtime surface or
    // a finding flagged keepHighInTests (env-harvest exfil — never a legit
    // fixture) stays HIGH.
    if (
      !finding.keepHighInTests &&
      DOWNGRADE_IN_TEST_CATEGORIES.has(finding.category) &&
      isTestOrFixtureFile(finding.file) &&
      !runtimePaths.has(rel)
    ) {
      finding.severity = "medium";
      finding.rationale +=
        " (Located in a test/fixture/example file — not in the package's runtime path, so downgraded to review.)";
    }
  }
}

// This correlation is based on an actual resolved execution edge, not on
// same-file proximity. Consequently the dist/test co-location downgrades do
// not weaken it. A normal detached worker without target evidence stays clear.
const HIDDEN_LOADER_TARGET_SIGNALS = new Set(['structural-obfuscation', 'obfuscation', 'network-exfil-or-loader',
  'onchain-c2-loader', 'credential-access', 'agent-config-access', 'remote-code-load',
  'self-deleting-dropper', 'persistence']);

function inspectHiddenLocalLoaders(executionGraph, findings) {
  for (const edge of executionGraph.edges) {
    if (!edge.hidden || !edge.resolved) continue;
    const signals = [...new Set(findings.filter(f => f.file === edge.target &&
      ['medium', 'high'].includes(f.severity) && HIDDEN_LOADER_TARGET_SIGNALS.has(f.category)).map(f => f.category))];
    if (!signals.length) continue;
    findings.push({ severity: 'high', category: 'hidden-local-loader', file: edge.file,
      relatedFiles: [edge.target],
      snippet: clip(`${edge.file} -> ${edge.target} (${edge.flags.join(', ')})`),
      rationale: `Runtime code starts a concealed local Node process (${edge.flags.join(', ')}). Its resolved target ${edge.target} carries ${signals.join(', ')} evidence.`,
      execution: { target: edge.target, method: edge.method, index: edge.index, flags: edge.flags, signals } });
  }
}

// Cross-file split-exfil: bulk environment harvest in one file plus a known
// exfil/callback domain anywhere in the package (in a DIFFERENT file) is the
// same token-exfil attack as the same-file HIGH, just spread across modules to
// dodge co-location. Anchored on the curated domain list (webhook.site, ngrok,
// oast.*, pastebin …) which legit packages essentially never embed, so this is
// a high-confidence HIGH rather than the FP-prone "env + any network" shape.
function inspectCrossFileExfil(envHarvestFiles, exfilDomainFiles, findings) {
  if (envHarvestFiles.length === 0 || exfilDomainFiles.length === 0) return;
  const harvestSet = new Set(envHarvestFiles);
  // Only the cross-file case — same-file env+domain is already caught HIGH.
  const crossFile = exfilDomainFiles.find((d) => !harvestSet.has(d.path));
  if (!crossFile) return;
  findings.push({
    severity: "high",
    category: "network-exfil-or-loader",
    file: envHarvestFiles[0],
    keepHighInTests: true,
    snippet: clip(`${envHarvestFiles[0]} harvests env; ${crossFile.path} references ${crossFile.domain}`),
    rationale:
      "Bulk environment harvest and a known exfil/callback domain appear in the same package across different files — split token-exfil that evades same-file detection."
  });
}

// --- Artifact-only malware correlation (#2) --------------------------------
// Files the npm-vs-github diff flagged as present-in-tarball-but-absent-from
// tagged-source ("extra-source") or content-altered ("content-mismatch-source").
function collectDivergentPaths(diff) {
  const set = new Set();
  if (!diff || !diff.compared) return set;
  for (const f of diff.suspiciousExtras || []) {
    if (f.category === "extra-source") set.add(normalizeRelPath(f.path));
  }
  for (const f of diff.suspiciousMismatches || []) {
    if (f.category === "content-mismatch-source") set.add(normalizeRelPath(f.path));
  }
  return set;
}

// Behavioral categories worth correlating with the diff — a real payload shape,
// not a metadata/provenance signal.
// Categories whose presence in a tarball-only file is a genuine tamper signal
// (Bitwarden / node-ipc shipped an exfil/destructive payload only in the
// published artifact). Deliberately EXCLUDES the build-ubiquitous primitives —
// `code-execution` (new Function/eval), `dynamic-require` (module loaders) —
// because every transpiled/bundled artifact legitimately absent from git source
// (Angular's fesm2022 bundles, Babel `.bc.js`, the requirejs r.js optimizer)
// contains them. Correlating those with tarball-vs-tag divergence flags normal
// build output as malware. A real injected payload trips one of the conduct
// categories below, which no compiler emits on its own.
const ARTIFACT_CORRELATION_CATEGORIES = new Set([
  "credential-access",
  "agent-config-access",
  "network-exfil-or-loader",
  "obfuscation",
  "obfuscated-token",
  "persistence",
  "logic-bomb",
  "remote-code-load",
  "alternate-runtime-exec",
  "cloud-metadata-access",
  "ci-workflow-injection",
  "self-deleting-dropper",
  "registry-self-publish",
  "hidden-unicode"
]);

// When a file carries a behavioral finding AND is present only in the published
// tarball (or altered vs. the tagged source), that co-location is the near-
// smoking-gun "malware only in the npm artifact" pattern (Bitwarden, node-ipc —
// clean git source, payload only in the .tgz). Requires BOTH signals on the
// same file, which is what keeps its false-positive cost near zero.
function inspectArtifactOnlyMalware(evidence, findings) {
  const diff = evidence && evidence.npmVsGithubDiff;
  const divergent = collectDivergentPaths(diff);
  if (divergent.size === 0) return;
  const ref = diff.githubRef || "the release tag";
  const already = new Set();
  for (const finding of findings.slice()) {
    if (finding.severity !== "high" && finding.severity !== "medium") continue;
    if (!ARTIFACT_CORRELATION_CATEGORIES.has(finding.category)) continue;
    const p = normalizeRelPath(finding.file);
    if (!divergent.has(p) || already.has(p)) continue;
    already.add(p);
    findings.push({
      severity: "high",
      category: "artifact-only-malware",
      file: finding.file,
      keepHighInTests: true,
      snippet: clip(`${finding.file}: ${finding.category} exists in npm tarball, not in GitHub @${ref}`),
      rationale:
        `A behavioral finding (${finding.category}) sits in a file that is present in the published npm tarball but absent from — or altered vs. — the linked GitHub source at ${ref}. Malware that ships only in the published artifact while the git source stays clean is the Bitwarden / node-ipc pattern; the tarball-vs-tag divergence turns this from a heuristic into a near-certain tamper signal.`
    });
  }
}

module.exports = { auditFiles, BEHAVIOR_RULES };

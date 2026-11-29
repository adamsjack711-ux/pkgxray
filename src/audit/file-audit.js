"use strict";

const { createExecutionGraph } = require("../execution-graph");
const { createFlowAnalysis } = require("../flow-analysis");
const { inspectRuntimeLoaders } = require("../runtime-loaders");
const { sensitiveFlowHints } = require("../sensitive-flows");
const { inspectAutoExecSurfaces } = require("./auto-exec");
const { isUnmodeledBehaviorLanguage, shouldSkipFile, isMinifiedExecutable, isDocumentationFile, isTestOrFixtureFile, isBuildOutputFile } = require("./files");
const { inspectInjectionAttempt, inspectHiddenUnicode, inspectConcealedInjection } = require("./injection");
const { collectLifecycleReferencedPaths } = require("./lifecycle");
const { normalizeForDetection } = require("./normalize");
const { HIGH_CONFIDENCE_EXFIL_DOMAINS, BULK_ENV_REGEXES, BULK_ENV_CLONE_REGEXES } = require("./patterns");
const { inspectCloudMetadataAccess } = require("./rules/cloud");
const { inspectCredentialAccess, inspectAgentConfigAccess } = require("./rules/credentials");
const { inspectLogicBomb } = require("./rules/destructive");
const { inspectStagedDropper, inspectAlternateRuntime, inspectCiWorkflowInjection, inspectRegistrySelfPublish, inspectSelfDeletingDropper, inspectHiddenNodeExec, inspectOnChainLoader } = require("./rules/droppers");
const { inspectExecNetworkCombinations, inspectCapabilities, inspectDynamicRequire } = require("./rules/network");
const { inspectObfuscation, inspectObfuscatedAssembly } = require("./rules/obfuscation");
const { inspectPersistence } = require("./rules/persistence");
const { stripComments, normalizeRelPath, clip, clipAround } = require("./text");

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

function auditFiles(files, findings, evidence) {
  // Any file a lifecycle script actually runs is RUNTIME, not a test fixture —
  // even if it sits under test/ or examples/. An attacker could hide a payload
  // in `examples/x.js` and wire `postinstall: node examples/x.js`; that file
  // must never get the test-file downgrade or the doc skip below.
  let {
    all: runtimePaths,
    lifecycle: lifecyclePaths,
    installTime: installTimePaths
  } = collectLifecycleReferencedPaths(files);

  for (const file of (evidence.sourceCoverage && evidence.sourceCoverage.runtimeFiles) || []) runtimePaths.add(normalizeRelPath(file));
  for (const file of (evidence.sourceCoverage && evidence.sourceCoverage.installTimeFiles) || []) {
    lifecyclePaths.add(normalizeRelPath(file));
    installTimePaths.add(normalizeRelPath(file));
  }

  const executionGraph = createExecutionGraph(files, runtimePaths, installTimePaths, lifecyclePaths);
  runtimePaths = executionGraph.runtime;
  lifecyclePaths = executionGraph.lifecycle;
  installTimePaths = executionGraph.installTime;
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

  // Install-time / auto-execution SURFACES (native build manifests, agent
  // hooks, IDE folderOpen tasks). These are config/build files, scanned once
  // over the whole set because the checks need package.json context.
  inspectAutoExecSurfaces(files, findings);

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

  // Package-level signals for cross-file correlation (gap: a payload split so
  // env-harvest lives in one file and the exfil destination in another, dodging
  // the same-file co-location checks).
  const flowAnalysis = createFlowAnalysis(files);
  const envHarvestFiles = [];
  const exfilDomainFiles = [];
  const pythonModules = files.filter(file => /\.(?:py|pyx|pxi)$/i.test(file.path));
  if (pythonModules.length) {
    findings.push({ severity: "medium", category: "unsupported-behavior", file: pythonModules[0].path,
      snippet: `${pythonModules.length} Python source file(s) require behavioral review`,
      rationale: "Python module behavior is not modeled. Manifest, vulnerability and text checks cannot establish behavioral safety, including import-time execution." });
  }

  for (const file of files) {
    const isRuntimeReferenced = runtimePaths.has(normalizeRelPath(file.path));
    // Reachable from a hook npm runs AUTOMATICALLY on install — a stricter
    // claim than isRuntimeReferenced (which also counts main/bin entrypoints)
    // and than lifecyclePaths (which counts every npm script, including ones
    // that only run when a human types them). The detectors below block on
    // "this ran because I installed the package", so they need this set.
    const isInstallTimeReferenced = installTimePaths.has(normalizeRelPath(file.path));
    // Minified JS/MJS is executable and must be scanned (a lifecycle-referenced
    // file of ANY extension is runtime too). Only genuinely inert data files
    // (.d.ts/.map/.min.css/.lock) that no lifecycle script runs are skipped.
    const isMinifiedCode = isMinifiedExecutable(file.path);
    if (shouldSkipFile(file.path) && !isRuntimeReferenced) continue;
    // For non-runtime minified code, run the high-confidence behavioral sinks
    // but suppress the obfuscation heuristics — minification itself trips them
    // and would false-positive on legitimately-bundled vendor code.
    const suppressObfuscationHeuristics = isMinifiedCode && !isRuntimeReferenced;
    const content = file.content || "";
    const lower = content.toLowerCase();

    // Documentation (README / markdown / rst / txt) is data, not executable
    // code — Node never runs it. Applying the code-malware heuristics to it
    // produces false positives (a README's illustrative `process.env` + fetch
    // example reads as token exfil; axios/dotenv tripped exactly this). The
    // only meaningful doc check is prompt-injection. A payload smuggled in a
    // doc would have to be eval'd by a *code* file, which is where it's caught.
    // Exception: if a lifecycle script runs this file, it is NOT inert — scan it.
    if (isDocumentationFile(file.path) && !isRuntimeReferenced) {
      inspectInjectionAttempt(file, lower, findings);
      inspectConcealedInjection(file, true, findings);
      continue;
    }

    // Language-neutral checks run on EVERY source file regardless of language.
    // Prompt-injection and hidden-unicode smuggling are text-level, not shaped
    // around JavaScript, so they must still catch a payload smuggled into a
    // `.py` module or any other source file.
    inspectInjectionAttempt(file, lower, findings);
    inspectConcealedInjection(file, false, findings);
    inspectHiddenUnicode(file, content, findings);

    // Skip the JS-primitive behavioral suite below when this file isn't a
    // modeled behavioral target — either the package's ecosystem isn't npm (a
    // PyPI sdist's bundled JS/Go/shell/YAML is vendored, not its audited
    // surface) OR the file is source in a language the engine doesn't model (see
    // isUnmodeledBehaviorLanguage): a Python `os.environ` read is not a JS
    // token-harvest, `importlib`/`__import__` is not a computed require, a
    // lexer's `.bashrc` filename string is not an rc-file write. A file a
    // lifecycle script actually executes stays in scope (a real install-time
    // surface regardless of language). npm source is JS-family in an npm package,
    // so this changes nothing for npm; a Python sdist is audited by the setup.py
    // / pyproject manifest detectors + OSV + the language-neutral checks above.
    // Deep per-`.py` behavioral parity is tracked for a later release.
    if ((nonNpmEcosystem || isUnmodeledBehaviorLanguage(file.path)) && !isRuntimeReferenced) continue;

    // Pre-compute bulk-env detection once per file — both
    // inspectCredentialAccess and inspectExecNetworkCombinations need it,
    // and the regex set used to run twice over the same content.
    const hasBulkEnv = BULK_ENV_REGEXES.some((re) => re.test(content));
    const hasBulkEnvClone = BULK_ENV_CLONE_REGEXES.some((re) => re.test(content));
    if (hasBulkEnv) envHarvestFiles.push(file.path);
    // De-obfuscate once per file; the credential / network / domain checks run
    // against both the original and the normalized text (F1).
    const { normalized, changed: normChanged } = normalizeForDetection(content);
    const nlower = normChanged ? normalized.toLowerCase() : lower;
    const domain = HIGH_CONFIDENCE_EXFIL_DOMAINS.find(
      (pattern) => lower.includes(pattern) || nlower.includes(pattern)
    );
    if (domain) exfilDomainFiles.push({ path: file.path, domain });

    if (!suppressObfuscationHeuristics) {
      inspectObfuscation(file, content, lower, findings);
    }
    inspectCredentialAccess(file, content, lower, findings, hasBulkEnv || hasBulkEnvClone, normalized, normChanged);
    inspectAgentConfigAccess(file, content, lower, findings, normalized, normChanged);
    inspectPersistence(file, content, lower, findings);
    inspectExecNetworkCombinations(file, content, lower, findings, hasBulkEnv, normalized, normChanged);
    inspectDynamicRequire(file, content, findings, hasBulkEnv, normalized, normChanged);
    if (!suppressObfuscationHeuristics) {
      inspectObfuscatedAssembly(file, lower, findings, normalized, normChanged);
    }
    inspectLogicBomb(file, content, findings);
    findings.push(...inspectRuntimeLoaders({
      file,
      code: stripComments(content, file.path),
      normalized: stripComments(normalized, file.path),
      normChanged: normChanged && !suppressObfuscationHeuristics,
      isInstallTime: isInstallTimeReferenced
    }));
    inspectStagedDropper(file, content, findings, normalized, normChanged);
    inspectAlternateRuntime(file, content, lower, findings, normalized, normChanged);
    inspectCloudMetadataAccess(
      file, content, lower, findings, isInstallTimeReferenced,
      hasBulkEnv || hasBulkEnvClone, domain, normalized, normChanged
    );
    inspectCiWorkflowInjection(file, content, findings, isInstallTimeReferenced, normalized, normChanged);
    inspectSelfDeletingDropper(file, content, findings, isInstallTimeReferenced, normalized, normChanged);
    inspectRegistrySelfPublish(file, content, findings, isInstallTimeReferenced, normalized, normChanged);
    inspectHiddenNodeExec(file, content, findings, normalized, normChanged);
    inspectOnChainLoader(file, content, findings, normalized, normChanged);
    inspectCapabilities(file, content, findings);
    for (const hint of sensitiveFlowHints(content, { analysis: flowAnalysis.analyze(file.path), filePath: file.path, runtimeReferenced: isRuntimeReferenced })) {
      findings.push({ severity: "medium", category: hint.kind, file: file.path,
        snippet: clipAround(content, hint.index),
        rationale: hint.kind === "credential-export"
          ? "A modeled outbound call contains a credential environment value or an environment alias. Review the destination and purpose; legitimate authentication can have this shape."
          : hint.kind === "flow-analysis-gap"
          ? `Sensitive-flow analysis is incomplete: ${hint.reason}${hint.nodeType ? ` (${hint.nodeType})` : ''}. The cited location requires review.`
          : hint.kind === "credential-file-upload"
          ? "A curl file-upload argument names a credential file. Review the destination and purpose."
          : hint.kind === "remote-code-import"
          ? "A dynamic import receives a value derived from a remote fetch. Review whether downloaded source is executed."
          : "A VM execution call contains a remote fetch. Review whether fetched text is executed as code." });
    }
  }

  inspectCrossFileExfil(envHarvestFiles, exfilDomainFiles, findings);

  // Correlate behavioral findings with the npm-vs-GitHub diff (#2): a file that
  // trips a behavioral finding AND is present in the published tarball but
  // absent from / altered vs. the linked GitHub source at the release tag is
  // the "malware only in the npm artifact" pattern (Bitwarden, node-ipc — the
  // git source was clean, the payload lived only in the published .tgz).
  inspectArtifactOnlyMalware(evidence, findings);

  // Downgrade behavioral HIGH findings that come from non-runtime test/fixture/
  // example files (see isTestOrFixtureFile). They stay visible as MEDIUM (review)
  // rather than auto-blocking a well-tested package on its own test fixtures.
  // NOT downgraded: findings flagged keepHighInTests (env-harvest exfil — never
  // a legit fixture) and files a lifecycle script actually executes.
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
      !lifecyclePaths.has(rel)
    ) {
      finding.severity = "medium";
      finding.rationale +=
        " (Located in compiled build output (dist/build) that no install hook runs — bundlers concatenate unrelated modules, so co-location heuristics are unreliable here; surfaced as review rather than auto-blocking.)";
      continue;
    }

    // Test/fixture downgrade (unchanged policy): a file reachable from the real
    // runtime surface (runtimePaths) or flagged keepHighInTests (env-harvest
    // exfil) stays HIGH in a test fixture.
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

  // keepHighInTests is an internal routing flag — don't leak it into the report.
  for (const finding of findings) delete finding.keepHighInTests;

  // This correlation is based on an actual resolved execution edge, not on
  // same-file proximity. Consequently the dist/test co-location downgrades do
  // not weaken it. A normal detached worker without target evidence stays clear.
  const targetSignals = new Set(['structural-obfuscation', 'obfuscation', 'network-exfil-or-loader',
    'onchain-c2-loader', 'credential-access', 'agent-config-access', 'remote-code-load',
    'self-deleting-dropper', 'persistence']);
  for (const edge of executionGraph.edges) {
    if (!edge.hidden || !edge.resolved) continue;
    const signals = [...new Set(findings.filter(f => f.file === edge.target &&
      ['medium', 'high'].includes(f.severity) && targetSignals.has(f.category)).map(f => f.category))];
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

module.exports = { auditFiles };

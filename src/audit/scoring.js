"use strict";

const { safe } = require("./markdown");

const VERDICT_ORDER = {
  safe: 0,
  review: 1,
  block: 2
};

const SEVERITY_ORDER = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3
};

// Maps the granular finding categories the auditor produces into a smaller
// set of human-readable "bands" so the verdict explainer can say things like
// "review because: lifecycle-script + dynamic-eval" instead of dumping the
// raw category list.
const BAND_DEFINITIONS = [
  { band: 'hidden-local-loader', label: 'hidden-local-loader', categories: ['hidden-local-loader'], rationale: 'A concealed local Node subprocess reaches a specific file with corroborating loader or sensitive-behavior evidence.' },
  { band: 'structural-obfuscation', label: 'structural-obfuscation', categories: ['structural-obfuscation'], rationale: 'A runtime string-table loader conceals computed module loads through rotation or flattened control flow.' },
  { band: "prompt-injection", label: "prompt-injection", categories: ["injection-attempt"], rationale: "README/docs contain text aimed at instructing an LLM auditor." },
  { band: "credential-access", label: "credential-access", categories: ["credential-access"], rationale: "Reads a path to a credential / wallet / key store near a filesystem read." },
  { band: "persistence", label: "persistence", categories: ["persistence"], rationale: "Writes to a shell rc, crontab, launchagent, systemd unit, or Windows Run key." },
  { band: "exfiltration", label: "network-exfiltration", categories: ["network-exfil-or-loader"], rationale: "Code reaches a hardcoded public IP / shortener / webhook from a file that also has exec or net capability." },
  { band: "obfuscation", label: "obfuscation", categories: ["obfuscation"], rationale: "Large encoded blob co-located with an execution primitive — classic malware shape." },
  { band: "concealed-runtime-execution", label: "concealed-runtime-execution", categories: ["concealed-runtime-execution"], rationale: "Static decoding reveals a hidden global eval or encoded child_process launcher immediately used for execution." },
  { band: "obfuscated-token", label: "obfuscated-token", categories: ["obfuscated-token"], rationale: "A sensitive path/domain is assembled from split string fragments and only appears after de-obfuscation — an evasion shape." },
  { band: "hidden-unicode", label: "hidden-unicode", categories: ["hidden-unicode"], rationale: "Bidi-override / zero-width Unicode in source — code can read differently than it executes (Trojan Source)." },
  { band: "logic-bomb", label: "logic-bomb", categories: ["logic-bomb"], rationale: "Destructive filesystem behavior gated on geography / locale / timezone — the node-ipc / protestware shape." },
  { band: "remote-code-load", label: "remote-code-load", categories: ["remote-code-load"], rationale: "Network content fed straight to an interpreter (curl | sh, eval over a fetched body) — download-then-execute." },
  { band: "alternate-runtime", label: "alternate-runtime-exec", categories: ["alternate-runtime-exec"], rationale: "Fetches a second language runtime (Bun / Deno) at install/runtime and executes a payload under it — the TeamPCP shape that escapes Node-only static analysis and EDR." },
  { band: "cloud-metadata-access", label: "cloud-metadata-access", categories: ["cloud-metadata-access"], rationale: "Reads the cloud instance-metadata service (AWS/GCP/Azure IMDS) or a managed secret store from install-time code or next to an exfiltration sink — the host-credential harvest step of the Shai-Hulud worm family." },
  { band: "ci-workflow-injection", label: "ci-workflow-injection", categories: ["ci-workflow-injection"], rationale: "Writes a CI/CD workflow file into the consuming repository. An injected workflow runs on the next push with the repo's secrets in scope — repository-level persistence that shell-profile checks never see." },
  { band: "self-deleting-dropper", label: "self-deleting-dropper", categories: ["self-deleting-dropper"], rationale: "Deletes its own source after fetching or executing a payload — anti-forensic cleanup that leaves the installed tree looking clean." },
  { band: "registry-self-publish", label: "registry-self-publish", categories: ["registry-self-publish"], rationale: "Publishes to the package registry from install-time code, or enumerates which packages the current credentials can reach before publishing — the self-replication step that turns one compromised account into hundreds of compromised packages." },
  { band: "onchain-c2-loader", label: "onchain-c2-loader", categories: ["onchain-c2-loader"], rationale: "Reads a payload out of public blockchain state (eth_getTransactionByHash / TronGrid / Aptos) and, co-located with a code executor, runs it — the EtherHiding shape where the chain is the command channel and the committed loader never changes." },
  { band: "agent-config-access", label: "agent-config-access", categories: ["agent-config-access"], rationale: "Reads another AI-coding-agent's config (Claude/Cursor/Kiro/Aider/Continue) — MCP definitions, API keys, and tool allowlists that no ordinary dependency needs." },
  { band: "native-build", label: "native-build-execution", categories: ["native-build"], rationale: "Ships a native-build manifest (binding.gyp / extconf.rb) that compiles/runs code at install; escalates when it shells out or fetches from the network at build time." },
  { band: "agent-auto-exec", label: "agent-auto-execution", categories: ["agent-hook"], rationale: "Ships an agent hook (SessionStart), an auto-registering MCP config, or a VS Code folderOpen task — code that runs on session start / folder open, not on explicit invocation." },
  { band: "artifact-only-malware", label: "artifact-only-malware", categories: ["artifact-only-malware"], rationale: "A file that triggers a behavioral finding is present in the published npm tarball but ABSENT from the linked GitHub source at the release tag — the malware-only-in-the-artifact pattern (Bitwarden, node-ipc)." },
  { band: "known-vulnerability", label: "known-vulnerability", categories: ["known-vulnerability"], rationale: "OSV reports this package/version as affected by a published vulnerability." },
  { band: "lifecycle-script", label: "lifecycle-script", categories: ["install-hook"], rationale: "Runs a script at install time with the installing user's privileges." },
  { band: "dynamic-eval", label: "dynamic-eval", categories: ["code-execution"], severityMin: "medium", rationale: "Uses eval / new Function / vm — can execute strings as code at runtime." },
  { band: "dynamic-require", label: "dynamic-require", categories: ["dynamic-require"], rationale: "Loads a module by a computed (non-literal) name — can hide a network / exec sink from static analysis." },
  { band: "bulk-env", label: "bulk-env-access", categories: ["environment-access"], rationale: "Reads the entire process environment in bulk; risky paired with network." },
  { band: "clipboard", label: "clipboard-access", categories: ["data-access"], rationale: "Reads or writes the system clipboard — can expose copied secrets." },
  { band: "behavioral-coverage", label: "behavioral-coverage", categories: ["unsupported-behavior", "flow-analysis-gap", "unresolved-runtime-execution"], rationale: "Behavioral analysis is incomplete; collected source bytes do not establish semantic coverage." },
  { band: "incomplete-evidence", label: "incomplete-evidence", categories: ["missing-evidence", "missing-package-json", "package-metadata", "incomplete-source-scan", "incomplete-dependency-scan"], rationale: "Requested source, metadata, or dependency checks are incomplete. Review the specific reasons below." },
  { band: "vulnerability-data-unavailable", label: "vulnerability-data-unavailable", categories: ["vulnerability-data-unavailable"], rationale: "The OSV vulnerability database could not be reached, so published CVEs were not checked. Static analysis still ran — only this dimension is missing." },
  { band: "missing-metadata", label: "missing-metadata", categories: ["missing-metadata", "supply-chain-signal", "github-fetch"], rationale: "Provenance metadata (npm registry / GitHub) absent or weak; cross-checks skipped." },
  { band: "metadata-mimicry", label: "metadata-mimicry", categories: ["metadata-mimicry"], rationale: "Publishes under a name that disagrees with its declared repository while running a consumer install hook. Ordinary for monorepos and multi-artifact repos; also how a typosquat borrows a trusted project's identity. Evidence only — it never changes a verdict." },
  { band: "github-mismatch", label: "github-mismatch", categories: ["github-mismatch"], rationale: "package.json points at a GitHub repo that doesn't exist or doesn't match — strong typosquat / impersonation signal." },
  { band: "github-archived", label: "github-archived", categories: ["github-archived"], rationale: "Linked repository is archived or disabled — no maintenance, security issues will not be fixed." },
  { band: "github-young", label: "github-young", categories: ["github-young"], rationale: "Linked repository was created within the last 30 days — common slopsquat shape." },
  { band: "github-lonely", label: "github-lonely", categories: ["github-lonely"], rationale: "0 stars + 0 forks + low watcher count on a young repo. Low community signal." },
  { band: "github-stale", label: "github-stale", categories: ["github-stale"], rationale: "Repository hasn't been pushed to in over two years and isn't formally archived." },
  { band: "lonely-maintainer", label: "lonely-maintainer", categories: ["lonely-maintainer"], rationale: "Established package with exactly one publishing maintainer — single point of failure for an account takeover." },
  { band: "npm-vs-github-divergence", label: "npm-vs-github-divergence", categories: ["npm-vs-github-divergence"], rationale: "Published npm tarball contains source files that aren't in (or differ from) the linked GitHub repo at the matching ref. A review-level signal: real tampering looks like this, but so does any legitimate build/transpile/bundle step — the diff can't distinguish them on its own." },
  { band: "npm-vs-github-clean", label: "npm-vs-github-clean", categories: ["npm-vs-github-clean"], rationale: "npm tarball matches the linked GitHub repo at the published version." },
  { band: "self-scan-verified", label: "self-scan-verified", categories: ["self-scan-verified"], rationale: "The scanned package is pkgxray itself, provenance-verified against its canonical repo; signature-database findings report as review instead of block." },
  { band: "provenance-attested", label: "provenance-attested", categories: ["provenance-attested"], rationale: "A SLSA provenance claim is present. The finding distinguishes authenticated artifact-bound provenance from an unverified claim; neither establishes harmless behavior." },
  { band: "provenance-mismatch", label: "provenance-mismatch", categories: ["provenance-mismatch"], rationale: "npm attestation claims the package was built from a different GitHub repo than the one listed in package.json. Strong tampering / typosquat signal." }
];

const SEVERITY_RANK = { info: 0, low: 1, medium: 2, high: 3 };

function computeRiskBands(findings) {
  const result = [];
  for (const def of BAND_DEFINITIONS) {
    const matched = findings.filter((finding) => {
      if (!def.categories.includes(finding.category)) return false;
      if (def.severityMin && SEVERITY_RANK[finding.severity] < SEVERITY_RANK[def.severityMin]) return false;
      return true;
    });
    if (matched.length === 0) continue;
    const severity = matched.reduce(
      (max, f) => (SEVERITY_RANK[f.severity] > SEVERITY_RANK[max] ? f.severity : max),
      "info"
    );
    const examples = matched.slice(0, 3).map((f) => f.file);
    result.push({
      band: def.band,
      label: def.label,
      severity,
      count: matched.length,
      examples,
      rationale: def.band === "incomplete-evidence"
        ? [...new Set(matched.map(f => f.rationale + (f.category === "incomplete-dependency-scan" ? ` ${f.snippet}` : "")))].join(" ")
        : def.rationale
    });
  }
  return result.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
}

function decideVerdict(findings, evidence) {
  if (findings.some((finding) => finding.severity === "high")) {
    return "block";
  }
  if (
    findings.some((finding) => finding.severity === "medium") ||
    evidence.sourceFiles.length === 0 ||
    findings.some((finding) =>
      ["missing-evidence", "missing-package-json", "package-metadata"].includes(finding.category)
    )
  ) {
    return "review";
  }
  return "safe";
}

function gradeEvidence(findings, evidence) {
  const parameters = {
    installHooks: scoreParameter(findings, ["install-hook", "native-build", "agent-hook"], 0.1),
    codeExecution: scoreParameter(findings, ["code-execution", "privileged-capability", "dynamic-require", "logic-bomb", "remote-code-load", "concealed-runtime-execution", "alternate-runtime-exec", "onchain-c2-loader", "self-deleting-dropper", "hidden-local-loader"], 0.15),
    dataAccess: scoreParameter(
      findings,
      ["credential-access", "agent-config-access", "environment-access", "data-access", "cloud-metadata-access"],
      0.15
    ),
    networkExposure: scoreParameter(
      findings,
      ["network-access", "network-exfil-or-loader"],
      0.15
    ),
    persistence: scoreParameter(findings, ["persistence", "ci-workflow-injection", "registry-self-publish"], 0.1),
    obfuscation: scoreParameter(findings, ["obfuscation", "obfuscated-token", "hidden-unicode", "structural-obfuscation"], 0.1),
    knownVulnerabilities: scoreParameter(findings, "known-vulnerability", 0.15),
    provenance: scoreParameter(
      findings,
      ["supply-chain-signal", "missing-package-json", "missing-metadata", "package-metadata", "provenance-mismatch", "artifact-only-malware"],
      0.1
    ),
    injectionResistance: scoreParameter(findings, "injection-attempt", 0.1),
    evidenceCompleteness: evidenceCompletenessScore(findings, evidence, 0.05)
  };

  const weightedScore = Math.round(
    Object.values(parameters).reduce((sum, parameter) => sum + parameter.weightedScore, 0) /
      Object.values(parameters).reduce((sum, parameter) => sum + parameter.weight, 0)
  );
  const score = capScoreBySeverity(weightedScore, findings);

  return {
    score,
    grade: letterGrade(score),
    parameters
  };
}

function capScoreBySeverity(score, findings) {
  if (findings.some((finding) => finding.severity === "high")) {
    return Math.min(score, 59);
  }
  if (findings.some((finding) => finding.severity === "medium")) {
    return Math.min(score, 79);
  }
  return score;
}

function scoreParameter(findings, categories, weight) {
  const wanted = Array.isArray(categories) ? categories : [categories];
  const relevant = findings.filter((finding) => wanted.includes(finding.category));
  let score = 100;

  for (const finding of relevant) {
    if (finding.severity === "high") {
      score -= 70;
    } else if (finding.severity === "medium") {
      score -= 35;
    } else if (finding.severity === "low") {
      score -= 15;
    } else if (finding.severity === "info") {
      score -= 5;
    }
  }

  score = Math.max(0, score);
  return {
    score,
    grade: letterGrade(score),
    weight,
    weightedScore: score * weight,
    findingCount: relevant.length
  };
}

function evidenceCompletenessScore(findings, evidence, weight) {
  let score = 100;
  if (evidence.sourceFiles.length === 0) {
    score -= 70;
  }
  if (findings.some((finding) => finding.category === "missing-package-json")) {
    score -= 20;
  }
  if (findings.some((finding) => finding.file === "NPM_METADATA")) {
    score -= 5;
  }
  if (findings.some((finding) => finding.file === "GITHUB_METADATA")) {
    score -= 5;
  }
  // An unreachable CVE feed leaves a real hole in the evidence, so the
  // completeness parameter reflects it — this is the score that exists to say
  // "how much did we actually get to look at".
  if (findings.some((finding) => finding.category === "vulnerability-data-unavailable")) {
    score -= 15;
  }

  score = Math.max(0, score);
  return {
    score,
    grade: letterGrade(score),
    weight,
    weightedScore: score * weight,
    findingCount: findings.filter((finding) =>
      [
        "missing-evidence",
        "missing-package-json",
        "missing-metadata",
        "vulnerability-data-unavailable"
      ].includes(finding.category)
    ).length
  };
}

function letterGrade(score) {
  if (score >= 97) return "A+";
  if (score >= 93) return "A";
  if (score >= 90) return "A-";
  if (score >= 87) return "B+";
  if (score >= 83) return "B";
  if (score >= 80) return "B-";
  if (score >= 77) return "C+";
  if (score >= 73) return "C";
  if (score >= 70) return "C-";
  if (score >= 67) return "D+";
  if (score >= 63) return "D";
  if (score >= 60) return "D-";
  return "F";
}

function summarizeVerdict(verdict, findings) {
  const high = findings.filter((finding) => finding.severity === "high").length;
  const medium = findings.filter((finding) => finding.severity === "medium").length;
  if (verdict === "block") {
    return `Block installation: ${high} high-severity finding(s) require rejection or deep manual investigation.`;
  }
  if (verdict === "review") {
    return `Manual review required: ${medium} medium-severity finding(s) or incomplete evidence prevent a safe verdict.`;
  }
  return "No high- or medium-risk indicators were found in the provided evidence.";
}

function compareFindings(a, b) {
  const severityDelta = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
  if (severityDelta !== 0) {
    return severityDelta;
  }
  return `${a.file}:${a.category}`.localeCompare(`${b.file}:${b.category}`);
}

module.exports = { VERDICT_ORDER, computeRiskBands, decideVerdict, gradeEvidence, letterGrade, summarizeVerdict, compareFindings };

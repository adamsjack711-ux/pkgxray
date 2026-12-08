"use strict";

const { compareProvenanceToRepository } = require("../attestation");
const { findPackageJson } = require("./files");
const { inspectPackageJson, findPythonManifests, inspectSetupPy, inspectPyprojectBuild } = require("./manifests");
const { clip } = require("./text");

function auditMetadata(evidence, findings) {
  const packageJson = findPackageJson(evidence.sourceFiles);
  if (packageJson) {
    inspectPackageJson(packageJson.path, packageJson.json, findings);
  } else {
    // No package.json — but a Python package's manifest is setup.py /
    // pyproject.toml. When one is present the evidence is NOT incomplete: it IS
    // the manifest, so analyze its install/build hooks instead of reporting an
    // npm-shaped missing one. Only a package with neither is truly unmanifested.
    const pyManifests = findPythonManifests(evidence.sourceFiles);
    if (pyManifests.length > 0) {
      for (const m of pyManifests) {
        if (m.kind === "setup.py") inspectSetupPy(m.path, m.content, findings);
        else if (m.kind === "pyproject.toml") inspectPyprojectBuild(m.path, m.content, findings);
      }
    } else if (!(evidence.ecosystem === "PyPI" && hasPythonWheelMetadata(evidence))) {
      findings.push({
        severity: "info",
        category: "missing-package-json",
        file: "package.json",
        snippet: "No package.json or Python manifest found in provided source files.",
        rationale: "Install hooks and dependency metadata could not be checked."
      });
    }
  }

  inspectMetadataObject("NPM_METADATA", evidence.npmMetadata, findings);
  inspectGithubMetadata(evidence, findings);
  inspectProvenance(evidence, findings);
  inspectKnownVulnerabilities(evidence.knownVulnerabilities, findings);
  inspectVulnerabilityScanGap(evidence, findings);
  inspectNpmVsGithubDiff(evidence, findings);
}

function hasPythonWheelMetadata(evidence) {
  const candidates = evidence.sourceFiles.filter(file => /^[^/\\]+\.dist-info\/METADATA$/.test(file.path));
  if (candidates.length !== 1) return false;
  const header = candidates[0].content.split(/\r?\n\r?\n/, 1)[0];
  if (header.length > 64 * 1024) return false;
  const fields = new Map();
  let identity = false;
  for (const line of header.split(/\r?\n/)) {
    if (!line) continue;
    if (/^[ \t]/.test(line)) {
      if (identity) return false; // Ambiguous/folded identity remains incomplete.
      continue;
    }
    const match = /^([^:\x00-\x20\x7f]+):[ \t]*([^\r\n]*)$/.exec(line);
    if (!match) return false;
    const key = match[1].toLowerCase();
    identity = ["metadata-version", "name", "version"].includes(key);
    if (!identity) continue;
    if (fields.has(key)) return false;
    fields.set(key, match[2].trim());
  }
  const name = fields.get("name"), version = fields.get("version");
  if (!/^\d+\.\d+$/.test(fields.get("metadata-version") || "") ||
      !/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(name || "") ||
      !/^[A-Za-z0-9][A-Za-z0-9.!+_-]*$/.test(version || "")) return false;
  const normalizeName = value => value.toLowerCase().replace(/[-_.]+/g, "-");
  if (evidence.packageName && normalizeName(name) !== normalizeName(evidence.packageName)) return false;
  if (evidence.npmMetadata?.version && version !== evidence.npmMetadata.version) return false;
  return true;
}

function inspectProvenance(evidence, findings) {
  const att = evidence.provenanceAttestation;
  const verification = att?.verification;
  if (verification?.status === "invalid") {
    findings.push({ severity: "high", category: "provenance-invalid", file: "ATTESTATION",
      snippet: clip(verification.reason || "provenance verification failed"),
      rationale: "The published provenance failed signature, signer policy, or artifact identity verification. It cannot authenticate this package." });
    return;
  }
  if (verification?.required && verification.status !== "verified") {
    findings.push({ severity: "medium", category: "unverified-provenance", file: "ATTESTATION",
      snippet: clip(verification.reason || verification.status || "verification unavailable"),
      rationale: "The operator requires verified provenance, but this artifact's signature, signer identity and digest binding were not established. Installation remains on hold." });
  }
  // Silent when no attestation — ~90% of packages don't have one, so this
  // is not a negative signal, just an absence of a positive one.
  if (!att || !att.attested || !att.primary) return;

  const primary = att.primary;
  const repository = primary.repository || "unknown repo";
  const workflowPath = primary.workflowPath || "unknown workflow";
  const ref = primary.ref ? ` @ ${primary.ref}` : "";
  const builderId = primary.builderId || null;
  const tlogNote = primary.hasTlogEntry
    ? " sigstore-tlog-entry present"
    : " no sigstore-tlog-entry (unusual)";

  // Mismatch first — if package.json points at one repo and the attestation
  // points at another, that's a HIGH-severity signal.
  const declaredRepo = evidence.npmMetadata && evidence.npmMetadata.repository;
  const comparison = compareProvenanceToRepository(primary, declaredRepo);
  if (comparison === "mismatch") {
    const declaredUrl = typeof declaredRepo === "string" ? declaredRepo : (declaredRepo && declaredRepo.url) || "?";
    findings.push({
      severity: "high",
      category: "provenance-mismatch",
      file: "ATTESTATION",
      snippet: clip(`attestation: ${repository} vs package.json: ${declaredUrl}`),
      rationale:
        "npm's published attestation says this package was built from a different GitHub repository than the one named in its package.json. Could indicate a typosquat, a repo rename, or supply-chain tampering. Re-verify before installing."
    });
    return;
  }

  // Positive: package has provenance + (we couldn't compare OR it matches).
  //
  // INVARIANT (#5 — provenance is non-offsetting): valid SLSA/sigstore
  // provenance is recorded at INFO ONLY and MUST NEVER pull a verdict toward
  // safe or reduce another finding's severity. Miasma shipped real malware with
  // genuinely valid provenance from a COMPROMISED build pipeline — the
  // attestation proves "this came from that GitHub Action", not "this is safe".
  // This is enforced structurally: `provenance-attested` is severity:"info"
  // (decideVerdict ignores info), and the category is deliberately absent from
  // every scoreParameter group in gradeEvidence, so it contributes zero to the
  // grade. Do not add it to a grade parameter and do not use it to downgrade.
  const subjectNote = Array.isArray(primary.subjects) && primary.subjects.length > 0
    ? ` · subject: ${primary.subjects[0]}`
    : "";
  findings.push({
    severity: "info",
    category: "provenance-attested",
    file: "ATTESTATION",
    snippet: clip(
      `built by ${builderId || "github-hosted runner"} from ${repository}${ref} via ${workflowPath} (SLSA ${primary.slsaVersion})${subjectNote}`
    ),
    rationale:
      (verification?.status === "verified"
        ? `Sigstore verified the attestation signature, certificate identity and transparency material, and pkgxray bound its subject to the downloaded bytes (${verification.verifier}). `
        : `A parseable SLSA provenance claim names ${repository} → ${workflowPath}; pkgxray has not authenticated this claim (${verification?.reason || "parse-only"}). `) +
      "Verified provenance establishes build origin, not harmless behavior. A compromised pipeline can sign malware, so provenance never offsets a risk finding or the verdict." +
      tlogNote
  });
}

function inspectNpmVsGithubDiff(evidence, findings) {
  const diff = evidence.npmVsGithubDiff;
  if (!diff || !diff.compared) {
    // Not gating — silent skip. Common reasons: no github repo,
    // ref not found, github fetch failed.
    return;
  }
  const c = diff.counts || {};
  if (c.extraSource > 0) {
    const examples = (diff.suspiciousExtras || [])
      .filter((f) => f.category === "extra-source")
      .slice(0, 5)
      .map((f) => f.path);
    findings.push({
      severity: "medium",
      category: "npm-vs-github-divergence",
      file: "NPM_VS_GITHUB",
      snippet: `npm tarball contains ${c.extraSource} source file(s) not in the linked GitHub repo @${diff.githubRef}: ${examples.join(", ")}`,
      rationale:
        "Source files present in the published tarball but absent from the matching GitHub ref. Could be account-takeover / build-server compromise, but also fires on the many legitimate packages that build/transpile/bundle before publishing — the diff alone can't tell built from tampered. Flagged for review, not auto-blocked; file contents are still scanned by the code parameters."
    });
  }
  if (c.mismatchedSource > 0) {
    const examples = (diff.suspiciousMismatches || [])
      .filter((f) => f.category === "content-mismatch-source")
      .slice(0, 5)
      .map((f) => f.path);
    findings.push({
      severity: "medium",
      category: "npm-vs-github-divergence",
      file: "NPM_VS_GITHUB",
      snippet: `${c.mismatchedSource} source file(s) differ between npm tarball and GitHub repo @${diff.githubRef}: ${examples.join(", ")}`,
      rationale:
        "Source files with the same path but different SHA256 in the published tarball vs the linked GitHub repo at the matching ref. Possible tampering, but minify/transpile/build steps routinely change file contents at publish time, so this fires on many legitimate packages — the diff alone can't tell built from tampered. Flagged for review, not auto-blocked; file contents are still scanned by the code parameters."
    });
  }
  if (c.extraSource === 0 && c.mismatchedSource === 0 && (c.matched > 0 || c.npmFiles > 0)) {
    findings.push({
      severity: "info",
      category: "npm-vs-github-clean",
      file: "NPM_VS_GITHUB",
      snippet: `${c.matched}/${c.npmFiles} files match GitHub @${diff.githubRef}`,
      rationale: "npm tarball source files match the linked GitHub repo at the matching ref."
    });
  }
}

const YOUNG_REPO_DAYS = 30;
const STALE_REPO_DAYS = 365 * 2;

function daysAgo(iso) {
  if (!iso) return null;
  const ms = Date.now() - new Date(iso).getTime();
  return Math.floor(ms / 86400000);
}

// Lonely-maintainer detection. A package with exactly ONE npm maintainer is
// a single point of failure: if that person's account is compromised, the
// attacker can publish anything (event-stream, ua-parser-js, ESLint config-
// conventional, etc. were all single-maintainer at the time of attack). Only
// flagged when the package looks established enough to be a real target.
// Reuses already-fetched data — adds zero latency.
function inspectMaintainerSurface(evidence, findings) {
  const ghMeta = evidence.githubMetadata;
  const npmMeta = evidence.npmMetadata;
  if (!npmMeta || typeof npmMeta !== "object") return;
  const maintainers = Array.isArray(npmMeta.maintainers) ? npmMeta.maintainers : [];
  if (maintainers.length === 0) return;
  if (maintainers.length > 1) return;

  // Only fire when the package looks established — otherwise every brand-new
  // tool with one author would trip this band, which is noise.
  const stars = ghMeta && ghMeta.found ? (ghMeta.stars || 0) : null;
  const ageDays = ghMeta && ghMeta.found ? daysAgo(ghMeta.created_at) : null;
  const established = (stars !== null && stars >= 50) || (ageDays !== null && ageDays > 365);
  if (!established) return;

  const onlyMaintainer = maintainers[0];
  const name = onlyMaintainer && typeof onlyMaintainer === "object"
    ? onlyMaintainer.name || onlyMaintainer.username || "?"
    : String(onlyMaintainer);

  findings.push({
    severity: "medium",
    category: "lonely-maintainer",
    file: "NPM_METADATA",
    snippet: `Single npm maintainer: ${name}${stars !== null ? ` · ${stars} stars` : ""}${ageDays !== null ? ` · ${ageDays}d old` : ""}`,
    rationale:
      "Established package with exactly one publishing maintainer — single point of failure. If that account is compromised, the attacker can publish any code. (event-stream, ua-parser-js, conventional-changelog-conventionalcommits, etc. were all single-maintainer at the time of their attacks.)"
  });
}

function inspectGithubMetadata(evidence, findings) {
  inspectMaintainerSurface(evidence, findings);
  const meta = evidence.githubMetadata;
  if (!meta || typeof meta !== "object") {
    findings.push({
      severity: "info",
      category: "missing-metadata",
      file: "GITHUB_METADATA",
      snippet: "GITHUB_METADATA was not provided.",
      rationale: "Supply-chain reputation and repository consistency could not be checked."
    });
    return;
  }

  if (meta.found === false) {
    const where = meta.owner && meta.repo ? `${meta.owner}/${meta.repo}` : "linked URL";
    if (meta.reason === "not-found") {
      findings.push({
        severity: "medium",
        category: "github-mismatch",
        file: "GITHUB_METADATA",
        snippet: `Repository ${where} 404s on GitHub`,
        rationale:
          "package.json points at a GitHub repository that does not exist (404). Ambiguous on its own — a deleted or renamed repo behind an abandoned-but-legitimate package (e.g. optimist → substack/node-optimist) looks identical to a typosquat's fake link — so this is flagged for review rather than blocked; a real impersonation trips the code parameters too."
      });
    } else if (meta.reason === "not-github") {
      // Not a GitHub URL at all — skip silently.
    } else if (!(evidence.ecosystem === "PyPI" && hasPythonWheelMetadata(evidence))) {
      findings.push({
        severity: "info",
        category: "github-fetch",
        file: "GITHUB_METADATA",
        snippet: meta.message || "Could not reach GitHub API",
        rationale: "Provenance metadata could not be fetched; cross-checks skipped."
      });
    }
    return;
  }

  if (meta.archived) {
    findings.push({
      severity: "medium",
      category: "github-archived",
      file: "GITHUB_METADATA",
      snippet: `${meta.full_name} is archived (read-only)`,
      rationale: "Archived repos receive no maintenance; security issues will not be fixed."
    });
  }

  if (meta.disabled) {
    findings.push({
      severity: "medium",
      category: "github-archived",
      file: "GITHUB_METADATA",
      snippet: `${meta.full_name} is disabled`,
      rationale: "Disabled repos cannot be updated; maintainer access may be revoked."
    });
  }

  const ageDays = daysAgo(meta.created_at);
  if (ageDays !== null && ageDays < YOUNG_REPO_DAYS) {
    findings.push({
      severity: "medium",
      category: "github-young",
      file: "GITHUB_METADATA",
      snippet: `${meta.full_name} created ${ageDays} days ago`,
      rationale:
        "Brand-new repository combined with an npm package using a popular-sounding name is a classic slopsquat / impersonation shape."
    });
  }

  const lonelySignal = (meta.stars || 0) === 0 && (meta.forks || 0) === 0 && (meta.watchers || 0) <= 1;
  if (lonelySignal && (ageDays === null || ageDays < 90)) {
    findings.push({
      severity: "low",
      category: "github-lonely",
      file: "GITHUB_METADATA",
      snippet: `${meta.full_name} has 0 stars, 0 forks, ${ageDays !== null ? `${ageDays} days old` : "unknown age"}`,
      rationale:
        "Very low community signal. Common for new tools, but compounds the slopsquat risk on similarly-named popular packages."
    });
  }

  const pushedDaysAgo = daysAgo(meta.pushed_at);
  if (pushedDaysAgo !== null && pushedDaysAgo > STALE_REPO_DAYS && !meta.archived) {
    findings.push({
      severity: "info",
      category: "github-stale",
      file: "GITHUB_METADATA",
      snippet: `${meta.full_name} last push ${pushedDaysAgo} days ago`,
      rationale: "Repo has not seen a push in over two years; consider whether it's still maintained."
    });
  }
}

// The CVE feed never answered. Cite it as an evidence gap so the report is
// explicit that the vulnerability dimension is unchecked — the verdict floor
// that acts on it lives in the caller (config.floorVerdictForScanGap), because
// whether an unchecked dimension blocks promotion is a POLICY question
// (scanErrorPolicy), not a property of the evidence. Severity stays info: this
// finding describes what we don't know, and absence of knowledge is not itself
// a risk indicator.
function inspectVulnerabilityScanGap(evidence, findings) {
  if (!evidence.vulnerabilityScanError) return;
  findings.push({
    severity: "info",
    category: "vulnerability-data-unavailable",
    file: "VULNERABILITY_INTELLIGENCE",
    snippet: clip(`OSV lookup did not complete: ${evidence.vulnerabilityScanError}`),
    rationale:
      "The known-vulnerability database could not be reached, so this package/version was not checked against published CVEs. Static analysis of the package contents still ran and every finding below stands; only the CVE dimension is missing."
  });
}

function inspectKnownVulnerabilities(vulnerabilities, findings) {
  if (!Array.isArray(vulnerabilities) || vulnerabilities.length === 0) {
    return;
  }

  for (const vulnerability of vulnerabilities.slice(0, 20)) {
    const id = vulnerability.id || "UNKNOWN";
    const aliases = Array.isArray(vulnerability.aliases)
      ? vulnerability.aliases.join(", ")
      : "";
    const summary = vulnerability.summary || vulnerability.details || "Known vulnerability";
    const references = Array.isArray(vulnerability.references)
      ? vulnerability.references
          .slice(0, 3)
          .map((reference) => reference.url || reference)
          .filter(Boolean)
          .join(" ")
      : "";
    findings.push({
      severity: "high",
      category: "known-vulnerability",
      file: "VULNERABILITY_INTELLIGENCE",
      snippet: clip([id, aliases, summary, references].filter(Boolean).join(" | ")),
      rationale:
        "A vulnerability database reports this package/version as affected. Block before source scanning or installation."
    });
  }
}

function inspectMetadataObject(label, metadata, findings) {
  if (!metadata) {
    findings.push({
      severity: "info",
      category: "missing-metadata",
      file: label,
      snippet: `${label} was not provided.`,
      rationale: "Supply-chain reputation and repository consistency could not be checked."
    });
    return;
  }

  const text = typeof metadata === "string" ? metadata : JSON.stringify(metadata, null, 2);
  const lower = text.toLowerCase();
  const isDeprecated =
    metadata && typeof metadata === "object"
      ? Boolean(metadata.deprecated || metadata.archived)
      : lower.includes("deprecated") || lower.includes("archived");
  if (isDeprecated) {
    findings.push({
      severity: "low",
      category: "supply-chain-signal",
      file: label,
      snippet: clip(text),
      rationale: "Deprecated or archived metadata is not malicious by itself, but warrants review."
    });
  }
}

module.exports = { auditMetadata };

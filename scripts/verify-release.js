"use strict";

// GitHub's protected-ref flag describes configured protections/rulesets for
// this triggering ref. It does not attest a signature, review or environment
// approval. Those remain separate release requirements.
function releaseEventPolicy(pkg, env = {}) {
  if (env.GITHUB_EVENT_NAME === "workflow_dispatch") {
    if (env.PKGXRAY_RELEASE_DRY_RUN !== "true") {
      throw new Error("Manual release runs are validation-only; dry_run must be true");
    }
    return { publishAllowed: false };
  }
  if (env.GITHUB_EVENT_NAME !== "release") return { publishAllowed: false };
  const tag = `v${pkg.version}`;
  if (env.GITHUB_REF_TYPE !== "tag" || env.GITHUB_REF_NAME !== tag || env.GITHUB_REF !== `refs/tags/${tag}`) {
    throw new Error("Release tag must match the checked package version and full tag ref");
  }
  if (env.GITHUB_REF_PROTECTED !== "true") {
    throw new Error("Release requires GitHub protected-tag/ref context; missing or unprotected refs cannot publish");
  }
  return { publishAllowed: true };
}

function verifyReleaseMetadata(pkg, registry, env = {}) {
  const entry = registry.packages?.find(p => p.registryType === "npm" && p.identifier === pkg.name);
  if (!entry || entry.version !== pkg.version) throw new Error("Release package and MCP registry package versions differ");
  return releaseEventPolicy(pkg, env);
}

// Release verification permits exactly one deliberate omission: source scanning
// of the scanner itself. Advisory outages, other review reasons and changed
// archive bytes are failures, not warnings or generic REVIEW exceptions.
function verifyReleaseScan(scan, expectedSha256) {
  if (!/^[a-f0-9]{64}$/.test(expectedSha256 || "")) throw new Error("Expected release SHA-256 is required");
  if (scan.resolved?.sha256 !== expectedSha256) throw new Error("Release archive digest mismatch");
  const check = scan.vulnerabilityPrecheck;
  if (scan.assessment?.checks?.vulnerabilities !== "completed" || check?.enabled !== true ||
      check.completed !== true || check.error || check.vulnerabilityCount !== 0 ||
      !Array.isArray(check.vulnerabilities) || check.vulnerabilities.length) {
    throw new Error("Release requires a completed, clean OSV check");
  }
  if (scan.assessment?.checks?.source !== "disabled" || !scan.report || !Array.isArray(scan.report.findings) ||
      !["allow", "review"].includes(scan.decision) || scan.report.verdict === "block" ||
      scan.report.findings.some(f => f.category !== "incomplete-source-scan" && ["high", "medium"].includes(f.severity)) ||
      scan.assessment.authorization?.explicitOverride === true) {
    throw new Error("Unexpected release review/block or check configuration");
  }
  return { verified: true, sha256: expectedSha256, vulnerabilities: "completed", source: "intentionally-disabled" };
}

// npm may acknowledge publication before its metadata/tarball replicas are ready.
// Retry only missing-publication evidence; a digest or check failure never retries.
async function verifyPublishedWithRetry(scan, expectedSha256, {
  attempts = 21, delayMs = 15000,
  wait = ms => new Promise(resolve => setTimeout(resolve, ms))
} = {}) {
  if (!/^[a-f0-9]{64}$/.test(expectedSha256 || "")) throw new Error("Expected release SHA-256 is required");
  if (!Number.isSafeInteger(attempts) || attempts < 1 || attempts > 21 ||
      !Number.isSafeInteger(delayMs) || delayMs < 0 || delayMs > 15000) throw new Error("Invalid publication retry bound");
  for (let attempt = 1; attempt <= attempts; attempt++) {
    try { return verifyReleaseScan(await scan(), expectedSha256); }
    catch (error) {
      const notVisible = error.statusCode === 404 || /^Version not found for npm package:/.test(error.message || "") || /^HTTP 404\b/.test(error.message || "");
      if (!notVisible || attempt === attempts) throw error;
      await wait(delayMs);
    }
  }
}

async function main() {
  const [mode, target, expectedArgument] = process.argv.slice(2);
  if (!["policy", "archive", "published"].includes(mode) || (mode !== "policy" && !target)) throw new Error("Usage: verify-release.js policy | archive <file.tgz> | published <sha256>");
  const pkg = require("../package.json");
  const policy = verifyReleaseMetadata(pkg, require("../server.json"), process.env);
  if (mode === "policy") {
    if (process.env.GITHUB_OUTPUT) require("node:fs").appendFileSync(process.env.GITHUB_OUTPUT, `publish_allowed=${policy.publishAllowed}\n`);
    process.stdout.write(`${JSON.stringify(policy)}\n`);
    return;
  }
  const { guardExtension } = require("../src/quarantine");
  const { DEFAULTS } = require("../src/config");
  const { name, version } = pkg;
  let expected = mode === "published" ? target : expectedArgument;
  let artifact;
  if (mode === "archive") {
    const fs = require("node:fs");
    const crypto = require("node:crypto");
    const hash = crypto.createHash("sha256");
    for await (const chunk of fs.createReadStream(target)) hash.update(chunk);
    expected = hash.digest("hex");
    artifact = { archivePath: target, integrity: `sha256-${Buffer.from(expected, "hex").toString("base64")}` };
  }
  const scan = () => guardExtension(`npm:${name}@${version}`, {
    config: DEFAULTS, artifact, sourceScan: false, vulnerabilityCheck: true,
    githubMetadata: false, githubDiff: false, provenance: false, keepStaging: false
  });
  const verified = mode === "published" ? await verifyPublishedWithRetry(scan, expected) : verifyReleaseScan(await scan(), expected);
  process.stdout.write(`${JSON.stringify(verified, null, 2)}\n`);
}
if (require.main === module) main().catch(error => { process.stderr.write(`${error.message}\n`); process.exitCode = 1; });
module.exports = { releaseEventPolicy, verifyReleaseScan, verifyReleaseMetadata, verifyPublishedWithRetry };

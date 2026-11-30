"use strict";

// This producer accepts local inputs, not caller-authored scan observations.
// Its signature attests observations; it never grants install authorization.
const fs = require("node:fs/promises");
const constants = require("node:fs").constants;
const path = require("node:path");
const os = require("node:os");
const crypto = require("node:crypto");
const artifact = require("./artifact");
const { guardExtension } = require("./quarantine");
const shared = require("./change-snapshot");
const { readBytes, readJson, parseJson, loadContext, hash, fingerprint, fail, fresh, makeEnvelope, snapshotIdentity, SUPPORTED_LICENSES } = shared;
const HEX = /^[a-f0-9]{64}$/;
const object = value => value && typeof value === "object" && !Array.isArray(value);
const known = new Set(["UPDATE_SNAPSHOT_INPUT_INVALID", "UPDATE_SNAPSHOT_ARCHIVE_INVALID", "UPDATE_SNAPSHOT_EVIDENCE_INVALID", "UPDATE_SNAPSHOT_SCAN_INCOMPLETE", "UPDATE_SNAPSHOT_SIGNING_INVALID", "UPDATE_SNAPSHOT_CONTEXT_INVALID", "UPDATE_SNAPSHOT_POLICY_INVALID"]);

async function signingKey(file, signer) {
  try {
    if (typeof signer !== "string" || !/^[a-zA-Z0-9_.-]{1,80}$/.test(signer)) throw Error();
    // Check the opened inode, not just the name. No shared hard-linked key or
    // group/world access is accepted by this local operator workflow.
    const handle = await fs.open(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const stat = await handle.stat();
      if (!stat.isFile() || stat.nlink !== 1 || (stat.mode & 0o177) !== 0 || stat.size > 16384) throw Error();
      const bytes = await handle.readFile();
      if (bytes.length > 16384) throw Error();
      const key = crypto.createPrivateKey(bytes);
      if (key.asymmetricKeyType !== "ed25519") throw Error();
      return key;
    } finally { await handle.close(); }
  } catch { fail("UPDATE_SNAPSHOT_SIGNING_INVALID"); }
}

function projectFindings(report) {
  if (!Array.isArray(report?.findings) || report.findings.length > 2000) fail("UPDATE_SNAPSHOT_SCAN_INCOMPLETE");
  return { projectionVersion: 1, findings: report.findings.map(finding => {
    if (!/^[a-z][a-z0-9-]{0,127}$/.test(finding?.category) ||
        !["high", "medium", "low", "info"].includes(finding.severity) ||
        typeof finding.file !== "string" || finding.file.length > 16384 ||
        typeof finding.snippet !== "string" || finding.snippet.length > 16384) fail("UPDATE_SNAPSHOT_SCAN_INCOMPLETE");
    const line = finding.line === undefined ? 1 : finding.line;
    if (!Number.isSafeInteger(line) || line < 1 || line > 1e9) fail("UPDATE_SNAPSHOT_SCAN_INCOMPLETE");
    return { category: finding.category, severity: finding.severity,
      identitySha256: hash(JSON.stringify([finding.category, finding.severity, finding.file, finding.snippet])),
      fileSha256: hash(finding.file), line };
  }) };
}

function projectAssessment(scan, verified, context) {
  const assessment = scan.assessment, receipt = scan.approval, authorization = assessment?.authorization;
  if (!scan.sourceCoverage?.complete || assessment?.checks?.source !== "completed" ||
      assessment?.checks?.vulnerabilities !== "completed" || assessment?.checks?.directDependencies !== "not-requested" ||
      assessment?.checks?.provenance !== "not-requested" || !receipt ||
      !HEX.test(receipt.analysisSha256) || !HEX.test(receipt.evidenceSha256) ||
      receipt.artifactSha256 !== verified.sha256 || receipt.scannerBuildId !== artifact.BUILD_ID ||
      receipt.policySha256 !== fingerprint(context.scanPolicy.scannerConfig) ||
      assessment.engine?.buildId !== artifact.BUILD_ID || assessment.policySha256 !== receipt.policySha256 ||
      !authorization || authorization.behavioralCoverage !== "completed" || authorization.explicitOverride !== false ||
      !Array.isArray(authorization.mandatoryHoldReasons) || authorization.mandatoryHoldReasons.length ||
      !["allow", "review", "block"].includes(assessment.decision)) fail("UPDATE_SNAPSHOT_SCAN_INCOMPLETE");
  return { engine: { name: "pkgxray", version: require("../package.json").version, buildId: artifact.BUILD_ID },
    policySha256: assessment.policySha256,
    checks: { source: "completed", vulnerabilities: "completed", directDependencies: "not-requested", provenance: "not-requested" },
    authorization: { mandatoryHoldReasons: [], behavioralCoverage: "completed", explicitOverride: false }, decision: assessment.decision };
}

function projectMetadata(manifest, pkg) {
  if (manifest.name !== pkg.name || manifest.version !== pkg.version ||
      fingerprint(manifest.dependencies || {}) !== fingerprint(pkg.entry.dependencies || {}) ||
      ["optionalDependencies", "peerDependencies", "peerDependenciesMeta", "workspaces", "os", "cpu", "libc", "bundledDependencies", "bundleDependencies"].some(key => Object.hasOwn(manifest, key))) fail("UPDATE_SNAPSHOT_INPUT_INVALID");
  // Only reviewed v1 license labels may enter metadata, never arbitrary prose
  // or an identifier-shaped string that could carry confidential package data.
  if (typeof manifest.license !== "string" || !SUPPORTED_LICENSES.includes(manifest.license)) fail("UPDATE_SNAPSHOT_INPUT_INVALID");
  const scripts = {};
  if (manifest.scripts !== undefined && !object(manifest.scripts)) fail("UPDATE_SNAPSHOT_INPUT_INVALID");
  for (const hook of ["preinstall", "install", "postinstall"]) {
    if (Object.hasOwn(manifest.scripts || {}, hook)) {
      const command = manifest.scripts[hook];
      if (typeof command !== "string" || command.length > 16384) fail("UPDATE_SNAPSHOT_INPUT_INVALID");
      scripts[hook] = "sha256:" + hash(command);
    }
  }
  return { scripts, license: manifest.license, maintainers: [], provenance: { status: "unavailable" } };
}

async function localEvidence(file, packages) {
  try {
    const bytes = await readBytes(file), doc = parseJson(bytes);
    if (!object(doc) || doc.schemaVersion !== 1 || !object(doc.packages)) throw Error();
    fresh(doc, "UPDATE_SNAPSHOT_EVIDENCE_INVALID");
    for (const pkg of packages) {
      const entry = doc.packages[`${pkg.name}@${pkg.version}`];
      if (!object(entry) || !Array.isArray(entry.vulnerabilities)) throw Error();
      fresh(entry, "UPDATE_SNAPSHOT_EVIDENCE_INVALID");
    }
    return { bytes, doc };
  } catch { fail("UPDATE_SNAPSHOT_EVIDENCE_INVALID"); }
}

async function publish(output, bytes) {
  const parent = path.dirname(path.resolve(output));
  const stat = await fs.lstat(parent);
  if (!stat.isDirectory() || stat.isSymbolicLink()) fail("UPDATE_SNAPSHOT_INPUT_INVALID");
  const temp = await fs.mkdtemp(path.join(parent, ".pkgxray-snapshot-output-"));
  try {
    const file = path.join(temp, "snapshot.json");
    await fs.writeFile(file, bytes, { flag: "wx", mode: 0o600 });
    // Link is atomic and refuses any existing output, including a symlink.
    await fs.link(file, output);
  } finally { await fs.rm(temp, { recursive: true, force: true }); }
}

async function prepareSnapshot(options) {
  let workspace;
  try {
    const keys = ["project", "archives", "evidence", "scanPolicy", "policy", "key", "signer", "output"];
    if (!object(options) || keys.some(key => typeof options[key] !== "string" || !options[key]) || Object.keys(options).some(key => !keys.includes(key))) fail("UPDATE_SNAPSHOT_INPUT_INVALID");
    const context = await loadContext(options);
    const evidence = await localEvidence(options.evidence, context.input.packages);
    const key = await signingKey(options.key, options.signer);
    let index;
    try {
      index = await readJson(options.archives);
      const expected = context.input.packages.map(pkg => pkg.location).sort();
      if (!object(index) || fingerprint(Object.keys(index).sort()) !== fingerprint(expected)) throw Error();
      for (const value of Object.values(index)) if (typeof value !== "string" || !value || value.includes("\0")) throw Error();
    } catch { fail("UPDATE_SNAPSHOT_ARCHIVE_INVALID"); }
    workspace = await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-change-snapshot-")); await fs.chmod(workspace, 0o700);
    const observations = {}, artifacts = [], issuedAt = new Date().toISOString();
    const limits = [Date.parse(context.scanPolicy.validUntil), Date.parse(evidence.doc.validUntil), Date.parse(issuedAt) + context.scanPolicy.maxAgeSeconds * 1000];
    for (const pkg of context.input.packages) {
      const vuln = evidence.doc.packages[`${pkg.name}@${pkg.version}`]; limits.push(Date.parse(vuln.validUntil));
      const archive = path.join(workspace, `archive-${artifacts.length}.tgz`);
      let verified;
      try {
        const original = path.resolve(path.dirname(path.resolve(options.archives)), index[pkg.location]);
        await fs.writeFile(archive, await readBytes(original, 64 * 1024 * 1024), { flag: "wx", mode: 0o600 });
        verified = await artifact.verifyFile(archive, pkg.entry.integrity);
      } catch { fail("UPDATE_SNAPSHOT_ARCHIVE_INVALID"); }
      let scan;
      try {
        scan = await guardExtension(`npm:${pkg.name}@${pkg.version}`, {
          artifact: { archivePath: archive, resolved: pkg.entry.resolved, integrity: pkg.entry.integrity },
          quarantineRoot: path.join(workspace, "quarantine"), keepStaging: true,
          config: context.scanPolicy.scannerConfig, typosquat: context.scanPolicy.scannerConfig.typosquat,
          vulnerabilityCheck: true, sourceScan: true, scanDependencies: false,
          vulnerabilityProvider: async () => vuln.vulnerabilities,
          provenance: false, githubMetadata: false, githubDiff: false
        });
      } catch { fail("UPDATE_SNAPSHOT_ARCHIVE_INVALID"); }
      const assessment = projectAssessment(scan, verified, context);
      let manifest;
      try { manifest = await readJson(path.join(scan.stagedPath, "package.json")); }
      catch { fail("UPDATE_SNAPSHOT_INPUT_INVALID"); }
      const metadata = projectMetadata(manifest, pkg);
      try {
        const after = await artifact.verifyFile(`${scan.stagedPath}.tgz`, pkg.entry.integrity);
        const held = await artifact.verifyFile(archive, pkg.entry.integrity);
        if (after.sha256 !== verified.sha256 || held.sha256 !== verified.sha256) throw Error();
      } catch { fail("UPDATE_SNAPSHOT_ARCHIVE_INVALID"); }
      observations[pkg.location] = { binding: { name: pkg.name, version: pkg.version, integrity: pkg.entry.integrity, artifactSha256: verified.sha256 },
        observedAt: issuedAt, validUntil: null, manifest: metadata,
        outcome: { assessment, report: projectFindings(scan.report) },
        observationReceipt: { analysisSha256: scan.approval.analysisSha256, evidenceSha256: scan.approval.evidenceSha256 },
        metadataCoverage: { ownership: "unavailable", provenance: "unavailable" } };
      artifacts.push({ location: pkg.location, name: pkg.name, version: pkg.version, integrity: pkg.entry.integrity, archiveSha256: verified.sha256 });
    }
    // Re-read protected inputs after scanning. Mutation cannot bless a mixture
    // of project, policy or feed versions, nor refresh an expired observation.
    const current = await loadContext(options);
    if (current.scanPolicySha256 !== context.scanPolicySha256 || current.reviewPolicySha256 !== context.reviewPolicySha256 ||
        hash(current.input.manifestBytes) !== hash(context.input.manifestBytes) || hash(current.input.lockBytes) !== hash(context.input.lockBytes)) fail("UPDATE_SNAPSHOT_INPUT_INVALID");
    const afterEvidence = await localEvidence(options.evidence, context.input.packages);
    if (hash(afterEvidence.bytes) !== hash(evidence.bytes)) fail("UPDATE_SNAPSHOT_EVIDENCE_INVALID");
    const validUntil = new Date(Math.min(...limits)).toISOString();
    fresh({ issuedAt, validUntil }, "UPDATE_SNAPSHOT_EVIDENCE_INVALID");
    for (const item of Object.values(observations)) item.validUntil = validUntil;
    const body = { schemaVersion: 1, scannerBuildId: artifact.BUILD_ID, scanPolicySha256: context.scanPolicySha256,
      reviewPolicySha256: context.reviewPolicySha256, manifestSha256: hash(context.input.manifestBytes), lockfileSha256: hash(context.input.lockBytes),
      issuedAt, validUntil, vulnerabilityEvidenceSha256: hash(evidence.bytes),
      snapshot: { schemaVersion: 1, manifest: context.input.projectedManifest, lock: context.input.projectedLock, evidence: observations }, artifacts };
    const envelope = makeEnvelope(body, options.signer, key);
    const bytes = Buffer.from(JSON.stringify(envelope, null, 2) + "\n");
    await publish(options.output, bytes);
    return { reason: "UPDATE_SNAPSHOT_CREATED", snapshotSha256: snapshotIdentity(envelope), snapshotFileSha256: hash(bytes), scannerBuildId: artifact.BUILD_ID, installationApproved: false, advisoryOnly: true };
  } catch (error) {
    // Never echo pathnames, snippets, subprocess stderr or secret-bearing errors.
    fail(known.has(error?.reason) ? error.reason : "UPDATE_SNAPSHOT_INPUT_INVALID");
  } finally { if (workspace) await fs.rm(workspace, { recursive: true, force: true }); }
}

module.exports = { prepareSnapshot };

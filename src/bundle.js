"use strict";
// Local-only portable proof. Trust/policy are operator inputs, never bundle inputs.
const fs = require("node:fs/promises");
const path = require("node:path");
const crypto = require("node:crypto");
const { isPromise } = require("node:util").types;
const advicePromiseThen = Promise.prototype.then;
const artifact = require("./artifact");
const npmRange = require("./npm-range");
const { validateLock, installProject, installEnvironment, compositionInputs } = require("./install");
const { guardExtension, extractTarball } = require("./quarantine");
const { receiptAuthorizes } = require("./approval-policy");
const { reviewIdentity } = require("./review");
const { runCapture } = require("./bounded-process");
const hash = bytes => crypto.createHash("sha256").update(bytes).digest("hex");
const fail = (reason, digest) => { const e = new Error(reason); e.reason = reason; if (digest) e.artifactDigest = digest; throw e; };
function emitAdvice(options, advisory) {
  // The operator's output sink is not installation authority. Invoke once,
  // contain synchronous errors and observe native Promise rejection without
  // waiting for it or touching arbitrary returned then/catch getters.
  try {
    const sink = options.onAdvice;
    if (typeof sink !== "function") return;
    const pending = sink(advisory);
    if (isPromise(pending)) advicePromiseThen.call(pending, undefined, () => {});
  } catch {}
}
function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value && typeof value === "object") return `{${Object.keys(value).sort().map(k => `${JSON.stringify(k)}:${canonical(value[k])}`).join(",")}}`;
  return JSON.stringify(value);
}
async function regular(file, missing = "UNSUPPORTED_INPUT") {
  let stat;
  try { stat = await fs.lstat(file); } catch (e) { if (e.code === "ENOENT") fail(missing); throw e; }
  if (!stat.isFile() || stat.size > 16 * 1024 * 1024) fail("UNSUPPORTED_INPUT");
  return fs.readFile(file);
}
async function json(file, missing) { return JSON.parse(await regular(file, missing)); }
function fresh(doc, reason) {
  const now = Date.now();
  if (!Number.isFinite(Date.parse(doc?.issuedAt)) || Date.parse(doc.issuedAt) > now ||
      !Number.isFinite(Date.parse(doc?.validUntil)) || Date.parse(doc.validUntil) <= now) fail(reason);
}
const REQUIRED_PEERS_MODEL = "npm-required-peers-v1";
const COMPLETE_OPTIONALS_MODEL = "npm-complete-optionals-v1";
const COMPOSITION_MODEL = require('./npm-composition').MODEL;
const supportedModel = value => value === REQUIRED_PEERS_MODEL || value === COMPLETE_OPTIONALS_MODEL || value === COMPOSITION_MODEL;
function completeOptionalShape(manifest) {
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) fail("UNSUPPORTED_INPUT");
  for (const field of ["peerDependencies", "peerDependenciesMeta", "workspaces", "os", "cpu", "libc", "engines"]) {
    if (Object.hasOwn(manifest, field)) fail("UNSUPPORTED_INPUT");
  }
  for (const field of ["dependencies", "devDependencies", "optionalDependencies"]) {
    const map = manifest[field];
    if (map !== undefined && (!map || typeof map !== "object" || Array.isArray(map))) fail("UNSUPPORTED_INPUT");
  }
  // This capability deliberately avoids npm's optional override semantics.
  for (const name of Object.keys(manifest.optionalDependencies || {})) {
    if (Object.hasOwn(manifest.dependencies || {}, name) || Object.hasOwn(manifest.devDependencies || {}, name)) fail("UNSUPPORTED_INPUT");
  }
}
function optionalRoles(packages, roleEdges) {
  // Four monotone path states: production/dev crossed with required/optional.
  // Reaching a shared node can add states, never erase an earlier path.
  const states = new Map([["", 1]]), pending = [["", 0]];
  for (let i = 0; i < pending.length; i += 1) {
    const [from, state] = pending[i];
    for (const edge of roleEdges.get(from) || []) {
      const next = from === "" ? edge.rootState : state | (edge.optional ? 2 : 0);
      const bit = 1 << next, previous = states.get(edge.target) || 0;
      if (!(previous & bit)) { states.set(edge.target, previous | bit); pending.push([edge.target, next]); }
    }
  }
  for (const pkg of packages) {
    const paths = states.get(pkg.location) || 0;
    if (!paths) fail("DEPENDENCY_SET_MISMATCH");
    const dev = !(paths & (1 | 4)), optional = !(paths & (1 | 2));
    // npm10 serializes devOptional only when neither simpler flag is true.
    const expected = { dev, optional, devOptional: !(paths & 1) && !dev && !optional };
    for (const [field, value] of Object.entries(expected)) {
      if (Object.hasOwn(pkg.entry, field) && typeof pkg.entry[field] !== "boolean") fail("UNSUPPORTED_INPUT");
      if ((pkg.entry[field] === true) !== value) fail("DEPENDENCY_SET_MISMATCH");
    }
  }
}
function checkedPolicy(p) {
  fresh(p, "POLICY_STALE");
  if (p.schemaVersion !== 1 || typeof p.version !== "string" || !Array.isArray(p.allowedRegistries) ||
      !Array.isArray(p.scannerBuilds) || !Array.isArray(p.deniedNames) || !Array.isArray(p.revokedArtifacts) ||
      !Number.isSafeInteger(p.approvalMaxAgeSeconds) || p.approvalMaxAgeSeconds <= 0 || !p.scannerConfig) fail("UNSUPPORTED_INPUT");
  if (p.dependencyModel !== undefined && !supportedModel(p.dependencyModel)) fail("UNSUPPORTED_INPUT");
  // Mutable freshness/revocation/scanner acceptance is checked separately, never weakens content policy.
  p.contentSha256 = artifact.fingerprint({ version: p.version, allowedRegistries: p.allowedRegistries,
    scannerConfig: p.scannerConfig, deniedNames: p.deniedNames, approvalMaxAgeSeconds: p.approvalMaxAgeSeconds,
    ...(p.dependencyModel ? { dependencyModel: p.dependencyModel } : {}),
    ...(p.dependencyModel === COMPOSITION_MODEL ? { target: p.target } : {}) });
  return p;
}
async function policyAt(file) { return checkedPolicy(await json(file, "POLICY_MISSING")); }
async function inputs(project, policy) {
  if (policy.dependencyModel === COMPOSITION_MODEL) return compositionInputs(project, policy);
  const manifestBytes = await regular(path.join(project, "package.json"));
  const lockBytes = await regular(path.join(project, "package-lock.json"));
  const manifest = JSON.parse(manifestBytes), lock = JSON.parse(lockBytes);
  const requiredPeers = policy.dependencyModel === REQUIRED_PEERS_MODEL;
  const completeOptionals = policy.dependencyModel === COMPLETE_OPTIONALS_MODEL;
  if (lock.lockfileVersion !== 3) fail("UNSUPPORTED_INPUT");
  let packages;
  try { packages = validateLock(manifest, lock); } catch { fail("UNSUPPORTED_INPUT"); }
  for (const p of packages) {
    const url = new URL(p.entry.resolved);
    if (!policy.allowedRegistries.includes(url.origin) || url.search) fail("UNSUPPORTED_INPUT");
    // Required peers are a separately opted-in, policy-bound capability.
    // Optional/platform/workspace resolution remains deliberately unsupported.
    if (completeOptionals) completeOptionalShape(p.entry);
    else if (p.entry.optional || p.entry.os || p.entry.cpu || p.entry.libc ||
        (!requiredPeers && p.entry.peerDependencies) || p.entry.peerDependenciesMeta !== undefined) fail("UNSUPPORTED_INPUT");
  }
  // Full required graph, including hoisted and nested dependencies. npm additionally
  // validates ranges during offline staging; missing nodes fail before acquisition.
  for (const field of ["dependencies", "devDependencies", ...(requiredPeers ? ["peerDependencies"] : []), ...(completeOptionals ? ["optionalDependencies"] : [])]) {
    if (artifact.fingerprint(manifest[field] || {}) !== artifact.fingerprint(lock.packages[""][field] || {})) fail("DEPENDENCY_SET_MISMATCH");
  }
  if (completeOptionals) { completeOptionalShape(manifest); completeOptionalShape(lock.packages[""]); }
  else if (lock.packages[""].peerDependenciesMeta !== undefined || lock.packages[""].optionalDependencies) fail("UNSUPPORTED_INPUT");
  const byLocation = new Map(packages.map(p => [p.location, p]));
  function resolve(from, name) {
    let location = from;
    while (true) {
      if (byLocation.has(`${location ? location + "/" : ""}node_modules/${name}`)) return byLocation.get(`${location ? location + "/" : ""}node_modules/${name}`);
      if (!location) return false;
      const i = location.lastIndexOf("/node_modules/"); location = i < 0 ? "" : location.slice(0, i);
    }
  }
  const graph = new Map(), roleEdges = new Map(); let edgeCount = 0;
  for (const [from, m] of [["", manifest], ...packages.map(p => [p.location, p.entry])]) {
    const edges = []; graph.set(from, edges);
    if (!completeOptionals && (m.optionalDependencies || (!requiredPeers && m.peerDependencies) || m.peerDependenciesMeta !== undefined || m.workspaces)) fail("UNSUPPORTED_INPUT");
    const roles = []; roleEdges.set(from, roles);
    for (const [name, spec] of Object.entries({ ...m.dependencies, ...(from ? {} : m.devDependencies), ...(completeOptionals ? m.optionalDependencies : {}) })) {
      if (!npmRange.validRange(spec)) fail("UNSUPPORTED_INPUT");
      const target = resolve(from, name);
      if (!target || !npmRange.satisfies(target.version, spec)) fail("DEPENDENCY_SET_MISMATCH");
      if (++edgeCount > 20000) fail("UNSUPPORTED_INPUT");
      edges.push(target.location);
      if (completeOptionals) {
        const optional = Object.hasOwn(m.optionalDependencies || {}, name);
        roles.push({ target: target.location, optional, rootState: optional ? 2 : Object.hasOwn(m.devDependencies || {}, name) ? 1 : 0 });
      }
    }
    // A package must consume a peer in its parent's dependency context. A
    // private child under that package cannot satisfy its peer contract.
    const parentIndex = from.lastIndexOf("/node_modules/");
    const peerContext = parentIndex < 0 ? "" : from.slice(0, parentIndex);
    for (const [name, spec] of Object.entries(requiredPeers ? m.peerDependencies || {} : {})) {
      if (!npmRange.validRange(spec)) fail("UNSUPPORTED_INPUT");
      const target = resolve(peerContext, name);
      if (!target || !npmRange.satisfies(target.version, spec)) fail("DEPENDENCY_SET_MISMATCH");
      if (++edgeCount > 20000) fail("UNSUPPORTED_INPUT");
      edges.push(target.location);
    }
  }
  // Every acquired artifact must belong to the root's required closure. In
  // particular, an orphan lock entry must not trigger a fetch or an approval.
  const reached = new Set([""]), pending = [""];
  for (let i = 0; i < pending.length; i += 1) {
    for (const location of graph.get(pending[i]) || []) {
      if (!reached.has(location)) { reached.add(location); pending.push(location); }
    }
  }
  if (packages.some(p => !reached.has(p.location))) fail("DEPENDENCY_SET_MISMATCH");
  if (completeOptionals) optionalRoles(packages, roleEdges);
  return { manifestBytes, lockBytes, packages, manifestSha256: hash(manifestBytes), lockfileSha256: hash(lockBytes) };
}
function bundleIdentity(envelope) {
  // Revocation identifies signed claims, independent of JSON whitespace or a
  // different textual encoding of the same signature. Signature is verified
  // separately. Keep the raw file digest as distinct audit evidence.
  const { signature, ...payload } = envelope;
  return artifact.fingerprint(payload);
}
function signed(body, signerId, key) {
  const payload = { format: "pkgxray-npm-bundle-v1", signerId, body };
  return { ...payload, signature: crypto.sign(null, Buffer.from(canonical(payload)), key).toString("base64") };
}
function approvalCheck(d, policy, scanner, now = Date.now()) {
  const a = d.approval;
  if (!a) fail("APPROVAL_MISSING");
  if (policy.revokedArtifacts.includes(d.archiveSha256)) fail("APPROVAL_REVOKED");
  if (!Number.isFinite(Date.parse(a.issuedAt)) || Date.parse(a.issuedAt) > now || now - Date.parse(a.issuedAt) >= policy.approvalMaxAgeSeconds * 1000) fail("APPROVAL_EXPIRED");
  if (!/^[a-f0-9]{64}$/.test(a.analysisSha256) || !/^[a-f0-9]{64}$/.test(a.evidenceSha256) || a.schemaVersion !== 2 || !receiptAuthorizes(a, { allowReview: Boolean(d.reviewGrant) })) fail("APPROVAL_INVALID");
  if (a.artifactSha256 !== d.archiveSha256 || a.name !== d.name || a.version !== d.version || a.scannerBuildId !== scanner ||
      a.policySha256 !== artifact.fingerprint(policy.scannerConfig)) fail("APPROVAL_BINDING_MISMATCH");
  if (a.decision === "review" && d.reviewGrant !== reviewIdentity(a, { action: "install" })) fail("APPROVAL_INVALID");
}
async function prepare(options) {
  const policy = await policyAt(options.policy);
  const input = await inputs(options.project, policy);
  const policyBytes = await regular(options.policy);
  if (!policy.scannerBuilds.includes(artifact.BUILD_ID)) fail("SCANNER_UNTRUSTED");
  const evidence = await json(options.evidence, "REQUIRED_EVIDENCE_MISSING");
  fresh(evidence, "REQUIRED_EVIDENCE_STALE");
  for (const p of input.packages) {
    if (policy.deniedNames.includes(p.name)) fail("DEPENDENCY_DENIED", p.entry.integrity);
    const e = evidence.packages?.[`${p.name}@${p.version}`];
    if (!e || !Array.isArray(e.vulnerabilities)) fail("REQUIRED_EVIDENCE_MISSING");
    fresh(e, "REQUIRED_EVIDENCE_STALE");
  }
  const key = crypto.createPrivateKey(await regular(options.key));
  if (key.asymmetricKeyType !== "ed25519" || !/^[a-zA-Z0-9_.-]{1,80}$/.test(options.signer || "")) fail("UNSUPPORTED_INPUT");
  // Export is atomic and cannot overwrite a previous bundle.
  try { await fs.lstat(options.bundle); fail("BUNDLE_EXISTS"); } catch (e) { if (e.code !== "ENOENT") throw e; }
  const workspace = await fs.mkdtemp(path.join(path.dirname(path.resolve(options.bundle)), ".pkgxray-bundle-"));
  try {
    const output = path.join(workspace, "export"); await fs.mkdir(path.join(output, "archives"), { recursive: true });
    const dependencies = [];
    for (const p of input.packages) {
      let scan;
      const acquired = path.join(workspace, `artifact-${dependencies.length}.tgz`);
      try {
        // All redirect hops must remain on the independently allowed origin.
        // No packument, hosted scanner, account or registry proxy is required.
        await require("./http-client").downloadFile(p.entry.resolved, acquired, { validate: value => {
          const url = new URL(value);
          if (url.protocol !== "https:" || url.username || url.password || url.hash || url.search || !policy.allowedRegistries.includes(url.origin)) fail("UNSUPPORTED_INPUT");
          return { url };
        } });
      } catch { fail("REGISTRY_UNAVAILABLE"); }
      try { await artifact.verifyFile(acquired, p.entry.integrity); } catch { fail("ARCHIVE_DIGEST_MISMATCH"); }
      try {
        scan = await guardExtension(`npm:${p.name}@${p.version}`, { artifact: { archivePath: acquired, resolved: p.entry.resolved, integrity: p.entry.integrity },
          quarantineRoot: path.join(workspace, "quarantine"), keepStaging: true, config: policy.scannerConfig,
          provenance: false, githubMetadata: false, githubDiff: false, sourceScan: true, vulnerabilityCheck: true,
          vulnerabilityProvider: async (name, version) => evidence.packages[`${name}@${version}`]?.vulnerabilities });
      } catch { fail("REGISTRY_UNAVAILABLE"); }
      if (scan.assessment?.checks?.vulnerabilities !== "completed" || scan.assessment?.checks?.source === "failed") fail("REQUIRED_EVIDENCE_MISSING");
      if (scan.decision !== "allow" && scan.decision !== "review") fail("DEPENDENCY_DENIED");
      const verified = await artifact.verifyFile(`${scan.stagedPath}.tgz`, p.entry.integrity);
      const packageManifest = await json(path.join(scan.stagedPath, "package.json"));
      if (policy.dependencyModel === COMPOSITION_MODEL) require('./npm-composition').assertArchive(p, packageManifest);
      else {
      if (policy.dependencyModel === COMPLETE_OPTIONALS_MODEL) completeOptionalShape(packageManifest);
      if (packageManifest.name !== p.name || packageManifest.version !== p.version ||
          artifact.fingerprint(packageManifest.dependencies || {}) !== artifact.fingerprint(p.entry.dependencies || {}) ||
          artifact.fingerprint(packageManifest.peerDependencies || {}) !== artifact.fingerprint(p.entry.peerDependencies || {}) ||
          (policy.dependencyModel === COMPLETE_OPTIONALS_MODEL
            ? artifact.fingerprint(packageManifest.optionalDependencies || {}) !== artifact.fingerprint(p.entry.optionalDependencies || {})
            : packageManifest.optionalDependencies) || packageManifest.peerDependenciesMeta !== undefined ||
          (!policy.dependencyModel && packageManifest.peerDependencies) || packageManifest.workspaces ||
          packageManifest.os || packageManifest.cpu || packageManifest.libc ||
          packageManifest.bundledDependencies || packageManifest.bundleDependencies) fail("DEPENDENCY_SET_MISMATCH");
      }
      const d = { location: p.location, name: p.name, version: p.version, resolved: p.entry.resolved,
        integrity: p.entry.integrity, archiveSha256: verified.sha256, approval: scan.approval };
      if (scan.decision === "review") {
        const id = reviewIdentity(scan.approval, { action: "install" });
        if (!options.reviewGrants?.includes(id)) fail("REVIEW_REQUIRED");
        d.reviewGrant = id;
      } else if (scan.decision !== "allow") fail("DEPENDENCY_DENIED");
      approvalCheck(d, policy, artifact.BUILD_ID);
      // Advisory executes only after deterministic approval; its result is never
      // signed or used by any authorization branch.
      if (options.jev) {
        let advisory;
        try {
          const input = await require("./bundle-advice-source").collectAdviceSource(scan);
          advisory = await require("./bundle-advice").advice(input, scan.report || {}, { ...options.jevOptions, optIn: true });
        } catch { advisory = { reason: "ADVISORY_ONLY", advisoryOnly: true, status: "unavailable",
          scope: { kind: "bundle-prefilter", packageCoverageComplete: false, inventoryAccounting: "unavailable" },
          selection: { state: "unavailable", packageCoverageComplete: false, completedSelection: false, sensitiveDetectionComplete: false } }; }
        emitAdvice(options, advisory);
      }
      await fs.copyFile(`${scan.stagedPath}.tgz`, path.join(output, "archives", `${d.archiveSha256}.tgz`));
      dependencies.push(d);
      await options.onDecision?.({ decision: "allow", reason: "ARTIFACT_APPROVED", artifactSha256: d.archiveSha256 });
    }
    const now = new Date().toISOString();
    const body = { schemaVersion: 1, ...(policy.dependencyModel ? { dependencyModel: policy.dependencyModel } : {}), manifestSha256: input.manifestSha256, lockfileSha256: input.lockfileSha256,
      ...(input.composition ? { composition: input.composition.proof } : {}),
      policySha256: policy.contentSha256, policyVersion: policy.version, scannerBuildId: artifact.BUILD_ID,
      evidenceSha256: artifact.fingerprint(evidence), issuedAt: now,
      validUntil: new Date(Math.min(Date.parse(policy.validUntil), Date.parse(evidence.validUntil), Date.now() + policy.approvalMaxAgeSeconds * 1000,
        ...Object.values(evidence.packages).map(e => Date.parse(e.validUntil)))).toISOString(),
      dependencies: dependencies.sort((a,b) => a.location.localeCompare(b.location)) };
    await fs.writeFile(path.join(output, "manifest.json"), JSON.stringify(signed(body, options.signer, key), null, 2));
    await recheckInputs(options.project, policy, input);
    if (!(await regular(path.join(options.project, "package.json"))).equals(input.manifestBytes) ||
        !(await regular(path.join(options.project, "package-lock.json"))).equals(input.lockBytes)) fail("LOCKFILE_MISMATCH");
    if (!(await regular(options.policy)).equals(policyBytes)) fail("POLICY_MISMATCH");
    fresh(policy, "POLICY_STALE"); fresh(evidence, "REQUIRED_EVIDENCE_STALE");
    await fs.rename(output, options.bundle);
    return { reason: "PREPARE_APPROVED", inputSha256: input.lockfileSha256, bundleSha256: bundleIdentity(await json(path.join(options.bundle, "manifest.json"))), bundleFileSha256: hash(await regular(path.join(options.bundle, "manifest.json"))) };
  } finally { await fs.rm(workspace, { recursive: true, force: true }); }
}
async function recheckInputs(project, policy, previous) {
  if (!previous.composition) return;
  let current; try { current = await inputs(project, policy); } catch { fail('INPUT_CHANGED'); }
  if (current.manifestSha256 !== previous.manifestSha256 || current.lockfileSha256 !== previous.lockfileSha256 || canonical(current.composition.proof) !== canonical(previous.composition.proof)) fail('INPUT_CHANGED');
}
function assertCompositionBinding(input, body) {
  if (!input.composition) { if (body.composition !== undefined) fail('DEPENDENCY_SET_MISMATCH'); return; }
  if (body.dependencyModel !== COMPOSITION_MODEL || canonical(input.composition.proof) !== canonical(body.composition)) fail('DEPENDENCY_SET_MISMATCH');
  const tuples = rows => rows.map(p => [p.location,p.name,p.version,p.resolved,p.integrity]).sort();
  if (!Array.isArray(body.dependencies) || canonical(tuples(body.dependencies)) !== canonical(tuples(input.composition.proof.registry))) fail('DEPENDENCY_SET_MISMATCH');
}
async function verifyCurrent(options) {
  const manifestBytes = await regular(path.join(options.bundle, "manifest.json"), "BUNDLE_MISSING");
  const envelope = JSON.parse(manifestBytes);
  const bundleSha256 = bundleIdentity(envelope);
  const trust = await json(options.trust, "TRUST_MISSING"); fresh(trust, "TRUST_STALE");
  if (trust.schemaVersion !== 1 || !trust.signers || !Array.isArray(trust.revokedBundles)) fail("UNSUPPORTED_INPUT");
  const signer = trust.signers[envelope.signerId];
  if (!signer) fail("SIGNER_UNKNOWN");
  if (signer.status !== "active") fail("SIGNER_REVOKED");
  if (trust.revokedBundles.includes(bundleSha256)) fail("BUNDLE_REVOKED");
  fresh(signer, "SIGNER_REVOKED");
  let valid = false;
  try {
    const { signature, ...payload } = envelope;
    const publicKey = crypto.createPublicKey(signer.publicKey);
    valid = publicKey.asymmetricKeyType === "ed25519" && crypto.verify(null, Buffer.from(canonical(payload)), publicKey, Buffer.from(signature, "base64"));
  } catch { /* malformed signatures fail closed */ }
  if (!valid) fail("SIGNATURE_INVALID");
  const body = envelope.body;
  if (envelope.format !== "pkgxray-npm-bundle-v1" || body?.schemaVersion !== 1 || !Array.isArray(body.dependencies)) fail("UNSUPPORTED_INPUT");
  if (body.dependencyModel !== undefined && !supportedModel(body.dependencyModel)) fail("UNSUPPORTED_INPUT");
  fresh(body, "BUNDLE_EXPIRED");
  const policy = await policyAt(options.policy);
  if (!policy.scannerBuilds.includes(body.scannerBuildId) || body.scannerBuildId !== artifact.BUILD_ID) fail("SCANNER_UNTRUSTED");
  if (body.policySha256 !== policy.contentSha256 || body.policyVersion !== policy.version || body.dependencyModel !== policy.dependencyModel) fail("POLICY_MISMATCH");
  const input = await inputs(options.project, policy);
  assertCompositionBinding(input, body);
  if (input.manifestSha256 !== body.manifestSha256) fail("PROJECT_MANIFEST_MISMATCH");
  if (input.lockfileSha256 !== body.lockfileSha256) fail("LOCKFILE_MISMATCH");
  const expected = input.packages.map(p => [p.location,p.name,p.version,p.entry.resolved,p.entry.integrity]).sort();
  const actual = body.dependencies.map(p => [p.location,p.name,p.version,p.resolved,p.integrity]).sort();
  if (canonical(expected) !== canonical(actual)) fail("DEPENDENCY_SET_MISMATCH");
  for (const d of body.dependencies) {
    try {
    if (policy.deniedNames.includes(d.name)) fail("DEPENDENCY_DENIED");
    approvalCheck(d, policy, body.scannerBuildId);
    if (!/^[a-f0-9]{64}$/.test(d.archiveSha256)) fail("UNSUPPORTED_INPUT");
    const file = path.join(options.bundle, "archives", `${d.archiveSha256}.tgz`);
    // Reject a symlink at either directory boundary as well as at the artifact.
    for (const dir of [options.bundle, path.join(options.bundle, "archives")]) {
      const stat = await fs.lstat(dir); if (!stat.isDirectory() || stat.isSymbolicLink()) fail("UNSUPPORTED_INPUT");
    }
    let stat;
    try { stat = await fs.lstat(file); } catch (e) { if (e.code === "ENOENT") fail("ARCHIVE_MISSING"); throw e; }
    if (!stat.isFile()) fail("UNSUPPORTED_INPUT");
    let verified;
    try { verified = await artifact.verifyFile(file, d.integrity); } catch { fail("ARCHIVE_DIGEST_MISMATCH"); }
    if (verified.sha256 !== d.archiveSha256) fail("ARCHIVE_DIGEST_MISMATCH");
    } catch (e) { e.artifactDigest = d.archiveSha256; throw e; }
  }
  // Archive I/O can cross a validity boundary even without an audit callback.
  fresh(trust, "TRUST_STALE"); fresh(signer, "SIGNER_REVOKED");
  fresh(body, "BUNDLE_EXPIRED"); fresh(policy, "POLICY_STALE");
  for (const d of body.dependencies) approvalCheck(d, policy, body.scannerBuildId);
  return { reason: "VERIFY_APPROVED", inputSha256: input.lockfileSha256, bundleSha256, bundleFileSha256: hash(manifestBytes), body, policy };
}
async function verify(options) {
  const checked = await verifyCurrent(options);
  if (!options.onDecision) return checked;
  for (const d of checked.body.dependencies) {
    try { await options.onDecision({ decision: "allow", reason: "ARTIFACT_VERIFIED", artifactSha256: d.archiveSha256 }); }
    catch (e) { e.artifactDigest = d.archiveSha256; throw e; }
  }
  // The operator's audit callback is awaited code. Its return does not preserve
  // the policy, trust, inputs, bytes or clock that authorized the earlier check.
  const current = await verifyCurrent(options);
  if (current.bundleFileSha256 !== checked.bundleFileSha256) fail("BUNDLE_CHANGED");
  return current;
}
async function stageComposition(options, detailed = false) {
  const checked = await verify(options);
  if (checked.body.dependencyModel !== COMPOSITION_MODEL) fail('UNSUPPORTED_INPUT');
  if (typeof options.stage !== 'string') fail('UNSUPPORTED_INPUT');
  const captured = await inputs(options.project, checked.policy);
  assertCompositionBinding(captured, checked.body);
  const archives = Object.fromEntries(checked.body.dependencies.map(p => [p.location, { path: path.join(options.bundle, 'archives', p.archiveSha256+'.tgz'), sha256: p.archiveSha256 }]));
  // Closed over independently selected expected inputs. Submitted options cannot
  // replace this verifier with a callback or a reported approval flag.
  const verifyBeforeNpm = async () => {
    const current = await verify(options);
    if(current.bundleSha256!==checked.bundleSha256||current.inputSha256!==captured.lockfileSha256)fail('DEPENDENCY_SET_MISMATCH');
    await recheckInputs(options.project,current.policy,captured);
    const [policyBytes,trustBytes,envelopeBytes]=await Promise.all([regular(options.policy,'POLICY_MISSING'),regular(options.trust,'TRUST_MISSING'),regular(path.join(options.bundle,'manifest.json'),'BUNDLE_MISSING')]);
    if(hash(envelopeBytes)!==checked.bundleFileSha256)fail('BUNDLE_CHANGED');
    const policy=checkedPolicy(JSON.parse(policyBytes)),trust=JSON.parse(trustBytes),envelope=JSON.parse(envelopeBytes);
    fresh(trust,'TRUST_STALE');fresh(envelope.body,'BUNDLE_EXPIRED');
    if(trust.schemaVersion!==1||!trust.signers||!Array.isArray(trust.revokedBundles))fail('UNSUPPORTED_INPUT');
    const signer=trust.signers[envelope.signerId];if(!signer)fail('SIGNER_UNKNOWN');if(signer.status!=='active')fail('SIGNER_REVOKED');fresh(signer,'SIGNER_REVOKED');if(trust.revokedBundles.includes(current.bundleSha256))fail('BUNDLE_REVOKED');
    const {signature,...payload}=envelope;let valid=false;try{const key=crypto.createPublicKey(signer.publicKey);valid=key.asymmetricKeyType==='ed25519'&&crypto.verify(null,Buffer.from(canonical(payload)),key,Buffer.from(signature,'base64'));}catch{}if(!valid)fail('SIGNATURE_INVALID');
    if(!policy.scannerBuilds.includes(artifact.BUILD_ID)||envelope.body.scannerBuildId!==artifact.BUILD_ID)fail('SCANNER_UNTRUSTED');
    if(policy.contentSha256!==envelope.body.policySha256||policy.version!==envelope.body.policyVersion||policy.dependencyModel!==COMPOSITION_MODEL)fail('POLICY_MISMATCH');
    for(const dependency of envelope.body.dependencies){if(policy.deniedNames.includes(dependency.name))fail('DEPENDENCY_DENIED');approvalCheck(dependency,policy,artifact.BUILD_ID);}
    const deadline=Math.min(Date.parse(policy.validUntil),Date.parse(trust.validUntil),Date.parse(signer.validUntil),Date.parse(envelope.body.validUntil),...envelope.body.dependencies.map(d=>Date.parse(d.approval.issuedAt)+policy.approvalMaxAgeSeconds*1000));
    return {reason:'STAGE_DISPATCH_AUTHORIZED',bundleSha256:current.bundleSha256,inputSha256:current.inputSha256,checkedAt:new Date().toISOString(),validUntil:new Date(deadline).toISOString()};
  };
  const result = await require('./npm-composition-populate').populate({project:options.project,stage:options.stage,policy:checked.policy,archives,captured,npmCli:options.npmCli,verifiedBundleSha256:checked.bundleSha256,verifyBeforeNpm});
  const current = await verify(options);
  await recheckInputs(options.project, current.policy, captured);
  const safe = {reason:'STAGE_TREE_VERIFIED',stage:result.stage,dependencyTreeSha256:result.dependencyTreeSha256,installed:result.installed,excluded:result.excluded,bundleSha256:current.bundleSha256,inputSha256:current.inputSha256,runtime:result.runtime,dispatchAuthority:result.dispatchAuthority,expectedRunnerImageId:result.expectedRunnerImageId,installationApproved:false};
  return detailed ? {safe, captured, verification:result.verification, authorize:verifyBeforeNpm} : safe;
}
async function stage(options) { return stageComposition(options); }
// Internal integration entry point: verifier is constructed here, never supplied
// by a package, workspace configuration, Jev, or CLI caller.
async function stageForTransaction(options) { return stageComposition(options, true); }
async function install(options) {
  const checked = await verify(options);
  if (checked.body.dependencyModel === COMPOSITION_MODEL) {
    if (!options.workspaceConfig) fail('WORKSPACE_INSTALL_NOT_READY');
    return require('./npm-workspace-install').install(options);
  }
  // Reuse the installer's isolated staging, archive recheck, fresh offline cache,
  // installed-byte inventory and atomic promotion. No scanner or network offline.
  const result = await installProject(options.project, { config: checked.policy.scannerConfig }, {
    requireCompleteTree: true,
    beforePromote: async () => {
      const current = await verify(options);
      await options.onDecision?.({ decision: "allow", reason: "INSTALL_AUTHORIZED", artifactSha256: current.bundleSha256, inputSha256: current.inputSha256 });
      const final = await verifyCurrent(options);
      if (final.bundleFileSha256 !== checked.bundleFileSha256) fail("BUNDLE_CHANGED");
    },
    guard: async (ref, opts) => {
      const d = checked.body.dependencies.find(p => ref === `npm:${p.name}@${p.version}` && p.integrity === opts.artifact.integrity && p.resolved === opts.artifact.resolved);
      if (!d) fail("DEPENDENCY_SET_MISMATCH");
      await fs.mkdir(opts.quarantineRoot, { recursive: true });
      const stagedPath = await fs.mkdtemp(path.join(opts.quarantineRoot, "bundle-"));
      await fs.copyFile(path.join(options.bundle, "archives", `${d.archiveSha256}.tgz`), `${stagedPath}.tgz`);
      const bytes = await artifact.verifyFile(`${stagedPath}.tgz`, d.integrity);
      if (bytes.sha256 !== d.archiveSha256) fail("ARCHIVE_DIGEST_MISMATCH");
      await extractTarball(`${stagedPath}.tgz`, stagedPath);
      return { stagedPath, approval: d.approval, decision: d.approval.decision, allowed: true,
        review: d.reviewGrant ? { choice: "Proceed" } : null };
    }
  });
  return { reason: "INSTALL_APPROVED", inputSha256: checked.inputSha256, bundleSha256: checked.bundleSha256, bundleFileSha256: checked.bundleFileSha256, installed: result.installed };
}
async function build(options) {
  // Build command comes from independently provisioned runner configuration.
  const result = await install(options);
  const config = await json(options.runnerConfig);
  if (config.schemaVersion !== 1 || !Array.isArray(config.buildArgs) || config.buildArgs.some(x => typeof x !== "string") || !path.isAbsolute(config.buildArgs[0] || "")) fail("UNSUPPORTED_INPUT");
  if (result.mode === 'developer-in-place') await require('./npm-workspace-install').authorizeBuild(options, result);
  await runCapture(process.execPath, config.buildArgs, { timeoutMs: 60000, maxBytes: 1024 * 1024,
    spawnOptions: { cwd: options.project, env: installEnvironment(path.dirname(options.project)) } });
  return { ...result, reason: "BUILD_APPROVED" };
}
async function recover(options) { return require('./npm-workspace-install').recover(options); }
module.exports = { recover, recheckInputs, assertCompositionBinding, prepare, verify, stage, stageForTransaction, install, build, canonical, signed, bundleIdentity, hash, inputs, policyAt };

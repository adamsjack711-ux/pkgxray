"use strict";

// Offline comparison of supplied observations, not receipt verification or
// installation authorization. No acquisition, package execution or writes.
const crypto = require("node:crypto");
const { validateLock } = require("./install");
const ranges = require("./npm-range");
const { compareUpgradeFindings } = require("./upgrade-diff");
const object = value => value && typeof value === "object" && !Array.isArray(value);
function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (object(value)) return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonical(value[key])}`).join(",")}}`;
  return JSON.stringify(value);
}
const hash = value => crypto.createHash("sha256").update(canonical(value)).digest("hex");
const fields = ["dependencies", "devDependencies"];
function policyChecked(policy) {
  if (!object(policy) || policy.schemaVersion !== 1 || !object(policy.rules) ||
    !Array.isArray(policy.requiredEvidence) || !["source","vulnerabilities"].every(check => policy.requiredEvidence.includes(check)) ||
    policy.requiredEvidence.some(check => !["source","vulnerabilities","provenance"].includes(check)) ||
    !Array.isArray(policy.allowedRegistries) || !policy.allowedRegistries.length) throw new Error("policy");
  for (const origin of policy.allowedRegistries) { if (new URL(origin).origin !== origin || !origin.startsWith("https://")) throw new Error("policy"); }
  for (const [category, action] of Object.entries(policy.rules)) if (!/^[a-z][a-z0-9-]{0,127}$/.test(category) || !["block","warn","monitor","ignore"].includes(action)) throw new Error("policy");
  if (policy.deniedLicenses !== undefined && (!Array.isArray(policy.deniedLicenses) || policy.deniedLicenses.length > 100 ||
    policy.deniedLicenses.some(value => typeof value !== "string" || !value.trim() || value.length > 256) ||
    (policy.deniedLicenses.length && policy.rules["license-policy-violation"] !== "block"))) throw new Error("policy");
  return policy;
}
function graph(snapshot, policy) {
  if (!object(snapshot) || snapshot.schemaVersion !== 1 || snapshot.lock?.lockfileVersion !== 3) throw new Error("graph");
  const entries = validateLock(snapshot.manifest, snapshot.lock);
  const nodes = new Map(entries.map(entry => [entry.location, entry]));
  for (const field of fields) if (canonical(snapshot.manifest[field] || {}) !== canonical(snapshot.lock.packages[""][field] || {})) throw new Error("root");
  for (const manifest of [snapshot.manifest, ...Object.values(snapshot.lock.packages)]) {
    if (manifest.workspaces !== undefined || manifest.optional || manifest.peer ||
      ["os","cpu","libc"].some(field => Object.hasOwn(manifest, field)) ||
      ["peerDependencies","optionalDependencies"].some(field => Object.keys(manifest[field] || {}).length)) throw new Error("unsupported");
  }
  for (const node of entries) { const url = new URL(node.entry.resolved); if (url.search || !policy.allowedRegistries.includes(url.origin)) throw new Error("route"); }
  function resolve(from, name) {
    let location = from;
    while (true) {
      const target = `${location ? location + "/" : ""}node_modules/${name}`;
      if (nodes.has(target)) return target;
      if (!location) return null;
      const index = location.lastIndexOf("/node_modules/"); location = index < 0 ? "" : location.slice(0, index);
    }
  }
  const edges = [];
  for (const [from, manifest] of [["", snapshot.manifest], ...entries.map(node => [node.location, node.entry])]) {
    for (const field of from ? ["dependencies"] : fields) for (const [name, spec] of Object.entries(manifest[field] || {})) {
      const target = resolve(from, name);
      if (!target || !ranges.satisfies(nodes.get(target).version, spec)) throw new Error("edge");
      edges.push({ from, field, name, spec, target, version: nodes.get(target).version, direct: from === "" });
    }
  }
  const reached = new Set(), pending = [""];
  for (let index = 0; index < pending.length; index++) for (const edge of edges.filter(edge => edge.from === pending[index])) {
    if (!reached.has(edge.target)) { reached.add(edge.target); pending.push(edge.target); }
  }
  if (reached.size !== nodes.size) throw new Error("unreachable");
  return { nodes, edges: edges.sort((a,b) => canonical(a).localeCompare(canonical(b))) };
}
function evidence(snapshot, location, node, policy, now, side, limitations) {
  const supplied = snapshot.evidence?.[location];
  const reference = `${side}.evidence[${JSON.stringify(location)}]`;
  const fail = () => { limitations.push({ code: "UPDATE_EVIDENCE_INCOMPLETE", reference }); return null; };
  if (!object(supplied) || supplied.binding?.name !== node.name || supplied.binding?.version !== node.version || supplied.binding?.integrity !== node.entry.integrity ||
    !Number.isFinite(Date.parse(supplied.observedAt)) || Date.parse(supplied.observedAt) > now ||
    !Number.isFinite(Date.parse(supplied.validUntil)) || Date.parse(supplied.validUntil) <= now || Date.parse(supplied.validUntil) <= Date.parse(supplied.observedAt)) return fail();
  if (policy.requiredEvidence.some(check => supplied.outcome?.assessment?.checks?.[check] !== (check === "provenance" ? "verified" : "completed"))) return fail();
  const manifest = supplied.manifest;
  if (!object(manifest) || !object(manifest.scripts) || !Object.values(manifest.scripts).every(value => typeof value === "string" && value.length <= 16384) ||
    typeof manifest.license !== "string" || !manifest.license.trim() || manifest.license.length > 4096 || !Array.isArray(manifest.maintainers) || manifest.maintainers.length > 100 ||
    manifest.maintainers.some(value => typeof value !== "string" || value.length > 256) || !object(manifest.provenance) ||
    !["verified","absent","invalid",...(supplied.outcome?.report?.projectionVersion === 1 ? ["unavailable"] : [])].includes(manifest.provenance.status)) return fail();
  if (policy.requiredEvidence.includes("provenance") && manifest.provenance.status !== "verified") return fail();
  if (!Array.isArray(supplied.outcome?.report?.findings) || supplied.outcome.report.findings.some(finding =>
    !/^[a-z][a-z0-9-]{0,127}$/.test(finding?.category))) return fail();
  const probe = compareUpgradeFindings(supplied.outcome, supplied.outcome);
  if (probe.status !== "compared") return fail();
  return { ...supplied, reference, manifest: { scripts: Object.fromEntries(["preinstall","install","postinstall"].filter(key => manifest.scripts[key] !== undefined).map(key => [key, manifest.scripts[key]])),
    license: manifest.license, maintainers: [...new Set(manifest.maintainers)].sort(), provenance: manifest.provenance } };
}
function base() { return { schemaVersion: 1, advisoryOnly: true, installationApproved: false,
  evidenceTrust: "Caller-supplied observations; this comparison does not authenticate receipts or inspect archives.", changes: [], edgeChanges: [], facts: [], limitations: [], truncated: false }; }
function compareDependencyChanges(before, after, rawPolicy, { now = Date.now() } = {}) {
  const result = base(); let policy;
  try { policy = policyChecked(rawPolicy); result.policySha256 = hash(policy); }
  catch { return { ...result, status: "unavailable", verdict: "review", reason: "UPDATE_POLICY_UNAVAILABLE", limitations: [{ code: "UPDATE_POLICY_UNAVAILABLE" }] }; }
  let previous, current;
  try { previous = graph(before, policy); current = graph(after, policy); result.inputSha256 = { before: hash(before), after: hash(after) }; }
  catch { return { ...result, status: "unavailable", verdict: "review", reason: "UPDATE_INPUT_UNSUPPORTED", limitations: [{ code: "UPDATE_INPUT_UNSUPPORTED" }] }; }
  const allLocations = [...new Set([...previous.nodes.keys(), ...current.nodes.keys()])].sort();
  function fact(category, change, location, a, b, reference, count = 1) {
    const row = { category, change, location, beforeSha256: a === undefined ? null : hash(a), afterSha256: b === undefined ? null : hash(b), reference, count }; result.facts.push(row); return row;
  }
  for (const location of allLocations) {
    const a = previous.nodes.get(location), b = current.nodes.get(location);
    const identity = node => node ? { name: node.name, version: node.version, sourceSha256: hash(node.entry.resolved), integritySha256: hash(node.entry.integrity) } : null;
    const type = !a ? "added" : !b ? "removed" : a.version !== b.version ? "updated" : null;
    if (type) { result.changes.push({ type, location, before: identity(a), after: identity(b) }); fact(`dependency-${type}`, "observed", location, identity(a), identity(b), `${b ? "after" : "before"}.lock.packages[${JSON.stringify(location)}]`); }
    if (a && b && ((a.version === b.version && a.entry.resolved !== b.entry.resolved) || new URL(a.entry.resolved).origin !== new URL(b.entry.resolved).origin)) fact("dependency-source-change", "changed", location, a.entry.resolved, b.entry.resolved, `after.lock.packages[${JSON.stringify(location)}].resolved`);
    if (a && b && a.version === b.version && a.entry.integrity !== b.entry.integrity) fact("dependency-integrity-change", "changed", location, a.entry.integrity, b.entry.integrity, `after.lock.packages[${JSON.stringify(location)}].integrity`);
    const oldEvidence = a ? evidence(before, location, a, policy, now, "before", result.limitations) : null;
    const newEvidence = b ? evidence(after, location, b, policy, now, "after", result.limitations) : null;
    if (oldEvidence && newEvidence) {
      for (const [field, category] of [["scripts","lifecycle-script-change"],["license","license-change"],["maintainers","ownership-change"],["provenance","provenance-change"]]) {
        if (canonical(oldEvidence.manifest[field]) !== canonical(newEvidence.manifest[field])) fact(category, "changed", location, oldEvidence.manifest[field], newEvidence.manifest[field], `${newEvidence.reference}.manifest.${field}`);
      }
    }
    if (newEvidence) {
      if (!a) {
        if (Object.keys(newEvidence.manifest.scripts).length) fact("lifecycle-script-change", "introduced", location, undefined, newEvidence.manifest.scripts, `${newEvidence.reference}.manifest.scripts`);
        if (newEvidence.manifest.provenance.status !== "verified") fact("provenance-change", "introduced", location, undefined, newEvidence.manifest.provenance, `${newEvidence.reference}.manifest.provenance`);
      }
      if (policy.deniedLicenses?.includes(newEvidence.manifest.license)) fact("license-policy-violation", "observed", location, oldEvidence?.manifest.license, newEvidence.manifest.license, `${newEvidence.reference}.manifest.license`);
      const empty = { ...newEvidence.outcome, report: { findings: [] } };
      const delta = compareUpgradeFindings(oldEvidence?.outcome || empty, newEvidence.outcome);
      if (delta.status !== "compared") result.limitations.push({ code: "UPDATE_EVIDENCE_INCOMPLETE", reference: newEvidence.reference });
      for (const item of delta.added) {
        const index = newEvidence.outcome.report.findings.findIndex(f => (newEvidence.outcome.report.projectionVersion === 1 ? f.identitySha256 : hash([f.category,f.severity,f.file,f.snippet])) === item.fingerprint);
        fact(item.category, oldEvidence || !a ? "introduced" : "observed", location, undefined, item.fingerprint, `${newEvidence.reference}.outcome.report.findings[${index}]`, item.count).severity = item.severity;
      }
      for (const item of delta.notObserved || []) {
        const index = oldEvidence.outcome.report.findings.findIndex(f => (oldEvidence.outcome.report.projectionVersion === 1 ? f.identitySha256 : hash([f.category,f.severity,f.file,f.snippet])) === item.fingerprint);
        fact(item.category, "not-observed", location, item.fingerprint, undefined, `${oldEvidence.reference}.outcome.report.findings[${index}]`, item.count).severity = item.severity;
      }
      result.truncated ||= delta.truncated;
    }
  }
  const edgeKey = edge => canonical([edge.from, edge.field, edge.name]);
  const oldEdges = new Map(previous.edges.map(edge => [edgeKey(edge), edge]));
  const newEdges = new Map(current.edges.map(edge => [edgeKey(edge), edge]));
  for (const key of [...new Set([...oldEdges.keys(), ...newEdges.keys()])].sort()) {
    const a = oldEdges.get(key), b = newEdges.get(key);
    if (canonical(a || null) !== canonical(b || null)) result.edgeChanges.push({ before: a || null, after: b || null });
  }
  let blocked = false, warned = false;
  for (const item of result.facts) {
    // No-longer-observed findings are informative and never a proof of resolution.
    const configured = Object.hasOwn(policy.rules, item.category);
    item.action = item.change === "not-observed" ? "monitor" : configured ? policy.rules[item.category] : undefined;
    if (!item.action) result.limitations.push({ code: "UPDATE_POLICY_UNAVAILABLE", reference: item.reference });
    // Informational not-observed entries need no policy hold, but their labels
    // are still untrusted. Redaction is independent of the resulting action.
    if (!configured) { item.categorySha256 = hash(item.category); item.category = "unmapped-category"; }
    blocked ||= item.action === "block"; warned ||= item.action === "warn";
  }
  if (result.truncated) result.limitations.push({ code: "UPDATE_EVIDENCE_INCOMPLETE", reference: "facts" });
  result.counts = { dependenciesBefore: previous.nodes.size, dependenciesAfter: current.nodes.size, changes: result.changes.length,
    edgesBefore: previous.edges.length, edgesAfter: current.edges.length, edgeChanges: result.edgeChanges.length, facts: result.facts.reduce((sum,item) => sum + item.count, 0) };
  result.status = result.limitations.length ? "partial" : "compared";
  result.verdict = blocked ? "block" : result.limitations.length || warned ? "review" : "safe";
  result.reason = blocked ? "UPDATE_POLICY_BLOCK" : result.limitations.some(item => item.code === "UPDATE_POLICY_UNAVAILABLE") ? "UPDATE_POLICY_UNAVAILABLE" : result.limitations.length ? "UPDATE_EVIDENCE_INCOMPLETE" : warned ? "UPDATE_POLICY_WARN" : "UPDATE_REVIEW_COMPLETE";
  return result;
}
module.exports = { compareDependencyChanges, canonical, checkedGraph: graph, checkedPolicy: policyChecked };

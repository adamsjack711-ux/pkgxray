"use strict";

// Exact go.sum archive checks only. This does not invoke Go, resolve a graph,
// consult ambient GOPROXY/GOPRIVATE settings, or authenticate a publisher.
const fs = require("node:fs/promises");
const constants = require("node:fs").constants;
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const https = require("node:https");
const { createUpstreamPolicy } = require("./cache-upstream-policy");
const { readZip } = require("./vsix/archive");
const { assertPortableMemberPath } = require("./cargo-artifacts");
const LIMITS = Object.freeze({ maxArtifacts: 5, maxArchiveBytes: 8 * 1024 * 1024, maxExpandedBytes: 64 * 1024 * 1024,
  maxEntries: 2000, maxSourceFiles: 200, maxSourceFileBytes: 256 * 1024, maxSourceBytes: 8 * 1024 * 1024, timeoutMs: 15000 });
const TEXT = /\.(?:go|mod|sum|md|rst|txt|json|ya?ml|toml|py|sh|bash|ps1|rs|[cm]?[jt]sx?)$/i;
const SECRET = /(?:^|\/)(?:\.env(?:\.[^/]*)?|\.npmrc|\.pypirc|credentials|id_(?:rsa|dsa|ecdsa|ed25519))(?:$|\/)|\.(?:pem|key|p12|pfx|keystore)$/i;
const utf8 = new TextDecoder("utf-8", { fatal: true });
const hash = bytes => crypto.createHash("sha256").update(bytes).digest("hex");
function limitsFor(options) {
  return Object.fromEntries(Object.entries(LIMITS).map(([key, cap]) => {
    const value = options[key] ?? cap;
    if (!Number.isSafeInteger(value) || value < 1 || value > cap) throw new Error(`${key} must be an integer from 1 to ${cap}`);
    return [key, value];
  }));
}
function canonicalH1(value) {
  return typeof value === "string" && /^h1:[A-Za-z0-9+/]{43}=$/.test(value) && Buffer.from(value.slice(3), "base64").toString("base64") === value.slice(3);
}
function validIdentity(dep) {
  if (dep?.ecosystem !== "Go" || typeof dep.name !== "string" || dep.name.length > 1024 ||
      !/^[a-z0-9][a-z0-9.-]*\.[a-z0-9.-]+\/[A-Za-z0-9._~/-]+$/.test(dep.name) ||
      dep.name.split("/").some(part => !part || part.startsWith(".") || /[. ]$/.test(part) || /~\d+$/.test(part.split(".")[0])) || dep.name.includes("..") ||
      typeof dep.version !== "string" || dep.version.length > 128) return false;
  const match = /^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+incompatible)?$/.exec(dep.version);
  if (!match || (match[4] || "").split(".").some(part => /^0\d+$/.test(part))) return false;
  try { assertPortableMemberPath(dep.name); } catch { return false; }
  if (!dep.name.startsWith("gopkg.in/") && /\/v[\d.]+$/.test(dep.name) && !/\/v(?:[2-9]|[1-9]\d+)$/.test(dep.name)) return false;
  const suffix = dep.name.startsWith("gopkg.in/") ? /\.v(0|[1-9]\d*)(?:-unstable)?$/.exec(dep.name) : /\/v([1-9]\d*)$/.exec(dep.name);
  if (dep.name.startsWith("gopkg.in/") && !suffix) return false;
  if (dep.name.endsWith(".v0-unstable")) return false;
  return suffix ? suffix[1] === match[1] && !dep.version.endsWith("+incompatible") && (dep.name.startsWith("gopkg.in/") || !["0", "1"].includes(match[1]))
    : ["0", "1"].includes(match[1]) || dep.version.endsWith("+incompatible");
}
const escape = value => value.replace(/[A-Z]/g, char => "!" + char.toLowerCase());
function downloadUrl(dep) {
  if (!validIdentity(dep)) throw new Error("Unsupported exact Go module identity");
  return `https://proxy.golang.org/${escape(dep.name).split("/").map(encodeURIComponent).join("/")}/@v/${encodeURIComponent(escape(dep.version))}.zip`;
}
function validateDownload(value, dep, lookup) {
  const expected = new URL(downloadUrl(dep)), url = new URL(value);
  if (url.href !== expected.href) throw new Error("Go artifact URL violates exact proxy origin/path policy");
  return createUpstreamPolicy(expected.origin, lookup ? { lookup } : {})(url);
}
function remaining(deadline, signal) {
  signal?.throwIfAborted();
  if (Date.now() >= deadline) throw new Error("Go artifact inspection deadline reached");
  return deadline - Date.now();
}
async function readArchive(file, cap, deadline, signal) {
  const handle = await fs.open(file, constants.O_RDONLY | (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0));
  try {
    const before = await handle.stat();
    if (!before.isFile() || before.size > cap) throw new Error("Go archive byte limit reached");
    const buffer = Buffer.alloc(before.size + 1); let count = 0;
    while (count < buffer.length) {
      remaining(deadline, signal);
      const read = await handle.read(buffer, count, buffer.length - count, count);
      if (!read.bytesRead) break;
      count += read.bytesRead;
    }
    const after = await handle.stat();
    if (count !== before.size || before.size !== after.size || before.mtimeMs !== after.mtimeMs || before.ctimeMs !== after.ctimeMs) throw new Error("Go archive changed during inspection");
    return buffer.subarray(0, count);
  } finally { await handle.close(); }
}
function inspectZip(bytes, dep, limits = LIMITS) {
  limits = limitsFor(limits);
  if (!validIdentity(dep) || !Buffer.isBuffer(bytes) || bytes.length > limits.maxArchiveBytes) throw new Error("Go archive input outside supported bounds");
  if (bytes.length < 22) throw new Error("Go zip directory missing");
  let end = bytes.length - 22;
  const earliestEnd = Math.max(0, bytes.length - 65557);
  while (end >= earliestEnd && !(bytes.readUInt32LE(end) === 0x06054b50 && end + 22 + bytes.readUInt16LE(end + 20) === bytes.length)) end--;
  if (end < earliestEnd) throw new Error("Go zip directory missing");
  const count = bytes.readUInt16LE(end + 10), directoryStart = bytes.readUInt32LE(end + 16), directorySize = bytes.readUInt32LE(end + 12);
  if (count > limits.maxEntries || directoryStart + directorySize !== end) throw new Error("Go zip directory outside requested limits");
  // Preflight requested lower budgets before the shared decoder inflates any
  // member. Full ZIP consistency/CRC/path validation still belongs to readZip.
  let cursor = directoryStart, declaredBytes = 0;
  for (let index = 0; index < count; index++) {
    if (cursor + 46 > end || bytes.readUInt32LE(cursor) !== 0x02014b50) throw new Error("Invalid Go zip directory");
    const nameLength = bytes.readUInt16LE(cursor + 28), extraLength = bytes.readUInt16LE(cursor + 30), commentLength = bytes.readUInt16LE(cursor + 32);
    const next = cursor + 46 + nameLength + extraLength + commentLength;
    if (!nameLength || next > end) throw new Error("Invalid Go zip member metadata");
    declaredBytes += bytes.readUInt32LE(cursor + 24);
    if (declaredBytes > limits.maxExpandedBytes) throw new Error("Go expanded archive byte limit reached");
    if (bytes[cursor + 46 + nameLength - 1] === 47) throw new Error("Explicit Go zip directory records are outside the supported subset");
    cursor = next;
  }
  if (cursor !== end) throw new Error("Invalid Go zip directory length");
  const archive = readZip(bytes);
  // HashZip includes explicit directory records too. The reused ZIP projection
  // drops them, so reject rather than silently compute the wrong hash.
  if (count !== archive.entries.size) throw new Error("Go zip projection omitted a member");
  if (archive.entries.size > limits.maxEntries) throw new Error("Go archive entry limit reached");
  const prefix = `${dep.name}@${dep.version}/`, summary = crypto.createHash("sha256");
  let expanded = 0;
  const entries = [...archive.entries.values()].sort((a, b) => Buffer.compare(Buffer.from(a.path), Buffer.from(b.path)));
  for (const entry of entries) {
    if (!entry.path.startsWith(prefix)) throw new Error("Go archive root does not match exact module identity");
    const relative = entry.path.slice(prefix.length);
    assertPortableMemberPath(relative);
    if (/[^A-Za-z0-9 !#$%&()+,\-.=@[\]^_{}~/]/.test(relative)) throw new Error("Go archive paths outside supported ASCII subset");
    if (relative !== "go.mod" && /(?:^|\/)go\.mod$/i.test(relative)) throw new Error("Go archive contains nested or case-aliased go.mod");
    expanded += entry.size;
    if (expanded > limits.maxExpandedBytes) throw new Error("Go expanded archive byte limit reached");
    summary.update(`${entry.sha256}  ${entry.path}\n`);
  }
  return { archive, entries, prefix, h1: "h1:" + summary.digest("base64"), expandedBytes: expanded };
}
function moduleIdentity(content, dep) {
  if (typeof content !== "string" || content.length > 256 * 1024 || Buffer.byteLength(content) > 256 * 1024) return false;
  // Reuse the conservative lexical parser; unsupported/malformed directives,
  // duplicate module declarations and block comments remain unresolved.
  const parsed = require("./rust-go-scan").parseGoMod(content);
  return parsed.mappingComplete && parsed.module === dep.name;
}
async function verifyGoArtifacts(dependencies, options = {}) {
  if (!Array.isArray(dependencies)) throw new Error("Go artifact verification requires inventory candidates");
  const limits = limitsFor(options), signal = options.signal, deadline = Date.now() + limits.timeoutMs;
  const candidates = dependencies.filter(dep => dep?.ecosystem === "Go"), selected = candidates.slice(0, limits.maxArtifacts);
  const artifacts = [], sourceFiles = Object.create(null), reasons = new Set(), findings = [];
  let verified = 0, files = 0, bytes = 0;
  if (candidates.length > selected.length) reasons.add("Go artifact count limit reached; remaining candidates were not downloaded");
  if (!candidates.length) reasons.add("No supported Go artifact candidates were available");
  for (const dep of selected) {
    signal?.throwIfAborted();
    const row = { ecosystem: "Go", name: dep.name, version: dep.version, manifest: dep.manifest || "go.sum", status: "review",
      checksumStatus: "not-verified", goModChecksumStatus: "not-verified", sourceStatus: "not-inspected", publisherAuthenticated: false, checksumDatabaseVerified: false,
      candidateScope: dep.candidateScope || "checksum-inventory" };
    artifacts.push(row);
    if (Date.now() >= deadline) { row.reason = "Go artifact inspection deadline reached"; reasons.add(row.reason); continue; }
    if (!validIdentity(dep) || !canonicalH1(dep.archiveChecksum)) { row.reason = "Unsupported Go identity or missing exact archive h1 checksum"; reasons.add(row.reason); continue; }
    row.expectedH1 = dep.archiveChecksum;
    let workspace;
    try {
      workspace = await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-go-artifact-")); await fs.chmod(workspace, 0o700);
      const target = path.join(workspace, "module.zip");
      const transport = { get: (url, requestOptions, receive) => https.get(url, { ...requestOptions, signal }, receive) };
      await (options.downloadFile || require("./http-client").downloadFile)(downloadUrl(dep), target, {
        validate: value => validateDownload(value, dep), timeoutMs: remaining(deadline, signal), maxBytes: limits.maxArchiveBytes, maxRedirects: 0,
        headers: { "user-agent": "pkgxray static Go archive inspection" }, transport
      });
      const raw = await readArchive(target, limits.maxArchiveBytes, deadline, signal);
      row.sha256 = hash(raw); row.archiveBytes = raw.length;
      const inspected = inspectZip(raw, dep, limits);
      remaining(deadline, signal);
      row.h1 = inspected.h1;
      if (row.h1 !== dep.archiveChecksum) {
        row.checksumStatus = "mismatch"; row.reason = "Acquired Go module content does not match go.sum archive h1"; reasons.add(row.reason);
        findings.push({ severity: "high", category: "artifact-integrity-mismatch", file: row.manifest, snippet: `${dep.name}@${dep.version}`,
          rationale: "The acquired module zip does not match the exact go.sum archive checksum. No artifact source was accepted or sent for advisory review." });
        continue;
      }
      row.checksumStatus = "verified"; verified++;
      const manifest = inspected.archive.entries.get(inspected.prefix + "go.mod");
      if (!manifest || manifest.size > limits.maxSourceFileBytes || manifest.data.includes(0) || !moduleIdentity(utf8.decode(manifest.data), dep)) throw new Error("Go module manifest identity did not match supported syntax");
      if (dep.goModChecksum) {
        if (!canonicalH1(dep.goModChecksum)) throw new Error("Unsupported Go module metadata checksum");
        row.expectedGoModH1 = dep.goModChecksum;
        row.goModH1 = "h1:" + crypto.createHash("sha256").update(`${hash(manifest.data)}  go.mod\n`).digest("base64");
        if (row.goModH1 !== dep.goModChecksum) {
          row.goModChecksumStatus = "mismatch"; row.reason = "Embedded go.mod bytes do not match the separate go.sum metadata checksum"; reasons.add(row.reason);
          findings.push({ severity: "high", category: "artifact-integrity-mismatch", file: row.manifest, snippet: `${dep.name}@${dep.version}/go.mod`,
            rationale: "The verified module archive contains go.mod bytes inconsistent with the separately asserted go.sum metadata checksum. No source was accepted for advisory review." });
          continue;
        }
        row.goModChecksumStatus = "verified";
      }
      row.identityStatus = "matched";
      const local = Object.create(null), gaps = new Set(); let localFiles = 0, localBytes = 0, skipped = 0;
      for (const entry of inspected.entries) {
        remaining(deadline, signal);
        const relative = entry.path.slice(inspected.prefix.length);
        if (SECRET.test(relative)) { gaps.add("Sensitive Go artifact source was excluded"); skipped++; continue; }
        if (!(TEXT.test(relative) || /(?:^|\/)(?:LICENSE|README[^/]*)$/i.test(relative))) { gaps.add("Unsupported Go artifact member was not source-inspected"); skipped++; continue; }
        if (entry.size > limits.maxSourceFileBytes || files + localFiles >= limits.maxSourceFiles || bytes + localBytes + entry.size > limits.maxSourceBytes) { gaps.add("Go artifact source budget reached"); skipped++; continue; }
        if (entry.data.includes(0)) { gaps.add("Binary Go artifact member was not source-inspected"); skipped++; continue; }
        let text; try { text = utf8.decode(entry.data); } catch { gaps.add("Non-UTF-8 Go artifact source was not inspected"); skipped++; continue; }
        local[`go/${dep.name}@${dep.version}/${relative}`] = text; localFiles++; localBytes += entry.size;
      }
      Object.assign(sourceFiles, local); files += localFiles; bytes += localBytes;
      row.sourceCoverage = { complete: gaps.size === 0, scannedFiles: localFiles, scannedBytes: localBytes, skippedFiles: skipped,
        inventoryEntries: inspected.entries.length, reasons: [...gaps], nativeBehaviorModeled: false };
      row.sourceStatus = gaps.size ? "partial" : "completed"; row.status = "verified";
      for (const gap of gaps) reasons.add(gap);
    } catch (error) {
      signal?.throwIfAborted();
      row.reason = error.message === "Go module manifest identity did not match supported syntax" ? error.message : "Go artifact download, zip validation or inspection did not complete safely";
      reasons.add(row.reason);
    } finally { if (workspace) await fs.rm(workspace, { recursive: true, force: true }); }
  }
  return { sourceFiles, artifacts, findings, coverage: { requested: true, complete: reasons.size === 0 && candidates.length > 0 && artifacts.length === candidates.length && artifacts.every(row => row.status === "verified" && row.sourceStatus === "completed"),
    candidates: candidates.length, selected: selected.length, verified, sourceFiles: files, sourceBytes: bytes, omitted: candidates.length - selected.length,
    reasons: [...reasons], checksumAuthority: "go.sum asserted h1 content checksum; no checksum database or publisher authentication", archiveChecksumsVerified: verified,
    goChecksumsVerified: candidates.length > 0 && artifacts.length === candidates.length && candidates.every((dep, index) => artifacts[index].checksumStatus === "verified" && (!dep.goModChecksum || artifacts[index].goModChecksumStatus === "verified")),
    checksumDatabaseVerified: false, graphResolved: false, nativeBehaviorModeled: false, limits } };
}
module.exports = { verifyGoArtifacts, inspectZip, moduleIdentity, validIdentity, validateDownload, downloadUrl, canonicalH1, LIMITS };

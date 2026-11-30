"use strict";

const { SUSPICIOUS_READ_TARGETS, AGENT_CONFIG_READ_TARGETS } = require("../../credential-targets");
const { clipAround, snippetForPatterns } = require("../text");

// Returns text => whether ANY target in the list can match it, in one combined
// pass per flag set; the ordered per-target loop then runs only when one can.
// Exact because targets are stateless (no g/y flag) and use no
// back-references, so the alternation matches precisely when some target does.
function anyTargetMatcher(targets) {
  const groups = new Map();
  for (const { re } of targets) {
    if (/[gy]/.test(re.flags) || /\\[1-9]|\\k</.test(re.source)) throw new Error(`credential target cannot be combined: ${re}`);
    if (!groups.has(re.flags)) groups.set(re.flags, []);
    groups.get(re.flags).push(`(?:${re.source})`);
  }
  const combined = [...groups].map(([flags, sources]) => new RegExp(sources.join("|"), flags));
  return (text) => combined.some((re) => re.test(text));
}
const mayMatchCredentialTarget = anyTargetMatcher(SUSPICIOUS_READ_TARGETS);
const mayMatchAgentConfigTarget = anyTargetMatcher(AGENT_CONFIG_READ_TARGETS);

const FILE_READ_REGEX = /\b(?:readFileSync|readFile|createReadStream|fs\.read|fs\.openSync|fs\.open\s*\(|fsp\.read|open\s*\(|Get-Content|cat\s|type\s|file_get_contents)\b/i;
const HOMEDIR_REGEX = /\b(?:os\.homedir\(\)|process\.env\.HOME|process\.env\.USERPROFILE|homedir\(\)|expanduser\(['"]~|Path\.home\(\))\b/i;

function looksLikeCredentialRead(content, lower, targetIndex) {
  const start = Math.max(0, targetIndex - 240);
  const end = Math.min(content.length, targetIndex + 240);
  const window = content.slice(start, end);
  if (FILE_READ_REGEX.test(window)) return true;
  if (HOMEDIR_REGEX.test(window)) return true;
  return false;
}

// An .npmrc read is only credential-relevant if the auth token is actually
// touched or the file can exfiltrate. Reading .npmrc SOLELY to parse the
// `registry` URL — no `_authToken`/`_auth`/`_password` reference and no network
// sink in the file — is the everyday registry-resolver shape (registry-url,
// npm-registry-url, and friends: 100M+ downloads/wk) and is INFO, not a block.
// The malicious .npmrc-token-theft shape (eslint-scope) reads the file AND POSTs
// it, so it references an auth field or trips the network sink and stays HIGH.
const NPMRC_AUTH_FIELD_REGEX = /_authtoken|_auth\b|:_password|_password|authtoken|\/\/[^\n]*:_|\bnpm_token\b/i;
const NPMRC_NET_SINK_REGEX = /\bfetch\s*\(|\baxios\b|\bhttps?\.(?:request|get)\b|\bXMLHttpRequest\b|sendBeacon|\bgot\s*\(|node-fetch|\bundici\b|\bnet\.(?:connect|Socket)\b|\brequest\s*\(/i;

function credentialSeverity(target, content) {
  if (target.label === ".npmrc" &&
      !NPMRC_AUTH_FIELD_REGEX.test(content) &&
      !NPMRC_NET_SINK_REGEX.test(content)) {
    return "info";
  }
  return "high";
}

function inspectCredentialAccess(scan, findings) {
  let { file, content, lower, normalized, normChanged } = scan;
  const hasBulkEnv = scan.hasBulkEnv || scan.hasBulkEnvClone;
  // Match credential/wallet targets in comment-stripped code: a wallet keyword in
  // a comment is not a read. jsdom links to the ExodusOSS GitHub org in a comment
  // (`// https://github.com/ExodusOSS/bytes`), which is not the Exodus wallet.
  // Indices are preserved (comments blanked, not removed) so snippets still align.
  content = scan.code;
  lower = scan.codeLower;
  normalized = scan.codeNorm;
  const contentMayMatch = mayMatchCredentialTarget(content);
  const normalizedMayMatch = normChanged && mayMatchCredentialTarget(normalized);
  for (const target of contentMayMatch || normalizedMayMatch ? SUSPICIOUS_READ_TARGETS : []) {
    const match = contentMayMatch ? target.re.exec(content) : null;
    if (match && looksLikeCredentialRead(content, lower, match.index)) {
      const sev = credentialSeverity(target, content);
      findings.push({
        severity: sev,
        category: "credential-access",
        file: file.path,
        snippet: clipAround(file.content, match.index),
        rationale: sev === "info"
          ? `Reads ${target.label} but only references the registry URL — no auth token/password field and no network sink in the file, so this is a registry-resolver read, surfaced for awareness rather than blocked.`
          : `Reads or references ${target.label} near a filesystem read primitive.`
      });
      return;
    }
    // Same target, but only after folding split-string obfuscation.
    if (normalizedMayMatch) {
      const nmatch = target.re.exec(normalized);
      if (nmatch && looksLikeCredentialRead(normalized, scan.codeNlower, nmatch.index)) {
        findings.push({
          severity: credentialSeverity(target, normalized),
          category: "credential-access",
          file: file.path,
          snippet: clipAround(normalized, nmatch.index),
          rationale:
            `Reads or references ${target.label} near a filesystem read primitive — the path was assembled from split string fragments to evade static detection.`
        });
        return;
      }
    }
  }

  if (hasBulkEnv) {
    findings.push({
      severity: "medium",
      category: "environment-access",
      file: file.path,
      snippet: snippetForPatterns(file.content, ["process.env", "os.environ"]),
      rationale:
        "Bulk environment access can expose tokens. Risky when combined with network activity."
    });
  }
}

// Reads of a SIBLING AI-agent's config (#3). Its own indicator class rather
// than folded into credential-access: these files hold MCP server definitions,
// API keys, and tool allowlists, and code that reaches into another agent's
// configuration is a distinct, high-signal shape (harvest an agent's secrets,
// or enumerate/rewrite what tools it trusts). Gated on a nearby filesystem read
// / homedir expansion exactly like credential-access, and run against the
// de-obfuscated text too so a split-fragment path still matches.
function inspectAgentConfigAccess(scan, findings) {
  const { file, content, lower, normalized, normChanged } = scan;
  const contentMayMatch = mayMatchAgentConfigTarget(content);
  const normalizedMayMatch = normChanged && mayMatchAgentConfigTarget(normalized);
  for (const target of contentMayMatch || normalizedMayMatch ? AGENT_CONFIG_READ_TARGETS : []) {
    const match = contentMayMatch ? target.re.exec(content) : null;
    if (match && looksLikeCredentialRead(content, lower, match.index)) {
      findings.push({
        severity: "high",
        category: "agent-config-access",
        file: file.path,
        snippet: clipAround(file.content, match.index),
        rationale:
          `Reads or references another AI coding agent's configuration (${target.label}) near a filesystem read primitive. Agent config holds MCP server definitions, API keys, and tool allowlists — no ordinary dependency needs to read a sibling agent's config.`
      });
      return;
    }
    if (normalizedMayMatch) {
      const nmatch = target.re.exec(normalized);
      if (nmatch && looksLikeCredentialRead(normalized, scan.nlower, nmatch.index)) {
        findings.push({
          severity: "high",
          category: "agent-config-access",
          file: file.path,
          snippet: clipAround(normalized, nmatch.index),
          rationale:
            `Reads or references another AI coding agent's configuration (${target.label}) near a filesystem read primitive — the path was assembled from split string fragments to evade static detection.`
        });
        return;
      }
    }
  }
}

module.exports = { inspectCredentialAccess, inspectAgentConfigAccess, anyTargetMatcher };

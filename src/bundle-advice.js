"use strict";
const { reviewWithJev, operatorApiKey, MODEL } = require("./jev-review");
const { redact } = require("./jev-redaction");
const { createHash } = require("node:crypto");
const pathHash = text => createHash("sha256").update(text).digest("hex");
function references(input, report, { secrets = [] } = {}) {
  const found = [];
  for (const f of report.findings || []) {
    const text = input.sourceFiles?.[f.file];
    if (typeof text !== "string" || !f.snippet) continue;
    const chars = [], offsets = []; let space = false;
    for (let i = 0; i < text.length; i++) {
      if (/\s/.test(text[i])) { if (!space) { chars.push(" "); offsets.push(i); } space = true; }
      else { chars.push(text[i]); offsets.push(i); space = false; }
    }
    const snippet = f.snippet.replace(/\s+/g, " ").trim();
    const index = chars.join("").indexOf(snippet);
    if (index < 0) continue;
    const start = offsets[index], end = offsets[index + snippet.length - 1] + 1;
    const displayPath = redact(f.file, { secrets });
    found.push({ file: displayPath, filePathSha256: pathHash(f.file), fileNameRedacted: displayPath !== f.file,
      referenceKind: displayPath !== f.file ? "redacted-file-display" : "source-file", startLine: text.slice(0,start).split("\n").length,
      endLine: text.slice(0,end).split("\n").length, category: f.category,
      explanation: `The static scanner reported ${f.category} in this cited range. Review the local scanner evidence.` });
  }
  return found;
}
async function advice(input, report, options = {}) {
  const key = options.apiKey ?? operatorApiKey();
  const secrets = typeof key === "string" && key.trim() ? [key.trim()] : [];
  const base = { reason: "ADVISORY_ONLY", advisoryOnly: true, references: references(input, report, { secrets }) };
  if (!options.optIn) return { ...base, status: "off", requests: 0 };
  let requests = 0;
  const transport = options.request || require("./http-client").requestJson;
  const review = await reviewWithJev(input, report, { apiKey: key, request: async (url, opts) => {
    requests++;
    const response = await transport(url, opts);
    // Jev classifies; arbitrary prose, invented citations and claims are never accepted.
    if (response?.model !== MODEL || JSON.stringify(Object.keys(response.answers || {}).sort()) !== JSON.stringify(Object.keys(JSON.parse(opts.body).questions).sort()) || Object.keys(response).some(k => !["model","answers","usage"].includes(k)) ||
        Object.values(response.answers || {}).some(a => Object.keys(a).some(k => !["type","noul"].includes(k)))) throw new Error("Unsupported model claim");
    return response;
  } });
  return { ...base, status: review.status, requests, model: MODEL,
    classifications: (review.results || []).map(r => ({ file: r.file, filePathSha256: r.filePathSha256, fileNameRedacted: r.fileNameRedacted, startLine: r.startLine, probability: r.promptInjectionProbability })) };
}
module.exports = { advice, redact, references };

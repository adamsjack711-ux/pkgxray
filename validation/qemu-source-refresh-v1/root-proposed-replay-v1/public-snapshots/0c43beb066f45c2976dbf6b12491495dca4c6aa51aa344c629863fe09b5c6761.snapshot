"use strict";
const { reviewWithJev, MODEL } = require("./jev-review");
// Redact locally, preserving newlines/offsets for scanner-grounded references.
// This is best effort, not a guarantee that arbitrary source contains no secrets.
function redact(text) {
  const mask = s => s.replace(/[^\r\n]/g, "*");
  return text.replace(/-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?-----END [^-]*PRIVATE KEY-----/g, mask)
    .replace(/\b(?:api[_-]?key|secret|token|password)\s*[:=]\s*["']?[^\s"']+["']?/gi, mask)
    .replace(/\b(?:sk-|gh[pousr]_)[a-zA-Z0-9_-]{12,}/g, mask);
}
function references(input, report) {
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
    found.push({ file: f.file, startLine: text.slice(0,start).split("\n").length,
      endLine: text.slice(0,end).split("\n").length, category: f.category,
      explanation: `The static scanner reported ${f.category} in this cited range. Review the local scanner evidence.` });
  }
  return found;
}
async function advice(input, report, options = {}) {
  const base = { reason: "ADVISORY_ONLY", advisoryOnly: true, references: references(input, report) };
  if (!options.optIn) return { ...base, status: "off", requests: 0 };
  const redacted = { sourceFiles: Object.fromEntries(Object.entries(input.sourceFiles || {}).map(([file,text]) => [file,redact(text)])) };
  let requests = 0;
  const transport = options.request || require("./http-client").requestJson;
  const review = await reviewWithJev(redacted, report, { apiKey: options.apiKey, request: async (url, opts) => {
    requests++;
    const response = await transport(url, opts);
    // Jev classifies; arbitrary prose, invented citations and claims are never accepted.
    if (response?.model !== MODEL || JSON.stringify(Object.keys(response.answers || {}).sort()) !== JSON.stringify(Object.keys(JSON.parse(opts.body).questions).sort()) || Object.keys(response).some(k => !["model","answers","usage"].includes(k)) ||
        Object.values(response.answers || {}).some(a => Object.keys(a).some(k => !["type","noul"].includes(k)))) throw new Error("Unsupported model claim");
    return response;
  } });
  return { ...base, status: review.status, requests, model: MODEL,
    classifications: (review.results || []).map(r => ({ file: r.file, startLine: r.startLine, probability: r.promptInjectionProbability })) };
}
module.exports = { advice, redact, references };

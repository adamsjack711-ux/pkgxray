"use strict";
// Best-effort advisory text masking only. Never mutates scanner evidence or
// authorizes a package. UTF-16 offsets and line boundaries remain unchanged.
const mask = value => value.replace(/[^\r\n]/g, "*");
function redact(text, { secrets = [] } = {}) {
  let value = String(text);
  for (const secret of [...new Set(secrets.filter(s => typeof s === "string" && s.length))].sort((a,b) => b.length-a.length)) {
    value = value.split(secret).join(mask(secret));
  }
  return value
    .replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, mask)
    .replace(/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g, mask)
    .replace(/\b(?:sk-|gh[pousr]_)[A-Za-z0-9_-]{12,}|\bgithub_pat_[A-Za-z0-9_]{20,}|\bsk_(?:live|test)_[A-Za-z0-9]{16,}/g, mask)
    .replace(/\bauthorization["']?\s*[:=]\s*["']?\s*bearer\s+[^\s"'`;,]+/gi, mask)
    .replace(/\b[A-Za-z0-9_]{0,64}(?:api[_-]?key|token|secret|password)["']?\s*[:=]\s*["']?[^\s"'`;,]+["']?/gi, mask);
}
module.exports = { redact };

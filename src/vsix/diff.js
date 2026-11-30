'use strict';
// Deterministic bounded line alignment. Large inputs get explicit incomplete output.
function lineDiff(before, after, { maxLines = 600, maxChars = 65536, maxRows = 800 } = {}) {
  if (before === null || after === null) return { complete: false, reason: 'Binary/non-UTF8 content; hash comparison only', rows: [] };
  if (before.length + after.length > maxChars) return { complete: false, reason: 'Full diff exceeds character budget; inspect bounded citations', rows: [] };
  const a = before.split('\n'), b = after.split('\n');
  if (a.length > maxLines || b.length > maxLines) return { complete: false, reason: 'Full diff exceeds line budget; inspect bounded citations', rows: [] };
  const width = b.length + 1, table = new Uint16Array((a.length + 1) * width);
  for (let i = a.length - 1; i >= 0; i--) for (let j = b.length - 1; j >= 0; j--) table[i * width + j] = a[i] === b[j] ? 1 + table[(i + 1) * width + j + 1] : Math.max(table[(i + 1) * width + j], table[i * width + j + 1]);
  const rows = []; let i = 0, j = 0;
  while (i < a.length || j < b.length) {
    if (rows.length >= maxRows) return { complete: false, reason: 'Diff output row budget exceeded', rows };
    if (i < a.length && j < b.length && a[i] === b[j]) { rows.push({ kind: 'context', beforeLine: i + 1, afterLine: j + 1, text: a[i] }); i++; j++; }
    else if (i < a.length && (j === b.length || table[(i + 1) * width + j] >= table[i * width + j + 1])) { rows.push({ kind: 'removed', beforeLine: ++i, afterLine: null, text: a[i - 1] }); }
    else { rows.push({ kind: 'added', beforeLine: null, afterLine: ++j, text: b[j - 1] }); }
  }
  return { complete: true, rows };
}
module.exports = { lineDiff };

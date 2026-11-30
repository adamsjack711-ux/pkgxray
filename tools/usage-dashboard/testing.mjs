import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
const date = d => d.toISOString().slice(0,10);
function valid(data) {
  if (data?.version !== 1 || typeof data.createdAt !== 'string' || !Array.isArray(data.days)) throw new Error('Invalid test ledger');
  const seen = new Set();
  for (const day of data.days) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(day.day) || seen.has(day.day) ||
      !Number.isSafeInteger(day.attempts) || day.attempts < 0 || !Number.isSafeInteger(day.responses) || day.responses < 0 || day.responses > day.attempts) throw new Error('Invalid test count');
    seen.add(day.day);
  }
  return data;
}
export function createLedger(file = path.join(os.homedir(), '.local/share/pkgxray/usage-dashboard/testing.json')) {
  let queue = Promise.resolve();
  async function read() {
    try { return valid(JSON.parse(await fs.readFile(file, 'utf8'))); }
    catch (error) { if (error.code === 'ENOENT') return { version: 1, createdAt: null, days: [] }; throw error; }
  }
  function record(field, when = new Date()) {
    const update = queue.then(async () => {
      const data = await read(); data.createdAt ||= when.toISOString();
      const day = date(when); let row = data.days.find(row => row.day === day);
      if (!row) { row = { day, attempts: 0, responses: 0 }; data.days.push(row); }
      row[field]++; valid(data);
      const cutoff = date(new Date(when.getTime() - 90 * 86400000)); data.days = data.days.filter(row => row.day >= cutoff);
      await fs.mkdir(path.dirname(file), { recursive: true, mode: 0o700 });
      const temporary = file + '.tmp';
      await fs.writeFile(temporary, JSON.stringify(data) + '\n', { mode: 0o600, flag: 'wx' });
      await fs.rename(temporary, file);
    });
    queue = update.catch(() => {}); return update;
  }
  async function summary(now = new Date()) {
    await queue; const data = await read(); const today = date(now);
    const start = date(new Date(Date.parse(today) - 7 * 86400000));
    const past = data.days.filter(row => row.day >= start && row.day < today);
    return { since: data.createdAt, today: data.days.find(row => row.day === today) || { day: today, attempts: 0, responses: 0 },
      start, end: date(new Date(Date.parse(today) - 86400000)),
      attempts: past.reduce((n,row) => n + row.attempts, 0), responses: past.reduce((n,row) => n + row.responses, 0) };
  }
  return { record, summary };
}
export const ledger = createLedger();
// Explicit test-only route to the existing public service. No source, filenames,
// client IDs, IPs, auth headers or response bodies are retained in the ledger.
export async function forwardTest(request, response, { tracker = ledger, fetcher = fetch } = {}) {
  let timer;
  try {
    const chunks = []; let bytes = 0;
    timer = setTimeout(() => request.destroy(), 5000);
    for await (const chunk of request) { bytes += chunk.length; if (bytes > 24 * 1024) { response.writeHead(413); response.end('Test body exceeds hosted limit'); return; } chunks.push(chunk); }
    clearTimeout(timer);
    const when = new Date(); await tracker.record('attempts', when);
    const headers = { 'x-pkgxray-traffic-class': 'maintainer-test' };
    for (const name of ['content-type', 'accept', 'mcp-protocol-version']) if (request.headers[name]) headers[name] = request.headers[name];
    const upstream = await fetcher('https://mcp.pkgxray.ca/mcp', { method: 'POST', headers, body: Buffer.concat(chunks), redirect: 'error', signal: AbortSignal.timeout(15000) });
    const reply = []; let replyBytes = 0;
    if (upstream.body) {
      const reader = upstream.body.getReader();
      try {
        while (true) {
          const { done, value } = await reader.read(); if (done) break;
          replyBytes += value.byteLength;
          if (replyBytes > 256 * 1024) throw new Error('Oversized test response');
          reply.push(Buffer.from(value));
        }
      } finally { void reader.cancel().catch(() => {}); }
    }
    const body = Buffer.concat(reply);
    await tracker.record('responses', when);
    response.writeHead(upstream.status, { 'content-type': upstream.headers.get('content-type') || 'application/json', 'x-pkgxray-test-recorded': 'yes' }); response.end(body);
  } catch { response.writeHead(503); response.end('Test forwarding or count recording unavailable. This is not an approval.'); }
  finally { clearTimeout(timer); }
}

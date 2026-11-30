import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
const execute = promisify(execFile);
// Reviewed monitor has 14 MCP HTTP exchanges and one website exchange.
// Unknown revisions are left unclassified, never assigned this count.
const smokeBlob = 'b49a96306d78a9da99151418d229c82b6d82caab';
const workflowBlob = 'ed375b4a75b3d7041aabc4f6665041db7b88a583';
const liveCommand = 'node test/smoke.mjs https://mcp.pkgxray.ca/mcp --website https://pkgxray.ca/ --report reports/live.json';
async function api(route) {
  const { stdout } = await execute('gh', ['api', `repos/adamsjack711-ux/pkgxray/${route}`], { timeout: 20000, maxBuffer: 1024 * 1024 });
  return JSON.parse(stdout);
}
export function period(now = new Date()) {
  const end = new Date(now); end.setUTCHours(0,0,0,0);
  const start = new Date(end.getTime() - 7 * 86400000);
  return { start: start.toISOString().slice(0,10), end: new Date(end.getTime()-86400000).toISOString().slice(0,10) };
}
export function summarize(runs, verified, window, complete = true) {
  const invalid = () => { throw new Error('Invalid monitor history'); };
  const validDay = value => {
    if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return invalid();
    const time = Date.parse(value + 'T00:00:00Z');
    if (!Number.isFinite(time) || new Date(time).toISOString().slice(0,10) !== value) return invalid();
    return value;
  };
  const timestamp = value => {
    const match = typeof value === 'string' && value.match(/^(\d{4}-\d{2}-\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/);
    if (!match) return invalid();
    validDay(match[1]);
    if (+match[2] > 23 || +match[3] > 59 || +match[4] > 59 ||
        (match[5] !== 'Z' && (+match[5].slice(1,3) > 23 || +match[5].slice(4) > 59))) return invalid();
    const time = Date.parse(value); if (!Number.isFinite(time)) return invalid();
    // Date.parse truncates sub-millisecond digits. Retain them for ordering so
    // inconsistent history cannot become a confirmed run through rounding.
    const fraction = (value.match(/\.(\d+)(?:Z|[+-]\d{2}:\d{2})$/)?.[1] || '').padEnd(9, '0');
    return BigInt(time) * 1000000n + BigInt(fraction.slice(3) || '0');
  };
  const utcDay = value => new Date(Number((value - (value < 0n ? 999999n : 0n)) / 1000000n)).toISOString().slice(0,10);
  const isSha = value => typeof value === 'string' && /^[a-f0-9]{40}$/.test(value);
  if (!Array.isArray(runs) || !(verified instanceof Set) || [...verified].some(value => !isSha(value)) ||
      !window || typeof complete !== 'boolean') return invalid();
  const start = validDay(window.start), end = validDay(window.end); if (start > end) return invalid();
  // Validate the whole supplied history before publishing any fixed counts.
  // An inconsistent duplicate cannot be resolved by choosing whichever arrived first.
  const seen = new Map(), records = [];
  for (const run of runs) {
    if (!run || !Number.isSafeInteger(run.id) || run.id <= 0 || !isSha(run.head_sha) ||
        typeof run.status !== 'string' || !/^[a-z_]{1,64}$/.test(run.status) ||
        !(run.conclusion === null || (typeof run.conclusion === 'string' && /^[a-z_]{1,64}$/.test(run.conclusion))) ||
        !Number.isSafeInteger(run.run_attempt) || run.run_attempt < 1 ||
        (run.conclusion === 'success' && run.status !== 'completed')) return invalid();
    const began = run.run_started_at == null ? null : timestamp(run.run_started_at);
    if (began === null && run.conclusion === 'success') return invalid();
    const anchor = began ?? timestamp(run.created_at), updated = timestamp(run.updated_at);
    if (updated < anchor) return invalid();
    const identity = JSON.stringify([run.head_sha, run.status, run.conclusion, run.run_attempt, began?.toString() ?? null, anchor.toString(), updated.toString()]);
    if (seen.has(run.id)) { if (seen.get(run.id) !== identity) return invalid(); continue; }
    seen.set(run.id, identity); records.push({ run, began, anchor, updated });
  }
  let requests = 0, confirmedRuns = 0, unclassifiedRuns = 0;
  for (const { run, began, anchor, updated } of records) {
    const day = utcDay(anchor);
    if (day < start || day > end) continue;
    if (began !== null && run.status === 'completed' && run.conclusion === 'success' && run.run_attempt === 1 &&
        utcDay(updated) === day && verified.has(run.head_sha)) {
      requests += 14; confirmedRuns++;
    } else unclassifiedRuns++;
  }
  return { start, end, requests, confirmedRuns, unclassifiedRuns, complete, classification: 'known-successful-monitors-only' };
}
export async function monitoring() {
  const window = period();
  const result = await api(`actions/workflows/public-mcp-live.yml/runs?per_page=100&created=%3E%3D${window.start}`);
  if (!Array.isArray(result?.workflow_runs) || !Number.isSafeInteger(result.total_count) ||
      result.total_count < result.workflow_runs.length || result.workflow_runs.length > 100 ||
      (result.total_count <= 100 && result.total_count !== result.workflow_runs.length)) throw new Error('Invalid monitor history');
  // Validate the entire history before fetching version evidence. Compare UTC
  // dates consistently with summarize(), including timestamps with offsets.
  summarize(result.workflow_runs, new Set(), window, result.total_count <= 100);
  const candidates = result.workflow_runs.filter(r => r.conclusion === 'success' &&
    new Date(r.run_started_at).toISOString().slice(0,10) >= window.start &&
    new Date(r.run_started_at).toISOString().slice(0,10) <= window.end);
  const verified = new Set();
  await Promise.all([...new Set(candidates.map(r => r.head_sha))].map(async sha => {
    if (!/^[a-f0-9]{40}$/.test(sha)) return;
    const [smoke, workflow, pkg] = await Promise.all([
      api(`contents/services/public-mcp/test/smoke.mjs?ref=${sha}`),
      api(`contents/.github/workflows/public-mcp-live.yml?ref=${sha}`),
      api(`contents/services/public-mcp/package.json?ref=${sha}`)
    ]);
    if (smoke.sha === smokeBlob && workflow.sha === workflowBlob &&
      JSON.parse(Buffer.from(pkg.content, 'base64').toString()).scripts?.['test:live'] === liveCommand) verified.add(sha);
  }));
  return summarize(result.workflow_runs, verified, window, result.total_count <= 100);
}

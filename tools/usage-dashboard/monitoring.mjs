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
  let requests = 0, confirmedRuns = 0, unclassifiedRuns = 0;
  const seen = new Set();
  for (const run of runs) {
    const day = run.run_started_at?.slice(0,10);
    if (!day || day < window.start || day > window.end || seen.has(run.id)) continue;
    seen.add(run.id);
    if (run.conclusion === 'success' && run.run_attempt === 1 && run.updated_at?.slice(0,10) === day && verified.has(run.head_sha)) {
      requests += 14; confirmedRuns++;
    } else unclassifiedRuns++;
  }
  return { ...window, requests, confirmedRuns, unclassifiedRuns, complete, classification: 'known-successful-monitors-only' };
}
export async function monitoring() {
  const window = period();
  const result = await api(`actions/workflows/public-mcp-live.yml/runs?per_page=100&created=%3E%3D${window.start}`);
  if (!Array.isArray(result.workflow_runs) || !Number.isInteger(result.total_count)) throw new Error('Invalid monitor history');
  const candidates = result.workflow_runs.filter(r => r.conclusion === 'success' && r.run_started_at?.slice(0,10) <= window.end);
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

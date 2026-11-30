import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { monitoring } from './monitoring.mjs';
import { ledger } from './testing.mjs';
const execute = promisify(execFile);
const root = fileURLToPath(new URL('../../', import.meta.url));
export async function json(url, options = {}) {
  const response = await fetch(url, { ...options, signal: AbortSignal.timeout(15000), redirect: 'error' });
  if (!response.ok) throw new Error(`Upstream HTTP ${response.status}`);
  const body = await response.text();
  if (Buffer.byteLength(body) > 2 * 1024 * 1024) throw new Error('Response too large');
  return JSON.parse(body);
}
async function github(route) {
  const { stdout } = await execute('gh', ['api', `repos/adamsjack711-ux/pkgxray${route}`], { timeout: 20000, maxBuffer: 256 * 1024 });
  return JSON.parse(stdout);
}
async function cloudflare() {
  const candidates = [process.env.PKGXRAY_DASHBOARD_WRANGLER,
    path.join(root, 'services/public-mcp/node_modules/wrangler/bin/wrangler.js')].filter(Boolean);
  let cli;
  for (const candidate of candidates) { try { await fs.access(candidate); cli = candidate; break; } catch {} }
  if (!cli) throw new Error('Cloudflare connection unavailable');
  const { stdout } = await execute(process.execPath, [cli, 'auth', 'token', '--json'], { timeout: 15000, maxBuffer: 256 * 1024 });
  const auth = JSON.parse(stdout), token = auth.token || auth.access_token || auth.oauth_token;
  if (!token) throw new Error('Cloudflare connection unavailable');
  const end = new Date(); end.setUTCHours(0, 0, 0, 0);
  const start = new Date(end.getTime() - 7 * 86400000);
  const query = `query { viewer { accounts(filter: { accountTag: "13dba9786951c287c425cdbafd02243e" }) { workersInvocationsAdaptive(limit: 30, filter: { scriptName: "pkgxray-public-mcp", datetime_geq: "${start.toISOString()}", datetime_lt: "${end.toISOString()}" }) { sum { requests errors } dimensions { date } } } } }`;
  const data = await json('https://api.cloudflare.com/client/v4/graphql', {
    method: 'POST', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ query })
  });
  if (data.errors?.length) throw new Error('Cloudflare query unavailable');
  const rows = data.data?.viewer?.accounts?.[0]?.workersInvocationsAdaptive;
  if (!Array.isArray(rows)) throw new Error('Cloudflare data unavailable');
  const daily = Array.from({ length: 7 }, (_, i) => {
    const day = new Date(start.getTime() + i * 86400000).toISOString().slice(0, 10);
    const found = rows.filter(row => row.dimensions.date === day);
    for (const row of found) for (const value of [row.sum.requests, row.sum.errors]) {
      if (!Number.isFinite(value) || value < 0) throw new Error('Invalid Cloudflare count');
    }
    return { day, requests: found.reduce((sum, row) => sum + row.sum.requests, 0), errors: found.reduce((sum, row) => sum + row.sum.errors, 0) };
  });
  return { daily, requests: daily.reduce((sum, d) => sum + d.requests, 0), errors: daily.reduce((sum, d) => sum + d.errors, 0),
    start: start.toISOString().slice(0, 10), end: new Date(end.getTime() - 86400000).toISOString().slice(0, 10) };
}
export function validate(name, data) {
  const count = value => { if (!Number.isSafeInteger(value) || value < 0) throw new Error('Invalid count'); return value; };
  if (name === 'repository') return { stargazers_count: count(data.stargazers_count), forks_count: count(data.forks_count) };
  if (name === 'views' || name === 'clones') return { count: count(data.count), uniques: count(data.uniques) };
  if (name === 'npm') {
    if (!Array.isArray(data.downloads) || data.downloads.length !== 30) throw new Error('Incomplete daily series');
    const rows = data.downloads;
    rows.forEach((row, i) => {
      count(row.downloads);
      if (!/^\d{4}-\d{2}-\d{2}$/.test(row.day) || !Number.isFinite(Date.parse(row.day)) ||
        (i && Date.parse(row.day) - Date.parse(rows[i-1].day) !== 86400000)) throw new Error('Incomplete dates');
    });
    if (rows[0].day !== data.start || rows.at(-1).day !== data.end) throw new Error('Period mismatch');
  }
  if (name === 'cloudflare' && (!Array.isArray(data.daily) || data.daily.length !== 7 || !Number.isFinite(data.requests) || data.requests < 0 || !Number.isFinite(data.errors) || data.errors < 0)) throw new Error('Invalid Cloudflare totals');
  return data;
}
export async function collect(loaders = {}) {
  const definitions = {
    npm: () => json('https://api.npmjs.org/downloads/range/last-month/pkgxray'),
    repository: () => github(''), views: () => github('/traffic/views'), clones: () => github('/traffic/clones'), cloudflare, monitoring, localTesting: () => ledger.summary()
  };
  const entries = await Promise.all(Object.entries(definitions).map(async ([name, load]) => {
    try { return [name, { status: 'available', data: validate(name, await (loaders[name] || load)()) }]; }
    // Upstream stderr can include credential details; expose only a fixed message.
    catch { return [name, { status: 'unavailable', message: 'Connection unavailable. Check the local account connection and try again.' }]; }
  }));
  return { updatedAt: new Date().toISOString(), sources: Object.fromEntries(entries), uniqueUsers: null };
}

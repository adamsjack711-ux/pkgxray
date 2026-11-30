'use strict';
const byId = id => document.getElementById(id);
const number = value => Number.isFinite(value) ? value.toLocaleString() : '—';
const put = (id, value) => { byId(id).textContent = value; };
const available = source => source?.status === 'available' ? source.data : null;
function chart(id, rows, key) {
  const target = byId(id); target.replaceChildren();
  if (!rows) { const p = document.createElement('p'); p.className = 'empty'; p.textContent = 'No data available from this connection.'; target.append(p); return; }
  const ns = 'http://www.w3.org/2000/svg';
  function node(tag, attrs, text) { const n = document.createElementNS(ns, tag); for (const [k,v] of Object.entries(attrs)) n.setAttribute(k, String(v)); if (text !== undefined) n.textContent = text; return n; }
  const svg = node('svg', { viewBox: '0 0 600 190', role: 'img', 'aria-label': rows.map(r => `${r.day}: ${r[key]}`).join('; ') });
  const max = Math.max(1, ...rows.map(r => r[key])); const width = 540 / Math.max(1, rows.length);
  svg.append(node('line', { x1: 45, y1: 160, x2: 590, y2: 160 }), node('line', { x1: 45, y1: 25, x2: 590, y2: 25 }));
  svg.append(node('text', { x: 0, y: 29 }, number(max)), node('text', { x: 25, y: 164 }, '0'));
  rows.forEach((r,i) => { const h = r[key] / max * 130; const bar = node('rect', { x: 47 + i * width, y: 160 - h, width: Math.max(1, width - 4), height: h, rx: 2 }); bar.append(node('title', {}, `${r.day}: ${number(r[key])}`)); svg.append(bar); });
  if (rows.length) svg.append(node('text', { x: 45, y: 185 }, rows[0].day.slice(5)), node('text', { x: 590, y: 185, 'text-anchor': 'end' }, rows.at(-1).day.slice(5)));
  target.append(svg);
}
function table(rows) {
  const target = byId('npm-table'); target.replaceChildren(); if (!rows) return;
  const table = document.createElement('table'); const head = document.createElement('tr');
  for (const text of ['Date', 'Downloads']) { const th = document.createElement('th'); th.scope = 'col'; th.textContent = text; head.append(th); } table.append(head);
  for (const row of rows) { const tr = document.createElement('tr'); for (const value of [row.day, number(row.downloads)]) { const td = document.createElement('td'); td.textContent = value; tr.append(td); } table.append(tr); } target.append(table);
}
let busy = false;
async function refresh() {
  if (busy) return; busy = true; byId('refresh').disabled = true;
  try {
    const response = await fetch('/api/usage'); if (!response.ok) throw new Error('unavailable');
    const result = await response.json(), sources = result.sources;
    const npm = available(sources.npm), repo = available(sources.repository), views = available(sources.views), clones = available(sources.clones), cf = available(sources.cloudflare);
    const monitor = available(sources.monitoring), manual = available(sources.localTesting);
    put('known-tests', number(monitor?.requests));
    put('known-tests-period', monitor ? `${monitor.start} – ${monitor.end} · ${monitor.confirmedRuns} verified successful runs` : 'Monitor history unavailable');
    put('manual-tests', manual ? (manual.since ? number(manual.today.responses) : 'Not recorded yet') : 'Unavailable');
    put('manual-tests-period', manual?.since ? `${manual.today.day} UTC request-start day · ${number(manual.today.attempts)} attempts, ${number(manual.today.responses)} hosted responses` : 'Use the local test connection to start recording');
    put('test-coverage', monitor ? `${monitor.unclassifiedRuns} fetched workflow runs could not be attributed. ${monitor.complete ? 'Workflow history fits within the fetched window.' : 'History is incomplete: only the latest 100 runs were checked.'} Unmarked manual tests and other automation remain unclassified. Monitoring counts are not subtracted from Cloudflare estimates.` : 'Attribution is unavailable; this does not mean zero testing.');
    put('test-url', location.origin + '/test/mcp');
    const days = npm?.downloads; const week = days?.slice(-7);
    put('npm-week', number(week?.reduce((s,d) => s + d.downloads, 0))); put('npm-month', number(days?.reduce((s,d) => s + d.downloads, 0)));
    put('npm-week-period', week?.length ? `${week[0].day} – ${week.at(-1).day}` : 'Connection unavailable');
    put('npm-month-period', npm ? `${npm.start} – ${npm.end}` : 'Connection unavailable');
    put('mcp', number(cf?.requests)); put('mcp-period', cf ? `${cf.start} – ${cf.end}` : 'Cloudflare connection unavailable');
    put('mcp-errors', cf ? `${number(cf.errors)} Worker execution errors · health checks, bots and tests are included in requests.` : 'Connect Wrangler locally to view hosted requests.');
    put('visitors', number(views?.uniques)); put('visitors-period', views ? `${number(views.count)} page views · rolling 14 days` : 'GitHub traffic unavailable');
    put('stars', number(repo?.stargazers_count)); put('forks', number(repo?.forks_count)); put('clones', number(clones?.count));
    chart('npm-chart', days, 'downloads'); chart('mcp-chart', cf?.daily, 'requests'); table(days);
    const connections = byId('connections'); connections.replaceChildren();
    for (const [label, source] of [['npm', sources.npm], ['GitHub repo', sources.repository], ['GitHub traffic', sources.views], ['GitHub clones', sources.clones], ['Cloudflare', sources.cloudflare], ['Test workflows', sources.monitoring], ['Local test counts', sources.localTesting]]) { const li = document.createElement('li'); li.className = source?.status === 'available' ? 'ok' : 'fail'; li.textContent = `${label} · ${source?.status === 'available' ? 'Connected' : 'Unavailable'}`; connections.append(li); }
    const failed = Object.values(sources).filter(s => s.status !== 'available').length;
    put('status', `Updated ${new Date(result.updatedAt).toLocaleString()}${failed ? ` · ${failed} connection(s) unavailable` : ' · All connections available'}`);
  } catch { put('status', 'Could not refresh. Existing figures may be stale. Check that the local dashboard server is running.'); }
  finally { busy = false; byId('refresh').disabled = false; }
}
byId('refresh').addEventListener('click', refresh); refresh(); setInterval(refresh, 300000);

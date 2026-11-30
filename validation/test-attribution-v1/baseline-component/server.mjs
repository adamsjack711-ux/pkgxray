import http from 'node:http';
import fs from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { collect } from './metrics.mjs';
import { forwardTest } from './testing.mjs';
const port = Number(process.env.PKGXRAY_DASHBOARD_PORT || 8798);
if (!Number.isInteger(port) || port < 1024 || port > 65535) throw new Error('Invalid dashboard port');
const host = `127.0.0.1:${port}`;
let cached, inFlight;
async function snapshot() {
  if (cached && Date.now() - cached.at < 5 * 60000) return cached.data;
  if (!inFlight) inFlight = collect().then(data => { cached = { at: Date.now(), data }; return data; }).finally(() => { inFlight = undefined; });
  return inFlight;
}
const assets = new Map([['/', ['index.html', 'text/html']], ['/app.js', ['app.js', 'text/javascript']], ['/style.css', ['style.css', 'text/css']]]);
const server = http.createServer(async (req, res) => {
  res.setHeader('Cache-Control', 'no-store'); res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'");
  if (req.headers.host !== host || (req.headers.origin && req.headers.origin !== `http://${host}`)) { res.writeHead(403); res.end('Forbidden'); return; }
  if (req.url === '/test/mcp') {
    if (req.method !== 'POST') { res.writeHead(405, { Allow: 'POST' }); res.end('Use the explicit test MCP POST connection'); return; }
    await forwardTest(req, res); cached = undefined; return;
  }
  if (req.method !== 'GET') { res.writeHead(405); res.end('Method not allowed'); return; }
  try {
    if (req.url === '/api/usage') { res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify(await snapshot())); return; }
    const asset = assets.get(req.url);
    if (!asset) { res.writeHead(404); res.end('Not found'); return; }
    res.setHeader('Content-Type', asset[1] + '; charset=utf-8'); res.end(await fs.readFile(fileURLToPath(new URL(asset[0], import.meta.url))));
  } catch { res.writeHead(503); res.end('Dashboard temporarily unavailable'); }
});
server.listen(port, '127.0.0.1', () => console.log(`Private pkgxray usage dashboard: http://${host}\nRead-only aggregates; refreshes every five minutes. Ctrl+C to stop.`));

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
test('private HTTP server rejects foreign origins, rebinding hosts, writes and file traversal', { timeout: 10000 }, async t => {
  const reservation = net.createServer(); await new Promise(resolve => reservation.listen(0, '127.0.0.1', resolve));
  const port = reservation.address().port; await new Promise(resolve => reservation.close(resolve));
  const child = spawn(process.execPath, [fileURLToPath(new URL('server.mjs', import.meta.url))], {
    env: { ...process.env, PKGXRAY_DASHBOARD_PORT: String(port) }, stdio: ['ignore', 'pipe', 'pipe']
  });
  t.after(async () => { if (child.exitCode === null) { const exited = new Promise(resolve => child.once('exit', resolve)); child.kill(); await exited; } });
  await new Promise((resolve, reject) => { child.once('error', reject); child.once('exit', code => reject(new Error(`Server exited ${code}`))); child.stdout.on('data', chunk => { if (chunk.toString().includes('Private pkgxray')) resolve(); }); });
  const request = (path, method = 'GET', headers = {}) => new Promise((resolve,reject) => {
    const req = http.request({hostname:'127.0.0.1',port,path,method,headers}, res => { res.resume(); res.on('end', () => resolve({status:res.statusCode,headers:res.headers})); });
    req.on('error',reject); req.end();
  });
  const home = await request('/'); assert.equal(home.status,200); assert.equal(home.headers['cache-control'],'no-store');
  assert.match(home.headers['content-security-policy'], /frame-ancestors 'none'/);
  assert.equal((await request('/api/usage','GET',{Origin:'https://example.invalid'})).status,403);
  assert.equal((await request('/api/usage','GET',{Host:'example.invalid'})).status,403);
  assert.equal((await request('/api/usage','POST')).status,405);
  assert.equal((await request('/test/mcp','GET')).status,405);
  assert.equal((await request('/test/mcp','POST',{Origin:'https://example.invalid'})).status,403);
  assert.equal((await request('/../metrics.mjs')).status,404);
  assert.equal((await request('/style.css')).status,200);
});

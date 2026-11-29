'use strict';
// Local-only harness: instrumentation uses a separate IPC channel, never MCP.
const path = require('node:path');
const { sharedScans } = require('../../src/shared-scans');
const mode = process.argv[2] || 'static';
let runtime = null;
let admission = null;
// Deterministic cold-overlap fixture: hold the first real scan until all 100
// protocol requests have subscribed. Linux stream chunking must not turn a
// cold-concurrency assertion into a race against a fast completed cache hit.
if (mode === 'static-barrier') {
  const get = sharedScans.get.bind(sharedScans);
  let arrivals = 0, release;
  const barrier = new Promise(resolve => { release = resolve; });
  sharedScans.get = (key, scan, options) => {
    arrivals++;
    const result = get(key, signal => barrier.then(() => scan(signal)), options);
    if (arrivals >= 100) release();
    return result;
  };
}
process.on('message', message => {
  if (message.type === 'stats') process.send({ id: message.id, runtime, preparation: admission?.snapshot(), scans: sharedScans.snapshot(), cpu: process.cpuUsage(), resource: process.resourceUsage(), memory: process.memoryUsage() });
  if (message.type === 'stop') { sharedScans.close(); if (mode.startsWith('static')) process.exit(0); else process.stdin.emit('end'); }
});
if (mode.startsWith('static')) { const server = require('../../bin/mcp-server'); admission = server.guardAdmission; server.startStdioServer(); }
else require('../../src/mcp-proxy').runMcpProxy({ command: process.execPath,
  args: [path.join(__dirname, 'mcp-proxy-server.js'), mode] }, { policy: 'strict', scanResults: true, recheck: false, onMetrics: metrics => { runtime = metrics; } })
  .then(() => process.exit(0));

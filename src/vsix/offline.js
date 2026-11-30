'use strict';
// Defense in depth for analysis workers only; never changes the host process.
function denyExternalEffects() {
  const deny = () => { throw Error('External network/process access is disabled in offline analysis'); };
  globalThis.fetch = deny;
  for (const name of ['node:http', 'node:https']) { const module = require(name); module.request = deny; module.get = deny; }
  const net = require('node:net'); net.connect = deny; net.createConnection = deny; net.Socket.prototype.connect = deny;
  const dns = require('node:dns'); for (const name of ['lookup', 'resolve', 'resolve4', 'resolve6', 'reverse']) dns[name] = deny;
  const cp = require('node:child_process'); for (const name of ['exec', 'execSync', 'execFile', 'execFileSync', 'spawn', 'spawnSync', 'fork']) cp[name] = deny;
}
module.exports = { denyExternalEffects };

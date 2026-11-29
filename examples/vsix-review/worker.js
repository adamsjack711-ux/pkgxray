'use strict';
require('./offline').denyExternalEffects();
const { parentPort, workerData } = require('node:worker_threads');
parentPort.postMessage(require('../../src/auditor').auditEvidence(workerData));

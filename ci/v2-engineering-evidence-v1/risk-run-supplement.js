#!/usr/bin/env node
'use strict';
const path=require('node:path');
const {run}=require('./risk-run');
const contract=require('./authenticated-risk-contract-v1.1.json');
const report=run(process.argv[2]||path.join(__dirname,'../..'),process.argv[3],contract.scannerBuildId,path.join(__dirname,'authenticated-risk-contract-v1.1.json'));
process.stdout.write(JSON.stringify(report,null,2)+'\n');
process.exitCode=report.passed===report.total?0:1;

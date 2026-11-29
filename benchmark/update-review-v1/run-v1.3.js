#!/usr/bin/env node
"use strict";
const {run}=require('./run-v1.1');const {cases}=require('./fixtures-v1.3');
const result=run(process.argv[2],{cases,version:'1.3',contract:'contract-v1.3.json'});process.stdout.write(JSON.stringify(result,null,2)+'\n');process.exitCode=result.passed===result.total?0:1;

#!/usr/bin/env node
"use strict";
const {run}=require('./run-v1.1');const {cases}=require('./fixtures-v1.2');
const result=run(process.argv[2],{cases,version:'1.2',contract:'contract-v1.2.json'});process.stdout.write(JSON.stringify(result,null,2)+'\n');process.exitCode=result.passed===result.total?0:1;

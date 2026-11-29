#!/usr/bin/env node
'use strict';
const path=require('node:path'),contract=require('./contract-v1.1.json');
function run(root=path.resolve(__dirname,'../..'),options={}){return require('./run').run(root,{...options,contract,contractFile:'contract-v1.1.json'});}
if(require.main===module){try{const args=process.argv.slice(2),root=args[0]&&!args[0].startsWith('--')?args.shift():path.resolve(__dirname,'../..'),options={};for(let i=0;i<args.length;i+=2){if(args[i]==='--output')options.output=path.resolve(args[i+1]);else if(args[i]==='--image')options.image=args[i+1];else throw Error('unsupported harness option');}const r=run(root,options);console.log(JSON.stringify(r,null,2));process.exitCode=r.total===r.passed?0:1;}catch(error){console.error(error.stack);process.exitCode=1;}}
module.exports={run};

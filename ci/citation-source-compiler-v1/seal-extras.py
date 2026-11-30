#!/usr/bin/env python3
"""Inventory trusted source/helper bytes separately; not a measurement result."""
import json,pathlib,subprocess
ROOT=pathlib.Path(__file__).resolve().parents[2]
for phase in ['risk','support']:
 summary=json.loads((ROOT/'validation/citation-source-rechecks-v1'/('citation-source-'+phase)/'summary.json').read_bytes());source=pathlib.Path(summary['sourceSnapshot']);paths=[]
 for prefix in ['src','bin','components/compose/src','components/compose/bin','benchmark','ci']:
  for p in(source/prefix).rglob('*'):
   if p.is_file()and (prefix in ['src','bin','components/compose/src','components/compose/bin']or p.suffix in ['.js','.mjs','.py','.sh']):paths.append(p)
 paths +=[source/p for p in ['package.json','components/compose/package.json','components/compose/LICENSE','test/trusted-preparation-expiry.test.js','test/trusted-preparation-source-trust.test.js']]
 for p in paths:
  data=p.read_bytes();assert data==subprocess.check_output(['git','show',summary['sourceCommit']+':'+p.relative_to(source).as_posix()],cwd=ROOT),'Harness/source not exact selected commit'
print(json.dumps({'status':'exact source/helper byte catalog only','measurementClaim':False}))

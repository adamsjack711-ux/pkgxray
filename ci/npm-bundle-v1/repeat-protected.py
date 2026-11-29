#!/usr/bin/env python3
import pathlib,subprocess,sys
root=pathlib.Path(__file__).resolve().parents[2]
for i in range(1,4):
 label='protected-final-'+str(i)
 log=root/'validation/npm-bundle-pilot-v1/checks'/(label+'.log')
 assert not log.exists()
 with log.open('w') as f:r=subprocess.run([sys.executable,'ci/npm-bundle-v1/run-candidate.py',label],cwd=root,stdout=f,stderr=subprocess.STDOUT)
 print(label,r.returncode,flush=True)
 if r.returncode:sys.exit(r.returncode)

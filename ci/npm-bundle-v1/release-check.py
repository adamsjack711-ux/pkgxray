#!/usr/bin/env python3
"""Local-only checks, negative controls, then three sequential clean acceptances."""
import json,os,pathlib,subprocess,sys
root=pathlib.Path(__file__).resolve().parents[2]
report=root/'validation/npm-bundle-pilot-v1/checks';report.mkdir(parents=True,exist_ok=True)
checks=[]
def execute(name,args,env=None,expected=0):
 log=report/(name+'.log')
 assert not log.exists(),'Do not overwrite evidence: '+str(log)
 with log.open('w') as f:r=subprocess.run(args,cwd=root,env=env,stdout=f,stderr=subprocess.STDOUT)
 checks.append({'check':name,'exitCode':r.returncode,'expectedExit':expected,'passed':r.returncode==expected,'command':args})
 (report/'results.json').write_text(json.dumps(checks,indent=2)+'\n')
 print(json.dumps(checks[-1]),flush=True)
 if r.returncode!=expected:raise SystemExit(1)
for mutant in ['signature','archive','revocation','absent-bundle']:
 env={**os.environ,'PKGXRAY_TEST_MUTANT':mutant}
 execute('control-'+mutant,[sys.executable,'ci/npm-bundle-v1/run-candidate.py','control-'+mutant],env=env,expected=1)
 r=json.loads((root/f'validation/npm-bundle-pilot-v1/control-{mutant}/results.json').read_text())
 assert len(r['rows'])==1 and not r['rows'][0]['passed'] and not r['rows'][0]['skipped']
execute('tests',['npm','test'])
execute('lint',['npm','run','lint'])
execute('benchmark',['npm','run','benchmark'])
for i in range(1,4):
 execute('final-'+str(i),[sys.executable,'ci/npm-bundle-v1/run-candidate.py','final-'+str(i)])

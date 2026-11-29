#!/usr/bin/env python3
"""Final pilot evidence, all local and using inert fixtures only."""
import json,os,pathlib,subprocess,sys
root=pathlib.Path(__file__).resolve().parents[2]
out=root/'validation/npm-bundle-pilot-v1/release-checks';out.mkdir(parents=True,exist_ok=True)
checks=[]
def execute(label,args,expected=0,env=None):
 log=out/(label+'.log');assert not log.exists(),'Do not overwrite evidence'
 with log.open('w') as f:r=subprocess.run(args,cwd=root,stdout=f,stderr=subprocess.STDOUT,env=env)
 checks.append({'check':label,'command':args,'exitCode':r.returncode,'expectedExit':expected,'passed':r.returncode==expected})
 (out/'results.json').write_text(json.dumps(checks,indent=2)+'\n');print(json.dumps(checks[-1]),flush=True)
 if r.returncode!=expected:raise SystemExit(1)
for mutant in ['signature','archive','revocation','absent-bundle']:
 execute('control-'+mutant,[sys.executable,'ci/npm-bundle-v1/run-candidate.py','release-control-'+mutant],expected=1,env={**os.environ,'PKGXRAY_TEST_MUTANT':mutant})
execute('tests',['npm','test']);execute('lint',['npm','run','lint']);execute('benchmark',['npm','run','benchmark'])
for i in range(1,4):execute('release-final-'+str(i),[sys.executable,'ci/npm-bundle-v1/run-candidate.py','release-final-'+str(i)])
execute('independent-recheck',[sys.executable,'ci/npm-bundle-v1/recheck-results.py'])
execute('report',[sys.executable,'ci/npm-bundle-v1/report-results.py'])
execute('timing',[sys.executable,'ci/npm-bundle-v1/run-timing.py','timing-final'])
execute('portable-demo',[sys.executable,'ci/npm-bundle-v1/local-demo.py','release-final-3','portable-demo'])

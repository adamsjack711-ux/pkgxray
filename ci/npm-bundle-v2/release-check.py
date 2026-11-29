#!/usr/bin/env python3
"""Local inert-fixture release check for the frozen range/CLI increment."""
import json,os,pathlib,subprocess,sys
root=pathlib.Path(__file__).resolve().parents[2];out=root/'validation/npm-bundle-v2/checks-release';out.mkdir(parents=True,exist_ok=True)
checks=[]
def run(name,args,expected=0,env=None):
 log=out/(name+'.log');assert not log.exists(),'Use a fresh report directory; do not overwrite evidence'
 with log.open('w')as f:p=subprocess.run(args,cwd=root,env=env,stdout=f,stderr=subprocess.STDOUT)
 row={'check':name,'command':args,'exitCode':p.returncode,'expectedExit':expected,'passed':p.returncode==expected};checks.append(row)
 (out/'results.json').write_text(json.dumps(checks,indent=2)+'\n');print(json.dumps(row),flush=True)
 if p.returncode!=expected:raise SystemExit(1)
for mutant in ['signature','archive','revocation','absent-bundle','range-check']:
 run('control-'+mutant,[sys.executable,'ci/npm-bundle-v1/run-candidate.py','v2-control-release-'+mutant],expected=1,env={**os.environ,'PKGXRAY_BUNDLE_V2':'all','PKGXRAY_TEST_MUTANT':mutant})
run('tests',['npm','test']);run('lint',['npm','run','lint']);run('benchmark',['npm','run','benchmark'])
run('linux-tests',[sys.executable,'ci/npm-bundle-v1/run-linux-checks.py','v2-linux-existing'])
labels=['v2-final-'+str(i)for i in range(1,4)]
for label in labels:run(label,[sys.executable,'ci/npm-bundle-v1/run-candidate.py',label],env={**os.environ,'PKGXRAY_BUNDLE_V2':'all'})
run('independent',[sys.executable,'ci/npm-bundle-v1/recheck-results.py',*labels],env={**os.environ,'PKGXRAY_RECHECK_OUTPUT':'validation/npm-bundle-v2/independent-recheck.json'})
run('timing',[sys.executable,'ci/npm-bundle-v2/timing.py'])
run('portable-demo',[sys.executable,'ci/npm-bundle-v1/local-demo.py','v2-final-3','v2-portable-demo'])

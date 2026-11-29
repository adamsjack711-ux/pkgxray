#!/usr/bin/env python3
"""Compare two signed-bundle installers on unchanged exact-version v1 fixtures."""
import json,math,os,pathlib,subprocess,sys
root=pathlib.Path(__file__).resolve().parents[2];raw=root/'validation/npm-bundle-pilot-v1'
labels=['v2-timing-baseline','v2-timing-candidate']
for label,source in zip(labels,['b626315',None]):
 env={**os.environ,'PKGXRAY_TIMING':'candidate'}
 if source:env['PKGXRAY_SOURCE_COMMIT']=source
 subprocess.run([sys.executable,'ci/npm-bundle-v1/run-candidate.py',label],cwd=root,env=env,check=True)
base,candidate=[json.loads((raw/label/'results.json').read_text())for label in labels]
a,b=[{r['id']:r for r in x['rows']}for x in [base,candidate]]
assert a.keys()==b.keys()and len(a)==12 and all(r['passed']for r in [*a.values(),*b.values()])
def p95(values):return sorted(values)[math.ceil(.95*len(values))-1]
result={'method':'12 matched pairs, both real signed-bundle install paths using the standalone entrypoint, identical v1 exact-version fixtures and same Linux image. No network during installs, fresh private stages/cache, no concurrent test workload. Preparation excluded. Nearest-rank p95 over 12 samples is the largest sample; small inert workload only.','baselineCommit':base['sourceCommit'],'candidateCommit':candidate['sourceCommit'],'baselineBuildId':base['sourceBuildId'],'candidateBuildId':candidate['sourceBuildId'],'imageId':base['imageId'],'samplesPerSide':12,'baselineP95Ms':p95([r['elapsedMs']for r in a.values()]),'candidateP95Ms':p95([r['elapsedMs']for r in b.values()]),'pairedAddedP95Ms':p95([b[k]['elapsedMs']-a[k]['elapsedMs']for k in a]),'pairs':[{'id':k,'baselineMs':a[k]['elapsedMs'],'candidateMs':b[k]['elapsedMs'],'addedMs':b[k]['elapsedMs']-a[k]['elapsedMs']}for k in a]}
(root/'validation/npm-bundle-v2/timing.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result))

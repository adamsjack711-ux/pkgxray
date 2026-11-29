#!/usr/bin/env python3
"""Sequential same-runner offline staging comparator; no concurrent test loads."""
import json,math,os,pathlib,subprocess,sys
root=pathlib.Path(__file__).resolve().parents[2]
prefix=sys.argv[1] if len(sys.argv)>1 else 'timing'
for mode in ['baseline-core','candidate']:
 subprocess.run([sys.executable,'ci/npm-bundle-v1/run-candidate.py',prefix+'-'+mode],cwd=root,env={**os.environ,'PKGXRAY_TIMING':mode},check=True)
base=json.loads((root/f'validation/npm-bundle-pilot-v1/{prefix}-baseline-core/results.json').read_text())
candidate=json.loads((root/f'validation/npm-bundle-pilot-v1/{prefix}-candidate/results.json').read_text())
a={r['id']:r for r in base['rows']};b={r['id']:r for r in candidate['rows']}
assert a.keys()==b.keys() and len(a)==12
assert all(r['passed'] for r in [*a.values(),*b.values()])
def p95(x):return sorted(x)[math.ceil(.95*len(x))-1]
result={'method':'12 matched fixture installs, same pinned Linux runner with no network, sequential idle workload. Baseline is existing installProject staging with real pre-scanned baseline receipts through its trusted guard seam; candidate adds signed bundle verification. Preparation excluded and separately recorded. Small inert fixtures only; not production performance.',
 'baselineCommit':base['sourceCommit'],'candidateCommit':candidate['sourceCommit'],'baselineBuildId':base['sourceBuildId'],'candidateBuildId':candidate['sourceBuildId'],'imageId':base['imageId'],
 'samplesPerSide':12,'baselineP95Ms':p95([r['elapsedMs'] for r in a.values()]),'candidateP95Ms':p95([r['elapsedMs'] for r in b.values()]),'p95PairedAddedMs':p95([b[k]['elapsedMs']-a[k]['elapsedMs'] for k in a]),
 'pairs':[{'id':k,'baselineMs':a[k]['elapsedMs'],'candidateMs':b[k]['elapsedMs'],'addedMs':b[k]['elapsedMs']-a[k]['elapsedMs'],'bundleBytes':b[k].get('bundleBytes')} for k in a]}
(root/f'validation/npm-bundle-pilot-v1/{prefix}.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result))

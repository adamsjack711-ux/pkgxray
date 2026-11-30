#!/usr/bin/env python3
"""Read-only inspect qualified control rows already fixed-Git byte checked."""
import json, hashlib, pathlib
ROOT=pathlib.Path(__file__).resolve().parents[2]
OUT=pathlib.Path(__file__).resolve().parent
ledger={x['file']:x['sha256']for x in json.loads((OUT/'retained-files.json').read_bytes())}
readset=json.loads((ROOT/'validation/source-base8-v1/root-proposed-replay-v1/public-readset.json').read_bytes())
base=next(x['snapshot']for x in readset['files']if x['originalPath'].endswith('/validation/source-base8-v1/compiler-controls-final-v1.json'))
files=[(base,19),('validation/citation-source-compiler-v1/compiler-controls-v5.json',19),('validation/jev-e2e-v1/checker-controls-final-v3.json',10),('validation/finding-citations-v1/compiler-controls-qualified-v2.json',20),('validation/qemu-source-refresh-v1/compiler-controls-policy-fixed-v1.json',12),('validation/test-attribution-source-refresh-v1/compiler-controls-v1-results.json',16),('validation/npm-update-graph-v1/byte-controls-v1.2-final.json',39)]
rows=[]
for p,n in files:
 raw=(ROOT/p).read_bytes();assert hashlib.sha256(raw).hexdigest()==ledger[p]
 d=json.loads(raw);assert type(d['total'])is int and type(d['passed'])is int and d['total']==d['passed']==n and d['skipped']==0
 ids=[r['id']if 'id'in r else r['variant']for r in d['rows']]
 assert len(d['rows'])==len(set(ids))==n
 assert all(r['passed']is True and r.get('skipped',False)is False and r.get('unsupported',False)is False for r in d['rows'])
 rows.append({'file':p,'sha256':ledger[p],'passed':n,'total':n,'skippedRows':0,'canonicalMetricDenominatorCredit':0})
report={'schemaVersion':1,'fixedGitCommit':'6a9c7143c1f91e3cc44a72f879262baee03ac000','scope':'Additional read-only control skip inspection; files independently fixed-Git/working-byte verified in retained-files.json. Expected refusals count as successful validator controls, never metric cases. Historical decoder baseline failures outside this qualified control population. Jev control schema uses variant identifiers and has no per-row skipped property; no rows omitted.','passed':sum(n for p,n in files),'total':sum(n for p,n in files),'skipped':0,'rows':rows}
review=json.loads((ROOT/'ci/v2-readiness-v1/engineering-update-graph-review-source788-v1.json').read_bytes())
root_control=review['rootControlsReplay'];p=root_control['file'];raw=(ROOT/p).read_bytes();assert hashlib.sha256(raw).hexdigest()==ledger[p]==root_control['sha256'];rc=json.loads(raw)
assert rc['passed']==rc['total']==39 and rc['skipped']==0 and len(rc['rows'])==39 and all(r['passed']is True and r['skipped']is False for r in rc['rows'])
report['additionalRootReplay']={'file':p,'passed':39,'total':39,'skipped':0,'newUniqueControls':0,'canonicalMetricDenominatorCredit':0}
report['historicalRootSetupAttempts']={'attempts':2,'completedControlsEach':1,'unexecutedControlsEach':38,'qualified':False,'failureRecords':root_control['setupFailuresPreserved'],'qualification':'Retained setup failures are not counted as passed, skipped acceptance or new metric cases; later same-control canonical-HOME replay qualifies39/39.'}
with (OUT/'control-skips.json').open('x')as f:json.dump(report,f,indent=2);f.write('\n')
print(json.dumps({'controlsPassed':report['passed'],'controlsTotal':report['total'],'skipped':0}))

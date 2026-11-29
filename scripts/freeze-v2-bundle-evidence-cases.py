#!/usr/bin/env python3
"""Register only existing frozen internal bundle case IDs; never independent data."""
import hashlib,json,pathlib
ROOT=pathlib.Path(__file__).resolve().parents[1]
FILES=[('legacy','ci/npm-bundle-v1/matrix-v1.json'),('legacy','ci/npm-bundle-v1/regressions-v1.1.json'),('legacy','ci/npm-bundle-v2/matrix-v2.json'),('peers','ci/npm-bundle-compat-v1/matrix-v1.json'),('peers','ci/npm-bundle-compat-v1/regressions-v1.1.json')]
inputs=[];contracts={}
for suite,name in FILES:
 file=ROOT/name;raw=file.read_bytes();digest=hashlib.sha256(raw).hexdigest()
 assert digest==file.with_suffix('.sha256').read_text().strip().split()[0],f'Frozen contract changed: {name}'
 contracts[name]=digest
 for case in json.loads(raw)['cases']:inputs.append((suite,case))
assert len(inputs)==114 and len({(s,c['id'])for s,c in inputs})==114
selectors={
 'unauthorized-installs':lambda c:c['expected']['exitCode']!=0,
 'approved-installs':lambda c:c['expected']['exitCode']==0 and c['stage']!='jev',
 'audit-reasons':lambda c:c['stage']!='jev',
 'offline-network-attempts':lambda c:c['expected']['network']=='none' and c['stage']!='jev',
 'protected-lifecycle-executions':lambda c:c['stage']!='jev',
 'required-hosted-calls-offline':lambda c:c['expected']['network']=='none' and c['stage']!='jev'
}
folder=ROOT/'ci/v2-readiness-v1';catalog=json.loads((folder/'approved-datasets.json').read_text())
for metric,select in selectors.items():
 rows=[]
 for run in range(1,4):
  for suite,case in inputs:
   if select(case):rows.append({'id':f'run-{run}/{suite}/{case["id"]}','runId':f'run-{run}','caseId':suite+'/'+case['id'],'scope':'negative' if case['expected']['exitCode'] else 'positive','stage':case['stage'],'expectedExit':case['expected']['exitCode'],'expectedReason':case['expected']['reason']})
 payload={'schemaVersion':1,'metricId':metric,'scope':'One configured Linux arm64 Node22 inert fixture runner only; no native OS or independent accuracy claim','contracts':contracts,'cases':rows}
 relative=f'ci/v2-readiness-v1/bundle-cases-{metric}.json';file=ROOT/relative;bytes_=(json.dumps(payload,indent=2)+'\n').encode()
 if file.exists():assert file.read_bytes()==bytes_,'Do not replace an approved frozen case manifest'
 else:file.write_bytes(bytes_)
 entry={'caseFile':relative,'sha256':hashlib.sha256(bytes_).hexdigest(),'kind':'internal-frozen-fixtures','scope':payload['scope']}
 if metric in catalog['datasets']:assert catalog['datasets'][metric]==entry,'Do not replace a reviewed catalogue entry'
 catalog['datasets'][metric]=entry
 print(metric,len(rows))
catalog['note']='Only six frozen internal Linux bundle measurements registered. Independent labels, humans, Socket comparisons, broader compatibility and portability remain unapproved.'
(folder/'approved-datasets.json').write_text(json.dumps(catalog,indent=2)+'\n')

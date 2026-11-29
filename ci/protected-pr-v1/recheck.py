#!/usr/bin/env python3
"""Recheck retained inert review decisions and traces, not renewed trust authorization.

Original Git object stores were not retained. Final public-* captures include
public operator stores; recheck-signatures.js checks their historical signature
math separately. Neither checker reauthorizes later trust/policy freshness.
"""
import hashlib,json,pathlib,re,subprocess,sys
root=pathlib.Path(__file__).resolve().parents[2]
base=pathlib.Path(sys.argv[1]).resolve()
prefix='public-'if '--public'in sys.argv[2:]else''
def digest(raw):return hashlib.sha256(raw).hexdigest()
def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def frozen(name):
 file=root/'benchmark/protected-pr-v1'/name;raw=file.read_bytes()
 assert digest(raw)==file.with_suffix('.sha256').read_text().split()[0],'Frozen expectations changed'
 return json.loads(raw)
expected={c['id']:c for name in ['contract.json','contract-v1.1.json'] for c in frozen(name)['cases']}
ids=json.loads(subprocess.check_output(['node','-e','const i=require("./ci/protected-pr-v1/identity");console.log(JSON.stringify({controller:i.controllerBuildId(process.cwd()),scanner:i.scannerBuildId(process.cwd())}))'],cwd=root))
rows=[];bindings=[]
for repeat in range(1,4):
 for suite,folder,wanted in [('run','cases',22),('regressions','regression-cases',1)]:
  report_file=base/f'{prefix}{suite}-{repeat}.json';raw=report_file.read_bytes();report=json.loads(raw)
  assert report['total']==report['passed']==wanted and report['skipped']==report['unsupported']==0
  assert report['controllerStable']is True and report['runtimeStable']is True
  assert report['controllerBuildId']==ids['controller'] and report['runtimeBuildId']==ids['scanner']
  selected={key for key in expected if (key=='PR-023')==(suite=='regressions')}
  assert len(report['rows'])==wanted and {r['id']for r in report['rows']}==selected
  bindings.append({'file':report_file.name,'sha256':digest(raw),'controllerBuildId':ids['controller'],'scannerBuildId':ids['scanner']})
  for row in report['rows']:
   case=expected[row['id']];assert row['expected']==case['expected']
   assert row['actual']['exit']==case['expected']['exit'] and row['actual']['reason']==case['expected']['reason'] and row['actual']['reviewReason']==case['expected']['reviewReason']
   assert row['passed']is True and row['skipped']is False and row['unsupported']is False
   assert all(row[k]is True for k in ['inputUnchanged','lifecycleAbsent','hooksAbsent','privacyPass','tracePresent','preparationNetworkAbsent'])
   directory=base/f'{prefix}{folder}-{repeat}'/row['id'];receipt_raw=(directory/'result.json').read_bytes();receipt=json.loads(receipt_raw)
   assert receipt==row['decision'] and receipt['installationApproved']is False and receipt['advisoryOnly']is True
   assert receipt['reason']==case['expected']['reason'] and receipt['reviewReason']==case['expected']['reviewReason']
   payload={k:v for k,v in receipt.items()if k!='decisionSha256'}
   assert receipt['decisionSha256']==digest(canonical(payload))
   assert receipt['scannerBuildId']==ids['scanner'] and receipt['controllerBuildId']==ids['controller']
   for name in ['before','after']:
    envelope_raw=(directory/f'{name}.json').read_bytes()
    known=receipt['envelopeFileDigests'][name]
    if known is not None:assert known==digest(envelope_raw)
    snapshot=receipt['snapshots'][name]
    if snapshot is not None:
     envelope=json.loads(envelope_raw);assert snapshot==digest(canonical({k:v for k,v in envelope.items()if k!='signature'}))
   mapping={'beforeManifest':'beforeManifestSha256','beforeLock':'beforeLockfileSha256','afterManifest':'afterManifestSha256','afterLock':'afterLockfileSha256'}
   for key,source in mapping.items():
    if receipt['inputDigests'][key]is not None:assert receipt['inputDigests'][key]==row['expectedInputs'][source]
   trace_raw=(directory/'trace.log').read_bytes();trace=trace_raw.decode()
   assert trace.strip() and 'execve('in trace
   assert not [line for line in trace.splitlines()if re.search(r'\b(?:socket|connect|sendto|sendmsg|sendmmsg)\([^\n]*(?:AF_INET6?\b|sin6?_port=)',line)],'Unexpected INET operation'
   # AF_NETLINK interface-status responses mention AF_INET as data; they are
   # local kernel inspection, not INET socket/connection/send operations.
   executions=[]
   for line in trace.splitlines():
    match=re.search(r'execve\("([^"\\]+)"',line)
    if match and re.search(r'=\s*0\s*$',line):executions.append(match[1])
   assert executions and set(executions)<={'/usr/local/bin/node','/usr/bin/git'}
   rows.append({'repeat':repeat,'id':row['id'],'passed':True,'reason':receipt['reason'],'receiptSha256':digest(receipt_raw),'traceSha256':digest(trace_raw),'successfulExecs':sorted(set(executions))})
assert len(rows)==69
result={'scope':'Retained fixture receipt/envelope hashes and syscall evidence; not current trust verification or hosted GitHub proof','passed':69,'total':69,'skipped':0,'positivePassed':12,'positiveTotal':12,'negativeRefused':57,'negativeTotal':57,'falseSafeNegativeJobs':0,'inetAttempts':0,'identities':ids,'sourceReports':bindings,'rows':rows}
target=pathlib.Path(sys.argv[sys.argv.index('--output')+1])if '--output'in sys.argv else base/f'{prefix}independent-summary.json'
with target.open('x')as file:file.write(json.dumps(result,indent=2)+'\n')
print(json.dumps({k:v for k,v in result.items()if k not in ['rows','sourceReports']}))

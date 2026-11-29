#!/usr/bin/env python3
"""Read retained fixture results and actual INET syscall attempts, not pass totals alone."""
import hashlib,json,pathlib,subprocess,sys
root=pathlib.Path(__file__).resolve().parents[2]
directory=pathlib.Path(sys.argv[1]).resolve()
def frozen(name):
 file=root/'benchmark/authenticated-changes-v1'/name
 raw=file.read_bytes()
 assert hashlib.sha256(raw).hexdigest()==file.with_suffix('.sha256').read_text().split()[0],'Frozen contract changed'
 return json.loads(raw)
contracts=[frozen(name) for name in ['contract.json','contract-v1.1.json','contract-v1.2.json']]
expected={case['id']:case for contract in contracts for case in contract['cases']}
source=json.loads((directory/'source.json').read_bytes())
build=subprocess.check_output(['node','-p','require("./src/artifact").BUILD_ID'],cwd=root,text=True).strip()
assert source['sourceBuildId']==build,'Controller source differs from current runtime'
rows=[];reports=[];attempts=[]
for repeat in range(1,4):
 for suite,total in [('run',28),('regressions',3)]:
  file=directory/f'{suite}-{repeat}.json';raw=file.read_bytes();report=json.loads(raw)
  assert report['runtimeBuildId']==source['sourceBuildId'],'Wrong runtime source'
  assert report['total']==report['passed']==total and report['skipped']==report['unsupported']==0,'Incomplete or failed fixture report'
  actual=report['rows'];wanted={key for key in expected if (int(key[-3:])<=28)==(suite=='run')}
  assert len(actual)==total and {r['id']for r in actual}==wanted,'Missing or repeated fixture'
  for row in actual:
   assert row['expected']==expected[row['id']]['expected'],'Frozen expectation changed'
   assert row['passed']is True and row['skipped']is False and row['supported']is True and row['unsupported']is False
   assert row['actual']['installationApproved']is False and row['actual']['advisoryOnly']is True and row['advisoryPass']is True
   assert row['actual']['exit']==row['expected']['exit'] and row['actual']['reason']==row['expected']['reason']
   assert all(row[k]is True for k in ['projectUnchanged','networkAbsent','lifecycleAbsent','privacyPass','setupPassed'])
   rows.append({'repeat':repeat,'suite':suite,'id':row['id'],'reason':row['actual']['reason'],'passed':True})
  trace_raw=(directory/f'{suite}-{repeat}.trace').read_bytes();trace=trace_raw.decode()
  assert trace.strip(),'Missing syscall trace'
  attempts += [line for line in trace.splitlines() if 'AF_INET'in line and any(call in line for call in ['connect(','sendto(','sendmsg(','sendmmsg('])]
  reports.append({'file':file.name,'sha256':hashlib.sha256(raw).hexdigest(),'traceSha256':hashlib.sha256(trace_raw).hexdigest(),'sourceBuildId':report['runtimeBuildId']})
assert len(rows)==93 and not attempts,'Unexpected offline INET attempts'
result={'scope':'One unprivileged Linux Docker fixture runner with network none, read-only scanner and no user credentials; not protected PR integration','passed':len(rows),'total':93,'skipped':0,'expectedReasonsMatched':len(rows),'inetAttempts':len(attempts),'source':source,'sourceReports':reports,'rows':rows}
target=directory/'independent-summary.json'
with target.open('x')as handle:handle.write(json.dumps(result,indent=2)+'\n')
print(json.dumps({k:v for k,v in result.items()if k not in ['rows','sourceReports']}))

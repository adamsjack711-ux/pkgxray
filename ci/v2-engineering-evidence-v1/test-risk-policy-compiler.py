#!/usr/bin/env python3
import copy,hashlib,importlib.util,json,pathlib,sys
ROOT=pathlib.Path(__file__).resolve().parents[2];CI=ROOT/'ci/v2-engineering-evidence-v1';p=CI/'compile-risk-policy.py';spec=importlib.util.spec_from_file_location('riskcompiler',p);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
ledger=json.loads((CI/'risk-policy-catalog-v1.json').read_bytes());base=ROOT/'validation/v2-engineering-evidence/collateral-rechecks/timestamp-refresh'
def sample(suite,id,file):
 e=next(x for x in ledger['cases']if x['suite']==suite and x['sourceCaseId']==id);r=next(x for x in json.loads((base/file).read_bytes())['rows']if x['id']==id);return copy.deepcopy(e),copy.deepcopy(r)
contract=json.loads((CI/'risk-policy-compiler-controls-v1.json').read_bytes());rows=[]
for case in contract['cases']:
 id=case['id']
 if id.startswith('auth'):e,r=sample('authenticated','ACS-003','auth-linux-1.json');r['actual']['installationApproved']=True
 elif id.startswith('protected'):e,r=sample('protected','PR-001','protected-original-1.json');r['decision']['installationApproved']=True
 elif id.startswith('action'):e,r=sample('action','PRA-003','action-1.json');r['launched']=True
 elif id=='required-verifier-trace-missing':e,r=sample('preparation','TP-001','preparation-1.json');r['verifierTrace']=None
 else:
  e,r=sample('raw','no-change','raw-1.json')
  if id=='raw-install-approval':r['actual']['installationApproved']=True
  if id=='raw-bool-exit':r['actual']['exitCode']=False
 try:
  if 'actionCase'in m.check_row.__code__.co_varnames:
   action=next((x for x in json.loads((ROOT/e['contract']).read_bytes())['cases']if isinstance(x,dict)and x['id']==e['sourceCaseId']),None);m.check_row(e,r,action)
  else:m.check_row(e,r)
  actual='accept'
 except m.Refused:actual='reject'
 rows.append({'id':id,'expected':case['expected'],'actual':actual,'passed':actual==case['expected'],'skipped':False})
out={'schemaVersion':1,'compilerSha256':hashlib.sha256(p.read_bytes()).hexdigest(),'testSha256':hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),'passed':sum(x['passed']for x in rows),'total':len(rows),'skipped':0,'contractSha256':hashlib.sha256((CI/'risk-policy-compiler-controls-v1.json').read_bytes()).hexdigest(),'rows':rows};pathlib.Path(sys.argv[1]).write_text(json.dumps(out,indent=2)+'\n');print(out['passed'],out['total']);sys.exit(0 if out['passed']==out['total']else 1)

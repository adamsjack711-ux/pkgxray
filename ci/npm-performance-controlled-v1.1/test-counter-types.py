#!/usr/bin/env python3
"""Frozen copied counter mutations; no VM, workload subprocess or live permit."""
import argparse,copy,hashlib,json,pathlib,sys
HERE=pathlib.Path(__file__).resolve().parent
p=argparse.ArgumentParser();p.add_argument('--implementation-root',type=pathlib.Path,required=True);a=p.parse_args();selected=a.implementation_root.resolve();sys.path.insert(0,str(selected));from classifier import interval,window
contracts=[]
for name in ['counter-types-contract-v1.1','counter-missing-contract-v1.1']:
 raw=(HERE/(name+'.json')).read_bytes();assert hashlib.sha256(raw).hexdigest()==(HERE/(name+'.sha256')).read_text().strip();contracts.append(json.loads(raw))
def base():
 o={k:0 for k in ['hostNonOwnTotalCores5s','hostNonOwnTotalCores1s','hostNonOwnSingleCores5s','guestNonOwnCores5s','guestNonOwnCores1s','nonOwnLogicalIoBytesPerSecond5s','hostThermalState','hostSwapInDelta','hostSwapOutDelta','guestStealDelta','guestSwapInDelta','guestSwapOutDelta','guestOomDelta','guestMemoryEventsDelta','guestMemoryPsiDeltaUs','guestCpuIoPsiAvg10','guestCpuIoPsiFullDeltaUs']};o.update(phase='arming',acceptanceActive=False,authorityValid=True,referenceValid=True,otherGuestContainers=0,ownershipComplete=True,countersStable=True,heartbeatGapMs=1000,hostLoad1m=1,hostMemoryPressure=1,guestMemAvailableBytes=2**31,io={'verified':True,'pendingCovered':True,'completedOnly':False,'route':'aggregate-pending-bound','units':'ns','allDevicesCovered':True,'fractionUpperBound':.005});return o
rows=[]
for contract in contracts:
 for case in contract['cases']:
  o=base();field=case['field'];where=o
  if field.startswith('io.'):where=o['io'];field=field[3:]
  if case.get('operation')=='remove':del where[field]
  elif case.get('operation'):where[field]={'nan':float('nan'),'infinity':float('inf'),'negative-infinity':-float('inf')}[case['operation']]
  else:where[field]=case['value']
  if case.get('kind')=='window':
   obs=[dict(base(),startNs=i*10**9,endNs=(i+1)*10**9)for i in range(300)]
   if type(case['value'])is int and case['value']<0:
    for item in obs:item['startNs']-=1;item['endNs']-=1
   else:obs[0]['startNs']=case['value']
   actual=window(obs)['state']
  else:actual=interval(o)['state']
  rows.append({'id':case['id'],'expected':case['expected'],'actual':actual,'passed':actual==case['expected'],'syntheticOnly':True})
report={'schemaVersion':1,'method':'Synthetic copied inputs against immutable frozen contracts; not eligibility or timing evidence','implementationRoot':str(selected),'classifierSha256':hashlib.sha256((selected/'classifier.py').read_bytes()).hexdigest(),'predecessorClassifierMatches':hashlib.sha256((selected/'classifier.py').read_bytes()).hexdigest()==contracts[0]['predecessorClassifierSha256'],'contractSha256':[hashlib.sha256((HERE/(name+'.json')).read_bytes()).hexdigest()for name in ['counter-types-contract-v1.1','counter-missing-contract-v1.1']],'passed':sum(r['passed']for r in rows),'total':len(rows),'skipped':0,'performanceEvidence':False,'timedSamples':0,'rows':rows};print(json.dumps(report,indent=2));sys.exit(0 if report['passed']==report['total']else 1)

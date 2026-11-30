#!/usr/bin/env python3
"""Synthetic/copy controls only. Never calls a timed child or touches a VM."""
import copy,datetime,hashlib,json,pathlib,subprocess,sys,tempfile
from common import HERE,Refusal,parse,regular,sha,need
from classifier import interval,window
from workload import schedule,summarize,command,verify_command,percentile,required_cache_contents
from executor import authority,correctness,prepare_state,retain_simulation,timed_child
from live import current_gate
ROOT=HERE.parents[1];rows=[]
def check(id,expected,fn):
 try:actual=fn();passed=actual==expected
 except Exception as e:actual=type(e).__name__+':'+str(e);passed=False
 rows.append({'id':id,'passed':passed,'expected':expected,'actual':actual,'kind':'synthetic-unit-or-copied-control','performanceEvidence':False})
def state(**changes):
 o={k:0 for k in ['hostNonOwnTotalCores5s','hostNonOwnTotalCores1s','hostNonOwnSingleCores5s','guestNonOwnCores5s','guestNonOwnCores1s','nonOwnLogicalIoBytesPerSecond5s','hostThermalState','hostSwapInDelta','hostSwapOutDelta','guestStealDelta','guestSwapInDelta','guestSwapOutDelta','guestOomDelta','guestMemoryEventsDelta','guestMemoryPsiDeltaUs','guestCpuIoPsiAvg10','guestCpuIoPsiFullDeltaUs']}
 o.update(phase='arming',acceptanceActive=False,authorityValid=True,referenceValid=True,otherGuestContainers=0,ownershipComplete=True,countersStable=True,heartbeatGapMs=1000,hostLoad1m=1,hostMemoryPressure=1,guestMemAvailableBytes=2**31,io={'verified':True,'pendingCovered':True,'completedOnly':False,'route':'aggregate-pending-bound','units':'ns','allDevicesCovered':True,'fractionUpperBound':.005});o.update(changes);return o
def st(**changes):return interval(state(**changes))['state']
def win(n):return window([dict(state(),startNs=i*10**9,endNs=(i+1)*10**9)for i in range(n)])['state']
def refused(fn):
 try:fn();return False
 except (Refusal,KeyError,ValueError,TypeError):return True
check('PM001','CLEAR_SUPPORTED_INTERVAL',lambda:win(300))
variants=[('PM002','BLOCKED_ACTIVE_ACCEPTANCE',dict(acceptanceActive=True)),('PM003','QUIET_WINDOW_INCOMPLETE',None),('PM004','QUIET_WINDOW_INCOMPLETE',dict(hostLoad1m=5.01)),('PM005','BLOCKED_REFERENCE_SCOPE',dict(otherGuestContainers=1)),('PM006','BLOCKED_REFERENCE_SCOPE',dict(referenceValid=False)),('PM007','PRESSURE_GLOBAL',dict(guestStealDelta=1)),('PM008','PRESSURE_GLOBAL',dict(hostThermalState=1)),('PM009','PRESSURE_GLOBAL',dict(hostSwapOutDelta=1)),('PM010','PRESSURE_GLOBAL',dict(guestMemAvailableBytes=1073741823)),('PM011','CLEAR_SUPPORTED_INTERVAL',dict(phase='active',ownCores=3.9,ownLogicalIo=40*2**20,hostLoad1m=15)),('PM012','UNKNOWN_IO_ACTIVITY',dict(io=dict(state()['io'],fractionUpperBound=.4))),('PM013','CONTENDED_EXTERNAL_CPU',dict(hostNonOwnTotalCores5s=1.1)),('PM014','CONTENDED_EXTERNAL_CPU',dict(hostNonOwnSingleCores5s=.6)),('PM015','CONTENDED_EXTERNAL_LOGICAL_IO',dict(nonOwnLogicalIoBytesPerSecond5s=2**20+1)),('PM016','CLEAR_SUPPORTED_INTERVAL',dict(pidIo='EPERM')),('PM017','UNKNOWN_IO_BOUND',dict(io=None,pidIo='EPERM')),('PM018','UNKNOWN_IO_BOUND',dict(io=dict(state()['io'],pendingCovered=False,completedOnly=True,fractionUpperBound=0))),('PM019','UNKNOWN_COUNTERS',dict(countersStable=False)),('PM020','UNKNOWN_COUNTERS',dict(heartbeatGapMs=1501)),('PM021','UNKNOWN_OWNERSHIP',dict(ownershipComplete=False)),('PM022','CLEAR_SUPPORTED_INTERVAL',dict(phase='active',guestCpuIoPsiAvg10=90,guestCpuIoPsiFullDeltaUs=500)),('PM023','BLOCKED_AUTHORITY',dict(authorityValid=False))]
for id,expected,args in variants:check(id,expected,lambda args=args:win(299)if args is None else st(**args))
check('PM024',True,lambda:refused(lambda:timed_child({'eligible':True},'candidate')))
records=[]
for p in schedule():records.append(dict(p,kind='synthetic-unit',success=True,eligible=True,elapsedMs=100,baselineMs=100,candidateMs=105))
def altered(fn):r=copy.deepcopy(records);fn(r);return refused(lambda:summarize(r))
check('PX001',False,lambda:summarize(records)['performanceEvidence'])
check('PX002','BLOCKED_ACTIVE_ACCEPTANCE',lambda:st(acceptanceActive=True))
check('PX003','QUIET_WINDOW_INCOMPLETE',lambda:st(hostLoad1m=5.01))
check('PX004','BLOCKED_REFERENCE_SCOPE',lambda:st(otherGuestContainers=1))
check('PX005','PRESSURE_GLOBAL',lambda:st(guestStealDelta=1))
a=json.loads((HERE/'assets-v1.json').read_text());review=ROOT/a['evaluation']['rootGrantReview']['file'];grants=ROOT/a['evaluation']['overridesOnly']['fixedFixtureGrantFile'];inventory=ROOT/a['evaluation']['inventory']['file']
docs={'review':review.read_bytes(),'grants':grants.read_bytes(),'inventory':inventory.read_bytes(),'sourceCommit':a['sourceCommit'],'sourceBuildId':a['sourceBuildId'],'scanSha256':a['actualScanSha256']};now=datetime.datetime.fromisoformat(json.loads(docs['review'])['reviewedAt'])+datetime.timedelta(seconds=1)
check('AUTHORITY_VALID',True,lambda:authority(docs,now)['valid'])
for id,key,value in [('PX006','sourceBuildId','0'*64),('PX007','grants',b'{}'),('PX009','scanSha256','0'*64),('PX023','scanSha256','f'*64)]:check(id,True,lambda key=key,value=value:refused(lambda:authority(dict(docs,**{key:value}),now)))
check('PX008',True,lambda:refused(lambda:authority(docs,now+datetime.timedelta(days=1))))
check('PX010',True,lambda:refused(lambda:prepare_state('warm-preparation',{'primeExit':1,'before':{},'after':{},'verifiedContents':True})))
check('PX011',True,lambda:altered(lambda r:r[200].update(order=['candidate','baseline'])))
check('PX012',True,lambda:refused(lambda:required_cache_contents({'packages':[{'archiveSha256':str(i)}for i in range(100)]},{})))
proof={'network':'none','offlineKeyPresent':False,'registryPresent':False,'lifecycleMarkers':[],'signatureVerified':True,'archiveCount':100,'installedLocations':100,'installedFiles':500,'receiptSkipped':[],'sourceBuildId':a['sourceBuildId'],'mounts':['/scanner:ro','/fixtures:ro','/control:ro','/operator:ro','/work:rw'],'configUnchanged':True}
check('CORRECTNESS_SHAPE_VALID',True,lambda:correctness(proof))
for id,key,value in [('PX013','mounts',proof['mounts']+['/shared-cache:rw']),('PX016','registryPresent',True),('PX018','signatureVerified',False),('PX019','offlineKeyPresent',True),('PX020','sourceBuildId','0'*64),('PX024','configUnchanged',False)]:check(id,True,lambda key=key,value=value:refused(lambda:correctness(dict(proof,**{key:value}))))
check('PX014',True,lambda:altered(lambda r:r[5].update(success=False,elapsedMs=None)))
check('PX015',True,lambda:refused(lambda:summarize(records[:-1])))
check('PX017',True,lambda:refused(lambda:verify_command('baseline',[x for x in command('baseline')if x!='--ignore-scripts'])))
def paired_vector():
 r=copy.deepcopy(records)
 for i,row in enumerate(r[200:]):row.update(baselineMs=100 if i<50 else 200,candidateMs=200 if i<50 else 100)
 return summarize(r)['added-offline-install']['p95Ms']
check('PX021',100,paired_vector)
check('PX022',True,lambda:retain_simulation([{'exit':1,'success':False,'eligible':False}])['statistics']is None)
check('NO_LIVE_PERMIT_FROM_JSON',True,lambda:refused(lambda:timed_child({'eligible':True},'baseline')))
check('CURRENT_IO_BOUND','UNKNOWN_IO_BOUND',lambda:current_gate()['reason'])
check('NEAREST_RANK_95',95,lambda:percentile(list(range(1,101))))
check('MISSING_COUNTER_NOT_ZERO','UNKNOWN_COUNTERS',lambda:st(hostSwapOutDelta=None))
check('MISSING_CONTAINER_NOT_ZERO','UNKNOWN_COUNTERS',lambda:st(otherGuestContainers=None))
check('ACTIVE_OWN_NO_EXTERNAL_CREDIT',False,lambda:interval(state(phase='active',ownCores=4))['performanceCredit'])
for flag in ['--force','--telemetry-file','--provider']:
 p=subprocess.run([sys.executable,str(HERE/'run.py'),flag,'anything'],capture_output=True,text=True,check=False);r=json.loads(p.stdout);check('CLI_REJECT_'+flag,True,lambda p=p,r=r:p.returncode==3 and r['reason']=='ARGUMENTS_INVALID'and r['actualAttempts']==0)
check('RELABEL_SYNTHETIC_NO_CREDIT',False,lambda:summarize([dict(r,kind='actual-qualified-worker')for r in records])['performanceEvidence'])
check('NULL_SUCCESS_RETAINS_TAIL',True,lambda:retain_simulation([{'exit':0,'success':True,'eligible':True,'elapsedMs':None}])['attempted']==1)
report={'schemaVersion':1,'method':'Synthetic mechanics and copied controls only; no actual child/VM/eligible window/timing','passed':sum(x['passed']for x in rows),'total':len(rows),'skipped':0,'performanceEvidence':False,'rows':rows}
print(json.dumps(report,indent=2));sys.exit(0 if report['passed']==report['total']else 1)

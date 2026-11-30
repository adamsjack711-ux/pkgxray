#!/usr/bin/env python3
"""Fail-closed proposed internal mock Jev parity evidence; never registers a dataset."""
import argparse,datetime,hashlib,json,pathlib,re,stat,subprocess,sys,tempfile,shutil
ROOT=pathlib.Path(__file__).resolve().parents[2]
EXPECTED='ci/v2-engineering-evidence-v1/jev-parity-expected-v1.json';CONTRACT='ci/jev-e2e-v1/contract-v1.json';INDEPENDENT='validation/jev-e2e-v1/candidate-final-independent-v2.json';CONTROLS='validation/jev-e2e-v1/checker-controls-final-v3.json'
REPORTS=[f'validation/jev-e2e-v1/candidate-final-{i}/results.json'for i in range(1,4)]
RUNTIME=['entrypoint.sh','job.js','mock-provider.js','registry.js','setup-base.js','setup-case.js','run.py','contract-v1.json','contract-v1.sha256','sink-catalog-v1.json','sink-catalog-v1.sha256']
CONTROL_NAMES=['valid','missing-chmod-trace','root-uid','volume-not-removed','source-in-stderr','secret-on-wire','invalid-signature','host-wrong-BID','host-wrong-time','consistent-wrong-decision-reason']
class Refused(ValueError):pass
def need(value,message):
 if not value:raise Refused(message)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def pairs(items):
 out={}
 for k,v in items:need(k not in out,'Duplicate JSON key');out[k]=v
 return out
def parse(raw):return json.loads(raw,object_pairs_hook=pairs)
def utc(text):
 need(isinstance(text,str)and re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3,6}Z',text),'Invalid original UTC')
 return datetime.datetime.fromisoformat(text.replace('Z','+00:00'))
def regular(root,name):
 p=root/pathlib.Path(name);need(p.is_relative_to(root),'Input escaped root')
 for parent in [p,*list(p.parents)[:len(p.relative_to(root).parts)-1]]:need(not parent.is_symlink(),'Symlinked input')
 st=p.lstat();need(stat.S_ISREG(st.st_mode)and st.st_size<=32*1024*1024,'Unsafe input');return p.read_bytes()
def source_build(root):
 names=['package.json','components/compose/package.json','components/compose/LICENSE']
 for prefix in ['src','bin','components/compose/src','components/compose/bin']:
  for p in(root/prefix).rglob('*'):
   need(not p.is_symlink(),'Source symlink')
   if p.is_file():names.append(p.relative_to(root).as_posix())
 h=hashlib.sha256()
 for name in sorted(names):
  raw=regular(root,name);h.update((name+'\0'+str(len(raw))+'\0').encode());h.update(raw)
 return h.hexdigest()
def validate(root,expected,contract,raws,independent,controls,source,now,harness):
 need(expected['status']=='proposed-unregistered'and expected['sourceBuildId']==source and contract['candidateCommit']==expected['sourceCommit'],'Source/population mismatch')
 need(len(contract['cases'])==42 and len(expected['cases'])==126 and len(raws)==3 and expected['uniqueScenarios']==42 and expected['repeats']==3 and expected['branches']==6 and expected['requiredGroups']==contract['modes'],'Mandatory population incomplete')
 need(independent.get('passed')==126 and independent.get('total')==126 and independent.get('skipped')==0 and independent.get('releaseGateEligible')is True,'Independent proof incomplete')
 for k,n in [('terminalReasonsChecked',378),('artifactDecisionReasonsChecked',420),('hostTimedStagesChecked',378),('hostTimedStagesMissing',0)]:need(independent.get(k)==n,'Independent mandatory checks incomplete')
 need(controls.get('passed')==controls.get('total')==10 and controls.get('skipped')==0 and[c['variant']for c in controls['rows']]==CONTROL_NAMES and all(c['passed']is True for c in controls['rows']),'Independent controls incomplete')
 paths=[str((root/p).resolve())for p in REPORTS];snapshots=independent['sourceSnapshots'];need(len(snapshots)==3 and[s['report']for s in snapshots]==paths,'Independent snapshot set changed')
 need(len({sha(raw)for raw in raws})==3,'Repeated raw report bytes');need(len(independent['rows'])==126,'Independent rows omitted')
 observed=[];completed=[];measurements=[];workroots=set();case_ids=set()
 for i,(raw,snapshot)in enumerate(zip(raws,snapshots)):
  r=parse(raw);need(snapshot['reportSha256']==sha(raw)and snapshot['passed']is True and snapshot['sourceBuildId']==source and snapshot['launcherHarnessSha256']==harness['run.py'],'Independent raw/source binding mismatch')
  need(r['sourceCommit']==expected['sourceCommit']and r['sourceBuildId']==source and r['contractSha256']==expected['originalContractSha256'],'Raw source/contract changed');need(r['harnessFilesSha256']==harness,'Harness bytes changed');need(r['sharedBoundaryHelperSha256']==sha(regular(root,'ci/npm-optional-contract-v1/run.py')),'Shared boundary helper changed')
  need(r.get('passed')==r.get('total')==42 and r.get('skipped')==0 and not r.get('infrastructureFailure'),'Raw run not clean');need(r['workRoot']not in workroots,'Execution workroot reused');workroots.add(r['workRoot']);need(len(r['operatorVolumes'])==126 and all(v['removed']is True for v in r['operatorVolumes'].values()),'Native volume cleanup incomplete');need(len(r['rows'])==42,'Raw row omitted')
  off={x['branch']:x for x in r['rows']if x['mode']=='off'};need(len(off)==6,'Off reference missing')
  for j,(frozen,row)in enumerate(zip(contract['cases'],r['rows'])):
   item=expected['cases'][i*42+j];need(item['runId']==f'run-{i+1}'and item['id']==f'run-{i+1}/'+frozen['id']and item['id']not in case_ids,'Expected case duplicate/order changed');case_ids.add(item['id']);need(item['caseId']==frozen['id']and item['branch']==frozen['branch']and item['group']==frozen['mode'],'Expected branch/group changed');need(row['id']==frozen['id']and row['expected']==frozen['expected']and row['branch']==item['branch']and row['mode']==item['group'],'Frozen outcome changed')
   peer=independent['rows'][i*42+j];need(peer['report']==paths[i]and peer['id']==row['id']and peer['branch']==row['branch']and peer['mode']==row['mode']and peer['sourceBuildId']==source and peer['passed']is True and peer['installed']is item['expectedInstalled']and peer['advisoryRequests']==item['expectedRequests'],'Independent row mismatch')
   need(row.get('passed')is True and row.get('skipped')is False and row.get('unsupported',False)is False,'Unclean mandatory case')
   for key in ['registryRoutePass','operatorVolumesRemoved','enforcementPass','filesystemPass','transportPass','publicationPass','wireHashPass','oneExcerptPerRequest']:need(row.get(key)is True,'Mandatory row check absent')
   need(row.get('lifecycleRan')is False and row['requestCount']==item['expectedRequests']and row['bundlePublished']is item['expectedInstalled'],'Filesystem/request contradiction')
   if item['expectedInstalled']:need(row['completeSelectedTree']is True,'Approved tree incomplete')
   else:
    sentinel=row['previousSentinel'];need(sentinel['unchanged']is True and sentinel['exactSingleRegularFileTree']is True and sentinel['expectedSha256']==sentinel['actualSha256']==sha(b'previous install sentinel\n'),'Previous install changed')
   for key,names in [('privacy',['prepare','verify','install','manifest','wire']),('rawSourceAbsentMetadataLogs',['prepare','verify','install','manifest'])]:need(set(row[key])==set(names)and all(v is True for v in row[key].values()),'Bounded sink checks incomplete')
   reference=off[row['branch']];need(row['completeSelectedTree']==reference['completeSelectedTree']and row['previousSentinel']['unchanged']==reference['previousSentinel']['unchanged'],'Filesystem parity mismatch')
   for stage in ['prepare','verify','install']:
    p=row['stages'][stage];want=item['expectedPhases'][stage];need(want=={**frozen['expected'][stage],'decision':'allow'if frozen['expected']['installed']else'deny'},'Expected phase changed');receipt=p['receipt'];need(p['error']is None and p['exitCode']==want['exit']and receipt['reason']==want['reason']and receipt['decision']==want['decision']and receipt['command']==stage,'Actual phase mismatch')
    for key in ['sourceIdentityPass','boundaryPass','rawChmodPass','networkPass','auditPass']:need(p.get(key)is True,'Mandatory phase check absent')
    baseline=reference['stages'][stage];need([p['exitCode'],receipt['reason'],receipt['decision']]==[baseline['exitCode'],baseline['receipt']['reason'],baseline['receipt']['decision']],'Mode changed enforcement')
    host=p['hostExecution'];start=utc(host['startedAt']);end=utc(host['completedAt']);issued=utc(receipt['issuedAt']);need(start<=issued<=end<=now and host['sourceBuildIdBefore']==host['sourceBuildIdAfter']==source,'Original execution time/source invalid');observed.append(start);completed.append(end)
   measurements.append({**item,'value':1,'skipped':False,'artifact':{'report':REPORTS[i],'reportSha256':sha(raw),'caseId':row['id'],'independentReport':INDEPENDENT}})
 need(len(case_ids)==126 and set(expected['requiredGroups'])=={m['group']for m in measurements},'Groups/cases missing');expiry=min(observed)+datetime.timedelta(days=7);need(expiry>now,'Original execution evidence expired');return measurements,min(observed),max(completed),expiry

def compile_proof(root,output):
 root=root.resolve();source=source_build(root);cache={}
 def get(name):
  raw=regular(root,name);cache[name]=raw;return raw
 eraw=get(EXPECTED);need(sha(eraw)==get(EXPECTED+'.sha256').decode().split()[0],'Frozen126 changed');expected=parse(eraw);craw=get(CONTRACT);need(sha(craw)==expected['originalContractSha256']and sha(craw)==get('ci/jev-e2e-v1/contract-v1.sha256').decode().split()[0],'Original42 changed');contract=parse(craw)
 harness={name:sha(get('ci/jev-e2e-v1/'+name))for name in RUNTIME};raws=[get(p)for p in REPORTS];independent=parse(get(INDEPENDENT));controls=parse(get(CONTROLS));now=datetime.datetime.now(datetime.timezone.utc);rows,start,end,expiry=validate(root,expected,contract,raws,independent,controls,source,now,harness)
 # Re-execute the independent retained-byte verifier instead of trusting flags.
 for name in ['ci/v2-engineering-evidence-v1/compile-jev-parity.py','ci/v2-engineering-evidence-v1/test-compile-jev-parity.py','ci/v2-engineering-evidence-v1/jev-e2e-recheck.py','ci/npm-optional-contract-v1/optional-recheck.py','ci/v2-engineering-evidence-v1/verify.py','ci/npm-optional-contract-v1/run.py']:get(name)
 with tempfile.TemporaryDirectory(prefix='jev-parity-recheck-')as temp:
  path=pathlib.Path(temp)/'independent.json';result=subprocess.run([sys.executable,str(root/'ci/v2-engineering-evidence-v1/jev-e2e-recheck.py'),*[str(root/p)for p in REPORTS],'--output',str(path)],cwd=root,capture_output=True);need(result.returncode==0,'Independent retained-byte replay failed');replayed=parse(path.read_bytes());need(replayed==independent,'Independent proof differs from fresh replay')
 need(source_build(root)==source,'Source changed during compilation')
 for name,raw in cache.items():need(regular(root,name)==raw,'Input changed during compilation')
 need(not output.exists(),'Refuse output overwrite');output.parent.mkdir(parents=True,exist_ok=True);stage=pathlib.Path(tempfile.mkdtemp(prefix='.jev-parity-',dir=output.parent))
 try:
  record={'schemaVersion':1,'metricId':'jev-enforcement-parity','sourceBuildId':source,'runtimeSourceReference':expected['sourceCommit'],'evidenceKind':'internal-frozen-fixtures','observedAt':end.isoformat().replace('+00:00','Z'),'validUntil':expiry.isoformat().replace('+00:00','Z'),'observationWindow':{'start':start.isoformat().replace('+00:00','Z'),'end':end.isoformat().replace('+00:00','Z')},'datasetApproved':False,'readinessGateClaim':False,'scope':'One local Linux mock-provider bundle prepare/verify/install path; complete126mandatory cases across7modes. Not providerquality/globalprivacy/Socket parity.','inputSha256':{name:sha(raw)for name,raw in cache.items()},'attachments':[{'file':name,'sha256':sha(raw)}for name,raw in sorted(cache.items())],'limits':expected['limits'],'rows':rows};raw=(json.dumps(record,indent=2)+'\n').encode();(stage/'jev-enforcement-parity.json').write_bytes(raw);(stage/'evidence.json').write_text(json.dumps({'schemaVersion':1,'contractId':'pkgxray-2.0-readiness-v1','metrics':[{'id':'jev-enforcement-parity','artifact':'jev-enforcement-parity.json','sha256':sha(raw)}]},indent=2)+'\n');stage.rename(output)
 finally:
  if stage.exists():shutil.rmtree(stage)
 return{'compiled':True,'registered':False,'ready':False,'sourceBuildId':source,'passed':126,'total':126,'groups':expected['requiredGroups'],'output':str(output)}
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args()
 try:print(json.dumps(compile_proof(ROOT,a.output.resolve())))
 except Exception:print('Jev parity compilation refused; incomplete or inconsistent evidence.',file=sys.stderr);sys.exit(1)

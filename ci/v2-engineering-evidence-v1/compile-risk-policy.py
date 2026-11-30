#!/usr/bin/env python3
"""Compile proposed internal risk/policy measurements. Never approves a dataset.
Exact pre-frozen populations, source, command times and retained bytes are required.
"""
import argparse,datetime,hashlib,json,pathlib,re,shutil,stat,subprocess,sys,tempfile
ROOT=pathlib.Path(__file__).resolve().parents[2]
CI=pathlib.Path('ci/v2-engineering-evidence-v1')
class Refused(ValueError):pass
def need(value,message):
 if not value:raise Refused(message)
def sha(data):return hashlib.sha256(data).hexdigest()
def pairs(items):
 out={}
 for k,v in items:
  need(k not in out,'Duplicate JSON key');out[k]=v
 return out
def parse(data):return json.loads(data,object_pairs_hook=pairs)
def at(text):
 need(isinstance(text,str)and re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3,6}Z',text),'Invalid UTC time')
 return datetime.datetime.fromisoformat(text.replace('Z','+00:00'))
def regular(root,name):
 p=root/pathlib.Path(name);need('..'not in pathlib.Path(name).parts and p.resolve().is_relative_to(root),'Path escaped checkout')
 for parent in [p,*list(p.parents)[:len(p.relative_to(root).parts)-1]]:need(not parent.is_symlink(),'Symlinked input')
 st=p.lstat();need(stat.S_ISREG(st.st_mode)and st.st_size<=32*1024*1024,'Nonregular/oversize input');return p.read_bytes()
def frozen(root,name):
 p=CI/name;raw=regular(root,p);need(sha(raw)==regular(root,str(p)+'.sha256').decode().split()[0],'Frozen contract changed');return parse(raw),raw
def build(root):
 files=['package.json'];prefixes=['src','bin'];total=0
 if(root/'components/compose').exists():prefixes+=['components/compose/src','components/compose/bin'];files+=['components/compose/package.json','components/compose/LICENSE']
 for prefix in prefixes:
  p=root/prefix;need(p.is_dir()and not p.is_symlink(),'Unsafe source prefix')
  for child in p.rglob('*'):
   need(not child.is_symlink(),'Source symlink')
   if child.is_file():files.append(child.relative_to(root).as_posix())
 need(len(files)<10000,'Source file budget');h=hashlib.sha256()
 for name in sorted(files):
  data=regular(root,name);total+=len(data);need(total<=128*1024*1024,'Source byte budget');h.update((name+'\0'+str(len(data))+'\0').encode());h.update(data)
 return h.hexdigest()
def exact_keys(rows,key,expected):
 ids=[r[key]for r in rows];need(len(ids)==len(set(ids))and ids==expected,'Case omission/duplicate/order mismatch')
def normalize(expected):
 return {k:expected[k]for k in ['verdict','reason']if k in expected}|({'exit':expected.get('exit',expected.get('exitCode'))}if 'exit'in expected or 'exitCode'in expected else{})
def check_row(entry,row,actionCase=None):
 need(row.get('passed')is True and row.get('skipped')is False and row.get('unsupported',False)is False and row.get('supported',True)is True,'Unclean supporting row')
 suite=entry['suite'];expected=entry['expected']
 actual=row.get('actual',{});need(actual.get('installationApproved')is not True and actual.get('advisoryOnly')is not False,'Supporting install authorization contradiction')
 if suite=='raw':
  need(normalize(row['expected'])==expected,'Raw expected outcome changed');need(type(row['actual'].get('exitCode'))is int,'Raw exit must be integer');actual=normalize(row['actual']);need(actual==expected or {k:actual.get(k)for k in expected}==expected,'Raw actual outcome mismatch')
  keys=['filesystemPass','networkPass']+(['structurePassed']if entry['contract'].endswith('/contract.json')else[])
  need(all(row.get(k)is True for k in keys)and row.get('rawSourceLeaked',False)is False,'Raw supporting assertions failed')
  need(row['actual'].get('installationApproved')is not True,'Raw authorization contradiction')
 elif suite=='action':
  need(actionCase is not None and row['expected']==actionCase and type(row['launched'])is bool and row['launched']==actionCase['childExpected'],'Action invocation mismatch')
  if row.get('report')is not None:need(row['report']['installationApproved']is False and row['report']['advisoryOnly']is True,'Action authorization contradiction')
  need(row['actualExit']==expected['exit']and type(row['actualExit'])is int and row['reason']==expected['reason'],'Action outcome mismatch')
  need(all(row.get(k)is True for k in ['inputUnchanged','lifecycleAbsent','hooksAbsent'])and type(row['inetAttempts'])is int and row['inetAttempts']==0,'Action controls failed')
 else:
  need(row['expected']==expected,'Supporting expectations changed')
  actual=row['actual']
  if suite=='preparation':
   need(all(actual[k]==expected[k]for k in ['prepareExit','prepareReason','verifyExit','verifyReason'])and type(actual['prepareExit'])is int and(actual['verifyExit']is None or type(actual['verifyExit'])is int),'Preparation outcome mismatch')
   for receipt in [row.get('prepareReceipt'),row.get('verifyReceipt')]:
    if receipt is not None:need(receipt['installationApproved']is False and receipt['advisoryOnly']is True,'Preparation authorization contradiction')
   keys=['receiptPass','bindingPass','exactPublic','publicationPass','verificationPass','sourceUnchanged','privacyPass','lifecycleAbsent','outputUnchanged']
   for which in ['producerTrace','verifierTrace']:
    trace=row[which]
    if trace is None:
     need(which=='verifierTrace'and expected['verifyExit']is None,'Required trace missing');continue
    need(trace['present']is True,'Required trace absent')
    if trace['present']:need(type(trace['inetAttempts'])is int and trace['inetAttempts']==0 and trace['execution']['passed']is True,'Preparation trace mismatch')
  else:
   need(actual['exit']==expected['exit']and type(actual['exit'])is int and actual['reason']==expected['reason'],'Supporting actual mismatch')
   keys=['setupPassed','projectUnchanged','networkAbsent','lifecycleAbsent','privacyPass','advisoryPass']if suite=='authenticated'else['reasonPass','verdictPass','receiptPass','bindingPass','inputUnchanged','lifecycleAbsent','hooksAbsent','executionPass','privacyPass','tracePresent','preparationNetworkAbsent']
   if suite=='authenticated'and int(entry['sourceCaseId'].split('-')[1])<=28:keys+=['outputPass','projectionPass','exactArtifactsPass','findingProjectionPass']
   if suite=='protected':
    need(type(row['networkConnections'])is int and row['networkConnections']==0,'Protected network evidence')
    need(row['decision']['installationApproved']is False and row['decision']['advisoryOnly']is True,'Protected authorization contradiction')
  need(all(row.get(k)is True for k in keys),'Supporting controls failed')
 return True

def compile_proof(root,output):
 inputs,inputRaw=frozen(root,'risk-policy-inputs-v1.json');need(inputs['status']=='frozen-unapproved','Inputs already approved/invalid');source=inputs['sourceBuildId'];need(build(root)==source,'Current source mismatch')
 cached={}
 for item in inputs['files']:
  need(item['file']not in cached,'Duplicate frozen input');raw=regular(root,item['file']);need(sha(raw)==item['sha256'],'Frozen input bytes changed');cached[item['file']]=raw
 def doc(name):need(str(name)in cached,'Unbound input');return parse(cached[str(name)])
 ledger=doc(inputs['populationLedger']);need(len(ledger['cases'])==156 and len({c['caseId']for c in ledger['cases']})==156,'Full ledger changed')
 for contract in ledger['contracts']:need(sha(cached[contract['path']])==contract['sha256'],'Original contract changed')
 summary=doc(inputs['supportSummary']);base=pathlib.Path(inputs['supportSummary']).parent
 need(summary['sourceBuildId']==source and summary['total']==summary['passed']==468 and summary['skipped']==0,'Support summary mismatch')
 commands,commandRaw=frozen(root,'risk-policy-command-bindings-v1.json');commandMap={x['label']:x for x in commands['commands']};need(len(commandMap)==len(commands['commands'])==30,'Command population changed')
 executions=summary['executions'];need(len(executions)==30 and len({e['label']for e in executions})==30,'Execution population mismatch')
 original=[]
 for name in ['host-executions.json','linux-executions.json',*[f'expanded-executions-{n}.json'for n in[1,2,3]]]:original+=doc(base/name)
 need(original==executions,'Execution record/summary mismatch')
 for n in[1,2,3]:
  raw=cached[str(base/f'expanded-executions-{n}.original-framing')];need(raw.endswith(b'\\n')and parse(raw[:-2])==doc(base/f'expanded-executions-{n}.json'),'Framing correction changed data')
 observed=[];support=[];seen=set();now=datetime.datetime.now(datetime.timezone.utc)
 for execution in executions:
  label=execution['label'];need(label in commandMap and execution['args']==commandMap[label]['args']and sha(regular(root,commandMap[label]['harness']))==commandMap[label]['harnessSha256'],'Exact command/harness mismatch');need(execution['runtimeBuildIdBefore']==execution['runtimeBuildIdAfter']==source and type(execution['exit'])is int and execution['exit']==0,'Execution source/exit mismatch')
  start,end=at(execution['startedAt']),at(execution['completedAt']);need(start<=end<=now,'Execution time mismatch');observed.extend([start,end])
  stdout=base/execution['stdout'];stderr=base/execution['stderr'];need(sha(cached[str(stdout)])==execution['stdoutSha256']and sha(cached[str(stderr)])==execution['stderrSha256'],'Command output binding mismatch')
  need(isinstance(execution['args'],list)and len(execution['args'])>=2 and execution['cwd']==str(root),'Command provenance missing')
  repeat=int(label.rsplit('-',1)[1]);need(repeat in[1,2,3],'Invalid repeat');family=label.rsplit('-',1)[0]
  if family=='preparation-regressions':
   entries=[c for c in ledger['cases']if c['sourceCaseId'].startswith('TPR-')];text=cached[str(stdout)].decode();infos=[]
   for line in text.splitlines():
    match=re.match(r'^[ℹ#] (\{.*\})$',line)
    if match:infos.append(parse(match[1]))
   exact_keys(infos,'caseId',[e['sourceCaseId']for e in entries]);need(re.search(r'^[ℹ#] pass 2$',text,re.M)and re.search(r'^[ℹ#] fail 0$',text,re.M)and re.search(r'^[ℹ#] skipped 0$',text,re.M),'Publication regression summary mismatch')
   for entry,row in zip(entries,infos):
    need(row['actualReason']==entry['expected']['reason']and row['outputExists']is False,'Publication outcome mismatch')
    need(row.get('advanced')is True if entry['sourceCaseId']=='TPR-001'else row.get('changed')is True and row.get('currentStatus')=='revoked'and row.get('publishedStatus')is None,'Publication closed-result mismatch')
  else:
   report=doc(stdout)
   def belongs(c):
    if family=='raw':return c['suite']=='raw'and c['contract'].endswith('/contract.json')
    if family.startswith('raw-v'):return c['suite']=='raw'and c['contract'].endswith('contract-'+family[4:]+'.json')
    if family=='auth-linux':return c['suite']=='authenticated'
    if family=='protected-original':return c['suite']=='protected'and c['contract'].endswith('/contract.json')
    if family=='protected':return c['sourceCaseId']=='PR-023'
    if family=='action':return c['suite']=='action'
    if family=='preparation':return c['suite']=='preparation'and c['sourceCaseId'].startswith('TP-')
    return False
   entries=[c for c in ledger['cases']if belongs(c)];need(entries,'Unknown execution family');exact_keys(report['rows'],'id',[e['sourceCaseId']for e in entries]);need(report['total']==report['passed']==len(entries)and report['skipped']==0 and report.get('unsupported',0)==0,'Supporting totals mismatch')
   if family!='action':need(report.get('runtimeBuildId',report.get('scannerBuildId'))==source,'Supporting source mismatch')
   for entry,row in zip(entries,report['rows']):
    actionCase=next((x for x in doc(entry['contract'])['cases']if isinstance(x,dict)and x['id']==entry['sourceCaseId']),None)if entry['suite']=='action'else None
    check_row(entry,row,actionCase)
  for entry in entries:
   key=f'run-{repeat}/'+entry['caseId'];need(key not in seen,'Duplicate supporting observation');seen.add(key);support.append({'id':key,'provenance':'supplied-observation-semantics'if entry['suite']=='raw'else'contemporaneously-attested-harness','sourceEvidenceLimits':'Old assertion rows do not become independently retained source facts.','value':1,'skipped':False})
 need(len(seen)==468,'Supporting case omissions')
 primary={};reportDigests={};allNewContracts={}
 for item in inputs['primary']:
  report=doc(item['report']);contract=doc(item['contract']);allNewContracts[item['contract']]=contract;inventory=doc(item['inventory']);retained=pathlib.Path(item['retainedRoot'])
  need(report['scannerBuildId']==report['expectedBuildId']==source and report['runtimeStable']is True,'Primary source mismatch');need(report['contractSha256']==sha(cached[item['contract']]),'Primary contract mismatch');need(inventory['inputReportSha256']==sha(cached[item['report']])and inventory['scannerBuildId']==source,'Retained input/report mismatch')
  files=inventory['files'];need(len(files)==len({f['path']for f in files}),'Duplicate retained file');actual=[p.relative_to(root/retained).as_posix()for p in(root/retained).rglob('*')if p.is_file()];need(set(actual)=={f['path']for f in files},'Retained file omission/addition')
  for f in files:
   name=str(retained/f['path']);data=regular(root,name);need(sha(data)==f['sha256'],'Retained bytes changed');need(name not in cached or cached[name]==data,'Conflicting retained input');cached[name]=data
  exact_keys(report['rows'],'id',[c['id']for c in contract['cases']]);need(report['passed']==report['total']==len(contract['cases'])and report['skipped']==0,'Primary totals mismatch');observed.append(at(report['evaluatedAt']));reportDigests[item['report']]=sha(cached[item['report']])
  for case,row in zip(contract['cases'],report['rows']):
   need(set(row['checks'])=={'setup','reason','exit','verdict','requiredFacts','unchangedFacts','noNetwork','noLifecycle','projectUnchanged','advisoryOnly','honestUnavailable','scriptHashes','credentialFinding','absentInferredFacts'},'Primary mandatory checks missing')
   need(row['expected']==case['expected']and row['passed']is True and row['skipped']is False and all(v is True for v in row['checks'].values()),'Primary controls mismatch')
   need(type(row['actual']['exit'])is int and row['actual']['exit']==case['expected']['exit']and row['actual']['reason']==case['expected']['reason'],'Primary outcome mismatch')
   value=parse(regular(root,retained/case['id']/'comparison.json'));need(value['reason']==case['expected']['reason']and(case['expected']['verdict']is None or value['verdict']==case['expected']['verdict']),'Actual primary comparison mismatch')
   need(value['installationApproved']is False and value['advisoryOnly']is True,'Primary authorization contradiction')
   facts=value.get('facts',[]);need(all(any(all(f.get(k)==v for k,v in wanted.items())for f in facts)for wanted in case['expected']['requiredFacts']),'Specific fact/action missing')
   key=f"run-{item['repeat']}/"+case['id'];need(key not in primary,'Duplicate primary observation');primary[key]={'case':case,'report':item['report'],'comparison':str(retained/case['id']/'comparison.json')}
 need(len(primary)==36,'Primary case omissions')
 checker=CI/'risk-recheck.py';need(str(checker)in cached,'Unbound byte checker');coverage=set()
 for name in inputs['independentChecks']:
  independent=doc(name);need(independent['checkerSha256']==sha(cached[str(checker)])and independent['expectedBuildId']==source and independent['sourceContentVerified']is True and independent['skipped']==0 and independent['passed']==independent['total']==len(independent['rows']),'Independent byte/source evidence mismatch')
  for row in independent['rows']:
   need(row['passed']is True and row['skipped']is False and row['reportSha256']==reportDigests[row['report']],'Independent report binding mismatch');key=row['report']+'/'+row['id'];need(key not in coverage,'Duplicate independent row');coverage.add(key)
 need(len(coverage)==36 and coverage=={v['report']+'/'+v['case']['id']for v in primary.values()},'Independent case omissions')
 # Re-run the fixed independent checker against the sealed retained bytes, not a status flag.
 with tempfile.TemporaryDirectory(prefix='pkgxray-risk-compile-')as temp:
  for i,contract in enumerate(allNewContracts):
   reports=[item['report']for item in inputs['primary']if item['contract']==contract]
   command=[sys.executable,str(root/checker),'--expected-build',source,'--source-root',str(root),'--contract',str(root/contract),'--output',str(pathlib.Path(temp)/f'{i}.json'),*[str(root/p)for p in reports]]
   result=subprocess.run(command,cwd=root,capture_output=True,text=True);need(result.returncode==0,'Independent retained proof replay failed')
 products=[]
 for metric,number in [('introduced-risk-facts',33),('policy-outcomes',36)]:
  expectedPath=CI/(metric+'-expected-v1.json');expected=doc(expectedPath);need(sha(cached[str(expectedPath)])==cached[str(expectedPath)+'.sha256'].decode().split()[0],'Expected manifest changed');need(expected['sourceBuildId']==source and expected['fullLedgerSha256']==sha(cached[inputs['populationLedger']])and len(expected['cases'])==number,'Metric population binding mismatch');rows=[];ids=set()
  for item in expected['cases']:
   need(item['id']not in ids,'Duplicate expected metric case');ids.add(item['id']);measured=primary.get(item['id']);need(measured and measured['case']['expected']==item['expected']and measured['case']['fixture']==item['fixture'],'Metric case attributes mismatch');rows.append({**item,'value':1,'skipped':False,'artifact':measured['comparison']})
  need(set(expected['requiredGroups'])=={r['group']for r in rows},'Metric groups omitted');products.append((metric,expected,rows))
 controlExpected,controlRaw=frozen(root,'risk-policy-compiler-controls-v1.json');controlPath=pathlib.Path('validation/v2-engineering-evidence/risk-policy/compiler-controls-final-v4.json');controlBytes=regular(root,controlPath);control=parse(controlBytes);compilerPath=CI/'compile-risk-policy.py';compilerBytes=regular(root,compilerPath);testPath=CI/'test-risk-policy-compiler.py';testBytes=regular(root,testPath)
 need(control['compilerSha256']==sha(compilerBytes)and control['testSha256']==sha(testBytes)and control['contractSha256']==sha(controlRaw),'Compiler controls source binding mismatch')
 exact_keys(control['rows'],'id',[c['id']for c in controlExpected['cases']]);need(control['passed']==control['total']==len(controlExpected['cases'])and control['skipped']==0 and all(r['passed']is True and r['skipped']is False and r['expected']==c['expected']and r['actual']==c['expected']for r,c in zip(control['rows'],controlExpected['cases'])),'Compiler controls incomplete')
 extra={str(CI/'risk-policy-inputs-v1.json'):inputRaw,str(CI/'risk-policy-inputs-v1.json.sha256'):regular(root,CI/'risk-policy-inputs-v1.json.sha256'),str(CI/'risk-policy-command-bindings-v1.json'):commandRaw,str(CI/'risk-policy-command-bindings-v1.json.sha256'):regular(root,CI/'risk-policy-command-bindings-v1.json.sha256'),str(compilerPath):compilerBytes,str(testPath):testBytes,str(controlPath):controlBytes,str(CI/'risk-policy-compiler-controls-v1.json'):controlRaw,str(CI/'risk-policy-compiler-controls-v1.json.sha256'):regular(root,CI/'risk-policy-compiler-controls-v1.json.sha256')}
 for command in commands['commands']:extra[command['harness']]=regular(root,command['harness'])
 attachments=[{'file':name,'sha256':sha(data)}for name,data in sorted({**cached,**extra}.items())]
 start,end=min(observed),max(observed);validUntil=start+datetime.timedelta(days=7);need(validUntil>now,'Measurements expired');need(build(root)==source,'Source changed during compilation')
 for name,data in{**cached,**extra}.items():need(regular(root,name)==data,'Input changed during compilation')
 need(not output.exists(),'Refuse overwrite');output.parent.mkdir(parents=True,exist_ok=True);staging=pathlib.Path(tempfile.mkdtemp(prefix='.risk-policy-',dir=output.parent))
 try:
  evidence={'schemaVersion':1,'contractId':'pkgxray-2.0-readiness-v1','metrics':[]}
  for metric,expected,rows in products:
   record={'schemaVersion':1,'metricId':metric,'sourceBuildId':source,'runtimeSourceReference':inputs['sourceCommit'],'evidenceKind':'internal-frozen-fixtures','observedAt':end.isoformat().replace('+00:00','Z'),'validUntil':validUntil.isoformat().replace('+00:00','Z'),'observationWindow':{'start':start.isoformat().replace('+00:00','Z'),'end':end.isoformat().replace('+00:00','Z')},'scope':'Internal source-backed harmless fixture facts/policy and honest unavailable metadata; all156supportcases required; not independent accuracy or Socket parity.','datasetApproved':False,'readinessGateClaim':False,'commandBindingsSha256':sha(commandRaw),'inputsSha256':sha(inputRaw),'fullLedgerSha256':sha(cached[inputs['populationLedger']]),'attachments':attachments,'supportingObservations':support,'limits':expected['limits'],'rows':rows}
   name=metric+'.json';data=(json.dumps(record,indent=2)+'\n').encode();(staging/name).write_bytes(data);evidence['metrics'].append({'id':metric,'artifact':name,'sha256':sha(data)})
  (staging/'evidence.json').write_text(json.dumps(evidence,indent=2)+'\n');staging.rename(output)
 finally:
  if staging.exists():shutil.rmtree(staging)
 return {'compiled':True,'registered':False,'ready':False,'sourceBuildId':source,'support':468,'risk':33,'policy':36,'output':str(output)}
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--output',type=pathlib.Path,required=True);args=p.parse_args()
 try:print(json.dumps(compile_proof(ROOT,args.output.resolve())))
 except(Exception)as error:print('Risk/policy compilation refused: '+str(error),file=sys.stderr);sys.exit(1)

#!/usr/bin/env python3
"""New source-refresh compiler; old proof/compiler paths remain immutable."""
import argparse,copy,datetime,gzip,hashlib,importlib.util,json,pathlib,re,shutil,stat,subprocess,sys,tempfile,zlib
SOURCE='788f360f0c90ce53323c1f0c3e5b6c5eedb5eed7';BUILD='04a5fa33fef6f288e7df3c7a21853c4d26038396a53b6055e0b8473b186db747'
ROOT=pathlib.Path(__file__).resolve().parents[2];CI='ci/citation-source-compiler-v1';DATA='validation/citation-source-compiler-v1'
def module(name,p):
 spec=importlib.util.spec_from_file_location(name,p);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
old=module('historical_risk_semantics',ROOT/'ci/v2-engineering-evidence-v1/compile-risk-policy.py');jev=module('citation_jev_semantics',ROOT/CI/'jev-semantics.py');need=old.need;sha=old.sha;parse=old.parse;at=old.at;build=old.build
class Compiler:
 def __init__(self,root=ROOT,overlay=None):self.root=root.resolve();self.read_root=(overlay or root).resolve();self.cache={}
 def get(self,name):
  name=str(name);raw=old.regular(self.read_root,name);need(name not in self.cache or self.cache[name]==raw,'Input changed');self.cache[name]=raw;return raw
 def doc(self,name):return parse(self.get(name))
 def frozen(self,name):
  raw=self.get(name);need(sha(raw)==self.get(str(name)+'.sha256').decode().split()[0],'Frozen input changed');return parse(raw)
 def initialize(self):
  self.evaluation=self.frozen(CI+'/evaluation-v1.json');need(self.evaluation['sourceCommit']==SOURCE and self.evaluation['sourceBuildId']==BUILD,'Exact source reference mismatch');self.source=self.evaluation['sourceBuildId'];self.source_root=pathlib.Path(self.evaluation['selectedSourceRoot']);need(build(self.source_root)==self.source,'Selected source mismatch')
  for entry in self.evaluation['historicalFilesUnchanged']:need(sha(self.get(entry['path']))==entry['sha256'],'Historical file changed')
  self.inputs=self.frozen(CI+'/inputs-v2.json');need(self.inputs['sourceBuildId']==self.source,'Input source mismatch')
  for entry in self.inputs['files']:need(sha(self.get(entry['file']))==entry['sha256'],'Sealed input changed')
  self.validate_plan(self.inputs,[self.doc(n)for n in self.inputs['readCatalogs']]);self.inventory={};expected_payloads=set()
  for name in self.inputs['readCatalogs']:
   catalog=self.doc(name);need(catalog['exit']==0,'Independent catalog failure');seen=set()
   for item in catalog['files']:
    need(item['original']not in seen,'Duplicate original file');seen.add(item['original']);blob=self.get(item['file']);need(sha(blob)==item['sha256'],'Compressed attachment changed');decoder=zlib.decompressobj(16+zlib.MAX_WBITS);raw=decoder.decompress(blob,item['rawBytes']+1);need(len(raw)==item['rawBytes']and decoder.eof and not decoder.unused_data and sha(raw)==item['rawSha256'],'Attachment raw bytes mismatch');p=pathlib.Path(item['original']);need(p.is_absolute()and not p.is_symlink()and p.is_file(),'Missing original source/evidence/archive');need(p.read_bytes()==raw,'Original bytes changed');expected_payloads.add(item['file']);need(item['original']not in self.inventory or self.inventory[item['original']]==item,'Conflicting read binding');self.inventory[item['original']]=item
  actual={str(p.relative_to(self.read_root))for p in(self.read_root/DATA/'payloads').iterdir()};need(actual==expected_payloads,'Payload omission/addition')
  self.now=datetime.datetime.now(datetime.timezone.utc);self.times=[]
 def validate_plan(self,inputs,catalogs):
  names=[DATA+'/'+n+'-reads-v2.json'for n in ['extras','jev','preparation','primary','supplement']];need(inputs['readCatalogs']==names and len(catalogs)==5,'Mandatory independent catalog omitted')
  scripts=['ci/citation-source-compiler-v1/seal-extras.py','ci/v2-engineering-evidence-v1/jev-e2e-recheck-citation-v1.py','ci/trusted-preparation-v1/recheck-retained-v1.py','ci/v2-engineering-evidence-v1/risk-recheck.py','ci/v2-engineering-evidence-v1/risk-recheck.py']
  for name,catalog,script in zip(names,catalogs,scripts):
   command=catalog['command'];need(command[0]==script,'Independent checker substituted')
   if name.endswith('extras-reads-v2.json'):need(command==[script],'Source inventory command changed');continue
   if 'preparation-reads'in name:
    need(command[1:3]==['--repository',str(self.source_root)]and command[3]=='--node'and pathlib.Path(command[4]).is_absolute(),'Preparation checker context changed');want=[str(self.root/'validation/citation-source-rechecks-v1/citation-source-support'/('preparation-'+str(i)+'.json'))for i in range(1,4)];need(command[5:]==want,'Preparation report population changed')
   elif 'jev-reads'in name:
    need(command[1:5]==['--evaluation','ci/citation-source-rechecks-v1/jev-evaluation-v1.json','--source-root',str(self.source_root)]and command[5]=='--output','Jev checker context changed');need(command[7:]==[str(self.root/'validation/jev-e2e-v1'/('citation-source-final-'+str(i))/'results.json')for i in range(1,4)],'Jev report population changed')
   else:
    family='primary'if 'primary-reads'in name else'supplement';contract='authenticated-risk-contract-v1.json'if family=='primary'else'authenticated-risk-contract-v1.1.json';need(command[1]=='--output'and command[3:9]==['--expected-build',self.source,'--source-root',str(self.source_root),'--contract','ci/v2-engineering-evidence-v1/'+contract],'Risk checker context changed');need(command[9:]==[str(self.root/'validation/citation-source-rechecks-v1/citation-source-risk'/('citation-source-risk-'+family+'-'+str(i)+'.stdout'))for i in range(1,4)],'Risk report population changed')
 def time(self,start,end):
  start,end=at(start),at(end);need(start<=end<=self.now,'Invalid original UTC');self.times.extend([start,end]);return start,end
 def support(self):
  summary=self.doc('validation/citation-source-rechecks-v1/citation-source-support/summary.json');need(summary['sourceCommit']==self.evaluation['sourceCommit']and summary['sourceBuildId']==self.source and summary['total']==summary['passed']==468 and summary['failed']==summary['skipped']==0,'Support incomplete');ledger=self.doc('ci/v2-engineering-evidence-v1/risk-policy-catalog-v1.json');need(len(ledger['cases'])==156,'Support ledger changed');base=pathlib.Path('validation/citation-source-rechecks-v1/citation-source-support');original=self.doc('validation/v2-engineering-evidence/collateral-rechecks/timestamp-refresh/summary.json');need(len(summary['executions'])==len(original['executions'])==30,'Command omission');rows=[];seen=set()
  for execution,prior in zip(summary['executions'],original['executions']):
   need(execution['label']=='citation-source-'+prior['label'],'Command order changed');family=prior['label'].rsplit('-',1)[0];repeat=int(prior['label'].rsplit('-',1)[1]);args=[]
   for arg in prior['args']:
    arg=arg.replace(str(self.root/'validation/v2-engineering-evidence/collateral-rechecks/timestamp-refresh'),str(self.root/base)).replace(str(self.root),summary['sourceSnapshot']).replace(original['sourceBuildId'],self.source)
    if arg.startswith('LAUNCHER_SOURCE_COMMIT='):arg='LAUNCHER_SOURCE_COMMIT='+self.evaluation['sourceCommit']
    args.append(arg.replace(str(pathlib.Path(summary['sourceSnapshot'])/'validation/citation-source-rechecks-v1'),str(self.root/'validation/citation-source-rechecks-v1')))
   need(execution['args']==args and execution['cwd']==summary['sourceSnapshot'],'Exact command mismatch');need(execution['runtimeBuildIdBefore']==execution['runtimeBuildIdAfter']==self.source and type(execution['exit'])is int and execution['exit']==0,'Support execution mismatch');self.time(execution['startedAt'],execution['completedAt']);stdout=self.get(base/execution['stdout']);need(sha(stdout)==execution['stdoutSha256']and sha(self.get(base/execution['stderr']))==execution['stderrSha256'],'Output binding mismatch')
   for arg in args:
    if arg.startswith('benchmark/')or arg.startswith('test/'):
     source=pathlib.Path(summary['sourceSnapshot'])/arg;need(source.read_bytes()==subprocess.check_output(['git','show',self.evaluation['sourceCommit']+':'+arg],cwd=self.root),'Support harness not exact source');self.bind_external(source)
   def belongs(c):
    if family=='raw':return c['suite']=='raw'and c['contract'].endswith('/contract.json')
    if family.startswith('raw-v'):return c['suite']=='raw'and c['contract'].endswith('contract-'+family[4:]+'.json')
    if family=='auth-linux':return c['suite']=='authenticated'
    if family=='protected-original':return c['suite']=='protected'and c['contract'].endswith('/contract.json')
    if family=='protected':return c['sourceCaseId']=='PR-023'
    if family=='action':return c['suite']=='action'
    if family=='preparation':return c['suite']=='preparation'and c['sourceCaseId'].startswith('TP-')
    if family=='preparation-regressions':return c['sourceCaseId'].startswith('TPR-')
    return False
   entries=[c for c in ledger['cases']if belongs(c)];need(entries,'Unknown family');need(execution['expectedTotal']==execution['actualTotal']==execution['actualPassed']==len(entries)and execution['actualSkipped']==0 and execution['passed']is True,'Wrapper totals contradiction')
   if family=='preparation-regressions':
    text=stdout.decode();infos=[parse(m.group(1))for line in text.splitlines()if(m:=re.match(r'^[ℹ#] (\{.*\})$',line))];old.exact_keys(infos,'caseId',[c['sourceCaseId']for c in entries]);need(re.search(r'^[ℹ#] pass 2$',text,re.M)and re.search(r'^[ℹ#] fail 0$',text,re.M)and re.search(r'^[ℹ#] skipped 0$',text,re.M),'Publication counts')
    for entry,row in zip(entries,infos):need(row['actualReason']==entry['expected']['reason']and row['outputExists']is False and(row.get('advanced')is True if entry['sourceCaseId']=='TPR-001'else row.get('changed')is True and row.get('currentStatus')=='revoked'and row.get('publishedStatus')is None),'Publication contradiction')
   else:
    if stdout.endswith(b'\\n'):stdout=stdout[:-2];need(execution['normalization']=='Removed only known literal trailing backslash-n framing; original stdout retained','Unexplained framing')
    report=parse(stdout);old.exact_keys(report['rows'],'id',[c['sourceCaseId']for c in entries]);need(report['total']==report['passed']==len(entries)and report['skipped']==0 and report.get('unsupported',0)==0,'Support actual totals');need(family=='action'or report.get('runtimeBuildId',report.get('scannerBuildId'))==self.source,'Support source')
    for entry,row in zip(entries,report['rows']):old.check_row(entry,row,next((x for x in self.doc(entry['contract'])['cases']if isinstance(x,dict)and x['id']==entry['sourceCaseId']),None)if family=='action'else None)
   for entry in entries:
    key=f'run-{repeat}/'+entry['caseId'];need(key not in seen,'Duplicate support');seen.add(key);rows.append({'id':key,'value':1,'skipped':False,'provenance':'supplied-observation-semantics'if entry['suite']=='raw'else'contemporaneously-attested-harness'})
  need(len(rows)==468,'Support omission');return rows
 def bind_external(self,path):
  # External harness bytes were sealed before compilation and stay independently bound.
  name=str(path.resolve());need(name in self.inventory,'Unsealed external harness');need(sha(path.read_bytes())==self.inventory[name]['rawSha256'],'External harness changed')
 def risk(self):
  summary=self.doc('validation/citation-source-rechecks-v1/citation-source-risk/summary.json');need(summary['total']==summary['passed']==36 and summary['failed']==summary['skipped']==0,'Risk totals');primary={};checks={'setup','reason','exit','verdict','requiredFacts','unchangedFacts','noNetwork','noLifecycle','projectUnchanged','advisoryOnly','honestUnavailable','scriptHashes','credentialFinding','absentInferredFacts'}
  for execution in summary['executions']:
   need(execution['exit']==0 and type(execution['exit'])is int and execution['runtimeBuildIdBefore']==execution['runtimeBuildIdAfter']==self.source,'Primary source');self.time(execution['startedAt'],execution['completedAt']);base=pathlib.Path('validation/citation-source-rechecks-v1/citation-source-risk');raw=self.get(base/execution['stdout']);need(sha(raw)==execution['stdoutSha256']and sha(self.get(base/execution['stderr']))==execution['stderrSha256'],'Primary output');report=parse(raw);contract=self.frozen('ci/v2-engineering-evidence-v1/'+('authenticated-risk-contract-v1.1.json'if 'supplement'in execution['label']else'authenticated-risk-contract-v1.json'));need(report['scannerBuildId']==report['expectedBuildId']==self.source and report['runtimeStable']is True,'Primary source mismatch');old.exact_keys(report['rows'],'id',[c['id']for c in contract['cases']]);need(report['passed']==report['total']==len(contract['cases'])and report['skipped']==0,'Primary population');repeat=int(execution['label'][-1])
   for case,row in zip(contract['cases'],report['rows']):
    need(set(row['checks'])==checks and all(v is True for v in row['checks'].values())and row['passed']is True and row['skipped']is False and row['expected']==case['expected'],'Primary controls');need(type(row['actual']['exit'])is int and row['actual']['exit']==case['expected']['exit']and row['actual']['reason']==case['expected']['reason'],'Primary outcome');path=base/(pathlib.Path(execution['stdout']).stem+'-retained')/case['id']/'comparison.json';value=self.doc(path);need(value['reason']==case['expected']['reason']and(case['expected']['verdict']is None or value['verdict']==case['expected']['verdict'])and value['installationApproved']is False and value['advisoryOnly']is True,'Primary comparison contradiction');need(all(any(all(f.get(k)==v for k,v in want.items())for f in value.get('facts',[]))for want in case['expected']['requiredFacts']),'Required fact missing');key=f'run-{repeat}/'+case['id'];need(key not in primary,'Duplicate primary');primary[key]={'case':case,'artifact':str(path)}
  need(len(primary)==36,'Primary omission');return primary
 def jev(self):
  expected=self.frozen(CI+'/jev-parity-expected-v1.json');contract=self.doc('ci/jev-e2e-v1/contract-v1.json');need(sha(self.get('ci/jev-e2e-v1/contract-v1.json'))==self.get('ci/jev-e2e-v1/contract-v1.sha256').decode().split()[0],'Original42 contract changed');harness={n:sha(self.get('ci/jev-e2e-v1/'+n))for n in jev.RUNTIME};raws=[self.get(p)for p in jev.REPORTS];proof=self.doc(DATA+'/jev-independent.json');controls=self.doc(jev.CONTROLS);rows,start,end,expiry=jev.validate(self.root,expected,contract,raws,proof,controls,self.source,self.now,harness);self.times.extend([start,end]);return rows
 def replay(self):
  for name in self.inputs['readCatalogs']:
   captured=self.doc(name);cmd=list(captured['command']);output_index=cmd.index('--output')+1 if '--output'in cmd else None
   with tempfile.TemporaryDirectory(prefix='.citation-replay-',dir=self.root/'validation')as temporary:
    temporary=pathlib.Path(temporary);out=temporary/'independent.json'
    if output_index is not None:cmd[output_index]=str(out)
    inventory=temporary/'reads.json';payloads=temporary/'payloads';result=subprocess.run([sys.executable,str(self.root/CI/'capture.py'),'--inventory',str(inventory),'--payload-root',str(payloads),'--',*cmd],cwd=self.root,capture_output=True);need(result.returncode==0,'Independent replay refused: '+pathlib.Path(name).name+' '+result.stderr.decode(errors='replace')[-1800:]);fresh=parse(inventory.read_bytes());expected={i['original']:(i['rawSha256'],i['rawBytes'])for i in captured['files']};actual={i['original']:(i['rawSha256'],i['rawBytes'])for i in fresh['files']};need(expected==actual,'Independent read set/bytes changed')
    proof=parse(out.read_bytes()if output_index is not None else result.stdout)
    expected_counts={'primary-reads.json':30,'supplement-reads.json':6,'jev-reads.json':126,'preparation-reads.json':60}
    if pathlib.Path(name).name.replace('-v2','') in expected_counts:need(proof['passed']==proof['total']==expected_counts[pathlib.Path(name).name.replace('-v2','')]and proof['skipped']==0,'Independent contradictory result')
    else:need(proof['measurementClaim']is False,'Source inventory misclassified')
 def verify(self,replay=True):
  self.initialize();support=self.support();primary=self.risk();self.risk_times=list(self.times);self.times=[];jevrows=self.jev();self.jev_times=list(self.times)
  if replay:self.replay()
  need(build(self.source_root)==self.source,'Selected source changed');return support,primary,jevrows
def validate_attachments(attachments,cache):
 need(len(attachments)==len(cache)and len({x['file']for x in attachments})==len(cache),'Attachment omission/duplicate')
 need({x['file']:x['sha256']for x in attachments}=={name:sha(raw)for name,raw in cache.items()},'Attachment closure mismatch')
def compile_proof(output,root=ROOT):
 c=Compiler(root);support,primary,jevrows=c.verify();products=[]
 for metric,number in [('introduced-risk-facts',33),('policy-outcomes',36)]:
  name=metric+'-expected-v1.json';expected=c.frozen(CI+'/'+name);original=c.doc('ci/v2-engineering-evidence-v1/'+name);need(expected['sourceCommit']==c.evaluation['sourceCommit']and expected['sourceBuildId']==c.source and expected['cases']==original['cases']and expected['requiredGroups']==original['requiredGroups']and expected['limits']==original['limits']and expected['originalExpectedSha256']==sha(c.get('ci/v2-engineering-evidence-v1/'+name)),'Expected scope changed');need(len(expected['cases'])==number,'Metric population');rows=[]
  for item in expected['cases']:
   measured=primary.get(item['id']);need(measured and measured['case']['expected']==item['expected']and measured['case']['fixture']==item['fixture'],'Metric case mismatch');rows.append({**item,'value':1,'skipped':False,'artifact':measured['artifact']})
  need(set(expected['requiredGroups'])=={x['group']for x in rows},'Metric groups missing');products.append((metric,expected,rows,c.risk_times))
 expected=c.frozen(CI+'/jev-parity-expected-v1.json');original=c.doc('ci/v2-engineering-evidence-v1/jev-parity-expected-v1.json');need(expected['cases']==original['cases']and expected['limits']==original['limits'],'Jev expected scope changed');products.append(('jev-enforcement-parity',expected,jevrows,c.jev_times))
 controlExpected=c.frozen(CI+'/controls-v1.1.json');controls=c.doc(DATA+'/compiler-controls-v5.json');need(controls['compilerSha256']==sha(c.get(CI+'/compile.py'))and controls['testSha256']==sha(c.get(CI+'/test-controls.py'))and controls['contractSha256']==sha(c.get(CI+'/controls-v1.1.json')),'Controls source mismatch');old.exact_keys(controls['rows'],'id',[x['id']for x in controlExpected['cases']]);need(controls['passed']==controls['total']==19 and controls['skipped']==0 and all(r['passed']is True and r['actual']==e['expected']for r,e in zip(controls['rows'],controlExpected['cases'])),'Controls incomplete')
 for name in ['capture.py','jev-semantics.py','seal-extras.py']:c.get(CI+'/'+name)
 for name in ['risk-recheck.py','jev-e2e-recheck-citation-v1.py','verify.py']:c.get('ci/v2-engineering-evidence-v1/'+name)
 for name in ['optional-recheck.py','run.py']:c.get('ci/npm-optional-contract-v1/'+name)
 c.get('ci/trusted-preparation-v1/recheck-retained-v1.py');attachments=[{'file':name,'sha256':sha(raw)}for name,raw in sorted(c.cache.items())];validate_attachments(attachments,c.cache)
 for name,raw in c.cache.items():need(old.regular(c.read_root,name)==raw,'Input changed during compilation')
 for name,item in c.inventory.items():need(sha(pathlib.Path(name).read_bytes())==item['rawSha256'],'Original changed during compilation')
 need(build(c.source_root)==c.source,'Source changed at end');need(not output.exists(),'Refuse overwrite');output.parent.mkdir(parents=True,exist_ok=True);stage=pathlib.Path(tempfile.mkdtemp(prefix='.citation-proposed-',dir=output.parent))
 try:
  evidence={'schemaVersion':1,'contractId':'pkgxray-2.0-readiness-v1','metrics':[]}
  for metric,expected,rows,times in products:
   start,end=min(times),max(times);expiry=start+datetime.timedelta(days=7);need(expiry>c.now,'Original evidence expired');record={'schemaVersion':1,'metricId':metric,'sourceBuildId':c.source,'runtimeSourceReference':c.evaluation['sourceCommit'],'evidenceKind':'internal-frozen-fixtures','datasetApproved':False,'readinessGateClaim':False,'registrationApproved':False,'observedAt':end.isoformat().replace('+00:00','Z'),'validUntil':expiry.isoformat().replace('+00:00','Z'),'observationWindow':{'start':start.isoformat().replace('+00:00','Z'),'end':end.isoformat().replace('+00:00','Z')},'scope':'Unchanged internal harmless fixture source-refresh only; no independent accuracy, provider quality, global privacy or Socket parity claim','attachments':attachments,'inputSha256':{x['file']:x['sha256']for x in attachments},'rows':rows,'limits':expected['limits']}
   if metric!='jev-enforcement-parity':record['supportingObservations']=support
   raw=(json.dumps(record,indent=2)+'\n').encode();filename=metric+'.json';(stage/filename).write_bytes(raw);evidence['metrics'].append({'id':metric,'artifact':filename,'sha256':sha(raw)})
  (stage/'evidence.json').write_text(json.dumps(evidence,indent=2)+'\n');stage.rename(output)
 finally:
  if stage.exists():shutil.rmtree(stage)
 return {'compiled':True,'registered':False,'ready':False,'sourceBuildId':c.source,'risk':33,'policy':36,'support':468,'jev':126,'attachments':len(attachments)}
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args()
 try:print(json.dumps(compile_proof(a.output.resolve())))
 except Exception as error:print('Source-refresh compilation refused: '+str(error),file=sys.stderr);raise SystemExit(1)

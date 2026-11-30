#!/usr/bin/env python3
"""Compile only frozen internal attribution fixtures; no registration or promotion."""
import pathlib,json,hashlib,datetime,subprocess,re,sys
ROOT=pathlib.Path(__file__).resolve().parents[2]
PREFIX='ci/test-attribution-source-refresh-v1/'
H=lambda b:hashlib.sha256(b).hexdigest()
def need(v,m):
 if not v:raise ValueError(m)
def equal(a,b):return json.dumps(a,sort_keys=True,separators=(',',':'))==json.dumps(b,sort_keys=True,separators=(',',':'))
def integer(v,n):return type(v)is int and v==n
def instant(s):
 need(isinstance(s,str) and re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z',s),'UTC shape')
 return datetime.datetime.fromisoformat(s.replace('Z','+00:00'))
def evaluate(data_root,doc):
 data_root=pathlib.Path(data_root).resolve();cache={}
 def read(name):
  need(isinstance(name,str) and not pathlib.Path(name).is_absolute() and '..' not in pathlib.Path(name).parts,'Unsafe path')
  p=data_root/name;need(p.is_file() and p.resolve()==p.absolute(),'Missing/symlink input '+name)
  b=p.read_bytes();need(len(b)<=8*1024*1024,'Oversize input');cache[name]=b;return b
 def obj(name):return json.loads(read(name))
 need(doc['sourceBuildId']=='04a5fa33fef6f288e7df3c7a21853c4d26038396a53b6055e0b8473b186db747','Wrong frozen build')
 need(doc['componentBuildSha256']=='2dc626ba6488599e31238b70effe18a862bd5503370deea374e719c4bf17f58e','Wrong frozen component')
 for name,sha in doc['files'].items():need(H(read(name))==sha,'Input bytes changed '+name)
 def frozen(name):
  b=read(PREFIX+name+'.json');need(H(b)==read(PREFIX+name+'.sha256').decode().split()[0],'Frozen contract changed');return json.loads(b)
 evaluation=frozen('evaluation-v1');need({'sourceReference':doc['runtimeSourceReference'],'sourceBuildId':doc['sourceBuildId']}in evaluation['runtimeSourceAllowlist'],'Runtime source allowlist');need(doc['componentBuildSha256']==evaluation['componentBuildSha256']and equal(doc['componentFilesSha256'],evaluation['componentFilesSha256']),'Frozen component identity')
 for name,sha in evaluation['adapters'].items():need(H(read(PREFIX+name))==sha,'Frozen adapter changed')
 for name,sha in evaluation['preservedOldInputSha256'].items():need(H(read(PREFIX+name))==sha,'Original expectation bytes changed')
 primary=frozen('contract-v1')['cases']+frozen('supplement-v1.1')['cases'];collector=frozen('collector-support-v1')['cases'];expected=frozen('expected-v1')
 files=doc['componentFilesSha256'];need(len(files)==13 and sorted(files)==sorted(pathlib.Path(x).name for x in frozen('contract-v1')['sourceBaseline']),'Component set')
 need(H(json.dumps(files,separators=(',',':')).encode())==doc['componentBuildSha256'],'Component fingerprint')
 for name,sha in files.items():need(H(read('tools/usage-dashboard/'+name))==sha,'Current component drift')
 need(H(read(PREFIX+'qualify.mjs'))==doc['executorSha256'],'Executor source')
 need(len(doc['cohorts'])==3 and all(type(c['repeat']) is int for c in doc['cohorts']) and [c['repeat'] for c in doc['cohorts']]==[1,2,3],'Repeat population')
 measurements=[];starts=[];ends=[]
 for c in doc['cohorts']:
  label='source04-qualified-'+str(c['repeat']);base='validation/test-attribution-source-refresh-v1/'+label
  need(c['label']==label and c['directory']==base,'Unexpected cohort')
  p=obj(base+'/phases.json');need(p['passed'] is True,'Parent phase contradiction');need(p['label']==label and p['sourceBuildId']==doc['sourceBuildId'] and p['executorSha256']==doc['executorSha256'],'Phase identity')
  need(equal(p['componentFilesSha256'],files) and p['componentBuildSha256']==doc['componentBuildSha256'] and p['componentStable'] is True,'Mixed component')
  need(p['realCredentialsProvided'] is False and p['environmentKeys']==['HOME','LANG','PATH','TMPDIR'],'Credentials/environment')
  begin,end=instant(p['startedAt']),instant(p['completedAt']);need(begin<=end,'Cohort chronology');starts.append(begin);ends.append(end)
  need(len(p['phases'])==3 and [x['id'] for x in p['phases']]==['classifier','collector','support'],'Phase set')
  need(sorted(x.name for x in (data_root/base/'component').iterdir())==sorted(files),'Snapshot file set')
  for name,sha in files.items():need(H(read(base+'/component/'+name))==sha,'Snapshot bytes')
  previous=begin
  for phase,total,contract,runner in [('classifier',26,primary,'run.mjs'),('collector',12,collector,'run-collector-support.mjs'),('support',14,None,None)]:
   x=next(x for x in p['phases'] if x['id']==phase);a,b=instant(x['startedAt']),instant(x['completedAt']);need(previous<=a<=b<=end,'Phase chronology');previous=b
   need(integer(x['exitCode'],0) and x['signal'] is None and x['error'] is None and integer(x['expectedTotal'],total),'Phase failure/count')
   need(x['sourceBefore']==doc['sourceBuildId']==x['sourceAfter'] and x['cwd']==doc['sourceCwd'],'Phase source/cwd')
   cmd=[doc['nodeExecutable'],PREFIX+runner,'--component','tools/usage-dashboard','--label',label+'-'+phase] if runner else [doc['nodeExecutable'],'--test']+['tools/usage-dashboard/'+n+'.test.mjs' for n in ['app','metrics','monitoring','server','testing']]
   need(x['command']==cmd,'Unexpected command')
   out=read(base+'/'+phase+'.stdout');err=read(base+'/'+phase+'.stderr');need(H(out)==x['stdoutSha256'] and H(err)==x['stderrSha256'] and err==b'','Raw output binding')
   if phase=='support':
    for key,val in [('tests',14),('pass',14),('fail',0),('cancelled',0),('skipped',0),('todo',0)]:need(re.findall(r'^ℹ '+key+r' (\d+)$',out.decode(),re.M)==[str(val)],'Support summary '+key)
    continue
   report_path=base+'-'+phase+'/results.json';report=obj(report_path)
   need(report['sourceBuildId']==doc['sourceBuildId'] and report['runnerSha256']==H(read(PREFIX+runner)),'Report source/runner')
   need(a<=instant(report['startedAt'])<=instant(report['completedAt'])<=b,'Report chronology')
   for key,value in [('total',total),('passed',total),('failed',0),('skipped',0),('externalIoAttempts',0)]:need(integer(report[key],value),'Report scalar '+key)
   need(report['component']==str(ROOT/'tools/usage-dashboard'),'Report component path')
   if phase=='classifier':
    need(report['componentBuildSha256']==doc['componentBuildSha256'] and equal(report['componentFilesSha256'],files),'Classifier component')
    need(report['unknownLabelVerified'] is True and report['unclassifiedLabel']=='unknown','Unknown users claim')
    need(report['contractSha256']==H(read(PREFIX+'contract-v1.json')) and report['supplementSha256']==H(read(PREFIX+'supplement-v1.1.json')),'Classifier contracts')
   else:
    need(report['contractSha256']==H(read(PREFIX+'collector-support-v1.json')) and report['componentSha256']==files['monitoring.mjs'],'Collector identity')
    need(report['simulatedNow']=='2026-11-29T21:00:00.000Z','Simulation window')
   rows=report['rows'];need(len(rows)==total and len({v['id'] for v in rows})==total and {v['id'] for v in rows}=={v['id'] for v in contract},'Case membership')
   for row in rows:
    e=next(v for v in contract if v['id']==row['id']);need(equal(row['expected'],e['expected']) and equal(row['actual'],e['expected']) and row['passed'] is True and row['skipped'] is False,'Case outcome')
    if phase=='classifier':need(row['inputUnchanged'] is True and integer(row['ioAttempts'],0),'Case mutation/IO')
    measurements.append({'id':row['id']+'-repeat-'+str(c['repeat']),'family':phase,'repeat':c['repeat'],'fixtureId':row['id'],'expected':row['expected'],'passed':True,'artifact':report_path})
   summary=json.loads(out);need(integer(summary['total'],total) and integer(summary['passed'],total) and integer(summary['failed'],0) and integer(summary['skipped'],0) and integer(summary['externalIoAttempts'],0) and summary['output']==str(ROOT/(base+'-'+phase)),'Command report mismatch')
 need(len(measurements)==114,'Measurement population')
 em={v['id']:v for v in expected['cases']};need(len(em)==114 and {x['id'] for x in measurements}==set(em),'Expected population')
 for x in measurements:need(equal({k:x[k] for k in ['id','family','repeat','fixtureId','expected']},em[x['id']]),'Expected row')
 for name,b in cache.items():need(read(name)==b,'Input changed during compilation')
 return {'sourceBuildId':doc['sourceBuildId'],'runtimeSourceReference':doc['runtimeSourceReference'],'componentSourceReference':evaluation['componentSourceReference'],'componentBuildSha256':doc['componentBuildSha256'],'observedAt':max(ends).isoformat().replace('+00:00','Z'),'validUntil':(min(starts)+datetime.timedelta(days=7)).isoformat().replace('+00:00','Z'),'scope':expected['scope'],'datasetApproved':False,'readinessGateClaim':False,'evidenceKind':'internal-frozen-fixtures','schemaVersion':1,'metricId':'test-attribution','unclassifiedLabel':'unknown','numerator':114,'denominator':114,'support':{'passed':42,'total':42,'skipped':0},'rows':[{**x,'value':1,'skipped':False,'unsupported':False,'group':x['family'],'caseId':x['fixtureId'],'runId':'repeat-'+str(x['repeat'])}for x in measurements],'attachments':[{'file':n,'sha256':H(b)}for n,b in sorted(cache.items())]}
def main():
 need(len(sys.argv)==3,'Usage: compile.py CONTROL_REPORT NEW_OUTPUT_DIRECTORY')
 controlpath=pathlib.Path(sys.argv[1]).resolve();need(controlpath.is_relative_to(ROOT),'Control report outside checkout');initial={str(p.relative_to(ROOT)):p.read_bytes() for p in [controlpath]+[ROOT/PREFIX/n for n in ['compile.py','test-compiler.py','compiler-inputs-v1.json','compiler-inputs-v1.sha256','baseline-bindings-v1.json','baseline-bindings-v1.sha256','compiler-controls-v1.json','compiler-controls-v1.sha256','compiler-controls-v1.1.json','compiler-controls-v1.1.sha256']]}
 p=ROOT/(PREFIX+'compiler-inputs-v1.json');raw=p.read_bytes();need(H(raw)==p.with_suffix('.sha256').read_text().split()[0],'Frozen input manifest changed')
 doc=json.loads(raw);need(subprocess.check_output([doc['nodeExecutable'],'-e','console.log(require("./src/artifact").computeBuildId(process.cwd()))'],cwd=ROOT,text=True,env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C','NODE_OPTIONS':'','NODE_PATH':''}).strip()==doc['sourceBuildId'],'Current core source mismatch')
 record=evaluate(ROOT,doc);now=datetime.datetime.now(datetime.timezone.utc);need(datetime.datetime.fromisoformat(record['observedAt'].replace('Z','+00:00'))<=now<datetime.datetime.fromisoformat(record['validUntil'].replace('Z','+00:00')),'Future/expired measurements');out=pathlib.Path(sys.argv[2]).resolve();need(out.is_relative_to(ROOT) and not out.exists(),'New checkout output required')
 controlpath=pathlib.Path(sys.argv[1]).resolve();need(controlpath.is_relative_to(ROOT),'Control report outside checkout');controls=json.loads(controlpath.read_bytes());cc=json.loads((ROOT/PREFIX/'compiler-controls-v1.json').read_bytes());cc['cases']+=json.loads((ROOT/PREFIX/'compiler-controls-v1.1.json').read_bytes())['cases']
 need(integer(controls['total'],16) and integer(controls['passed'],16) and integer(controls['skipped'],0),'Compiler controls failed')
 need(controls['compilerSha256']==H(pathlib.Path(__file__).read_bytes()) and controls['testSha256']==H((ROOT/PREFIX/'test-compiler.py').read_bytes()) and controls['controlContractSha256']==H((ROOT/PREFIX/'compiler-controls-v1.json').read_bytes()),'Stale compiler controls')
 need(len(controls['rows'])==16 and len({x['id'] for x in controls['rows']})==16,'Control membership')
 for e in cc['cases']:
  x=next(x for x in controls['rows'] if x['id']==e['id']);need(x['fixture']==e['fixture'] and x['expected']==e['expected']==x['actual'] and x['passed'] is True and x['skipped'] is False,'Control outcome')
 baseline=json.loads((ROOT/PREFIX/'baseline-bindings-v1.json').read_bytes());need(H((ROOT/PREFIX/'baseline-bindings-v1.json').read_bytes())==(ROOT/PREFIX/'baseline-bindings-v1.sha256').read_text().split()[0],'Baseline binding changed')
 for n,sha in baseline['files'].items():need(H((ROOT/n).read_bytes())==sha,'Baseline bytes changed');record['attachments'].append({'file':n,'sha256':sha})
 for family,name,total,passed in [('classifier','baseline-final-1',26,13),('collector','collector-original-baseline-v1',12,6)]:
  b=json.loads((ROOT/('validation/test-attribution-v1/'+name+'/results.json')).read_bytes());expected={x['id']:x['expected'] for x in json.loads((ROOT/PREFIX/('collector-support-v1.json' if family=='collector' else 'contract-v1.json')).read_bytes())['cases']}
  if family=='classifier':expected.update({x['id']:x['expected'] for x in json.loads((ROOT/PREFIX/'supplement-v1.1.json').read_bytes())['cases']})
  need(len(b['rows'])==total and {x['id']for x in b['rows']}==set(expected),'Baseline cases');actual=sum(equal(x['actual'],expected[x['id']])for x in b['rows']);need(actual==passed and integer(b['passed'],passed) and integer(b['skipped'],0),'Baseline actual outcomes')
 record['baseline']={'classifier':{'passed':13,'total':26},'collector':{'passed':6,'total':12},'combined':{'passed':19,'total':38},'scope':baseline['scope']}
 record['attachments'].append({'file':str(controlpath.relative_to(ROOT)),'sha256':H(controlpath.read_bytes())})
 for n in ['baseline-bindings-v1.json','baseline-bindings-v1.sha256','test-compiler.py','compiler-controls-v1.json','compiler-controls-v1.sha256']:
  f=ROOT/PREFIX/n;record['attachments'].append({'file':str(f.relative_to(ROOT)),'sha256':H(f.read_bytes())})
 for n in ['compiler-inputs-v1.json','compiler-inputs-v1.sha256','compile.py']:
  f=ROOT/PREFIX/n;record['attachments'].append({'file':str(f.relative_to(ROOT)),'sha256':H(f.read_bytes())})
 record['attachments'] += [{'file':n,'sha256':H(b)}for n,b in initial.items()]
 unique={}
 for x in record['attachments']:
  need(x['file'] not in unique or unique[x['file']]==x['sha256'],'Conflicting attachment');unique[x['file']]=x['sha256']
 record['attachments']=[{'file':n,'sha256':sha}for n,sha in sorted(unique.items())]
 for attachment in record['attachments']:need(H((ROOT/attachment['file']).read_bytes())==attachment['sha256'],'Attachment changed before write')
 need(subprocess.check_output([doc['nodeExecutable'],'-e','console.log(require("./src/artifact").computeBuildId(process.cwd()))'],cwd=ROOT,text=True,env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C','NODE_OPTIONS':'','NODE_PATH':''}).strip()==doc['sourceBuildId'],'Core source changed during compilation')
 out.mkdir();(out/'test-attribution.json').write_text(json.dumps(record,indent=2)+'\n');print(json.dumps({'passed':114,'total':114,'supportPassed':42,'supportTotal':42,'output':str(out),'registered':False}))
if __name__=='__main__':
 try:main()
 except Exception as e:print('Attribution evidence refused: '+str(e),file=sys.stderr);sys.exit(1)

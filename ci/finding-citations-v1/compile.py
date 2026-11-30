#!/usr/bin/env python3
"""Independent retained-evidence compiler. Never executes fixture source."""
import pathlib,json,hashlib,subprocess,datetime,re,sys,os
ROOT=pathlib.Path(__file__).resolve().parents[2];PREFIX='ci/finding-citations-v1/'
BUILD='04a5fa33fef6f288e7df3c7a21853c4d26038396a53b6055e0b8473b186db747';SOURCE='788f360f0c90ce53323c1f0c3e5b6c5eedb5eed7'
H=lambda b:hashlib.sha256(b).hexdigest()
def need(v,m):
 if not v:raise ValueError(m)
def eq(a,b):return json.dumps(a,sort_keys=True,separators=(',',':'))==json.dumps(b,sort_keys=True,separators=(',',':'))
def integer(v,n):return type(v)is int and v==n
def date(s):
 need(type(s)is str,'Timestamp type');d=datetime.datetime.fromisoformat(s.replace('Z','+00:00'));need(d.utcoffset()==datetime.timedelta(0),'UTC required');return d

def build(root,reader=None):
 root=pathlib.Path(root);files=['package.json']
 for prefix in ['src','bin']+(['components/compose/src','components/compose/bin']if(root/'components/compose').exists()else[]):
  for p in sorted((root/prefix).rglob('*')):
   need(not p.is_symlink(),'Source symlink');
   if p.is_file():files.append(str(p.relative_to(root)))
 if(root/'components/compose').exists():files+=['components/compose/package.json','components/compose/LICENSE']
 h=hashlib.sha256()
 for n in sorted(files):
  b=reader(n)if reader else(root/n).read_bytes();h.update((n+'\0'+str(len(b))+'\0').encode());h.update(b)
 return h.hexdigest()

def evaluate(data_root,doc,replay=True):
 root=pathlib.Path(data_root).resolve();cache={}
 def read(n):
  need(type(n)is str and not pathlib.Path(n).is_absolute() and '..'not in pathlib.Path(n).parts,'Unsafe input path');p=root/n;need(p.is_file()and p.resolve()==p.absolute(),'Missing/symlink input '+n);b=p.read_bytes();need(len(b)<16*1024*1024,'Input too large');cache[n]=b;return b
 def obj(n):return json.loads(read(n))
 def frozen(n):
  b=read(PREFIX+n+'.json');need(H(b)==read(PREFIX+n+('.json.sha256'if n in ['population-v1','resolution-rules-v1','unit-declarations-v1']else'.sha256')).decode().split()[0],'Frozen binding changed '+n);return json.loads(b)
 need(doc['sourceBuildId']==BUILD and doc['sourceReference']==SOURCE,'Wrong source binding')
 for n,h in doc['files'].items():need(H(read(n))==h,'Raw bytes changed '+n)
 pop=frozen('population-v1');frozen('resolution-rules-v1');frozen('unit-declarations-v1');expected=frozen('compiler-expected-v1');support=frozen('compiler-support-inputs-v1')
 for n,h in support['files'].items():need(H(read(n))==h,'Host-control dependency drift')
 need(integer(pop['total'],343) and len(pop['cases'])==343 and len({x['id']for x in pop['cases']})==343,'Frozen fixture population')
 ids={x['id']for x in pop['cases']};need(len(doc['runs'])==3 and [r['label']for r in doc['runs']]==['grounded-final-1','grounded-final-2','grounded-final-3'],'Repeat population')
 baseline=obj(doc['baselineDirectory']+'/results.json');need(baseline['sourceBuildId']=='ac673fcc7dd0d4dea4ca82c21461e4a5b31b04b54068b6afc9c51f0002f712cb'and integer(baseline['resolved'],60)and integer(baseline['highFindings'],77),'Historical baseline');need(len(baseline['rows'])==343 and {x['id']for x in baseline['rows']}==ids,'Baseline population')
 starts=[];ends=[];rawrows=[];source_roots=[]
 for run in doc['runs']:
  base=run['directory'];need(base=='validation/finding-citations-v1/'+run['label'],'Run directory');e=obj(base+'/execution.json');r=obj(base+'/results.json');comparison=obj(base+'/comparison.json')
  need(e['sourceReference']==r['sourceReference']==SOURCE and e['sourceBuildId']==r['sourceBuildId']==r['sourceBuildIdAfter']==BUILD and e['sourceStable']is True,'Run source')
  need(integer(e['exit'],0)and integer(e['inetAttempts'],0)and e['networkNoneVerified']is True,'Run execution failure')
  a,b=date(e['hostStartedAt']),date(e['hostCompletedAt']);need(a<=date(r['startedAt'])<=date(r['completedAt'])<=b,'Run chronology');starts.append(a);ends.append(b)
  need(H(read(base+'/results.json'))==e['resultsSha256']and H(read(base+'/stdout.log'))==e['stdoutSha256']and H(read(base+'/stderr.log'))==e['stderrSha256']and read(base+'/stderr.log')==b'','Execution output binding')
  for k,n in [('cases',343),('highFindings',77),('resolved',77),('unresolvable',0),('zeroHighControls',270),('skipped',0)]:need(integer(r[k],n),'Result total '+k)
  need(len(r['rows'])==343 and len({x['id']for x in r['rows']})==343 and {x['id']for x in r['rows']}==ids,'Result cases')
  need(r['populationSha256']==H(read(PREFIX+'population-v1.json')) and r['rulesSha256']==H(read(PREFIX+'resolution-rules-v1.json')),'Result contract')
  need(e['inputFiles']==pop['inputs'],'Execution input population')
  need(e['workRoot']==run['workRoot']and len(set(x['workRoot']for x in doc['runs']))==3,'Distinct captured work roots')
  snap=root/run['snapshot'];need(build(snap/'scanner',lambda n:read(run['snapshot']+'/scanner/'+n))==BUILD,'Snapshot scanner identity');source_roots.append(snap/'scanner')
  for f in pop['inputs']:need(H(read(run['snapshot']+'/inputs/'+f['file']))==f['sha256'],'Snapshot fixture')
  for part in ['scanner','inputs']:
   original=pathlib.Path(run['workRoot'])/part;copy=snap/part;names={str(p.relative_to(copy))for p in copy.rglob('*')if p.is_file()};need(names=={str(p.relative_to(original))for p in original.rglob('*')if p.is_file()},'Original snapshot set unavailable/drift')
   for n in names:need((original/n).is_file()and not(original/n).is_symlink()and (original/n).read_bytes()==read(run['snapshot']+'/'+part+'/'+n),'Original snapshot bytes drift')
  required={'measure.js','resolver.js','projection-proof.js','run.py','population-v1.json','resolution-rules-v1.json','unit-declarations-v1.json'};need(required<=set(e['harnessFilesSha256']),'Missing consumed harness')
  for n,h in e['harnessFilesSha256'].items():need('/'not in n and H(read(PREFIX+n))==h,'Harness source drift')
  wr=e['workRoot'];image='sha256:ee4f9e8732160bd59b9fc5742ab20360b145b5a1d4931c8c0f5cd733f7849bc6';args=['docker','run','--rm','--pull=never','--network','none','--read-only','--user','1000:1000','--cap-drop','ALL','--security-opt','no-new-privileges','--memory','768m','--tmpfs','/tmp:rw,noexec,nosuid,nodev,size=256m,uid=1000,gid=1000,mode=0700','--mount',f'type=bind,source={wr}/scanner,target=/scanner,readonly','--mount',f'type=bind,source={wr}/inputs,target=/inputs,readonly','--mount',f'type=bind,source={ROOT}/ci/finding-citations-v1,target=/harness,readonly','--mount',f'type=bind,source={ROOT/base},target=/output','--env','HOME=/tmp','--env','NODE_OPTIONS=','--env','NODE_PATH=','--env','LANG=C','--entrypoint','/usr/bin/strace',image,'-f','-qq','-e','trace=network,execve','-o','/output/network-exec.trace','/usr/local/bin/node','/harness/measure.js',SOURCE];need(e['args']==args and e['imageId']==image,'Execution command confinement')
  trace=read(base+'/network-exec.trace').decode();need(not re.search(r'\b(?:socket|connect|bind|sendto|sendmsg)\(.*(?:AF_INET6?\b|sin6?_port=)',trace),'Unexpected INET');execs=[x for x in trace.splitlines()if'execve('in x];need(len(execs)==1 and 'execve("/usr/local/bin/node", ["/usr/local/bin/node", "/harness/measure.js"'in execs[0]and execs[0].endswith(' = 0'),'Unexpected process execution')
  for when in ['before','after']:
   status=dict(line.split(':',1)for line in read(base+'/runtime-status.'+when+'.txt').decode().splitlines()if':'in line);need(status['Uid'].split()==['1000']*4 and status['Gid'].split()==['1000']*4 and status['NoNewPrivs'].strip()=='1','Process identity/NNP')
   for k in ['CapInh','CapPrm','CapEff','CapBnd','CapAmb']:need(int(status[k],16)==0,'Process capability')
   mount=[x.split()for x in read(base+'/runtime-mountinfo.'+when+'.txt').decode().splitlines()];
   for target in ['/','/scanner','/inputs','/harness']:
    selected=[x for x in mount if x[4]==target];need(len(selected)==1 and'ro'in selected[0][5].split(','),'Writable/missing protected mount')
  need(len(comparison['rows'])==343 and len({x['id']for x in comparison['rows']})==343 and {x['id']for x in comparison['rows']}==ids,'Comparison cases')
  need(comparison['sourceBuildIds']=={'before':baseline['sourceBuildId'],'after':BUILD},'Comparison source')
  for k,n in [('cases',343),('originalReportsIdentical',343),('existingExplanationsPreserved',343),('highFindings',77),('beforeResolved',60),('afterResolved',77),('zeroHighControls',270),('skipped',0)]:need(integer(comparison[k],n),'Comparison aggregate')
  for row in r['rows']:
   need(row['skipped']is False,'Skipped fixture');item=next(x for x in pop['cases']if x['id']==row['id']);need(row['input']==item['input']and row['cohort']==item['cohort'],'Row identity');rawrows.append(row)
   before=doc['baselineDirectory']+'/cases/'+row['id'];after=base+'/cases/'+row['id'];oldrow=next(x for x in baseline['rows']if x['id']==row['id']);c=next(x for x in comparison['rows']if x['id']==row['id']);need(c['originalReportFieldsIdentical']is True and c['existingExplanationPreserved']is True,'Comparison contradiction');need(integer(c['highFindings'],row['highFindings'])and integer(c['beforeResolved'],oldrow['resolved'])and integer(c['afterResolved'],row['resolved']),'Comparison row counters')
   for key,ext in [('reportSha256','report.json'),('explanationSha256','explanation.md')]:need(c[key]=={'before':H(read(before+'/'+ext)),'after':H(read(after+'/'+ext))},'Comparison artifact binding')
  need(comparison['resultsBindings']==[{'path':doc['baselineOriginal']+'/results.json','sha256':H(read(doc['baselineDirectory']+'/results.json'))},{'path':str(ROOT/base/'results.json'),'sha256':H(read(base+'/results.json'))}],'Comparison raw binding')
 controlsbase='validation/finding-citations-v1/final-source-controls';control=obj(controlsbase+'/execution.json');need(control['sourceCommit']==SOURCE and control['sourceBuildIdBefore']==control['sourceBuildIdAfter']==BUILD and integer(control['exit'],0),'44 focused controls failed')
 need(date(control['hostStartedAt'])<=date(control['hostCompletedAt']),'Control chronology');starts.append(date(control['hostStartedAt']));ends.append(date(control['hostCompletedAt']));controlargs=['node','--test']+[PREFIX+n for n in ['test-origin-controls.js','test-decoder-controls.js','test-helper-escape-controls.js','test-many-flags.js','test-resolver.js']]+['test/browser-parity.test.js','test/v2-credential-flow.test.js'];need(control['args']==controlargs,'Control command')
 stdout=read(controlsbase+'/stdout.log');need(H(stdout)==control['stdoutSha256']and H(read(controlsbase+'/stderr.log'))==control['stderrSha256']and read(controlsbase+'/stderr.log')==b'','Control output')
 for key,n in [('tests',44),('pass',44),('fail',0),('cancelled',0),('skipped',0),('todo',0)]:need(re.findall(r'^ℹ '+key+r' (\d+)$',stdout.decode(),re.M)==[str(n)],'Control summary')
 need(replay,'Full case replay required');command=['/opt/homebrew/Cellar/node/26.8.2/bin/node',str(ROOT/PREFIX/'recheck-cases.js'),str(root)];start=datetime.datetime.now(datetime.timezone.utc).isoformat();run=subprocess.run(command,capture_output=True,env={'PATH':'/usr/bin:/bin','LANG':'C','HOME':'/nonexistent','NODE_OPTIONS':'','NODE_PATH':''});end=datetime.datetime.now(datetime.timezone.utc).isoformat();need(run.returncode==0 and run.stderr==b'','Case replay failed '+run.stderr.decode()[:300]);casecheck=json.loads(run.stdout);need(integer(casecheck['cases'],1029)and integer(casecheck['highFindings'],231)and integer(casecheck['passed'],1029),'Independent case replay population')
 rows=[]
 for case in casecheck['rows']:
  for finding in case['citations']:rows.append({'id':case['id']+'#finding-'+str(finding['findingIndex']),'caseId':case['fixtureId'],'runId':case['runId'],'findingIndex':finding['findingIndex'],'category':finding['category'],'file':finding['file'],'snippetSha256':finding['snippetSha256'],'value':1})
 need(eq(rows,expected['cases']),'Conditional HIGH population drift')
 for n,b in list(cache.items()):need(read(n)==b,'Evidence changed during replay')
 return {'schemaVersion':1,'metricId':'finding-citations','sourceBuildId':BUILD,'sourceReference':SOURCE,'evidenceKind':'internal-frozen-fixtures','observedAt':max(ends).isoformat(),'validUntil':(min(starts)+datetime.timedelta(days=7)).isoformat(),'scope':expected['scope'],'datasetApproved':False,'readinessGateClaim':False,'numerator':231,'denominator':231,'rows':[{**x,'skipped':False,'unsupported':False}for x in rows],'support':{'cases':1029,'passed':1029,'zeroHighControls':810,'hostFocusedControls':44,'skipped':0},'baseline':{'resolved':60,'highFindings':77,'unchangedReports':1029,'unchangedExplanations':1029},'replayExecution':{'command':command,'startedAt':start,'completedAt':end,'exit':run.returncode,'stdoutSha256':H(run.stdout),'stderrSha256':H(run.stderr)},'caseReplay':casecheck,'attachments':[{'file':n,'sha256':H(b)}for n,b in sorted(cache.items())]}

def main():
 need(len(sys.argv)==3,'Usage: compile.py CONTROL_REPORT NEW_OUTPUT_DIRECTORY')
 inputpath=ROOT/PREFIX/'compiler-inputs-v1.json';raw=inputpath.read_bytes();need(H(raw)==inputpath.with_suffix('.sha256').read_text().split()[0],'Frozen inputs changed');doc=json.loads(raw)
 controlpath=pathlib.Path(sys.argv[1]).resolve();out=pathlib.Path(sys.argv[2]).resolve();need(controlpath.is_relative_to(ROOT)and out.is_relative_to(ROOT)and not out.exists(),'Checkout control file and new output required')
 initial={str(p.relative_to(ROOT)):p.read_bytes()for p in [controlpath]+[ROOT/PREFIX/n for n in ['compile.py','recheck-cases.js','control-case.js','test-compiler.py','compiler-inputs-v1.json','compiler-inputs-v1.sha256','compiler-controls-v1.json','compiler-controls-v1.sha256']]}
 need(initial[PREFIX+'compiler-inputs-v1.json']==raw,'Input manifest changed before evaluation');need(build(ROOT)==BUILD,'Current scanner identity mismatch');record=evaluate(ROOT,doc);need(record['caseReplay']['baselineResolved']==180,'Independent historical baseline replay mismatch')
 now=datetime.datetime.now(datetime.timezone.utc);need(date(record['observedAt'])<=now<date(record['validUntil']),'Future/expired observations')
 controls=json.loads(initial[str(controlpath.relative_to(ROOT))]);expected=json.loads((ROOT/PREFIX/'compiler-controls-v1.json').read_bytes());need(integer(controls['total'],20)and integer(controls['passed'],20)and integer(controls['skipped'],0),'Compiler controls failed')
 for field,name in [('compilerSha256','compile.py'),('caseRecheckerSha256','recheck-cases.js'),('caseControlSha256','control-case.js'),('testSha256','test-compiler.py'),('contractSha256','compiler-controls-v1.json')]:need(controls[field]==H(initial[PREFIX+name]),'Stale compiler controls')
 need(len(controls['rows'])==20 and len({x['id']for x in controls['rows']})==20,'Control membership')
 for e in expected['cases']:
  x=next(x for x in controls['rows']if x['id']==e['id']);need(x['fixture']==e['fixture']and x['actual']==x['expected']==e['expected']and x['passed']is True and x['skipped']is False,'Control result')
 for n,b in initial.items():record['attachments'].append({'file':n,'sha256':H(b)})
 unique={}
 for x in record['attachments']:
  need(x['file']not in unique or unique[x['file']]==x['sha256'],'Conflicting attachment');unique[x['file']]=x['sha256']
 record['attachments']=[{'file':n,'sha256':h}for n,h in sorted(unique.items())]
 for x in record['attachments']:need(H((ROOT/x['file']).read_bytes())==x['sha256'],'Attachment changed before write')
 need(build(ROOT)==BUILD,'Scanner changed before write');out.mkdir();bytes_=(json.dumps(record,indent=2)+'\n').encode();(out/'finding-citations.json').write_bytes(bytes_);(out/'evidence.json').write_text(json.dumps({'schemaVersion':1,'contractId':'pkgxray-2.0-readiness-v1','metrics':[{'id':'finding-citations','artifact':'finding-citations.json','sha256':H(bytes_)}]},indent=2)+'\n');print(json.dumps({'resolved':231,'highFindings':231,'supportCases':1029,'zeroHighControls':810,'focusedControls':44,'compilerControls':20,'skipped':0,'registered':False,'attachments':len(record['attachments']),'output':str(out)}))
if __name__=='__main__':
 try:main()
 except Exception as e:print('Citation proof refused: '+str(e),file=sys.stderr);sys.exit(1)

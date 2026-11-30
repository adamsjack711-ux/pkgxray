#!/usr/bin/env python3
"""Validate/retain proposed base8 proof. No source execution, keys or registration."""
import pathlib,json,hashlib,datetime,re,importlib.util,sys,stat
ROOT=pathlib.Path(__file__).resolve().parents[2];HERE=ROOT/'ci/source-base8-v1';H=lambda b:hashlib.sha256(b).hexdigest()
def need(v,m):
 if not v:raise ValueError(m)
def unique(pairs):
 d={}
 for k,v in pairs:need(k not in d,'Duplicate JSON key');d[k]=v
 return d
def parse(b):return json.loads(b,object_pairs_hook=unique)
def safe_bytes(p):
 p=pathlib.Path(p);need(p.is_file()and not p.is_symlink(),'Missing/nonregular public input');b=p.read_bytes();need(len(b)<128*1024*1024,'Public input budget');need(not re.search(rb'-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END',b),'Private key material');return b
def verify_hash(p,h):need(H(safe_bytes(p))==h,'Public input digest mismatch')
def frozen(name):
 p=HERE/(name+'.json');b=safe_bytes(p);need(H(b)==safe_bytes(p.with_suffix('.sha256')).decode().split()[0],'Frozen source evaluation/cases changed');return parse(b)
def actual_sources(evaluation,byte):
 spec=importlib.util.spec_from_file_location('base8_byte_verifier',HERE/'verify.py');module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
 need(module.build_id(pathlib.Path(byte['selectedRuntimeRoot']))==evaluation['candidateBuildId'],'Actual selected runtime differs')
 need(module.build_id(ROOT)==evaluation['storageSourceBuildId'],'Actual storage context differs')
 expected=evaluation['rawReportSha256'];snapshots=byte['sourceSnapshots'];need(len(snapshots)==9 and len({x['report']for x in snapshots})==9,'Source snapshot set')
 for x in snapshots:
  need(x['report']in expected and x['reportSha256']==expected[x['report']]and x['sourceBuildId']==evaluation['candidateBuildId']and x['passed']is True,'Original source binding')
  verify_hash(x['report'],expected[x['report']]);raw=parse(safe_bytes(x['report']));need(module.build_id(pathlib.Path(raw['workRoot'])/'scanner')==evaluation['candidateBuildId'],'Archived source differs')
def directory_check(items):
 for key,expected in items.items():
  if key.startswith(('dir:','walk:')):
   mode,name=key.split(':',1);base=pathlib.Path(name);paths=list(base.rglob('*'))if mode=='walk'else list(base.iterdir());actual=[]
   for p in paths:
    status=p.lstat();actual.append({'name':str(p.relative_to(base))if mode=='walk'else p.name,'kind':'symlink'if stat.S_ISLNK(status.st_mode)else'directory'if stat.S_ISDIR(status.st_mode)else'file'if stat.S_ISREG(status.st_mode)else'other','target':str(p.readlink())if p.is_symlink()else None})
  else:
   paths=list(pathlib.Path(key).iterdir());actual=[]
   for p in paths:
    status=p.lstat();actual.append({'name':p.name,'file':stat.S_ISREG(status.st_mode),'directory':stat.S_ISDIR(status.st_mode),'symlink':stat.S_ISLNK(status.st_mode)})
  need(sorted(actual,key=lambda x:x['name'])==sorted(expected,key=lambda x:x['name']),'Directory readset changed')

def auxiliary_public(evaluation,cache):
 """Retain corroborating raw public traces/boundaries for all438, never keys."""
 def keep(path,required=True):
  path=pathlib.Path(path)
  if not path.exists():need(not required,'Missing corroborating public input');return None
  b=safe_bytes(path);key=str(path.resolve());need(key not in cache or cache[key]==b,'Corroboration input changed');cache[key]=b;return b
 for reportpath,digest in evaluation['rawReportSha256'].items():
  raw=keep(reportpath);need(H(raw)==digest,'Original raw capture changed');report=parse(raw);wr=pathlib.Path(report['workRoot']);optional='operatorVolumes'in report
  for row in report['rows']:
   work=wr/row['id'];stage=row.get('stage',row.get('actualStage'));need(not(work/'LIFECYCLE-RAN').exists(),'Lifecycle marker present');want=row['expected']['buildMarker'];need((work/'BUILD-RAN').exists()==want and(work/'BUILD-INVOKED').exists()==want,'Actual build markers differ')
   for name in (['prepare.trace',stage+'.trace','prepare-process.json',stage+'-process.json','prepare-audit.jsonl',stage+'-audit.jsonl','requests.jsonl','scenario.json']if optional else['network.trace','process.json','audit.jsonl']):keep(work/name,required=not(name=='requests.jsonl'or(stage=='jev'and name=='audit.jsonl')))
   for marker in ['BUILD-RAN','BUILD-INVOKED']:keep(work/marker,False)
   modules=work/'project/node_modules'
   for file in modules.rglob('*'):
    need(not file.is_symlink(),'Unexpected installed symlink')
    if file.is_file():keep(file)
   if row['expected']['installedTree']=='previous-install-unchanged':need(sorted(x.name for x in modules.iterdir())==['PREVIOUS']and keep(modules/'PREVIOUS')==b'previous install sentinel\n','Previous installation changed')
   if optional:
    for phase in set(['prepare',stage]):
     for when in ['before','after']:
      for suffix in ['runtime-status','mountinfo']:keep(work/f'{phase}-{suffix}.{when}.txt')
    for phase in set(['prepare',stage]):
     op=report['operatorVolumes'].get(row['id']+'/'+phase)
     if op:
      for name,sha in op['publicFilesSha256'].items():need(H(keep(pathlib.Path(op['publicSnapshot'])/name))==sha,'Optional public boundary docs changed')
   else:
    for op in report['operatorBoundary']['operations']:
     if op['caseId']!=row['id']:continue
     for name,sha in op['publicFilesSha256'].items():need(H(keep(pathlib.Path(op['publicSnapshot'])/name))==sha,'Public boundary docs changed')
     for when in ['before','after']:
      proofpath=pathlib.Path(op['proofs'][when]['file']);b=keep(proofpath);need(H(b)==op['proofs'][when]['sha256'],'Original boundary proof changed');proof=parse(b);keep(proofpath.with_suffix('.trace'));need(H(keep(work/pathlib.Path(proof['statusFile']).name))==proof['statusSha256'],'Raw status binding');need(H(keep(work/pathlib.Path(proof['mountinfoFile']).name))==proof['mountinfoSha256'],'Raw mounts binding')
 return cache

def validate(bundle):
 bundle=pathlib.Path(bundle);evaluation=frozen('evaluation-v1');records={};cache={};catalog=frozen('catalog-v1');need(H(safe_bytes(HERE/'catalog-v1.json'))==evaluation['populationCatalogSha256'],'Same146ledger required')
 def read(p):
  p=pathlib.Path(p).resolve();b=safe_bytes(p);need(str(p)not in cache or cache[str(p)]==b,'Input changed');cache[str(p)]=b;return parse(b)
 for group in ['six','two']:
  index=read(bundle/(group+'-v1')/'evidence.json')
  for item in index['metrics']:
   need(item['id']not in records,'Duplicate metric');path=bundle/(group+'-v1')/item['artifact'];r=read(path);need(H(cache[str(path.resolve())])==item['sha256'],'Record digest');need(r['sourceBuildId']==evaluation['candidateBuildId']and r['datasetApproved']is False and r['readinessGateClaim']is False,'Source or approval claim');need(pathlib.Path(r['storageRoot'])==ROOT and r['storageSourceBuildId']==evaluation['storageSourceBuildId']and r['selectedRuntimeRoot']in evaluation['runtimeRootsAllowed'],'Explicit source topology');expected=frozen(item['id']+'-expected-v1')['cases'];
   if item['id']in evaluation['originalSixMetricPopulations']:
    original=evaluation['originalSixMetricPopulations'][item['id']];verify_hash(ROOT/original['file'],original['sha256']);need(expected==parse(safe_bytes(ROOT/original['file']))['cases'],'Original six-metric population changed')
   else:need(expected==parse(safe_bytes(ROOT/'ci/v2-engineering-evidence-v1'/(item['id']+'-expected-v1.json')))['cases'],'Original inventory/trust population changed')
   now=datetime.datetime.now(datetime.timezone.utc);at=datetime.datetime.fromisoformat(r['observedAt'].replace('Z','+00:00'));expiry=datetime.datetime.fromisoformat(r['validUntil'].replace('Z','+00:00'));need(at<=now<expiry and at<expiry,'Original observations stale/future');need(len(r['rows'])==len(expected)and len({x['id']for x in r['rows']})==len(expected),'Metric population');by={x['id']:x for x in r['rows']}
   for e in expected:
    x=by[e['id']];need(all(x.get(k)==v for k,v in e.items()),'Expected case attributes');need(x['skipped']is False and type(x['value'])is int and x['value']==(1 if item['id']in ['approved-installs','audit-reasons','inventory-coverage','trust-tampering-rejection']else 0),'Metric outcome')
   records[item['id']]=r
 need(set(records)=={'unauthorized-installs','approved-installs','audit-reasons','offline-network-attempts','protected-lifecycle-executions','required-hosted-calls-offline','inventory-coverage','trust-tampering-rejection'},'Exact8metrics required')
 byte=read(bundle/'byte-recheck-v1.json');need(byte['sourceBuildId']==evaluation['candidateBuildId']and byte['storageSourceBuildId']==evaluation['storageSourceBuildId']and byte['selectedRuntimeRoot']in evaluation['runtimeRootsAllowed'],'Byte source topology');need(byte['inventory']=={'passed':186,'total':186,'uniqueScenarios':62}and byte['trust']=={'passed':120,'total':120,'uniqueScenarios':40},'Byte coverage');need(byte['signatures']=={'mathematicallyValid':282,'mathematicallyInvalid':9,'checks':291},'Signature coverage');need(type(byte['skipped'])is int and byte['skipped']==0 and len(byte['rows'])==306 and len({x['id']for x in byte['rows']})==306 and all(x['passed']is True for x in byte['rows']),'Byte rows')
 actual_sources(evaluation,byte);auxiliary_public(evaluation,cache)
 for sub in ['byte-readset-v1','six-readset-v1','two-readset-v1']:
  inv=read(bundle/sub/'readset.json');need(inv['privateKeysRead']is False,'Private input claim')
  for item in inv['files']:
   origin=pathlib.Path(item['originalPath']);snapshot=pathlib.Path(item['snapshot']);need(H(safe_bytes(origin))==item['sha256']and H(safe_bytes(snapshot))==item['sha256'],'Actual public readset bytes changed');cache[str(origin.resolve())]=safe_bytes(origin);cache[str(snapshot.resolve())]=safe_bytes(snapshot)
  directory_check(inv['directories'])
 need(all(H(safe_bytes(p))==H(b)for p,b in cache.items()),'Material readset changed at end');actual_sources(evaluation,byte)
 return records,cache,byte

def validate_execution(execution,bundle,reader=safe_bytes):
 bundle=pathlib.Path(bundle).resolve();plan=frozen('command-plan-v1');need(H(safe_bytes(HERE/'capture.py'))==plan['wrapperSha256'],'Current wrapper differs from frozen plan');need(execution['passed']is True and len(execution['commands'])==len(plan['commands'])==3,'Actual command population');cache={}
 for command,expected in zip(execution['commands'],plan['commands']):
  argv=[x.replace('{bundle}',str(bundle))for x in expected['argv']];need(command['label']==expected['label']and command['command']==argv and command['cwd']==expected['cwd']==str(ROOT),'Actual command labels/argv/cwd differ');need(type(command['exitCode'])is int and command['exitCode']==0,'Actual command failed');need(command['realCredentialsProvided']is False and command['environmentKeys']==['HOME','LANG','PATH','TMPDIR'],'Actual command environment');need(datetime.datetime.fromisoformat(command['startedAt'])<=datetime.datetime.fromisoformat(command['completedAt'])<=datetime.datetime.now(datetime.timezone.utc),'Actual command chronology')
  for source in expected['requiredSources']:
   p=HERE/source;b=safe_bytes(p);need(source in command['sourceFilesSha256']and command['sourceFilesSha256'][source]==H(b),'Consumed wrapper/program source changed');cache[str(p.resolve())]=b
  for suffix in ['stdout','stderr']:
   p=bundle/(command['label']+'.'+suffix);b=reader(p);need(H(b)==command[suffix+'Sha256'],'Actual command log bytes changed');cache[str(p.resolve())]=b
 for p in [HERE/'command-plan-v1.json',HERE/'command-plan-v1.sha256']:cache[str(p.resolve())]=safe_bytes(p)
 return cache

def publish(bundle,controls,output):
 bundle=pathlib.Path(bundle).resolve();output=pathlib.Path(output).resolve();need(output.is_relative_to(ROOT)and not output.exists(),'Fresh checkout output');r,cache,byte=validate(bundle);controls=pathlib.Path(controls).resolve();c=parse(safe_bytes(controls));contract=frozen('compiler-controls-v1');contract['cases']+=frozen('compiler-controls-v1.1')['cases'];need(type(c['passed'])is int and c['passed']==19 and type(c['total'])is int and c['total']==19 and c['skipped']==0,'Compiler controls');need(c['publisherSha256']==H(safe_bytes(HERE/'publish.py'))and c['testSha256']==H(safe_bytes(HERE/'test-controls.py')),'Control source changed');need(len(c['rows'])==19 and len({x['id']for x in c['rows']})==19,'Control set')
 for e in contract['cases']:
  x=next(x for x in c['rows']if x['id']==e['id']);need(x['actual']==x['expected']==e['expected']and x['passed']is True,'Control result')
 for p in list(HERE.iterdir())+[controls,bundle/'executions.json']:
  if p.is_file()and not p.is_symlink():cache[str(p.resolve())]=safe_bytes(p)
 execution=parse(cache[str((bundle/'executions.json').resolve())]);need(execution['passed']is True and len(execution['commands'])==3 and all(type(x['exitCode'])is int and x['exitCode']==0 for x in execution['commands']),'Actual commands incomplete')
 cache.update(validate_execution(execution,bundle))
 for command in execution['commands']:
  need(command['runtimeSourceBefore']==command['runtimeSourceAfter']==byte['sourceBuildId']and command['storageSourceBefore']==command['storageSourceAfter']==byte['storageSourceBuildId'],'Command source context')
  need(datetime.datetime.fromisoformat(command['startedAt'])<=datetime.datetime.fromisoformat(command['completedAt']),'Actual command chronology')
  # Non-consumed publisher/control code was observed by the wrapper but is
  # not retroactively treated as executed byte-check/compiler dependencies.
  for name,h in command['outputHashes'].items():verify_hash(bundle/name,h)
 for original in [ROOT/'scripts/collect-v2-bundle-evidence.mjs',ROOT/'scripts/v2-evidence-bindings.mjs',ROOT/'scripts/v2-boundary-evidence.mjs',ROOT/'ci/v2-engineering-evidence-v1/verify.py',ROOT/'ci/v2-engineering-evidence-v1/compile.mjs']:cache[str(original.resolve())]=safe_bytes(original)
 output.mkdir();(output/'.gitattributes').write_text('* -text\n');snap=output/'public-snapshots';snap.mkdir();attachments={};public=[]
 for path,b in sorted(cache.items()):
  h=H(b);p=snap/(h+'.snapshot')
  if p.exists():need(p.read_bytes()==b,'Snapshot collision')
  else:p.write_bytes(b)
  name=str(p.relative_to(ROOT));attachments[name]=h;public.append({'originalPath':path,'snapshot':name,'sha256':h,'bytes':len(b)})
 inventory={'schemaVersion':1,'storageRoot':str(ROOT),'selectedRuntimeRoot':byte['selectedRuntimeRoot'],'sourceBuildId':byte['sourceBuildId'],'snapshotMeaning':'Byte copies only; original absolute STABLE capture/check/sourceSnapshot paths are unchanged, not reinterpreted as new captures.','files':public};ip=output/'public-readset.json';b=(json.dumps(inventory,indent=2)+'\n').encode();ip.write_bytes(b);attachments[str(ip.relative_to(ROOT))]=H(b)
 for p,b in cache.items():need(safe_bytes(p)==b,'Input changed during publication')
 actual_sources(parse(safe_bytes(HERE/'evaluation-v1.json')),byte)
 index={'schemaVersion':1,'contractId':'pkgxray-2.0-readiness-v1','metrics':[]}
 for metric,record in r.items():
  record={**record,'datasetApproved':False,'readinessGateClaim':False,'storageRoot':str(ROOT),'selectedRuntimeRoot':byte['selectedRuntimeRoot'],'publicReadset':str(ip.relative_to(ROOT)),'attachments':[{'file':n,'sha256':h}for n,h in sorted(attachments.items())]};p=output/(metric+'.json');b=(json.dumps(record,indent=2)+'\n').encode();p.write_bytes(b);index['metrics'].append({'id':metric,'artifact':p.name,'sha256':H(b)})
 (output/'evidence.json').write_text(json.dumps(index,indent=2)+'\n');return len(public),len(attachments)
if __name__=='__main__':
 try:print(json.dumps({'publicInputs':publish(*sys.argv[1:])[0],'registered':False}))
 except Exception as e:print('Base8 publication refused: '+str(e),file=sys.stderr);raise SystemExit(1)

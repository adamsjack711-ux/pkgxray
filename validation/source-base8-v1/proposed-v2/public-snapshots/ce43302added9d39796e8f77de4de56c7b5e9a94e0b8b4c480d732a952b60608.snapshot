#!/usr/bin/env python3
"""Copied metadata/snapshot controls; never mutates original retained data."""
import pathlib,json,importlib.util,tempfile,shutil,copy,datetime,sys
ROOT=pathlib.Path(__file__).resolve().parents[2];HERE=ROOT/'ci/source-base8-v1'
spec=importlib.util.spec_from_file_location('publisher',HERE/'publish.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);contract=m.frozen('compiler-controls-v1');source=ROOT/'validation/source-base8-v1';rows=[]
contract['cases']+=m.frozen('compiler-controls-v1.1')['cases']
for case in contract['cases']:
 variant=case['variant'];reason=None
 with tempfile.TemporaryDirectory(prefix='base8-public-control-')as temp:
  t=pathlib.Path(temp).resolve()
  for name in ['six-v1','two-v1']:
   shutil.copytree(source/name,t/name)
  shutil.copyfile(source/'byte-recheck-v1.json',t/'byte-recheck-v1.json')
  for name in ['byte-readset-v1','six-readset-v1','two-readset-v1']:
   (t/name).mkdir();shutil.copyfile(source/name/'readset.json',t/name/'readset.json')
  def load(p):return json.loads(p.read_bytes())
  def write(p,d):p.write_text(json.dumps(d))
  def record(metric,fn):
   group='two-v1'if metric in ['inventory-coverage','trust-tampering-rejection']else'six-v1';p=t/group/(metric+'.json');d=load(p);fn(d);write(p,d);index=t/group/'evidence.json';i=load(index)
   for x in i['metrics']:
    if x['id']==metric:x['sha256']=m.H(p.read_bytes())
   write(index,i)
  if variant=='storage-as-runtime':record('inventory-coverage',lambda d:d.update(selectedRuntimeRoot=str(ROOT)))
  elif variant=='wrong-source-evaluation':record('inventory-coverage',lambda d:d.update(sourceBuildId='0'*64))
  elif variant=='missing-case':record('unauthorized-installs',lambda d:d['rows'].pop())
  elif variant=='duplicate-snapshot':
   p=t/'byte-recheck-v1.json';d=load(p);d['sourceSnapshots'][1]=copy.deepcopy(d['sourceSnapshots'][0]);write(p,d)
  elif variant=='wrong-report-sha':
   p=t/'byte-recheck-v1.json';d=load(p);d['sourceSnapshots'][0]['reportSha256']='0'*64;write(p,d)
  elif variant in ['provisional-boundary','missing-required-check','optional-reason','hidden-skip']:
   # Mutate a copied corroboration artifact and its readset descriptor only;
   # actual original captures/checks remain untouched and must disagree.
   p=t/('two-readset-v1'if variant=='optional-reason'else'six-readset-v1')/'readset.json';d=load(p);entry=next(x for x in d['files']if ('boundary-independent.json'if variant in ['provisional-boundary','missing-required-check']else'optional.json'if variant=='optional-reason'else'legacy-independent.json')in x['originalPath']);copyfile=t/'changed-corroboration.json';content=json.loads(pathlib.Path(entry['snapshot']).read_bytes())
   if variant=='provisional-boundary':content['passed']=0
   elif variant=='missing-required-check':content['rows'][0]['checks'].pop(next(iter(content['rows'][0]['checks'])))
   elif variant=='optional-reason':content['rows'][0]['reason']='INERT_WRONG_REASON'
   else:content['rows'][0]['skipped']=True
   write(copyfile,content);entry['snapshot']=str(copyfile);entry['sha256']=m.H(copyfile.read_bytes());write(p,d)
  elif variant=='signature-failure':
   p=t/'byte-recheck-v1.json';d=load(p);d['signatures']['mathematicallyValid']-=1;write(p,d)
  elif variant in ['installed-bytes','missing-public-input','end-reread']:
   p=t/'byte-readset-v1/readset.json';d=load(p);entry=next(x for x in d['files']if '/node_modules/'in x['originalPath']and x['originalPath'].endswith('.js'));copyfile=t/'installed-copy.snapshot';shutil.copyfile(entry['snapshot'],copyfile);entry['snapshot']=str(copyfile);write(p,d)
   if variant=='missing-public-input':copyfile.unlink()
   else:copyfile.write_bytes(copyfile.read_bytes()+b'\n// inert altered bytes\n')
  if variant in ['changed-stdout','wrong-command','wrong-cwd','wrong-wrapper-sha']:
   original=ROOT/'validation/source-base8-v1/qualified-run-v1';execution=load(original/'executions.json');logs={}
   for label in ['byte','six','two']:
    for ext in ['stdout','stderr']:logs[str(original/(label+'.'+ext))]=(original/(label+'.'+ext)).read_bytes()
   if variant=='changed-stdout':logs[str(original/'byte.stdout')]=b'INERT_CHANGED_LOG\n'
   elif variant=='wrong-command':execution['commands'][0]['command'].append('--INERT_UNAPPROVED')
   elif variant=='wrong-cwd':execution['commands'][0]['cwd']=str(t)
   else:execution['commands'][0]['sourceFilesSha256'].pop('capture.py')
   try:m.validate_execution(execution,original,lambda p:logs[str(p)]);actual='accept'
   except Exception as e:actual='reject';reason=str(e)
  elif variant=='private-key-material':
   p=t/'inert-private-marker';p.write_bytes(b'-----BEGIN PRIVATE KEY-----\nQUFBQUFB\n-----END PRIVATE KEY-----\n')
   try:m.safe_bytes(p);actual='accept'
   except Exception as e:actual='reject';reason=str(e)
  else:
   try:m.validate(t);actual='accept'
   except Exception as e:actual='reject';reason=str(e)
  rows.append({'id':case['id'],'variant':variant,'expected':case['expected'],'actual':actual,'passed':actual==case['expected'],'skipped':False,'reason':reason})
r={'schemaVersion':1,'scope':contract['scope'],'executedAt':datetime.datetime.now(datetime.timezone.utc).isoformat(),'publisherSha256':m.H((HERE/'publish.py').read_bytes()),'testSha256':m.H(pathlib.Path(__file__).read_bytes()),'contractSha256':m.H((HERE/'compiler-controls-v1.json').read_bytes()),'passed':sum(x['passed']for x in rows),'total':len(rows),'skipped':0,'rows':rows};p=pathlib.Path(sys.argv[1]);assert not p.exists();p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(r,indent=2)+'\n');print(json.dumps({'passed':r['passed'],'total':r['total'],'skipped':0}));raise SystemExit(0 if r['passed']==r['total']else 1)

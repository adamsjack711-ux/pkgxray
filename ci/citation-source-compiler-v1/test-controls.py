#!/usr/bin/env python3
"""Frozen copied-byte and semantic compiler controls; never install/execute fixtures."""
import copy,datetime,hashlib,importlib.util,json,os,pathlib,shutil,tempfile
ROOT=pathlib.Path(__file__).resolve().parents[2];CI=ROOT/'ci/citation-source-compiler-v1';OUT=ROOT/'validation/citation-source-compiler-v1'
spec=importlib.util.spec_from_file_location('compiler',CI/'compile.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
expected=json.loads((CI/'controls-v1.1.json').read_bytes());rows=[];baseline=None
utc=lambda:datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z')
def swap(p,data):
 if p.exists():p.unlink()
 if data is not None:p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data)
def attempt(case,action,method):
 start=utc();actual='accept';error=None
 try:action()
 except Exception as e:actual='refuse'if isinstance(e,(m.old.Refused,m.jev.Refused,FileNotFoundError))else'unexpected-error';error=type(e).__name__+': '+str(e)
 row={'id':case['id'],'expected':case['expected'],'actual':actual,'passed':actual==case['expected'],'skipped':False,'method':method,'storedPassFlagsChanged':False,'startedAt':start,'completedAt':utc(),'diagnostic':error};rows.append(row);print(json.dumps(row),flush=True)
 return row
with tempfile.TemporaryDirectory(prefix='citation-compiler-controls-')as temp:
 overlay=pathlib.Path(temp)/'overlay';overlay.mkdir()
 inputs=json.loads((CI/'inputs-v2.json').read_bytes());paths={x['file']for x in inputs['files']}
 paths.update(str(p.relative_to(ROOT))for p in CI.iterdir()if p.is_file())
 for name in paths:
  p=overlay/name;p.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(ROOT/name,p)
 def positive():
  global baseline
  baseline=m.Compiler();baseline.verify(replay=True)
 attempt(expected['cases'][0],positive,'Full source/input/semantic and independently replayed positive control')
 assert rows[-1]['passed'],'Positive failure is not an expected negative'
 # The clean disposable copy must also pass before any mutation can be credited.
 for name,raw in baseline.cache.items():
  p=overlay/name
  if not p.exists():p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw)
 m.Compiler(overlay=overlay).verify(replay=False)
 inventory=list(baseline.inventory.values())
 def payload(predicate):return next(x['file']for x in inventory if predicate(x['original']))
 targets={'SOURCE':payload(lambda p:'/src/auditor.js'in p),'EVIDENCE':payload(lambda p:p.endswith('/evidence.json')),'ARCHIVE':payload(lambda p:p.endswith('.tgz'))}
 for case in expected['cases'][1:7]:
  kind=case['id'].split('-',1)[1];name=targets[kind];path=overlay/name;original=path.read_bytes();swap(path,None if case['id'].startswith('MISSING')else b'altered public bytes\n'+original)
  attempt(case,lambda:m.Compiler(overlay=overlay).verify(replay=False),'Disposable exact copied sealed payload; original public files and stored pass flags unchanged')
  swap(path,original)
 summary=json.loads((ROOT/'validation/citation-source-rechecks-v1/citation-source-support/summary.json').read_bytes());execution=copy.deepcopy(summary['executions'][0]);ctx=m.Compiler();ctx.now=datetime.datetime.now(datetime.timezone.utc)
 attempt(expected['cases'][7],lambda:ctx.time(None,execution['completedAt']),'Copied execution UTC omitted; all pass flags unchanged')
 attempt(expected['cases'][8],lambda:ctx.time('2099-01-01T00:00:00.000Z',execution['completedAt']),'Copied execution UTC contradicts original end; all pass flags unchanged')
 ledger=json.loads((ROOT/'ci/v2-engineering-evidence-v1/risk-policy-catalog-v1.json').read_bytes());entry=next(c for c in ledger['cases']if c['suite']=='raw'and c['contract'].endswith('/contract.json'));raw=json.loads((ROOT/'validation/citation-source-rechecks-v1/citation-source-support/citation-source-raw-1.stdout').read_bytes());row=copy.deepcopy(raw['rows'][0]);assert row['passed']is True;row['actual']['reason']='INERT_WRONG_REASON'
 attempt(expected['cases'][9],lambda:m.old.check_row(entry,row),'Copied actual decision reason contradicts unchanged frozen expected reason; passed remains true')
 attachments=[{'file':name,'sha256':m.sha(value)}for name,value in sorted(baseline.cache.items())]
 attempt(expected['cases'][10],lambda:m.validate_attachments(copy.deepcopy(attachments[1:]),baseline.cache),'Copied real attachment ledger omits one required file')
 altered=copy.deepcopy(attachments);altered[0]['sha256']='0'*64
 attempt(expected['cases'][11],lambda:m.validate_attachments(altered,baseline.cache),'Copied real attachment ledger changes one required digest')
 attempt(expected['cases'][12],lambda:m.old.exact_keys(copy.deepcopy(raw['rows'][:-1]),'id',[c['sourceCaseId']for c in ledger['cases']if c['suite']=='raw'and c['contract']==entry['contract']]),'Copied mandatory raw rows omit one case while remaining passed flags stay true')
 row=copy.deepcopy(raw['rows'][0]);row['filesystemPass']=False;assert row['passed']is True
 attempt(expected['cases'][13],lambda:m.old.check_row(entry,row),'Copied filesystem assertion false while aggregate passed remains true')
 for case,source in [(expected['cases'][14],'0'*64),(expected['cases'][15],'ac673fcc7dd0d4dea4ca82c21461e4a5b31b04b54068b6afc9c51f0002f712cb')]:
  name='ci/citation-source-compiler-v1/evaluation-v1.json';path=overlay/name;original=path.read_bytes();oldsha=(overlay/(name+'.sha256')).read_bytes();doc=json.loads(original);doc['sourceBuildId']=source
  if case['id']=='OLD-SOURCE-EVALUATION':doc['sourceCommit']='73241f89d1ad289234dac6042a7afd4802035036'
  data=(json.dumps(doc,indent=2)+'\n').encode();swap(path,data);swap(overlay/(name+'.sha256'),(hashlib.sha256(data).hexdigest()+'  evaluation-v1.json\n').encode())
  attempt(case,lambda:m.Compiler(overlay=overlay).verify(replay=False),'Copied evaluation and matching sidecar still contradict independently computed selected source')
  swap(path,original);swap(overlay/(name+'.sha256'),oldsha)
 catalogues=[baseline.doc(n)for n in baseline.inputs['readCatalogs']]
 missing=copy.deepcopy(baseline.inputs);missing['readCatalogs']=missing['readCatalogs'][:-1]
 attempt(expected['cases'][16],lambda:baseline.validate_plan(missing,catalogues[:-1]),'Copied mandatory independent catalog population omitted; pass flags stay true')
 wrong=copy.deepcopy(catalogues);wrong[1]['command'][0]='inert-unknown-checker.py'
 attempt(expected['cases'][17],lambda:baseline.validate_plan(baseline.inputs,wrong),'Copied checker command replaced while proof pass flags stay true')
 name='ci/citation-source-compiler-v1/evaluation-v1.json';path=overlay/name;original=path.read_bytes();oldsha=(overlay/(name+'.sha256')).read_bytes();doc=json.loads(original);doc['sourceCommit']='0'*40;data=(json.dumps(doc,indent=2)+'\n').encode();swap(path,data);swap(overlay/(name+'.sha256'),(hashlib.sha256(data).hexdigest()+'  evaluation-v1.json\n').encode())
 attempt(expected['cases'][18],lambda:m.Compiler(overlay=overlay).verify(replay=False),'Copied source commit alone falsified while valid current BID and all pass flags remain')
 swap(path,original);swap(overlay/(name+'.sha256'),oldsha)
result={'schemaVersion':1,'scope':'New compiler integrity/semantic controls; not detection accuracy, arbitrary provider quality or extra acceptance installs','sourceBuildId':expected['sourceBuildId'],'compilerSha256':m.sha((CI/'compile.py').read_bytes()),'testSha256':m.sha(pathlib.Path(__file__).read_bytes()),'contractSha256':m.sha((CI/'controls-v1.1.json').read_bytes()),'passed':sum(r['passed']for r in rows),'total':len(rows),'skipped':0,'rows':rows};path=OUT/'compiler-controls-v5.json';assert not path.exists();path.write_text(json.dumps(result,indent=2)+'\n');assert result['passed']==result['total']==19

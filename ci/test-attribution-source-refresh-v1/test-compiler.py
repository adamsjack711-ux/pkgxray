#!/usr/bin/env python3
"""Copied-input semantic controls; frozen input digest remains production-required.
For controls ONLY the copied file table is rehashed after mutation, ensuring the
semantic verifier rejects contradictions even beyond raw-SHA protection.
"""
import importlib.util,pathlib,json,tempfile,shutil,sys,copy,datetime
ROOT=pathlib.Path(__file__).resolve().parents[2];PREFIX='ci/test-attribution-source-refresh-v1/'
spec=importlib.util.spec_from_file_location('compiler',ROOT/PREFIX/'compile.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
doc=json.loads((ROOT/PREFIX/'compiler-inputs-v1.json').read_text());contract=json.loads((ROOT/PREFIX/'compiler-controls-v1.json').read_text());rows=[]
contract['cases']+=json.loads((ROOT/PREFIX/'compiler-controls-v1.1.json').read_text())['cases']
for case in contract['cases']:
 with tempfile.TemporaryDirectory(prefix='pkgxray-attribution-control-') as folder:
  root=pathlib.Path(folder);d=copy.deepcopy(doc)
  for name in set(doc['files'])|{PREFIX+'expected-v1.json',PREFIX+'expected-v1.sha256'}:
   p=root/name;p.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(ROOT/('validation/test-attribution-source-refresh-v1/source04-qualified-1/component/'+pathlib.Path(name).name if name.startswith('tools/usage-dashboard/') else name),p)
  base='validation/test-attribution-source-refresh-v1/source04-qualified-1';primary=base+'-classifier/results.json';collector=base+'-collector/results.json';phase=base+'/phases.json'
  def change(name,fn):
   p=root/name;o=json.loads(p.read_text());fn(o);p.write_text(json.dumps(o));d['files'][name]=m.H(p.read_bytes())
  fixture=case['fixture']
  if fixture=='missing-case':change(primary,lambda o:o['rows'].pop())
  elif fixture=='duplicate-case':change(primary,lambda o:o['rows'][1].update(id=o['rows'][0]['id']))
  elif fixture=='extra-case':change(primary,lambda o:o['rows'].append({**o['rows'][0],'id':'UNEXPECTED'}))
  elif fixture=='forged-actual':change(primary,lambda o:o['rows'][0]['actual'].update(requests=999))
  elif fixture=='invalid-adapter':
   p=root/collector;p.write_bytes((ROOT/'validation/test-attribution-v1/collector-baseline-v1/results.json').read_bytes());d['files'][collector]=m.H(p.read_bytes())
  elif fixture=='mixed-component':change(phase,lambda o:o.update(componentBuildSha256='0'*64))
  elif fixture=='parent-failed':change(phase,lambda o:o.update(passed=False))
  elif fixture=='wrong-build':change(primary,lambda o:o.update(sourceBuildId='0'*64))
  elif fixture=='changed-contract':change(primary,lambda o:o.update(contractSha256='0'*64))
  elif fixture=='external-io':change(primary,lambda o:o.update(externalIoAttempts=1))
  elif fixture=='support-exit':change(phase,lambda o:o['phases'][2].update(exitCode=1))
  elif fixture=='support-output':
   p=root/(base+'/support.stdout');p.write_bytes(p.read_bytes()+b'INERT_ALTERATION');d['files'][base+'/support.stdout']=m.H(p.read_bytes())
  elif fixture=='missing-attachment':(root/primary).unlink()
  elif fixture=='fake-completeness':change(collector,lambda o:next(x for x in o['rows'] if x['id']=='ATTR-C007')['actual'].update(complete=True))
  elif fixture=='stale-phase-time':change(phase,lambda o:o['phases'][0].update(completedAt='2026-11-01T00:00:00.000Z'))
  elif fixture!='valid':raise ValueError('Unknown frozen control')
  try:m.evaluate(root,d);actual='accept';reason=None
  except Exception as e:actual='reject';reason=str(e)
  rows.append({'id':case['id'],'fixture':fixture,'expected':case['expected'],'actual':actual,'passed':actual==case['expected'],'reason':reason,'skipped':False})
report={'schemaVersion':1,'scope':contract['scope'],'executedAt':datetime.datetime.now(datetime.timezone.utc).isoformat(),'controlContractSha256':m.H((ROOT/PREFIX/'compiler-controls-v1.json').read_bytes()),'compilerSha256':m.H((ROOT/PREFIX/'compile.py').read_bytes()),'testSha256':m.H(pathlib.Path(__file__).read_bytes()),'copiedInputsRehashedToExerciseSemantics':True,'total':len(rows),'passed':sum(x['passed'] for x in rows),'skipped':0,'rows':rows}
need=pathlib.Path(sys.argv[1]);assert not need.exists();need.parent.mkdir(parents=True,exist_ok=True);need.write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({'passed':report['passed'],'total':report['total'],'skipped':0}));sys.exit(0 if report['passed']==report['total'] else 1)

#!/usr/bin/env python3
"""Frozen copied-data controls; originals never mutated. Rehash copies to exercise semantics."""
import pathlib,json,importlib.util,copy,tempfile,shutil,subprocess,datetime,sys
ROOT=pathlib.Path(__file__).resolve().parents[2];P='ci/finding-citations-v1/'
spec=importlib.util.spec_from_file_location('compiler',ROOT/P/'compile.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
doc=json.loads((ROOT/P/'compiler-inputs-v1.json').read_bytes());contract=json.loads((ROOT/P/'compiler-controls-v1.json').read_bytes());support=json.loads((ROOT/P/'compiler-support-inputs-v1.json').read_bytes());rows=[]
for case in contract['cases']:
 f=case['fixture'];reason=None
 if f in ['false-resolved','origin-hash','origin-span','origin-operation','source-finding','metadata-type']:
  p=subprocess.run(['/opt/homebrew/Cellar/node/26.8.2/bin/node',str(ROOT/P/'control-case.js'),f],capture_output=True,env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C','NODE_OPTIONS':'','NODE_PATH':''});assert p.returncode==0,p.stderr;value=json.loads(p.stdout);actual=value['actual'];reason='In-memory independent case-proof replay: '+value['caseId']
 else:
  with tempfile.TemporaryDirectory(prefix='pkgxray-citation-controls-')as folder:
   root=pathlib.Path(folder);d=copy.deepcopy(doc)
   names=set(doc['files'])|set(support['files'])|{P+n for n in ['compiler-expected-v1.json','compiler-expected-v1.sha256','compiler-support-inputs-v1.json','compiler-support-inputs-v1.sha256','compiler-inputs-v1.json','compiler-inputs-v1.sha256']}
   for name in names:
    p=root/name;p.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(ROOT/name,p)
   base=doc['runs'][0]['directory'];results=base+'/results.json';execution=base+'/execution.json'
   def change(name,fn):
    p=root/name;o=json.loads(p.read_bytes());fn(o);p.write_text(json.dumps(o));d['files'][name]=m.H(p.read_bytes())
   if f=='missing-case':change(results,lambda x:x['rows'].pop())
   elif f=='duplicate-case':change(results,lambda x:x['rows'][1].update(id=x['rows'][0]['id']))
   elif f=='hidden-skip':change(results,lambda x:x['rows'][0].update(skipped=True))
   elif f=='source-id':change(execution,lambda x:x.update(sourceBuildId='0'*64))
   elif f=='parent-exit':change(execution,lambda x:x.update(exit=False))
   elif f=='time':change(execution,lambda x:x.update(hostCompletedAt='2026-11-01T00:00:00.000Z'))
   elif f=='harness-hash':change(execution,lambda x:x['harnessFilesSha256'].update({'resolver.js':'0'*64}))
   elif f=='inet':
    n=base+'/network-exec.trace';p=root/n;p.write_bytes(p.read_bytes()+b'9 socket(AF_INET, SOCK_STREAM, 0) = -1 EPERM\n');d['files'][n]=m.H(p.read_bytes())
   elif f=='boundary':
    n=base+'/runtime-mountinfo.before.txt';p=root/n;lines=p.read_text().splitlines();lines=[line.replace('/scanner ro,','/scanner rw,')for line in lines];p.write_text('\n'.join(lines)+'\n');d['files'][n]=m.H(p.read_bytes())
   elif f=='snapshot':
    n=doc['runs'][0]['snapshot']+'/inputs/'+json.loads((ROOT/P/'population-v1.json').read_bytes())['inputs'][0]['file'];p=root/n;p.write_bytes(p.read_bytes()+b' ');d['files'][n]=m.H(p.read_bytes())
   elif f in ['missing-report','explanation','verdict']:
    caseid=json.loads((root/results).read_bytes())['rows'][0]['id'];n=base+'/cases/'+caseid+('/explanation.md'if f=='explanation'else'/report.json');p=root/n
    if f=='missing-report':p.unlink()
    elif f=='explanation':p.write_bytes(p.read_bytes()+b'INERT_ALTERATION');d['files'][n]=m.H(p.read_bytes())
    else:change(n,lambda x:x.update(verdict='INERT_ALTERED_VERDICT'))
   elif f!='valid':raise ValueError('Unknown frozen control')
   # Rebind changed results in the copied execution only, so membership/skip
   # controls reach semantic checks beyond their first raw SHA gate.
   if f in ['missing-case','duplicate-case','hidden-skip']:change(execution,lambda x:x.update(resultsSha256=m.H((root/results).read_bytes())))
   try:m.evaluate(root,d);actual='accept'
   except Exception as e:actual='reject';reason=str(e)
 rows.append({'id':case['id'],'fixture':f,'expected':case['expected'],'actual':actual,'passed':actual==case['expected'],'reason':reason,'skipped':False})
r={'schemaVersion':1,'scope':contract['scope'],'executedAt':datetime.datetime.now(datetime.timezone.utc).isoformat(),'contractSha256':m.H((ROOT/P/'compiler-controls-v1.json').read_bytes()),'compilerSha256':m.H((ROOT/P/'compile.py').read_bytes()),'caseRecheckerSha256':m.H((ROOT/P/'recheck-cases.js').read_bytes()),'caseControlSha256':m.H((ROOT/P/'control-case.js').read_bytes()),'testSha256':m.H(pathlib.Path(__file__).read_bytes()),'copiedInputsRehashed':True,'total':len(rows),'passed':sum(x['passed']for x in rows),'skipped':0,'rows':rows}
p=pathlib.Path(sys.argv[1]);assert not p.exists();p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(r,indent=2)+'\n');print(json.dumps({'passed':r['passed'],'total':r['total'],'skipped':0}));sys.exit(0 if r['passed']==r['total']else 1)

#!/usr/bin/env python3
import pathlib,json,importlib.util,copy,argparse,hashlib
ROOT=pathlib.Path(__file__).resolve().parents[2];file=ROOT/'ci/qemu-canary-v1/finalize-canary-v1.py';s=importlib.util.spec_from_file_location('finalizer',file);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);p=argparse.ArgumentParser();p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args();assert not a.output.exists();original=json.loads((ROOT/'validation/qemu-canary-v1/proposed-compiler-controls-v4.json').read_bytes());rows=[]
for name in ['valid','wrong-compiler','wrong-test','false-row','skipped-row','omitted-variant','duplicate-variant','contradictory-goal','boolean-count']:
 c=copy.deepcopy(original)
 if name=='wrong-compiler':c['compilerSha256']='0'*64
 if name=='wrong-test':c['testSha256']='0'*64
 if name=='false-row':c['rows'][-1]['passed']=False
 if name=='skipped-row':c['rows'][0]['skipped']=True
 if name=='omitted-variant':c['rows'].pop()
 if name=='duplicate-variant':c['rows'][-1]['variant']='valid'
 if name=='contradictory-goal':c['rows'][-1].update(actual='accept',passed=True)
 if name=='boolean-count':c['passed']=True
 try:m.controls_check(c,m.sha(ROOT/'ci/qemu-canary-v1/compile-canary.py'),m.sha(ROOT/'ci/qemu-canary-v1/test-compile-canary.py'));accepted=True;error=None
 except Exception as e:accepted=False;error=str(e)
 rows.append({'variant':name,'expectedAccept':name=='valid','actualAccept':accepted,'passed':accepted==(name=='valid'),'skipped':False,'error':error})
out={'schemaVersion':1,'finalizerSha256':m.sha(file),'testSha256':m.sha(pathlib.Path(__file__).resolve()),'passed':sum(r['passed']for r in rows),'total':len(rows),'skipped':0,'rows':rows};a.output.write_text(json.dumps(out,indent=2)+'\n');print(out['passed'],out['total']);raise SystemExit(0 if out['passed']==out['total']else 1)

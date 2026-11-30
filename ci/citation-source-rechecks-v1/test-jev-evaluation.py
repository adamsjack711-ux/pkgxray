#!/usr/bin/env python3
"""Evaluation selection controls only; no provider/sample/guest execution."""
import importlib.util,pathlib,tempfile,json,hashlib,argparse
ROOT=pathlib.Path(__file__).resolve().parents[2];p=ROOT/'ci/v2-engineering-evidence-v1/jev-e2e-recheck-citation-v1.py';spec=importlib.util.spec_from_file_location('checker',p);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);parser=argparse.ArgumentParser();parser.add_argument('--output',type=pathlib.Path,required=True);args=parser.parse_args();assert not args.output.exists();evaluation=ROOT/'ci/citation-source-rechecks-v1/jev-evaluation-v1.json';source=pathlib.Path('/Users/jackadamslovell/Documents/pkgxray-2.0-citation-grounding');reports=[ROOT/f'validation/jev-e2e-v1/citation-source-final-{i}/results.json'for i in [1,2,3]];rows=[]
for name in ['default','valid','missing-source-root','source-without-evaluation','wrong-source-build','missing-repeat','reordered-repeat','wrong-file','altered-evaluation']:
 with tempfile.TemporaryDirectory(prefix='jev-evaluation-control-')as tmp:
  file,selected,paths=evaluation,source,reports
  if name=='default':file=selected=None
  if name=='missing-source-root':selected=None
  if name=='source-without-evaluation':file=None
  if name=='wrong-source-build':selected=ROOT
  if name=='missing-repeat':paths=reports[:2]
  if name=='reordered-repeat':paths=reports[::-1]
  if name=='wrong-file':paths=[*reports[:2],reports[2].with_name('other.json')]
  if name=='altered-evaluation':file=pathlib.Path(tmp)/'evaluation.json';d=json.loads(evaluation.read_bytes());d['sourceBuildId']='0'*64;file.write_text(json.dumps(d))
  try:
   out,bid=m.select_evaluation(file,selected,paths);accepted=True;error=None
   if name=='default':assert out is None and bid==m.b.build_id(ROOT)
   if name=='valid':assert bid=='04a5fa33fef6f288e7df3c7a21853c4d26038396a53b6055e0b8473b186db747'and out['sourceCommit']=='788f360f0c90ce53323c1f0c3e5b6c5eedb5eed7'
  except Exception as e:accepted=False;error=str(e)
  want=name in ['default','valid'];rows.append({'variant':name,'expectedAccept':want,'actualAccept':accepted,'passed':accepted==want,'error':error,'skipped':False})
result={'schemaVersion':1,'scope':'Explicit versioned evaluation selection; actual retained-data verification is separate','checkerSha256':hashlib.sha256(p.read_bytes()).hexdigest(),'evaluationSha256':hashlib.sha256(evaluation.read_bytes()).hexdigest(),'passed':sum(r['passed']for r in rows),'total':len(rows),'skipped':0,'rows':rows};args.output.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps({k:result[k]for k in ['passed','total','skipped']}));raise SystemExit(0 if result['passed']==result['total']else 1)

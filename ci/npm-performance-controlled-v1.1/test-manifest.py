#!/usr/bin/env python3
"""Benign copied-source controls; never invokes a child workload or VM."""
import hashlib,json,pathlib,shutil,subprocess,sys,tempfile
HERE=pathlib.Path(__file__).resolve().parent
rows=[]
def invoke(root,args=[]):
 p=subprocess.run([sys.executable,str(root/'run.py'),*args],capture_output=True,text=True,check=False);r=json.loads(p.stdout);assert p.returncode==3 and r['actualAttempts']==0 and r['timedSamples']==0;return r
r=invoke(HERE);rows.append({'id':'MC001','passed':r['reason']=='UNKNOWN_IO_BOUND'})
for id,change,reason in [('MC002','bytes','IMPLEMENTATION_BYTES_CHANGED'),('MC003','extra','IMPLEMENTATION_FILE_SET_CHANGED'),('MC004','missing','IMPLEMENTATION_FILE_SET_CHANGED'),('MC005','manifest','IMPLEMENTATION_MANIFEST_CHANGED'),('MC006','symlink','IMPLEMENTATION_INVALID')]:
 with tempfile.TemporaryDirectory(prefix='pkgxray-executor-control-')as tmp:
  root=pathlib.Path(tmp)/'executor';shutil.copytree(HERE,root,ignore=shutil.ignore_patterns('__pycache__'))
  if change=='bytes':(root/'registry.js').write_bytes(b'// harmless changed copy\n')
  elif change=='extra':(root/'unexpected.txt').write_text('benign\n')
  elif change=='missing':(root/'registry.js').unlink()
  elif change=='manifest':(root/'implementation-manifest-v1.json').write_text('{}\n')
  elif change=='symlink':(root/'registry.js').unlink();(root/'registry.js').symlink_to(root/'README.md')
  result=invoke(root);rows.append({'id':id,'passed':result['reason']in([reason,'UNSAFE_INPUT']if change=='symlink'else[reason]),'actualReason':result['reason']})
with tempfile.TemporaryDirectory(prefix='pkgxray-output-control-')as tmp:
 out=pathlib.Path(tmp)/'out.json';r=invoke(HERE,['--output',str(out)]);before=out.read_bytes();r2=invoke(HERE,['--output',str(out)]);rows.append({'id':'MC007','passed':r['reason']=='UNKNOWN_IO_BOUND'and r2['reason']=='OUTPUT_EXISTS'and out.read_bytes()==before})
report={'schemaVersion':1,'passed':sum(r['passed']for r in rows),'total':len(rows),'skipped':0,'performanceEvidence':False,'timedSamples':0,'rows':rows};print(json.dumps(report,indent=2));sys.exit(0 if all(r['passed']for r in rows)else 1)

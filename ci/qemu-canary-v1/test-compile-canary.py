#!/usr/bin/env python3
"""Benign copied-evidence compiler controls; no guest/sample execution."""
import datetime,hashlib,json,pathlib,shutil,subprocess,tempfile,tarfile,io,argparse
ROOT=pathlib.Path(__file__).resolve().parents[2]
parser=argparse.ArgumentParser();parser.add_argument('--output',type=pathlib.Path,required=True);arguments=parser.parse_args();assert not arguments.output.exists()
def load(p):return json.loads(p.read_text())
def write(p,d):p.write_text(json.dumps(d,indent=2)+'\n')
rows=[]
for variant in ['valid','report-failed','missing-case','wrong-source','quiet-approved','goal-contradicts','frozen-source-altered','mutually-altered-probe']:
 with tempfile.TemporaryDirectory(prefix='qemu-compile-control-')as temp:
  t=pathlib.Path(temp).resolve()
  for name in ['src','bin','components/compose/src','components/compose/bin','ci/qemu-canary-v1','validation/qemu-canary-v1/runs']:shutil.copytree(ROOT/name,t/name,ignore=shutil.ignore_patterns('__pycache__'))
  for name in ['package.json','components/compose/package.json','components/compose/LICENSE','validation/qemu-canary-v1/checker-controls.json','validation/qemu-canary-v1/preparation-recorded/boot-inventory.json']:
   p=t/name;p.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(ROOT/name,p)
  for p in (t/'validation/qemu-canary-v1/runs').glob('*/results.json'):
   report=load(p)
   for r in report['runs']:
    r['directory']=str(p.parent/pathlib.Path(r['directory']).name);write(pathlib.Path(r['directory'])/'observation.json',r)
   write(p,report)
  p=t/'validation/qemu-canary-v1/runs/candidate-final-1/results.json';report=load(p);r=report['runs'][2];d=pathlib.Path(r['directory'])
  if variant=='report-failed':report['passed']=False
  if variant=='missing-case':report['runs'].pop()
  if variant=='wrong-source':report['sourceBuildId']='0'*64
  if variant=='quiet-approved':
   q=p.parent/'quiet-mapping.json';v=load(q);v['installationApproved']=True;write(q,v)
  if variant=='goal-contradicts':
   r['behavioral']['executed']['ran'][0]['exitCode']=9;write(d/'observation.json',r)
   serial=(d/'qemu.stdout').read_text();lines=serial.splitlines();prefix='PKGXRAY_VM_RESULT '
   for i,line in enumerate(lines):
    if line.startswith(prefix):v=json.loads(line[len(prefix):]);v['behavioral']['executed']['ran'][0]['exitCode']=9;lines[i]=prefix+json.dumps(v)
   (d/'qemu.stdout').write_text('\n'.join(lines)+'\n')
  if variant=='frozen-source-altered':
   # Source-mutant must fail independent template identity, even if input wrappers are otherwise valid.
   file=t/'services/resolver-worker/test/security-scenarios.mjs';file.parent.mkdir(parents=True,exist_ok=True);file.write_text('tampered');report['sourceRoot']=str(t)
  if variant=='mutually-altered-probe':
   fixture=t/'retained-fixtures';shutil.copytree(report['fixtureRoot'],fixture);report['fixtureRoot']=str(fixture)
   archive=d/'artifact.tgz';archive.chmod(0o600);(d/'input.raw').chmod(0o600);members=[]
   with tarfile.open(archive,'r:gz')as tar:
    for m in tar.getmembers():members.append((m,tar.extractfile(m).read()if m.isfile()else None))
   with tarfile.open(archive,'w:gz')as tar:
    for m,b in members:
     if m.name=='package/probe.js':b+=b'\n// harmless copied mutation\n';m.size=len(b);(fixture/r['name']/m.name).write_bytes(b)
     tar.addfile(m,io.BytesIO(b)if b is not None else None)
   data=archive.read_bytes();digest=hashlib.sha256(data).hexdigest();raw=(d/'input.raw').read_bytes();header=json.loads(raw[:4096].split(b'\0',1)[0]);header['digest']=digest;header['bytes']=len(data);encoded=json.dumps(header,separators=(',',':')).encode();raw=encoded+b'\0'*(4096-len(encoded))+data+b'\0'*max(0,len(raw)-4096-len(data));(d/'input.raw').write_bytes(raw);r['artifactSha256']=digest;r['launch']['inputRawSha256']=hashlib.sha256(raw).hexdigest();r['behavioral']['vmEvidence']['artifactSha256']=digest;write(d/'observation.json',r)
   lines=(d/'qemu.stdout').read_text().splitlines();prefix='PKGXRAY_VM_RESULT '
   for i,line in enumerate(lines):
    if line.startswith(prefix):v=json.loads(line[len(prefix):]);v['digest']=digest;lines[i]=prefix+json.dumps(v)
   (d/'qemu.stdout').write_text('\n'.join(lines)+'\n')
  write(p,report)
  result=subprocess.run(['python3',str(t/'ci/qemu-canary-v1/compile-canary.py'),'--output',str(t/'out')],capture_output=True,text=True);expected=variant=='valid';passed=(result.returncode==0)==expected;rows.append({'variant':variant,'expected':'accept'if expected else'reject','actual':'accept'if result.returncode==0 else'reject','passed':passed,'skipped':False,'error':result.stderr[-600:]if result.returncode else None})
output=arguments.output;assert not output.exists();write(output,{'schemaVersion':1,'scope':'Copied evidence only; no VM or sample execution','compilerSha256':hashlib.sha256((ROOT/'ci/qemu-canary-v1/compile-canary.py').read_bytes()).hexdigest(),'testSha256':hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),'passed':sum(r['passed']for r in rows),'total':len(rows),'skipped':0,'rows':rows});print(json.dumps({'passed':sum(r['passed']for r in rows),'total':len(rows)}));raise SystemExit(0 if all(r['passed']for r in rows)else 1)

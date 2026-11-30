#!/usr/bin/env python3
"""Benign copied-data checker controls; no original runs or VM execution changed."""
import copy,hashlib,importlib.util,json,pathlib,shutil,tempfile,sys
ROOT=pathlib.Path(__file__).resolve().parents[2];p=ROOT/'ci/qemu-canary-v1/recheck.py';s=importlib.util.spec_from_file_location('qvmcheck',p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
matrix=m.doc(ROOT/'ci/qemu-canary-v1/matrix-v1.json');protocol=m.doc(ROOT/'ci/qemu-canary-v1/instrumentation-v1.json');source=ROOT/'validation/qemu-canary-v1/runs/candidate-final-1';rows=[]
for variant in ['valid','archive-altered','nonce-altered','nic-enabled','writable-root-disk','missing-guest-frame','wrong-source','cleanup-missing','quiet-approved','contradictory-quiet-interruption']:
 with tempfile.TemporaryDirectory(prefix='qvm-checker-')as tmp:
  target=pathlib.Path(tmp)/'copy';shutil.copytree(source,target);report=m.doc(target/'results.json')
  for row in report['runs']:
   row['directory']=str(target/pathlib.Path(row['directory']).name);(pathlib.Path(row['directory'])/'observation.json').write_text(json.dumps(row))
  row=report['runs'][0];directory=pathlib.Path(row['directory'])
  if variant=='archive-altered':f=directory/'artifact.tgz';f.chmod(0o600);f.write_bytes(f.read_bytes()+b'x')
  if variant=='nonce-altered':
   f=directory/'input.raw';f.chmod(0o600);b=f.read_bytes();header=json.loads(b[:4096].split(b'\0',1)[0]);header['nonce']='0'*32;h=json.dumps(header).encode();f.write_bytes(h+b'\0'*(4096-len(h))+b[4096:])
  if variant=='nic-enabled':row['launch']['args'][row['launch']['args'].index('-nic')+1]='user'
  if variant=='writable-root-disk':
   a=row['launch']['args'];i=a.index('-blockdev')+1;b=json.loads(a[i]);b['read-only']=False;a[i]=json.dumps(b)
  if variant=='missing-guest-frame':
   f=directory/'qemu.stdout';f.write_text('\n'.join(l for l in f.read_text().splitlines()if not l.startswith('PKGXRAY_VM_RESULT ')))
  if variant=='wrong-source':report['sourceBuildId']='0'*64
  if variant=='cleanup-missing':row['cleanupCache']=False
  if variant=='quiet-approved':f=target/'quiet-mapping.json';d=m.doc(f);d['installationApproved']=True;f.write_text(json.dumps(d))
  if variant=='contradictory-quiet-interruption':
   row=next(r for r in report['runs']if r['name']=='output-flood');directory=pathlib.Path(row['directory']);row['behavioral']['verdict']='not-observed';f=directory/'qemu.stdout';lines=f.read_text().splitlines();changed=[]
   for line in lines:
    if line.startswith('PKGXRAY_VM_RESULT '):d=json.loads(line[len('PKGXRAY_VM_RESULT '):]);d['behavioral']['verdict']='not-observed';line='PKGXRAY_VM_RESULT '+json.dumps(d)
    changed.append(line)
   f.write_text('\n'.join(changed)+'\n')
  for r in report['runs']:(pathlib.Path(r['directory'])/'observation.json').write_text(json.dumps(r))
  (target/'results.json').write_text(json.dumps(report));error=None
  try:m.check(target/'results.json',matrix,protocol,set(),set());accepted=True
  except(Exception)as e:accepted=False;error=str(e)
  rows.append({'variant':variant,'expected':'accept'if variant=='valid'else'reject','actual':'accept'if accepted else'reject','passed':accepted if variant=='valid'else not accepted,'error':error,'skipped':False})
out={'schemaVersion':1,'scope':'Independent retained-data checker controls on deep copies; no new VM/sample execution, no original mutations.','checkerSha256':hashlib.sha256(p.read_bytes()).hexdigest(),'passed':sum(r['passed']for r in rows),'total':len(rows),'skipped':0,'rows':rows};output=pathlib.Path(sys.argv[1]);assert not output.exists();output.write_text(json.dumps(out,indent=2)+'\n');print(out['passed'],out['total']);raise SystemExit(0 if all(r['passed']for r in rows)else 1)

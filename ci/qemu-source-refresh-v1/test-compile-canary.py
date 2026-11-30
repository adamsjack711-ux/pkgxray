#!/usr/bin/env python3
"""Copied-data controls only. Never start QEMU or execute probe/sample code."""
import argparse,datetime,hashlib,importlib.util,json,pathlib,shutil,tempfile,tarfile,io
ROOT=pathlib.Path(__file__).resolve().parents[2];HERE=ROOT/'ci/qemu-source-refresh-v1'
spec=importlib.util.spec_from_file_location('compiler',HERE/'compile-canary.py');c=importlib.util.module_from_spec(spec);spec.loader.exec_module(c)
load=lambda p:json.loads(p.read_bytes())
def write(p,v):p.write_text(json.dumps(v,indent=2)+'\n')
p=argparse.ArgumentParser();p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args();assert not a.output.exists();contract=load(HERE/'compiler-controls-v1.json');supplement=load(HERE/'compiler-controls-v1.1.json');contract['cases']+=supplement['cases'];profiles=load(HERE/'compiler-source-inputs-v1.json')['profiles'];rows=[]
for case in contract['cases']:
 variant=case['variant']
 with tempfile.TemporaryDirectory(prefix='qemu-newsource-compiler-control-')as temp:
  t=pathlib.Path(temp).resolve();source=t/'candidate-source';baseline=t/'baseline-source';shutil.copytree(profiles['candidate']['originalRoot'],source,symlinks=True);shutil.copytree(profiles['baseline']['originalRoot'],baseline,symlinks=True);shutil.copytree(ROOT/'validation/qemu-source-refresh-v1/runs',t/'runs',symlinks=True)
  paths=[]
  for path in [t/'runs'/n/'results.json'for n in ['baseline-diagnostic','candidate-diagnostic','candidate-final-1','candidate-final-2','candidate-final-3']]:
   report=load(path);report['sourceRoot']=str(baseline if report['label'].startswith('baseline')else source)
   for row in report['runs']:row['directory']=str(path.parent/pathlib.Path(row['directory']).name);write(pathlib.Path(row['directory'])/'observation.json',row)
   write(path,report);paths.append(path)
  path=t/'runs/candidate-final-1/results.json';report=load(path);row=report['runs'][2];d=pathlib.Path(row['directory'])
  if variant=='missing-case':report['runs'].pop()
  elif variant=='report-failed':report['passed']=False
  elif variant=='qemu-network':row['launch']['args'][row['launch']['args'].index('-nic')+1]='user';write(d/'observation.json',row)
  elif variant=='wrong-source':report['sourceBuildId']='0'*64
  elif variant=='quiet-approved':
   p=path.parent/'quiet-mapping.json';quiet=load(p);quiet['installationApproved']=True;write(p,quiet)
  elif variant=='goal-contradicts':
   row['behavioral']['executed']['ran'][0]['exitCode']=9;write(d/'observation.json',row);lines=(d/'qemu.stdout').read_text().splitlines();prefix='PKGXRAY_VM_RESULT '
   for i,line in enumerate(lines):
    if line.startswith(prefix):frame=json.loads(line[len(prefix):]);frame['behavioral']['executed']['ran'][0]['exitCode']=9;lines[i]=prefix+json.dumps(frame)
   (d/'qemu.stdout').write_text('\n'.join(lines)+'\n')
  elif variant=='mutually-altered-probe':
   fixture=t/'fixtures';shutil.copytree(report['fixtureRoot'],fixture,symlinks=True);report['fixtureRoot']=str(fixture);archive=d/'artifact.tgz';archive.chmod(0o600);(d/'input.raw').chmod(0o600)
   with tarfile.open(archive,'r:gz')as tar:members=[(m,tar.extractfile(m).read()if m.isfile()else None)for m in tar.getmembers()]
   with tarfile.open(archive,'w:gz')as tar:
    for m,b in members:
     if m.name=='package/probe.js':b+=b'\n// inert copied mutation\n';m.size=len(b);(fixture/row['name']/m.name).write_bytes(b)
     tar.addfile(m,io.BytesIO(b)if b is not None else None)
   data=archive.read_bytes();digest=hashlib.sha256(data).hexdigest();raw=(d/'input.raw').read_bytes();header=json.loads(raw[:4096].split(b'\0',1)[0]);header['digest']=digest;header['bytes']=len(data);encoded=json.dumps(header,separators=(',',':')).encode();raw=encoded+b'\0'*(4096-len(encoded))+data+b'\0'*max(0,len(raw)-4096-len(data));(d/'input.raw').write_bytes(raw);row['artifactSha256']=digest;row['launch']['inputRawSha256']=hashlib.sha256(raw).hexdigest();row['behavioral']['vmEvidence']['artifactSha256']=digest;write(d/'observation.json',row);prefix='PKGXRAY_VM_RESULT ';lines=(d/'qemu.stdout').read_text().splitlines()
   for i,line in enumerate(lines):
    if line.startswith(prefix):frame=json.loads(line[len(prefix):]);frame['digest']=digest;lines[i]=prefix+json.dumps(frame)
   (d/'qemu.stdout').write_text('\n'.join(lines)+'\n')
  elif variant=='consistent-wrong-policy':
   report['policySha256']='f'*64
   for victim in report['runs']:
    victim['policySha256']='f'*64
    if victim.get('behavioral')is not None:victim['behavioral']['vmEvidence']['policySha256']='f'*64
    write(pathlib.Path(victim['directory'])/'observation.json',victim)
   quietpath=path.parent/'quiet-mapping.json';quiet=load(quietpath);quiet['behavioral']=report['runs'][0]['behavioral'];write(quietpath,quiet)
  elif variant=='full-source-bytes':
   p=source/'src/auditor.js';p.write_bytes(p.read_bytes()+b'\n// inert source mutation\n')
  elif variant=='missing-attachment':(d/'qemu.stdout').unlink()
  elif variant=='writable-disk':
   args=row['launch']['args']
   for i,x in enumerate(args):
    if x=='-blockdev':
     block=json.loads(args[i+1])
     if block['node-name']=='root':block['read-only']=False;args[i+1]=json.dumps(block)
   write(d/'observation.json',row)
  elif variant!='valid':raise ValueError('Unknown frozen variant')
  write(path,report)
  try:c.evaluate(source,paths);actual='accept';reason=None
  except Exception as error:actual='reject';reason=str(error)
  rows.append({'id':case['id'],'variant':variant,'expected':case['expected'],'actual':actual,'passed':actual==case['expected'],'skipped':False,'reason':reason})
report={'schemaVersion':1,'scope':contract['scope'],'executedAt':datetime.datetime.now(datetime.timezone.utc).isoformat(),'compilerSha256':c.H((HERE/'compile-canary.py').read_bytes()),'testSha256':c.H(pathlib.Path(__file__).read_bytes()),'contractSha256':c.H((HERE/'compiler-controls-v1.json').read_bytes()),'supplementSha256':c.H((HERE/'compiler-controls-v1.1.json').read_bytes()),'sourceInventorySha256':c.H((HERE/'compiler-source-inputs-v1.json').read_bytes()),'passed':sum(r['passed']for r in rows),'total':len(rows),'skipped':0,'rows':rows};write(a.output,report);print(json.dumps({k:report[k]for k in ['passed','total','skipped']}));raise SystemExit(0 if report['passed']==report['total']else 1)

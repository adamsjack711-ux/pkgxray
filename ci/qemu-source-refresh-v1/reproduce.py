#!/usr/bin/env python3
"""Replay the unchanged inert pilot in a fresh destination; no download or rebuild."""
import argparse,hashlib,json,pathlib,shutil,subprocess,tempfile
ROOT=pathlib.Path(__file__).resolve().parents[2];HERE=pathlib.Path(__file__).resolve().parent
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--destination',type=pathlib.Path,required=True);p.add_argument('--run-benign-fixtures',action='store_true',required=True);a=p.parse_args()
destination=a.destination.resolve();assert not destination.exists(),'Fresh destination required';destination.mkdir(mode=0o700)
matrix=json.loads((HERE/'matrix-v1.json').read_bytes());protocol=json.loads((HERE/'instrumentation-v1.json').read_bytes());home=destination/'home';cache=home/'.cache/pkgxray/vm';cache.mkdir(parents=True,mode=0o700);tmp=destination/'tmp';tmp.mkdir()
for asset in protocol['bootAssets']:
 source=pathlib.Path(asset['file']);assert hashlib.sha256(source.read_bytes()).hexdigest()==asset['sha256'],'Retained boot bytes changed';shutil.copy2(source,cache/source.name)
paths=['src','bin','package.json','components/compose','services/local-vm','services/resolver-worker/container','services/resolver-worker/test/fixture.mjs','services/resolver-worker/test/security-scenarios.mjs']
def archive(commit,target):
 target.mkdir(mode=0o700)
 with tempfile.TemporaryFile()as stream:
  subprocess.run(['/usr/bin/git','-C',str(ROOT),'archive',commit,*paths],stdout=stream,check=True);stream.seek(0);subprocess.run(['/usr/bin/tar','-xf','-','-C',str(target)],stdin=stream,check=True)
candidate=destination/'source';baseline=destination/'baseline';archive(matrix['candidate']['commit'],candidate);archive(matrix['baseline']['commit'],baseline)
harness=candidate/'ci/qemu-source-refresh-v1';harness.mkdir(parents=True)
for name in ['run.cjs','matrix-v1.json','matrix-v1.sha256','instrumentation-v1.json','instrumentation-v1.json.sha256','recheck.py','fixture-origin.cjs']:
 shutil.copy2(HERE/name,harness/name)
assert hashlib.sha256((harness/'run.cjs').read_bytes()).hexdigest()==protocol['instrumenter']['sha256']
inventory=candidate/protocol['bootInventory']['file'];inventory.parent.mkdir(parents=True);shutil.copy2(ROOT/protocol['bootInventory']['file'],inventory)
env={'PATH':'/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin','HOME':str(home),'TMPDIR':str(tmp),'LANG':'C.UTF-8','PKGXRAY_JEV_ENABLED':'0','COPYFILE_DISABLE':'1'}
for label in protocol['phases']:
 selected=baseline if label.startswith('baseline')else candidate
 with(destination/(label+'.stdout')).open('wb')as out,(destination/(label+'.stderr')).open('wb')as err:
  result=subprocess.run(['node',str(harness/'run.cjs'),str(selected),label],cwd=candidate,env=env,stdout=out,stderr=err)
 print(label,'exit',result.returncode,flush=True)
 if result.returncode:raise SystemExit(result.returncode)
print('Retained fresh replay:',candidate/'validation/qemu-source-refresh-v1/runs')

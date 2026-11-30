#!/usr/bin/env python3
"""Fresh local replay of the frozen pilot without deleting retained observations.
Requires this pilot's retained boot bytes and the same trusted QEMU binary; does
not rebuild mutable APT dependencies, download samples or register evidence.
"""
import argparse,hashlib,json,pathlib,shutil,subprocess,tempfile
ROOT=pathlib.Path(__file__).resolve().parents[2]
RUNNER_COMMIT='65be7805745e995c501ff0428c5119eebff2fc87'
BASELINE='f256f5fc80714faee9da03bbd05b679ae76520bd'
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--destination',type=pathlib.Path,required=True);p.add_argument('--run-benign-fixtures',action='store_true',required=True);a=p.parse_args();destination=a.destination.resolve();assert not destination.exists(),'Fresh destination required';destination.mkdir(parents=True,mode=0o700)
protocol=json.loads((ROOT/'ci/qemu-canary-v1/instrumentation-v1.json').read_bytes());home=destination/'home';cache=home/'.cache/pkgxray/vm';cache.mkdir(parents=True,mode=0o700);(destination/'tmp').mkdir()
for asset in protocol['bootAssets']:
 source=pathlib.Path(asset['file']);assert hashlib.sha256(source.read_bytes()).hexdigest()==asset['sha256'],'Pilot boot bytes unavailable/changed';shutil.copy2(source,cache/source.name)
paths=['src','bin','package.json','components/compose/package.json','components/compose/LICENSE','components/compose/src','components/compose/bin','services/local-vm','services/resolver-worker/container','services/resolver-worker/test/fixture.mjs','services/resolver-worker/test/security-scenarios.mjs']
def archive(commit,target,extra=[]):
 target.mkdir(parents=True,mode=0o700)
 with tempfile.TemporaryFile()as tar:
  subprocess.run(['/usr/bin/git','-C',str(ROOT),'archive',commit,*paths,*extra],stdout=tar,check=True);tar.seek(0);subprocess.run(['/usr/bin/tar','-xf','-','-C',str(target)],stdin=tar,check=True)
source=destination/'source';baseline=home/'.cache/pkgxray/qemu-canary-v1/baseline-f256';archive(RUNNER_COMMIT,source,['ci/qemu-canary-v1']);archive(BASELINE,baseline)
env={'PATH':'/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin','HOME':str(home),'TMPDIR':str(destination/'tmp'),'LANG':'C.UTF-8','PKGXRAY_JEV_ENABLED':'0','COPYFILE_DISABLE':'1'}
for label in protocol['phases']:
 selected=baseline if label.startswith('baseline')else source
 with(destination/(label+'.stdout')).open('w')as out,(destination/(label+'.stderr')).open('w')as err:r=subprocess.run(['node',str(source/'ci/qemu-canary-v1/run.cjs'),str(selected),label],cwd=source,env=env,stdout=out,stderr=err)
 print(label,'exit',r.returncode,flush=True)
 if r.returncode:raise SystemExit(r.returncode)
print('Retained fresh replay:',source/'validation/qemu-canary-v1/runs')

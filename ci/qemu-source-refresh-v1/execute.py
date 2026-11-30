#!/usr/bin/env python3
"""Fresh committed-source replay of the unchanged inert QEMU pilot; offline only."""
import datetime,hashlib,json,os,pathlib,shutil,subprocess,tempfile
ROOT=pathlib.Path(__file__).resolve().parents[2];HERE=pathlib.Path(__file__).resolve().parent
H=lambda b:hashlib.sha256(b).hexdigest()
def need(v,m):
 if not v:raise ValueError(m)
def frozen(name):
 p=HERE/name;b=p.read_bytes();suffix='.sha256'if name.endswith('.json')and name!='matrix-v1.json'else None
 s=(HERE/'matrix-v1.sha256')if name=='matrix-v1.json'else pathlib.Path(str(p)+suffix)
 need(H(b)==s.read_text().split()[0],'Frozen input changed');return json.loads(b)
matrix=frozen('matrix-v1.json');protocol=frozen('instrumentation-v1.json')
old=matrix['originalFrozenMatrix'];raw=(ROOT/old['file']).read_bytes();need(H(raw)==old['sha256']and json.loads(raw)['cases']==matrix['cases'],'Original cases changed')
need(H((ROOT/protocol['instrumenter']['file']).read_bytes())==protocol['instrumenter']['sha256'],'Instrumenter changed')
base=pathlib.Path.home()/'.cache/pkgxray/qemu-source-refresh-v1';base.mkdir(mode=0o700)
home=base/'home';cache=home/'.cache/pkgxray/vm';cache.mkdir(parents=True,mode=0o700);tmp=base/'tmp';tmp.mkdir(mode=0o700)
for a in protocol['bootAssets']:
 p=pathlib.Path(a['file']);b=p.read_bytes();need(H(b)==a['sha256']and len(b)==a['bytes'],'Boot bytes changed');shutil.copy2(p,cache/p.name)
candidate=base/'source-788';candidate.mkdir(mode=0o700)
paths=['src','bin','package.json','components/compose','services/local-vm','services/resolver-worker/container','services/resolver-worker/test/fixture.mjs','services/resolver-worker/test/security-scenarios.mjs']
with tempfile.TemporaryFile()as archive:
 subprocess.run(['/usr/bin/git','-C',str(ROOT),'archive',matrix['candidate']['commit'],*paths],stdout=archive,check=True);archive.seek(0);subprocess.run(['/usr/bin/tar','-xf','-','-C',str(candidate)],stdin=archive,check=True)
for selected in [pathlib.Path(protocol['runtimeRoots']['baseline']),candidate]:
 for item in matrix['sources']:need(H((selected/item['file']).read_bytes())==item['sha256'],'Backend source changed')
out=ROOT/'validation/qemu-source-refresh-v1';out.mkdir();logs=out/'launcher';logs.mkdir()
env={'PATH':'/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin','HOME':str(home),'TMPDIR':str(tmp),'LANG':'C.UTF-8','PKGXRAY_JEV_ENABLED':'0','COPYFILE_DISABLE':'1'}
records=[]
for phase in protocol['phases']:
 selected=pathlib.Path(protocol['runtimeRoots']['baseline'])if phase.startswith('baseline')else candidate
 command=['node',str(HERE/'run.cjs'),str(selected),phase];start=datetime.datetime.now(datetime.timezone.utc).isoformat()
 p=subprocess.run(command,cwd=ROOT,env=env,capture_output=True);end=datetime.datetime.now(datetime.timezone.utc).isoformat()
 (logs/(phase+'.stdout')).write_bytes(p.stdout);(logs/(phase+'.stderr')).write_bytes(p.stderr)
 records.append({'phase':phase,'command':command,'startedAt':start,'completedAt':end,'exitCode':p.returncode,'stdoutSha256':H(p.stdout),'stderrSha256':H(p.stderr),'environmentKeys':sorted(env),'realCredentialsProvided':False})
 (logs/'executions.json').write_text(json.dumps({'schemaVersion':1,'executorSha256':H(pathlib.Path(__file__).read_bytes()),'casesUnchanged':True,'records':records},indent=2)+'\n')
 print(json.dumps({'phase':phase,'exitCode':p.returncode}),flush=True)
 need(p.returncode==0,'Inert QEMU phase failed; retained actual output')
print('Completed all five unchanged QEMU phases',flush=True)

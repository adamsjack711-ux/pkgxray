#!/usr/bin/env python3
"""Copy a prepared signed bundle, verify locally, build in a fresh offline runner."""
import hashlib,json,pathlib,shutil,subprocess,sys,tempfile,uuid
root=pathlib.Path(__file__).resolve().parents[2];suite=root/'ci/npm-bundle-v1'
source_label=sys.argv[1] if len(sys.argv)>1 else 'final-3'
label=sys.argv[2] if len(sys.argv)>2 else 'portable-demo-'+uuid.uuid4().hex[:8]
reportdir=root/'validation/npm-bundle-pilot-v1'/label;reportdir.mkdir(parents=True,exist_ok=True)
assert not (reportdir/'results.json').exists(),'Do not overwrite evidence'
origin=json.loads((root/f'validation/npm-bundle-pilot-v1/{source_label}/results.json').read_text())
source_case='cli-build' if any(r['id']=='cli-build'for r in origin['rows'])else 'build-approved-offline'
source=pathlib.Path(origin['workRoot'])/source_case
shared=pathlib.Path.home()/'.cache/pkgxray-bundle-pilot';shared.mkdir(parents=True,exist_ok=True)
work=pathlib.Path(tempfile.mkdtemp(prefix='portable-demo-',dir=shared));(work/'project').mkdir();(work/'home').mkdir();(work/'public').mkdir()
for name in ['package.json','package-lock.json','.pkgxray.json']:shutil.copy2(source/'project'/name,work/'project'/name)
shutil.copytree(source/'bundle',work/'bundle');shutil.copytree(source/'operator',work/'operator')
assert not (work/'operator/signing.key').exists()
assert hashlib.sha256((source/'bundle/manifest.json').read_bytes()).digest()==hashlib.sha256((work/'bundle/manifest.json').read_bytes()).digest()
args=['node','bin/audit.js','bundle','verify',str(work/'project'),'--bundle',str(work/'bundle'),'--policy',str(work/'operator/policy.json'),'--trust',str(work/'operator/trust.json'),'--audit',str(work/'local-verify.jsonl')]
local=subprocess.run(args,cwd=root,text=True,capture_output=True);assert local.returncode==0,local.stderr+local.stdout
local_receipt=json.loads(local.stdout);assert local_receipt['reason']=='VERIFY_APPROVED'
scenario={'candidate':True,'command':'build','stage':'build','jevMode':'off'}
(work/'scenario.json').write_text(json.dumps(scenario))
(work/'public/ca.pem').write_text('') # No CA, endpoint, key or credential needed offline.
image='pkgxray-bundle-pilot:local'
def mount(a,b,ro=False):return ['-v',str(a)+':'+b+(':ro' if ro else '')]
subprocess.run(['docker','run','--rm','--network','none',*mount(work,'/work'),'--entrypoint','sh',image,'-c','chown -R 1000:1000 /work; chown -R 0:0 /work/operator; chmod -R a+rX /work/operator'],check=True)
cmd=['docker','run','--rm','--network','none','--read-only','--cap-drop','ALL','--cap-add','SETUID','--cap-add','SETGID','--cap-add','SETPCAP','--security-opt','no-new-privileges','--tmpfs','/tmp:rw,nosuid,nodev,size=256m',*mount(root,'/scanner',True),*mount(suite,'/suite',True),*mount(work/'public','/control',True),*mount(work,'/work'),*mount(work/'operator','/operator',True),*mount(work/'home','/home/node'),'--entrypoint','/bin/sh',image,'/suite/protected-entrypoint.sh']
r=subprocess.run(cmd,text=True,capture_output=True);assert r.returncode==0,r.stderr+r.stdout
process=json.loads((work/'process.json').read_text());receipt=json.loads(process['stdout']);assert receipt['reason']=='BUILD_APPROVED' and receipt['installed']==3
assert (work/'BUILD-RAN').read_text()=='approved offline build: 42\n' and not (work/'LIFECYCLE-RAN').exists()
trace=(work/'network.trace').read_text();attempts=[l for l in trace.splitlines() if any(x in l for x in ['connect(','sendto(','sendmsg(','sendmmsg(']) and 'AF_INET' in l];assert not attempts
assert receipt['bundleSha256']==local_receipt['bundleSha256']
result={'sourceCommit':subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip(),'sourceBuildId':origin['sourceBuildId'],'originRun':source_label,'originCase':source_case,'workRoot':str(work),'localVerificationCommand':args,'runnerCommand':cmd,'localVerification':local_receipt,'offlineBuild':receipt,'installedPackages':3,'buildValue':42,'lifecycleScriptsRun':0,'offlineInetAttempts':0,'privateSigningKeyPresent':False,'passed':True}
(reportdir/'results.json').write_text(json.dumps(result,indent=2)+'\n')
print(json.dumps({'passed':True,'localVerify':local_receipt['reason'],'offlineBuild':receipt['reason'],'bundleSha256':receipt['bundleSha256'],'installedPackages':3,'offlineInetAttempts':0,'report':str(reportdir/'results.json')}))

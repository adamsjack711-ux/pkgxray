#!/usr/bin/env python3
"""Run existing tests in a clean local Linux checkout; not the acceptance sandbox."""
import json,pathlib,re,subprocess,tempfile,sys
root=pathlib.Path(__file__).resolve().parents[2];out=root/'validation/npm-bundle-pilot-v1/final-checks'
source=subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip()
p=pathlib.Path(tempfile.mkdtemp(prefix='linux-existing-retry-',dir=pathlib.Path.home()/'.cache/pkgxray-bundle-pilot'))
archive=subprocess.check_output(['git','archive','--format=tar',source],cwd=root)
subprocess.run(['tar','-xf','-','-C',str(p)],input=archive,check=True)
image='pkgxray-bundle-pilot:local'
subprocess.run(['docker','run','--rm','--network','none','-v',str(p)+':/scanner','--entrypoint','sh',image,'-c','chown -R 1000:1000 /scanner'],check=True)
command=['docker','run','--rm','--init','--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--user','1000:1000','--tmpfs','/tmp:rw,exec,nosuid,nodev,mode=1777','--tmpfs','/home/node:rw,nosuid,nodev,uid=1000,gid=1000,mode=700','-v',str(p)+':/scanner','-w','/scanner','--entrypoint','node',image,'scripts/run-tests.js']
label=sys.argv[1] if len(sys.argv)>1 else 'linux-existing-retry'
log=out/(label+'.log');assert not log.exists(),'Do not overwrite evidence'
with log.open('w')as f:r=subprocess.run(command,stdout=f,stderr=subprocess.STDOUT)
text=log.read_text()
result={'sourceCommit':source,'privateCleanCheckout':str(p),'command':command,'exitCode':r.returncode,'counts':{k:int(v)for k,v in re.findall(r'^# (tests|pass|fail|skipped|cancelled) (\d+)',text,re.M)},'skips':[{'test':m[0],'reason':m[1].strip() or 'Existing opt-in/platform condition; see test source'}for m in re.findall(r'^ok \d+ - (.*?) # SKIP(.*)$',text,re.M)],'failures':re.findall(r'^not ok \d+ - (.*)$',text,re.M)}
(out/(label+'.json')).write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result['counts']));raise SystemExit(r.returncode)

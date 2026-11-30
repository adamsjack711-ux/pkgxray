#!/usr/bin/env python3
"""Original frozen343 citation measurements only; no submitted code execution."""
import argparse,datetime,hashlib,json,pathlib,subprocess,tempfile,os,re
ROOT=pathlib.Path(__file__).resolve().parents[2];HERE=ROOT/'ci/finding-citations-v1'
sha=lambda data:hashlib.sha256(data).hexdigest()
def call(args,**kw):return subprocess.run(args,capture_output=True,check=True,**kw)
def main():
 a=argparse.ArgumentParser();a.add_argument('--source',required=True);a.add_argument('--label',required=True);v=a.parse_args();source=call(['git','rev-parse',v.source+'^{commit}'],cwd=ROOT,text=True).stdout.strip();out=ROOT/'validation/finding-citations-v1'/v.label;out.mkdir(parents=True);os.chmod(out,0o777)
 for name in ['population-v1.json','resolution-rules-v1.json','unit-declarations-v1.json']:
  raw=(HERE/name).read_bytes();assert sha(raw)==(HERE/(name+'.sha256')).read_text().split()[0],'Frozen citation expectation changed'
 pop=json.loads((HERE/'population-v1.json').read_text());assert source in [pop['sourceRuntimeBaseline'],pop['sourceRuntimeCandidate']]
 work=pathlib.Path(tempfile.mkdtemp(prefix='citation-'+v.label+'-',dir=pathlib.Path.home()/'.cache/pkgxray-optional-acceptance'));scanner=work/'scanner';inputs=work/'inputs';scanner.mkdir();inputs.mkdir()
 subprocess.run(['tar','-xf','-','-C',str(scanner)],input=call(['git','archive',source,'src','bin','package.json','components/compose'],cwd=ROOT).stdout,check=True)
 for item in pop['inputs']:
  src=ROOT/item['file'];assert not src.is_symlink();data=src.read_bytes();assert sha(data)==item['sha256'],'Fixture input changed';target=inputs/item['file'];target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(data)
 image=call(['docker','image','inspect','pkgxray-bundle-pilot:local','--format','{{.Id}}'],text=True).stdout.strip();command=['docker','run','--rm','--pull=never','--network','none','--read-only','--user','1000:1000','--cap-drop','ALL','--security-opt','no-new-privileges','--memory','768m','--tmpfs','/tmp:rw,noexec,nosuid,nodev,size=256m,uid=1000,gid=1000,mode=0700','--mount',f'type=bind,source={scanner},target=/scanner,readonly','--mount',f'type=bind,source={inputs},target=/inputs,readonly','--mount',f'type=bind,source={HERE},target=/harness,readonly','--mount',f'type=bind,source={out},target=/output','--env','HOME=/tmp','--env','NODE_OPTIONS=','--env','NODE_PATH=','--env','LANG=C','--entrypoint','/usr/bin/strace',image,'-f','-qq','-e','trace=network,execve','-o','/output/network-exec.trace','/usr/local/bin/node','/harness/measure.js',source]
 start=datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z');result=subprocess.run(command,capture_output=True);end=datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z');(out/'stdout.log').write_bytes(result.stdout);(out/'stderr.log').write_bytes(result.stderr)
 execution={'schemaVersion':1,'sourceReference':source,'hostStartedAt':start,'hostCompletedAt':end,'args':command,'exit':result.returncode,'imageId':image,'workRoot':str(work),'inputFiles':pop['inputs'],'harnessFilesSha256':{p.name:sha(p.read_bytes())for p in HERE.iterdir()if p.is_file()},'stdoutSha256':sha(result.stdout),'stderrSha256':sha(result.stderr)}
 if(out/'results.json').is_file():
  r=json.loads((out/'results.json').read_text());execution['sourceBuildId']=r['sourceBuildId'];execution['sourceStable']=r['sourceBuildId']==r['sourceBuildIdAfter'];trace=(out/'network-exec.trace').read_text();inet=[line for line in trace.splitlines()if re.search(r'\b(?:socket|connect|bind|sendto|sendmsg)\(.*(?:AF_INET6?\b|sin6?_port=)',line)];execution['inetAttempts']=len(inet);execution['networkNoneVerified']=not inet;execution['resultsSha256']=sha((out/'results.json').read_bytes());assert r['cases']==343 and r['skipped']==0
 (out/'execution.json').write_text(json.dumps(execution,indent=2)+'\n');assert result.returncode==0 and execution.get('sourceStable')is True and execution.get('networkNoneVerified')is True,'Citation execution incomplete or confinement failed';print(json.dumps({'cases':r['cases'],'resolved':r['resolved'],'highFindings':r['highFindings'],'unresolvable':r['unresolvable'],'zeroHighControls':r['zeroHighControls'],'sourceBuildId':r['sourceBuildId']}))
if __name__=='__main__':main()

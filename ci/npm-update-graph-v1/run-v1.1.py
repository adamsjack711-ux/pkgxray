#!/usr/bin/env python3
"""Pinned isolated authenticated graph comparison; no package installation."""
import argparse,datetime,hashlib,json,pathlib,subprocess,tempfile,os,re
ROOT=pathlib.Path(__file__).resolve().parents[2];HERE=ROOT/'ci/npm-update-graph-v1';SHA=lambda b:hashlib.sha256(b).hexdigest();IMAGE='sha256:ee4f9e8732160bd59b9fc5742ab20360b145b5a1d4931c8c0f5cd733f7849bc6'
def run(cmd,**kwargs):return subprocess.run(cmd,capture_output=True,check=True,**kwargs)
def build(root):
 names=['package.json','components/compose/package.json','components/compose/LICENSE']
 for prefix in ['src','bin','components/compose/src','components/compose/bin']:
  for p in(root/prefix).rglob('*'):
   assert not p.is_symlink()
   if p.is_file():names.append(p.relative_to(root).as_posix())
 h=hashlib.sha256()
 for name in sorted(names):
  raw=(root/name).read_bytes();h.update((name+'\0'+str(len(raw))+'\0').encode());h.update(raw)
 return h.hexdigest()
def main():
 a=argparse.ArgumentParser();a.add_argument('--source',choices=['baseline','candidate'],required=True);a.add_argument('--label',required=True);a.add_argument('--case');v=a.parse_args();contract=json.loads((HERE/'contract-v1.json').read_bytes());selected=contract[v.source];out=ROOT/'validation/npm-update-graph-v1'/v.label;out.mkdir();os.chmod(out,0o777)
 for name in ['cases-v1.json','refusals-v1.json','contract-v1.json','adapter-contract-v1.json','adapter-protocol-v1.1.json','repair-contract-v1.1.json','compare-controls-v1.1.json']:
  assert SHA((HERE/name).read_bytes())==(HERE/(name+'.sha256')).read_text().split()[0],'Frozen expectation changed'
 work=pathlib.Path(tempfile.mkdtemp(prefix='update-graph-'+v.label+'-',dir=pathlib.Path.home()/'.cache/pkgxray-optional-acceptance'));scanner=work/'scanner';scanner.mkdir();subprocess.run(['tar','-xf','-','-C',str(scanner)],input=run(['git','archive',selected['commit'],'src','bin','package.json','components/compose'],cwd=ROOT).stdout,check=True);assert build(scanner)==selected['buildId'];inputs=work/'inputs';inputs.mkdir();(inputs/'selection.json').write_text(json.dumps({**selected,'caseId':v.case})+'\n')
 harness={p.name:SHA(p.read_bytes())for p in HERE.iterdir()if p.is_file()};args=['docker','run','--rm','--pull=never','--network','none','--read-only','--user','1000:1000','--cap-drop','ALL','--security-opt','no-new-privileges','--memory','768m','--tmpfs','/tmp:rw,noexec,nosuid,nodev,size=512m,uid=1000,gid=1000,mode=0700']
 for source,target,readonly in[(scanner,'/scanner',True),(HERE,'/harness',True),(inputs,'/inputs',True),(out,'/output',False)]:args+=['--mount',f'type=bind,source={source},target={target}'+(',readonly'if readonly else'')]
 args+=['--env','HOME=/tmp','--env','NODE_OPTIONS=','--env','NODE_PATH=','--env','LANG=C','--entrypoint','/usr/bin/strace',IMAGE,'-f','-qq','-e','trace=network,execve','-o','/output/network-exec.trace','/usr/local/bin/node','/harness/job-v1.1.js'];start=datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z');before=build(scanner);result=subprocess.run(args,capture_output=True);end=datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z');after=build(scanner);(out/'stdout.log').write_bytes(result.stdout);(out/'stderr.log').write_bytes(result.stderr)
 trace=(out/'network-exec.trace').read_text();inet=[l for l in trace.splitlines()if re.search(r'\b(?:socket|bind|connect|sendto|sendmsg)\(.*(?:AF_INET6?\b|sin6?_port=)',l)];execution={'schemaVersion':1,'sourceSelection':v.source,'selectedCommit':selected['commit'],'sourceBuildIdBefore':before,'sourceBuildIdAfter':after,'startedAt':start,'completedAt':end,'args':args,'exit':result.returncode,'stdoutSha256':SHA(result.stdout),'stderrSha256':SHA(result.stderr),'imageId':IMAGE,'workRoot':str(work),'harnessFilesSha256':harness,'harnessStable':harness=={p.name:SHA(p.read_bytes())for p in HERE.iterdir()if p.is_file()},'inetAttempts':len(inet),'networkNone':True,'diagnostic':bool(v.case)};(out/'execution.json').write_text(json.dumps(execution,indent=2)+'\n');assert result.returncode==0 and before==after==selected['buildId']and not inet and execution['harnessStable'],'Actual failure retained; no skipped/relabeled result';report=json.loads((out/'results.json').read_bytes());assert report['total']==report['passed']==(1 if v.case else 223)and report['failed']==report['skipped']==0;print(json.dumps({k:report[k]for k in ['total','passed','failed','skipped','sourceBuildId']}))
if __name__=='__main__':main()

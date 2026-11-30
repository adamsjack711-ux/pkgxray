#!/usr/bin/env python3
"""Add final compiler-control and end-of-read byte bindings to the proposed packet."""
import argparse,hashlib,json,pathlib,subprocess,datetime
ROOT=pathlib.Path(__file__).resolve().parents[2]
def sha(p):
 h=hashlib.sha256()
 with p.open('rb')as f:
  while b:=f.read(8*1024*1024):h.update(b)
 return h.hexdigest()
def need(v,m):
 if not v:raise ValueError(m)
def controls_check(c,compiler_hash,test_hash):
 variants=['valid','report-failed','missing-case','wrong-source','quiet-approved','goal-contradicts','frozen-source-altered','mutually-altered-probe']
 need(type(c['passed'])is int and c['passed']==c['total']==8 and c['skipped']==0,'Compiler control population')
 need(c['compilerSha256']==compiler_hash and c['testSha256']==test_hash,'Compiler control source identity')
 need([r['variant']for r in c['rows']]==variants,'Compiler control variants')
 for i,r in enumerate(c['rows']):need(r['passed']is True and r['skipped']is False and r['expected']==r['actual']==('accept'if i==0 else'reject'),'Compiler control contradiction')
def main():
 p=argparse.ArgumentParser();p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args();need(not a.output.exists(),'Refuse overwrite');a.output.mkdir(parents=True)
 compiler=ROOT/'ci/qemu-canary-v1/compile-canary.py';test=ROOT/'ci/qemu-canary-v1/test-compile-canary.py';control=ROOT/'validation/qemu-canary-v1/proposed-compiler-controls-v4.json';hashes={str(p):sha(p)for p in [compiler,test,control,pathlib.Path(__file__).resolve()]};controls_check(json.loads(control.read_bytes()),hashes[str(compiler)],hashes[str(test)])
 raw=a.output/'retained-replay';command=['python3',str(compiler),'--output',str(raw)];r=subprocess.run(command,capture_output=True);(a.output/'replay.stdout').write_bytes(r.stdout);(a.output/'replay.stderr').write_bytes(r.stderr);need(r.returncode==0,'Proposed compiler failed');proof=json.loads((raw/'evidence.json').read_bytes());need(proof['status']=='proposed-unregistered'and proof['registrationApproved']is False and proof['passed']==proof['total']==125 and proof['skipped']==0,'Wrong proposed packet')
 entries={x['file']:x['sha256']for x in proof['attachments']};need(len(entries)==len(proof['attachments']),'Duplicate attachment');entries.update(hashes)
 # This includes the separate boot/QEMU map omitted by the original cache-only guard.
 for file,digest in entries.items():need(sha(pathlib.Path(file))==digest,'Final attachment bytes changed: '+file)
 proof.update(finalization={'schemaVersion':1,'compilerControls':str(control),'compilerControlsSha256':hashes[str(control)],'compilerControlsPassed':8,'compilerControlsTotal':8,'sourceFilesBound':True,'extraBootAndQemuFinalReread':True,'allAttachmentsFinalReread':True,'actualReplayCommand':command,'replayExitCode':r.returncode,'replayStdoutSha256':hashlib.sha256(r.stdout).hexdigest(),'replayStderrSha256':hashlib.sha256(r.stderr).hexdigest(),'observedAt':datetime.datetime.now(datetime.timezone.utc).isoformat()},attachments=[{'file':file,'sha256':digest}for file,digest in entries.items()]);(a.output/'evidence.json').write_text(json.dumps(proof,indent=2)+'\n');print(json.dumps({'passed':125,'total':125,'skipped':0,'compilerControls':'8/8','registered':False}))
if __name__=='__main__':main()

#!/usr/bin/env python3
"""Source-only refresh of existing frozen contracts; no approvals or metric promotion."""
import argparse,datetime,hashlib,json,pathlib,subprocess,tempfile,os,re
ROOT=pathlib.Path(__file__).resolve().parents[2];HERE=pathlib.Path(__file__).resolve().parent
SHA=lambda b:hashlib.sha256(b).hexdigest()
SOURCE='788f360f0c90ce53323c1f0c3e5b6c5eedb5eed7';BUILD='04a5fa33fef6f288e7df3c7a21853c4d26038396a53b6055e0b8473b186db747'
UTC=lambda:datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z')
def build(root):return subprocess.check_output(['node','-e','console.log(require(process.argv[1]).computeBuildId(process.argv[2]))',str(root/'src/artifact'),str(root)]).decode().strip()
def main():
 a=argparse.ArgumentParser();a.add_argument('--phase',choices=['risk','support'],required=True);v=a.parse_args();out=ROOT/'validation/citation-source-rechecks-v1'/('citation-source-'+v.phase);out.mkdir(parents=True)
 evaluation=json.loads((HERE/'evaluation-v1.json').read_bytes());assert SHA((HERE/'evaluation-v1.json').read_bytes())==(HERE/'evaluation-v1.sha256').read_text().split()[0]
 snapshot=pathlib.Path(tempfile.mkdtemp(prefix='citation-source-',dir=pathlib.Path.home()/'.cache/pkgxray-optional-acceptance'))/'source';subprocess.run(['git','worktree','add','--detach',str(snapshot),SOURCE],cwd=ROOT,check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE);assert build(snapshot)==BUILD
 original=ROOT/'validation/v2-engineering-evidence/collateral-rechecks/timestamp-refresh/summary.json';old=json.loads(original.read_bytes());rows=[]
 plan=[]
 if v.phase=='risk':
  for n in range(1,4):
   for supplement in [False,True]:
    label='citation-source-risk-'+('supplement-'if supplement else'primary-')+str(n);contract=ROOT/'ci/v2-engineering-evidence-v1'/('authenticated-risk-contract-v1.1.json'if supplement else'authenticated-risk-contract-v1.json');work=out/(label+'-private-work');script='const r=require(process.argv[1]).run(process.argv[2],process.argv[3],process.argv[4],process.argv[5]);console.log(JSON.stringify(r,null,2));if(r.passed!==r.total)process.exitCode=1;';args=['node','-e',script,str(ROOT/'ci/v2-engineering-evidence-v1/risk-run.js'),str(snapshot),str(work),BUILD,str(contract)];plan.append((label,args,2 if supplement else 10))
 else:
  for execution in old['executions']:
   label='citation-source-'+execution['label'];args=[]
   for arg in execution['args']:
    arg=arg.replace(str(ROOT/'validation/v2-engineering-evidence/collateral-rechecks/timestamp-refresh'),str(out)).replace(str(ROOT),str(snapshot)).replace('ac673fcc7dd0d4dea4ca82c21461e4a5b31b04b54068b6afc9c51f0002f712cb',BUILD)
    if arg.startswith('LAUNCHER_SOURCE_COMMIT='):arg='LAUNCHER_SOURCE_COMMIT='+SOURCE
    args.append(arg)
   # Public outputs stay outside the exact source snapshot.
   args=[arg.replace(str(snapshot/'validation/citation-source-rechecks-v1'),str(ROOT/'validation/citation-source-rechecks-v1'))for arg in args]
   family=execution['label'].rsplit('-',1)[0];count={'raw-v1.1':12,'raw-v1.2':2,'raw-v1.3':10,'preparation-regressions':2,'auth-linux':31,'action':8,'raw':48,'protected-original':22,'protected':1,'preparation':20}[family];plan.append((label,args,count))
 summary={'schemaVersion':1,'status':'proposed-source-refresh-only','sourceCommit':SOURCE,'sourceBuildId':BUILD,'sourceSnapshot':str(snapshot),'evaluationSha256':SHA((HERE/'evaluation-v1.json').read_bytes()),'historicalSupportCommandsSha256':SHA(original.read_bytes()),'phase':v.phase,'executions':rows}
 def save():
  summary.update(total=sum(r['expectedTotal']for r in rows),passed=sum(r['actualPassed']for r in rows),failed=sum(r['expectedTotal']-r['actualPassed']for r in rows),skipped=sum(r['actualSkipped']for r in rows));(out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
 for label,args,count in plan:
  before=build(snapshot);start=UTC();r=subprocess.run(args,cwd=snapshot,capture_output=True);end=UTC();after=build(snapshot);stdout=out/(label+'.stdout');stderr=out/(label+'.stderr');stdout.write_bytes(r.stdout);stderr.write_bytes(r.stderr)
  passed=skipped=total=0;normalization=None
  if 'preparation-regressions' in label:
   text=r.stdout.decode();total=int(re.search(r'(?:ℹ|#) tests (\d+)',text).group(1));passed=int(re.search(r'(?:ℹ|#) pass (\d+)',text).group(1));skipped=int(re.search(r'(?:ℹ|#) skipped (\d+)',text).group(1))
  else:
   text=r.stdout.decode()
   if text.endswith('\\n'):text=text[:-2];normalization='Removed only known literal trailing backslash-n framing; original stdout retained'
   try:
    doc=json.loads(text);total=doc['total'];passed=doc['passed'];skipped=doc.get('skipped',0)
   except Exception:pass
  row={'label':label,'args':args,'cwd':str(snapshot),'expectedTotal':count,'actualTotal':total,'actualPassed':passed,'actualSkipped':skipped,'startedAt':start,'completedAt':end,'runtimeBuildIdBefore':before,'runtimeBuildIdAfter':after,'exit':r.returncode,'stdout':stdout.name,'stdoutSha256':SHA(r.stdout),'stderr':stderr.name,'stderrSha256':SHA(r.stderr),'normalization':normalization,'passed':r.returncode==0 and before==after==BUILD and total==passed==count and skipped==0};rows.append(row);save();print(json.dumps({k:row[k]for k in ['label','passed','actualTotal','actualPassed','exit']}),flush=True)
  if v.phase=='risk'and row['passed']:
   subprocess.run(['python3',str(ROOT/'ci/v2-engineering-evidence-v1/risk-retain.py'),str(stdout),str(out/(label+'-public'))],check=True,stdout=subprocess.PIPE)
  assert row['passed'],'Actual refresh failure retained; do not weaken expectations'
 assert summary['total']==(36 if v.phase=='risk' else 468) and summary['failed']==summary['skipped']==0
if __name__=='__main__':main()

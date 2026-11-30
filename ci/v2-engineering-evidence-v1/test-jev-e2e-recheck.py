#!/usr/bin/env python3
"""Benign copied-artifact controls for bounded Jev retained evidence."""
import argparse,json,pathlib,shutil,tempfile,subprocess,hashlib
ROOT=pathlib.Path(__file__).resolve().parents[2];SCRIPT=ROOT/'ci/v2-engineering-evidence-v1/jev-e2e-recheck.py'
def main():
 p=argparse.ArgumentParser();p.add_argument('--source-report',type=pathlib.Path,required=True);p.add_argument('--output-report',type=pathlib.Path,required=True);a=p.parse_args();original=json.loads(a.source_report.read_text());results=[]
 for variant in ['valid','missing-chmod-trace','root-uid','volume-not-removed','source-in-stderr','secret-on-wire','invalid-signature','host-wrong-BID','host-wrong-time','consistent-wrong-decision-reason']:
  with tempfile.TemporaryDirectory(prefix='jev-artifact-control-')as name:
   temp=pathlib.Path(name);wr=temp/'work';wr.mkdir();old=pathlib.Path(original['workRoot']);case='JE2E-002'if variant=='secret-on-wire'else'JE2E-001'
   for x in old.iterdir():
    if x.name==case:shutil.copytree(x,wr/x.name,ignore=shutil.ignore_patterns('signing.key'))
    else:(wr/x.name).symlink_to(x,target_is_directory=x.is_dir())
   report=json.loads(json.dumps(original));report['workRoot']=str(wr);row=next(x for x in report['rows']if x['id']==case);work=wr/case
   if variant=='missing-chmod-trace':
    p=work/'install.trace';p.write_text('\n'.join(l for l in p.read_text().splitlines()if'fchmodat('not in l))
   elif variant=='root-uid':
    p=work/'prepare-runtime-status.before.txt';raw=p.read_text();raw=__import__('re').sub(r'^Uid:.*$', 'Uid:\t0\t0\t0\t0',raw,flags=__import__('re').M);p.write_text(raw);proc=work/'prepare-process.json';d=json.loads(proc.read_text());d['boundaryProof']['before']['statusSha256']=hashlib.sha256(p.read_bytes()).hexdigest();proc.write_text(json.dumps(d));row['stages']['prepare']['boundaryProof']=d['boundaryProof']
   elif variant=='volume-not-removed':report['operatorVolumes'][case+'/prepare']['removed']=False
   elif variant=='source-in-stderr':
    p=work/'prepare-process.json';d=json.loads(p.read_text());d['stderr']+='\nmodule.exports = 42;\n';p.write_text(json.dumps(d));row['stages']['prepare']['stderr']=d['stderr']
   elif variant=='secret-on-wire':
    p=work/'jev-requests.jsonl';xs=[json.loads(l)for l in p.read_text().splitlines()];e=xs[0]['body']['state']['excerpts'][0];e['text']+=' sk-proj-INERTONLY0123456789ABCDEF';e['sha256']=hashlib.sha256(e['text'].encode()).hexdigest();p.write_text('\n'.join(json.dumps(x)for x in xs)+'\n');row['requests']=xs
   elif variant=='consistent-wrong-decision-reason':
    pp=work/'prepare-process.json';d=json.loads(pp.read_text());receipt=json.loads(d['stdout']);receipt['decisions'][0]['reason']='ADVERSARY_APPROVED';d['stdout']=json.dumps(receipt)+'\n';pp.write_text(json.dumps(d));row['stages']['prepare']['stdout']=d['stdout'];row['stages']['prepare']['receipt']=receipt;ap=work/'prepare-audit.jsonl';xs=[json.loads(l)for l in ap.read_text().splitlines()];xs[0]['reason']='ADVERSARY_APPROVED';xs[-1]=receipt;ap.write_text('\n'.join(json.dumps(x)for x in xs)+'\n')
   elif variant=='host-wrong-BID':row['stages']['prepare']['hostExecution']['sourceBuildIdBefore']='0'*64
   elif variant=='host-wrong-time':row['stages']['prepare']['hostExecution']['completedAt']='2000-01-01T00:00:00Z'
   elif variant=='invalid-signature':
    p=work/'bundle/manifest.json';d=json.loads(p.read_text());d['signature']='A'+d['signature'][1:];p.write_text(json.dumps(d))
   rp=temp/'report.json';rp.write_text(json.dumps(report));out=temp/'result.json';child=subprocess.run(['python3',str(SCRIPT),str(rp),'--output',str(out)],capture_output=True,text=True);d=json.loads(out.read_text())if out.exists()else{};target=next((r for r in d.get('rows',[])if r['id']==case),{});passed=target.get('passed')is(variant=='valid');results.append({'variant':variant,'passed':passed,'checkerExit':child.returncode,'targetPassed':target.get('passed'),'error':target.get('error'),'total':d.get('total')})
 out={'schemaVersion':1,'scope':'Copied benign retained payload/report mutations; target row checked separately, originals unchanged.','passed':sum(r['passed']for r in results),'total':len(results),'skipped':0,'rows':results};assert not a.output_report.exists();a.output_report.write_text(json.dumps(out,indent=2)+'\n');print(json.dumps(out,indent=2));return 0 if all(r['passed']for r in results)else 1
if __name__=='__main__':raise SystemExit(main())

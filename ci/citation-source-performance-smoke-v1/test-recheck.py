#!/usr/bin/env python3
"""Copied harmless retained data controls, not a performance benchmark."""
import argparse,hashlib,json,pathlib,shutil,subprocess,tempfile
ROOT=pathlib.Path(__file__).resolve().parents[2];HERE=pathlib.Path(__file__).resolve().parent
def main():
 p=argparse.ArgumentParser();p.add_argument('--report',type=pathlib.Path,required=True);p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args();original=json.loads(a.report.read_text());results=[]
 for variant in['valid','changed-fixed-grants','fabricated-allow','wrong-review-id','installed-byte','offline-inet','offline-key','consistent-wrong-event','expired-grant-window','wrong-authority-hash']:
  with tempfile.TemporaryDirectory(prefix='perf-smoke-recheck-')as name:
   temp=pathlib.Path(name);wr=temp/'work';wr.mkdir();old=pathlib.Path(original['workRoot']);target='PFS-002'
   for x in old.iterdir():
    if x.name==target:shutil.copytree(x,wr/x.name,ignore=shutil.ignore_patterns('signing.key'))
    elif x.name=='grant-controls'and variant=='changed-fixed-grants':shutil.copytree(x,wr/x.name)
    else:(wr/x.name).symlink_to(x,target_is_directory=x.is_dir())
   report=json.loads(json.dumps(original));report['workRoot']=str(wr);row=next(r for r in report['rows']if r['id']==target);work=wr/target
   if variant=='changed-fixed-grants':
    p=wr/'grant-controls'/target/'grants.json';p.chmod(0o600);d=json.loads(p.read_text());d[0]='0'*64;p.write_text(json.dumps(d))
   elif variant in['fabricated-allow','wrong-review-id']:
    p=work/'bundle/manifest.json';d=json.loads(p.read_text())
    if variant=='fabricated-allow':d['body']['dependencies'][0]['approval']['decision']='allow'
    else:d['body']['dependencies'][0]['reviewGrant']='0'*64
    p.write_text(json.dumps(d));payload=json.dumps({k:v for k,v in d.items()if k!='signature'},sort_keys=True,separators=(',',':'),ensure_ascii=False).encode();code="const fs=require('fs'),c=require('crypto');process.stdout.write(c.sign(null,fs.readFileSync(0),fs.readFileSync(process.argv[1])).toString('base64'));";d['signature']=subprocess.check_output(['node','-e',code,str(old/'private/signing.key')],input=payload).decode();p.write_text(json.dumps(d));identity=hashlib.sha256(payload).hexdigest()
    for stage in['prepare','verify','install']:
     pp=work/(stage+'-process.json');pr=json.loads(pp.read_text());receipt=json.loads(pr['stdout']);receipt['bundleSha256']=identity;receipt['artifactSha256']=identity
     for event in receipt['decisions']:
      if event['reason']=='INSTALL_AUTHORIZED':event['artifactSha256']=identity
     pr['stdout']=json.dumps(receipt)+'\n';pp.write_text(json.dumps(pr));row['stages'][stage]['stdout']=pr['stdout'];row['stages'][stage]['receipt']=receipt;ap=work/(stage+'-audit.jsonl');ap.write_text('\n'.join(json.dumps({'schemaVersion':1,'command':stage,**event})for event in receipt['decisions'])+'\n'+json.dumps(receipt)+'\n')
   elif variant=='installed-byte':
    p=next((work/'project/node_modules').rglob('index.js'));p.write_bytes(p.read_bytes()+b'inert added bytes')
   elif variant=='offline-inet':
    with(work/'install.trace').open('a')as f:f.write('\n999 socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) = 7\n')
   elif variant=='offline-key':
    p=work/'install-process.json';d=json.loads(p.read_text());d['boundaryProof']['before']['aliases']['/operator']['key']={'present':True};p.write_text(json.dumps(d));row['stages']['install']['boundaryProof']=d['boundaryProof']
   elif variant=='consistent-wrong-event':
    p=work/'prepare-process.json';d=json.loads(p.read_text());receipt=json.loads(d['stdout']);receipt['decisions'][0]['reason']='FAKE_APPROVED';d['stdout']=json.dumps(receipt)+'\n';p.write_text(json.dumps(d));row['stages']['prepare']['stdout']=d['stdout'];row['stages']['prepare']['receipt']=receipt;ap=work/'prepare-audit.jsonl';audit=[json.loads(l)for l in ap.read_text().splitlines()];audit[0]['reason']='FAKE_APPROVED';audit[-1]=receipt;ap.write_text('\n'.join(json.dumps(x)for x in audit)+'\n')
   if variant=='expired-grant-window':report['grantAuthorityChecks'][1]['checkedAt']='2099-01-01T00:00:00+00:00'
   if variant=='wrong-authority-hash':report['rootGrantReviewSha256']='0'*64
   rp=temp/'report.json';rp.write_text(json.dumps(report));out=temp/'checked.json';child=subprocess.run(['python3',str(HERE/'recheck.py'),str(rp),'--output',str(out)],capture_output=True,text=True);data=json.loads(out.read_text())if out.exists()else{};r=next((x for x in data.get('rows',[])if x['id']==target),{});passed=(r.get('passed')is True and child.returncode==0)if variant=='valid'else(r.get('passed')is not True and child.returncode!=0);results.append({'variant':variant,'passed':passed,'checkerExit':child.returncode,'targetPassed':r.get('passed'),'error':r.get('error'),'stderr':child.stderr[:300]})
 out={'schemaVersion':1,'scope':'Copied inert retained input mutation controls; originals unchanged; no timing samples.','passed':sum(r['passed']for r in results),'total':len(results),'skipped':0,'rows':results};assert not a.output.exists();a.output.write_text(json.dumps(out,indent=2)+'\n');print(json.dumps(out,indent=2));return 0 if all(r['passed']for r in results)else 1
if __name__=='__main__':raise SystemExit(main())

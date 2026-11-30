#!/usr/bin/env python3
import pathlib,json,importlib.util,copy,datetime,hashlib,argparse
ROOT=pathlib.Path(__file__).resolve().parents[2];file=pathlib.Path(__file__).with_name('recheck.py');s=importlib.util.spec_from_file_location('checker',file);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);p=argparse.ArgumentParser();p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args();assert not a.output.exists();base=pathlib.Path('/Users/jackadamslovell/.cache/pkgxray-citation-performance-identities-v1');scan=json.loads((base/'output/scan.json').read_bytes());inventory=json.loads((base/'fixtures/inventory.json').read_bytes());execution=json.loads((base/'output/execution.json').read_bytes());old=set(json.loads((ROOT/'validation/v2-engineering-evidence/performance-fixture-review-grants-v1.json').read_bytes()));start=datetime.datetime.fromisoformat(execution['startedAt']);end=datetime.datetime.fromisoformat(execution['completedAt']);rows=[]
for name in ['valid','old-build','allow-claim','incomplete-source','missing-row','duplicate-id','old-grant-match','changed-bytes-consistent-id','explicit-override','wrong-time','policy-changed','id-fabricated']:
 x=copy.deepcopy(scan);ids=set(old);r=x['rows'][0]
 if name=='old-build':x['runtimeBuildId']='0'*64
 if name=='allow-claim':r['decision']='allow'
 if name=='incomplete-source':r['actualReceipt']['sourceComplete']=False
 if name=='missing-row':x['rows'].pop()
 if name=='duplicate-id':x['rows'][1]['reviewId']=r['reviewId']
 if name=='old-grant-match':ids.add(r['reviewId'])
 if name=='changed-bytes-consistent-id':r['artifactSha256']=r['actualReceipt']['artifactSha256']='0'*64;r['reviewId']=m.review(r['actualReceipt'])
 if name=='explicit-override':r['actualReceipt']['authorization']['explicitOverride']=True
 if name=='wrong-time':r['actualReceipt']['issuedAt']='2000-01-01T00:00:00Z'
 if name=='policy-changed':r['actualReceipt']['policySha256']='0'*64;r['reviewId']=m.review(r['actualReceipt'])
 if name=='id-fabricated':r['reviewId']='0'*64
 try:m.validate_rows(x,inventory,ids,scan['runtimeBuildId'],start,end);accepted=True;error=None
 except Exception as e:accepted=False;error=str(e)
 rows.append({'variant':name,'expectedAccept':name=='valid','actualAccept':accepted,'passed':accepted==(name=='valid'),'skipped':False,'error':error})
out={'schemaVersion':1,'scope':'Benign copied receipt/identity controls only, no sample/guest/provider execution','checkerSha256':hashlib.sha256(file.read_bytes()).hexdigest(),'passed':sum(r['passed']for r in rows),'total':len(rows),'skipped':0,'rows':rows};a.output.write_text(json.dumps(out,indent=2)+'\n');print(out['passed'],out['total']);raise SystemExit(0 if out['passed']==out['total']else 1)

#!/usr/bin/env python3
"""Benign reviewed-combination controls on explicit current real proof indices."""
import argparse,hashlib,json,pathlib,subprocess,tempfile
ROOT=pathlib.Path(__file__).resolve().parents[2];sha=lambda b:hashlib.sha256(b).hexdigest()
def main():
 p=argparse.ArgumentParser();p.add_argument('--base-index',type=pathlib.Path,required=True);p.add_argument('--proposed-index',type=pathlib.Path,required=True);p.add_argument('--output-report',type=pathlib.Path,required=True);a=p.parse_args();rows=[]
 assert not a.output_report.exists()
 for variant in ['valid','duplicate','altered-attachment','source-mismatch','expired','changed-expectation','changed-measurement']:
  with tempfile.TemporaryDirectory(prefix='reviewed-combination-control-',dir=ROOT/'validation/v2-engineering-evidence')as n:
   tmp=pathlib.Path(n);output=tmp/'out';indices=[a.base_index.resolve(),a.proposed_index.resolve()]
   if variant=='duplicate':indices.append(a.base_index.resolve())
   elif variant!='valid':
    index=json.loads(a.proposed_index.read_bytes());selected=index['metrics'][0];record=json.loads((a.proposed_index.parent/selected['artifact']).read_bytes())
    if variant=='altered-attachment':record['attachments'][0]['sha256']='0'*64
    if variant=='source-mismatch':record['sourceBuildId']='0'*64
    if variant=='expired':record['validUntil']='2000-01-01T00:00:00Z'
    if variant=='changed-expectation':record['rows'][0]['expectedReason']='INERT_UNEXPECTED_REASON'
    if variant=='changed-measurement':record['rows'][0]['value']=0
    raw=(json.dumps(record)+'\n').encode();(tmp/'record.json').write_bytes(raw);index['metrics']=[{**selected,'artifact':'record.json','sha256':sha(raw)}];(tmp/'index.json').write_text(json.dumps(index));indices=[tmp/'index.json']
   command=['node',str(ROOT/'scripts/combine-v2-reviewed-evidence.mjs'),str(output),*[str(x)for x in indices]];r=subprocess.run(command,capture_output=True,text=True)
   good=r.returncode==0 and(output/'evidence.json').is_file()if variant=='valid'else r.returncode!=0 and not output.exists()
   rows.append({'variant':variant,'exit':r.returncode,'outputCreated':output.exists(),'passed':good,'stderr':r.stderr.strip()})
 report={'schemaVersion':1,'scope':'Review combination controls on explicit current registered fixture records; not new product/acceptance cases','total':len(rows),'passed':sum(r['passed']for r in rows),'skipped':0,'rows':rows};a.output_report.write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({k:v for k,v in report.items()if k!='rows'}));return 0 if all(r['passed']for r in rows)else 1
if __name__=='__main__':raise SystemExit(main())

#!/usr/bin/env python3
"""Copied-checkout promotion controls; never edits retained runs or real approvals."""
import hashlib,json,pathlib,shutil,subprocess,tempfile,sys
ROOT=pathlib.Path(__file__).resolve().parents[2];sha=lambda b:hashlib.sha256(b).hexdigest();source=ROOT/'validation/v2-engineering-risk-policy-proposed-v4';rows=[]
for variant in ['valid','altered-comparison','deleted-comparison']:
 with tempfile.TemporaryDirectory(prefix='pkgxray-risk-promote-')as temp:
  root=pathlib.Path(temp).resolve()
  for name in ['src','bin']:shutil.copytree(ROOT/name,root/name)
  shutil.copyfile(ROOT/'package.json',root/'package.json')
  for name in ['src','bin']:shutil.copytree(ROOT/'components/compose'/name,root/'components/compose'/name)
  for name in ['package.json','LICENSE']:shutil.copyfile(ROOT/'components/compose'/name,root/'components/compose'/name)
  shutil.copytree(ROOT/'ci/v2-readiness-v1',root/'ci/v2-readiness-v1')
  (root/'scripts').mkdir()
  for name in ['combine-v2-reviewed-evidence.mjs','v2-readiness.mjs']:shutil.copyfile(ROOT/'scripts'/name,root/'scripts'/name)
  original=json.loads((source/'introduced-risk-facts.json').read_bytes());record=dict(original)
  for attachment in record['attachments']:
   target=root/attachment['file'];target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(ROOT/attachment['file'],target)
  caseFile='ci/v2-readiness-v1/copied-only-risk-cases.json';cases={'schemaVersion':1,'metricId':'introduced-risk-facts','cases':[{k:v for k,v in r.items()if k not in ['value','skipped','artifact']}for r in record['rows']]};caseBytes=(json.dumps(cases)+'\n').encode();(root/caseFile).write_bytes(caseBytes)
  catalogue={'schemaVersion':1,'datasets':{'introduced-risk-facts':{'caseFile':caseFile,'sha256':sha(caseBytes),'kind':'internal-frozen-fixtures','scope':'Temporary copied-checkout validator fixture only; not real dataset registration.'}}};(root/'ci/v2-readiness-v1/approved-datasets.json').write_text(json.dumps(catalogue))
  proof=root/'proof';proof.mkdir();recordBytes=(json.dumps(record)+'\n').encode();(proof/'record.json').write_bytes(recordBytes);index={'schemaVersion':1,'contractId':'pkgxray-2.0-readiness-v1','metrics':[{'id':'introduced-risk-facts','artifact':'record.json','sha256':sha(recordBytes)}]};(proof/'index.json').write_text(json.dumps(index))
  comparison=root/record['rows'][0]['artifact'];assert any(a['file']==record['rows'][0]['artifact']for a in record['attachments'])
  if variant=='altered-comparison':comparison.write_bytes(comparison.read_bytes()+b'\n')
  if variant=='deleted-comparison':comparison.unlink()
  output=root/'combined';r=subprocess.run(['node',str(root/'scripts/combine-v2-reviewed-evidence.mjs'),str(output),str(proof/'index.json')],capture_output=True,text=True)
  passed=r.returncode==0 and(output/'evidence.json').is_file()if variant=='valid'else r.returncode!=0 and not output.exists()and('Proof attachment changed'in r.stderr or'ENOENT'in r.stderr)
  rows.append({'variant':variant,'exit':r.returncode,'outputCreated':output.exists(),'passed':passed,'stderr':r.stderr.strip(),'realRegistrationChanged':False})
report={'schemaVersion':1,'scope':'Actual promoter in disposable copied source/fixture catalogues; real protected catalogue and retained inputs untouched.','passed':sum(r['passed']for r in rows),'total':len(rows),'skipped':0,'rows':rows};p=pathlib.Path(sys.argv[1]);assert not p.exists();p.write_text(json.dumps(report,indent=2)+'\n');print(report['passed'],report['total']);raise SystemExit(0 if all(r['passed']for r in rows)else 1)

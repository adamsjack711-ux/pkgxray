#!/usr/bin/env python3
"""Compiler controls using copied benign checker JSON; retained originals stay unchanged."""
import argparse,json,pathlib,subprocess,tempfile,shutil
ROOT=pathlib.Path(__file__).resolve().parents[2]
def main():
 p=argparse.ArgumentParser()
 for name in ['reports-index','byte-check','checks-directory','optional-check','output-report']:p.add_argument('--'+name,type=pathlib.Path,required=True)
 a=p.parse_args();results=[]
 for variant in ['valid','omitted-audit-check','duplicate-artifact-row','omitted-boundary-check','changed-report-binding','extended-expiry','wrong-trust-group','historical-relabel','unknown-optional-boolean','optional-bad-reason','optional-hidden-skip','byte-hidden-skip']:
  with tempfile.TemporaryDirectory(prefix='compiler-control-',dir=ROOT/'validation/v2-engineering-evidence')as name:
   temp=pathlib.Path(name);checks=temp/'checks';shutil.copytree(a.checks_directory,checks,ignore=shutil.ignore_patterns('*.log'));byte=temp/'byte.json';byte.write_bytes(a.byte_check.read_bytes());optional=temp/'optional.json';optional.write_bytes(a.optional_check.read_bytes())
   target=None
   if variant=='omitted-audit-check':target=checks/'legacy-independent.json';d=json.loads(target.read_text());d['rows'][0]['checks'].pop('decisionDigests')
   elif variant=='duplicate-artifact-row':target=checks/'artifact-independent.json';d=json.loads(target.read_text());d['rows'][-1]=d['rows'][0]
   elif variant=='omitted-boundary-check':target=checks/'boundary-independent.json';d=json.loads(target.read_text());d['rows'][0]['checks'].pop('readOnlyMounts')
   elif variant=='changed-report-binding':target=byte;d=json.loads(target.read_text());d['sourceSnapshots'][0]['reportSha256']='0'*64
   elif variant=='extended-expiry':target=byte;d=json.loads(target.read_text());d['validUntil']='2099-01-01T00:00:00Z'
   elif variant=='wrong-trust-group':target=byte;d=json.loads(target.read_text());next(r for r in d['rows']if r['trustEligible'])['group']='wrong-group'
   elif variant=='historical-relabel':target=byte;d=json.loads(target.read_text());d['historicalOnly']=True
   elif variant=='optional-bad-reason':target=optional;d=json.loads(target.read_text());d['rows'][0]['reason']='UNEXPECTED_REASON'
   elif variant=='optional-hidden-skip':target=optional;d=json.loads(target.read_text());d['rows'][0]['skipped']=True
   elif variant=='byte-hidden-skip':target=byte;d=json.loads(target.read_text());d['rows'][0]['skipped']=True
   elif variant=='unknown-optional-boolean':target=optional;d=json.loads(target.read_text());d['rows'][0]['passed']=1
   if target:target.write_text(json.dumps(d))
   output=temp/'output';command=['node',str(ROOT/'ci/v2-engineering-evidence-v1/compile.mjs'),'--reports-index',str(a.reports_index),'--byte-check',str(byte),'--checks-directory',str(checks),'--optional-check',str(optional),'--output-directory',str(output)];child=subprocess.run(command,capture_output=True,text=True);passed=child.returncode==0 if variant=='valid'else child.returncode!=0 and not output.exists()
   if variant=='valid'and passed:
    files={x.name for x in output.iterdir()};passed=files=={'inventory-coverage.json','trust-tampering-rejection.json','evidence.json'}and len(json.loads((output/'inventory-coverage.json').read_text())['rows'])==186 and len(json.loads((output/'trust-tampering-rejection.json').read_text())['rows'])==120
   results.append({'id':variant,'passed':passed,'compilerExit':child.returncode,'stderr':child.stderr.strip(),'outputCreated':output.exists()})
 out={'schemaVersion':1,'scope':'Copied inert checker JSON only; originals unchanged; positive compilation and fail-closed compiler mutations, not product enforcement tests.','passed':sum(r['passed']for r in results),'total':len(results),'skipped':0,'rows':results};assert not a.output_report.exists();a.output_report.write_text(json.dumps(out,indent=2)+'\n');print(json.dumps(out,indent=2));return 0 if all(r['passed']for r in results)else 1
if __name__=='__main__':raise SystemExit(main())

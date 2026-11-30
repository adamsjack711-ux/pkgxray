#!/usr/bin/env python3
"""Clock/source/hash controls for actual runner authority guard; no samples run."""
import pathlib,json,copy,importlib.util,datetime,types,hashlib,argparse
ROOT=pathlib.Path(__file__).resolve().parents[2];file=pathlib.Path(__file__).with_name('run.py');s=importlib.util.spec_from_file_location('runner',file);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);p=argparse.ArgumentParser();p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args();assert not a.output.exists();contract=json.loads(file.with_name('contract-v1.json').read_bytes());authority=json.loads((ROOT/contract['rootGrantReview']['file']).read_bytes());real=datetime.datetime.now(datetime.timezone.utc);rows=[]
for variant in ['valid','after-expiry','before-approval','wrong-authority-hash','wrong-grant-hash','wrong-source','wrong-policy','wrong-inventory']:
 c=copy.deepcopy(contract);instant=real
 if variant=='after-expiry':instant=datetime.datetime.fromisoformat(authority['validUntil'])+datetime.timedelta(seconds=1)
 if variant=='before-approval':instant=datetime.datetime.fromisoformat(authority['reviewedAt'])-datetime.timedelta(seconds=1)
 if variant=='wrong-authority-hash':c['rootGrantReview']['sha256']='0'*64
 if variant=='wrong-grant-hash':c['inputs']['grantsSha256']='0'*64
 if variant=='wrong-source':c['sourceBuildId']='0'*64
 if variant=='wrong-policy':c['policySha256']='0'*64
 if variant=='wrong-inventory':c['inputs']['inventorySha256']='0'*64
 class Clock(datetime.datetime):
  @classmethod
  def now(cls,tz=None):return instant
 m.datetime=types.SimpleNamespace(datetime=Clock,timezone=datetime.timezone)
 try:m.grant_authority(c,'test-no-operation');accepted=True;error=None
 except Exception as e:accepted=False;error=str(e)
 rows.append({'variant':variant,'expectedAccept':variant=='valid','actualAccept':accepted,'passed':accepted==(variant=='valid'),'error':error,'skipped':False})
out={'schemaVersion':1,'scope':'Actual runner guard under synthetic clock/config inputs; no scanner/container/package execution','runnerSha256':hashlib.sha256(file.read_bytes()).hexdigest(),'passed':sum(r['passed']for r in rows),'total':len(rows),'skipped':0,'rows':rows};a.output.write_text(json.dumps(out,indent=2)+'\n');print(out['passed'],out['total']);raise SystemExit(0 if out['passed']==out['total']else 1)

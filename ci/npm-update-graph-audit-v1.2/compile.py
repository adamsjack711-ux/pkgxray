#!/usr/bin/env python3
"""Proposed local update-graph evidence; never approves/promotes a dataset."""
import argparse,datetime,gzip,hashlib,importlib.util,json,pathlib,shutil,subprocess,tempfile
ROOT=pathlib.Path(__file__).resolve().parents[2];HERE=ROOT/'ci/npm-update-graph-audit-v1.2';DATA=ROOT/'validation/npm-update-graph-v1'
def load_module(name,path):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
m=load_module('graph_byte_checker',HERE/'recheck-bytes.py');need=m.need;sha=m.digest

def main():
 a=argparse.ArgumentParser();a.add_argument('--output',type=pathlib.Path,required=True);v=a.parse_args();out=v.output.resolve();need(not out.exists(),'Refuse overwrite');contract=json.loads((HERE/'byte-contract-v1.2.json').read_bytes());need(sha((HERE/'byte-contract-v1.2.json').read_bytes())==(HERE/'byte-contract-v1.2.json.sha256').read_text().split()[0],'Frozen checker controls changed');controls=json.loads((DATA/'byte-controls-v1.2-final.json').read_bytes());need(controls['checkerSha256']==sha((HERE/'recheck-bytes.py').read_bytes())and controls['testSha256']==sha((HERE/'test-controls.py').read_bytes())and controls['contractSha256']==sha((HERE/'byte-contract-v1.2.json').read_bytes()),'Control source changed');need(controls['attachmentClosureSha256']==sha((HERE/'attachment-closure.py').read_bytes()),'Control attachment implementation changed');need(controls['passed']==controls['total']==39 and controls['skipped']==0 and[r['id']for r in controls['rows']]==[r['id']for r in contract['controls']]and all(r['passed']is True and r['actual']==e['expected']for r,e in zip(controls['rows'],contract['controls'])),'Copied controls incomplete')
 qualification=load_module('qualification',HERE/'control-qualification.py');need(controls['qualificationSha256']==sha((HERE/'control-qualification.py').read_bytes())and controls['runtimeCheckerSha256']==sha((HERE/'validate-runtime.py').read_bytes()),'Control dependency changed');qualification.validate(controls,contract['controls']);cases=json.loads((ROOT/'ci/npm-update-graph-v1/cases-v1.json').read_bytes());need(len(cases)==len({c['id']for c in cases})==206,'Unique scenario count');roots=[DATA/('candidate-final-'+str(n))for n in range(1,4)];baseline=DATA/'baseline-repaired-full-1';checker=m.Checker();candidate=checker.run(roots);oldchecker=m.Checker();before=oldchecker.run([baseline]);need(candidate['passed']==candidate['total']==669 and candidate['positivePassed']==618 and candidate['refusalsPassed']==51 and candidate['skipped']==0 and before['positivePassed']==206 and before['refusalsPassed']==17,'Full frozen populations required');need(len({json.loads((r/'execution.json').read_bytes())['workRoot']for r in roots})==3,'Independent workroot required');need(all(s['sourceBuildId']==contract_source()['buildId']and s['sourceCommit']==contract_source()['commit']for s in candidate['sourceSnapshots']),'Exact candidate source')
 now=datetime.datetime.now(datetime.timezone.utc);first=datetime.datetime.fromisoformat(candidate['earliestOriginalObservation'].replace('Z','+00:00'));last=datetime.datetime.fromisoformat(candidate['observedAt'].replace('Z','+00:00'));expiry=first+datetime.timedelta(days=7);need(first<=last<=now<expiry,'Original evidence time expired/invalid')
 direct={}
 def bind(p):
  p=pathlib.Path(p).resolve();need(p.is_file()and p.is_relative_to(ROOT),'Attachment outside checkout');raw=p.read_bytes();need(p not in direct or direct[p]==raw,'Attachment changed');direct[p]=raw;return raw
 for p in HERE.iterdir():
  if p.is_file():bind(p)
 bind(DATA/'byte-controls-v1.2-final.json')
 bind(DATA/'v1.1-prefixed-repros.json');bind(DATA/'v1.2-positive-index-prefixed-repros.json')
 for report in roots+[baseline]:
  for name in json.loads((report/'execution.json').read_bytes())['harnessFilesSha256']:bind(ROOT/'ci/npm-update-graph-v1'/name)
  # Re-execute the separate raw boundary/known executable audit.
  with tempfile.TemporaryDirectory(prefix='graph-runtime-compile-')as t:
   target=pathlib.Path(t)/'runtime.json';r=subprocess.run(['python3',str(HERE/'validate-runtime.py'),'--report-root',str(report),'--output',str(target)],capture_output=True);need(r.returncode==0,'Raw runtime audit failed');runtime=json.loads(target.read_bytes());need(runtime['passed']==runtime['cases']==223 and runtime['inetAttempts']==0 and runtime['nodeExecEntries']==638,'Runtime case/exec evidence')
   for name,digest in runtime['inputSha256'].items():need(sha(bind(report/name))==digest,'Runtime raw input changed')
 allreads={**{r['path']:r for r in before['readFiles']},**{r['path']:r for r in candidate['readFiles']}};payload_dir=DATA/'sealed-byte-payloads-v1.2';payload_dir.mkdir(exist_ok=True);mapping=[]
 for name,row in sorted(allreads.items()):
  p=pathlib.Path(name);need(p.is_file()and not p.is_symlink()and p.suffix!='.key','Missing/private original input');raw=p.read_bytes();need(sha(raw)==row['sha256']and len(raw)==row['bytes'],'Original read bytes changed');compressed=gzip.compress(raw,mtime=0);target=payload_dir/(sha(raw)+'.gz')
  if target.exists():need(target.read_bytes()==compressed,'Payload collision')
  else:target.write_bytes(compressed)
  bind(target)
  if p.resolve().is_relative_to(ROOT):bind(p)
  mapping.append({'original':name,'rawSha256':row['sha256'],'rawBytes':row['bytes'],'file':str(target.relative_to(ROOT)),'sha256':sha(compressed),'codec':'gzip'})
 inventory=DATA/'sealed-byte-inventory-v1.2.json';inventory_raw=(json.dumps({'schemaVersion':1,'scope':'Exact public fixture/source bytes consumed by independent baseline and candidate checks; private/tmp keys excluded; no current install authority','readFiles':mapping},indent=2)+'\n').encode()
 if inventory.exists():need(inventory.read_bytes()==inventory_raw,'Inventory overwrite refused')
 else:inventory.write_bytes(inventory_raw)
 bind(inventory);attachments=[{'file':str(p.relative_to(ROOT)),'sha256':sha(raw)}for p,raw in sorted(direct.items())];closure=load_module('attachment_closure',HERE/'attachment-closure.py');closure.validate(attachments,{str(p.relative_to(ROOT)):sha(raw)for p,raw in direct.items()});support=[];rows=[];index={c['id']:c for c in cases}
 for n,root in enumerate(roots,1):
  report=json.loads((root/'results.json').read_bytes())
  for row in report['rows']:
   item={'id':'run-'+str(n)+'/'+row['id'],'sourceCaseId':row['id'],'value':1,'skipped':False,'artifact':str((root/(row['id']+'-result.json')).relative_to(ROOT))}
   if row['id']in index:item['group']=index[row['id']]['family'];rows.append(item)
   else:
    item['group']='producer-refusal'if row['id'].startswith('GRAPH-N')else'authenticated-policy-hold'
    if row['id']=='GRAPH-N16':item['evidenceLimit']='Trusted frozen deletion-code and actual supplied-path/SIGNING_INVALID witness; no retained pre-call ENOENT; private key never reconstructed.'
    support.append(item)
 need(len(rows)==618 and len(support)==51,'Metric/support omissions')
 for p,raw in direct.items():need(p.read_bytes()==raw,'Attachment changed during compile')
 for name,row in allreads.items():need(sha(pathlib.Path(name).read_bytes())==row['sha256'],'Original changed at end')
 out.parent.mkdir(parents=True,exist_ok=True);stage=pathlib.Path(tempfile.mkdtemp(prefix='.graph-proposed-',dir=out.parent))
 try:
  record={'schemaVersion':1,'metricId':'update-graph-deltas','sourceBuildId':contract_source()['buildId'],'runtimeSourceReference':contract_source()['commit'],'evidenceKind':'internal-frozen-fixtures','datasetApproved':False,'readinessGateClaim':False,'registrationApproved':False,'uniqueScenarioCount':206,'repeats':3,'observedAt':candidate['observedAt'],'validUntil':expiry.isoformat().replace('+00:00','Z'),'observationWindow':{'start':candidate['earliestOriginalObservation'],'end':candidate['observedAt']},'scope':'One trusted pinned Linux harmless authenticated producer/comparator pipeline; exact206declared graph scenarios,3repeats,all51supportcontrols; no install authorization','baselineComparison':{'positive':{'numerator':206,'denominator':206},'controls':{'numerator':17,'denominator':17},'candidatePositive':{'numerator':618,'denominator':618},'candidateControls':{'numerator':51,'denominator':51},'measuredProductImprovement':False,'improvementScope':'Engineering coverage expansion only; original12-rule fixture failure repaired for equivalent both-source evaluation, not product improvement'},'limits':contract['trustLimits']+['Dev root fields/sharing only; no npm-generated devflags, optional/peer/workspace/platform/install compatibility claim','No keyless protected-PR deployment proof; fixture key only private/tmp during trusted preparation and deleted; never exported/hashed','Repeated observations are not independent specimens; no Socket parity or independent detection accuracy claim'],'attachments':attachments,'rows':rows,'supportingObservations':support};raw=(json.dumps(record,indent=2)+'\n').encode();(stage/'update-graph-deltas.json').write_bytes(raw);(stage/'evidence.json').write_text(json.dumps({'schemaVersion':1,'contractId':'pkgxray-2.0-readiness-v1','metrics':[{'id':'update-graph-deltas','artifact':'update-graph-deltas.json','sha256':sha(raw)}]},indent=2)+'\n');stage.rename(out)
 finally:
  if stage.exists():shutil.rmtree(stage)
 print(json.dumps({'compiled':True,'registered':False,'ready':False,'positive':618,'controls':51,'uniqueGraphs':206,'attachments':len(attachments),'originalReadFiles':len(mapping)}))
def contract_source():return json.loads((ROOT/'ci/npm-update-graph-v1/contract-v1.json').read_bytes())['candidate']
if __name__=='__main__':main()

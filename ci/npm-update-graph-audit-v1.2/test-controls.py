#!/usr/bin/env python3
"""Copied public-file mutations; originals and stored passed flags remain intact."""
import argparse,copy,hashlib,importlib.util,json,pathlib,shutil,subprocess,tempfile,datetime
ROOT=pathlib.Path(__file__).resolve().parents[2];CI=ROOT/'ci/npm-update-graph-audit-v1.2';MODELS=ROOT/'ci/npm-update-graph-v1'
spec=importlib.util.spec_from_file_location('bytes_checker',CI/'recheck-bytes.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
def main():
 a=argparse.ArgumentParser();a.add_argument('--report-root',type=pathlib.Path,required=True);a.add_argument('--output',type=pathlib.Path,required=True);v=a.parse_args();root=v.report_root.resolve();need=m.need;need(not v.output.exists(),'Refuse overwrite');contract=json.loads((CI/'byte-contract-v1.2.json').read_bytes());cases=json.loads((MODELS/'cases-v1.json').read_bytes());models={x['id']:x for x in cases};extra=json.loads((MODELS/'compare-controls-v1.1.json').read_bytes())['cases'][0];report=json.loads((root/'results.json').read_bytes());execution=json.loads((root/'execution.json').read_bytes());source=report['sourceBuildId'];source_root=pathlib.Path(execution['workRoot'])/'scanner';rows=[]
 def trial(item,callback,method):
  start=datetime.datetime.now(datetime.timezone.utc).isoformat();actual='accept';error=None
  try:callback()
  except (ValueError,FileNotFoundError,AssertionError)as e:actual='refuse';error=type(e).__name__+': '+str(e)
  except Exception as e:actual='unexpected-error';error=type(e).__name__+': '+str(e)
  row={'id':item['id'],'expected':item['expected'],'actual':actual,'passed':actual==item['expected'],'skipped':False,'storedPassedFlagsRemainTrue':True,'method':method,'startedAt':start,'completedAt':datetime.datetime.now(datetime.timezone.utc).isoformat(),'diagnostic':error};rows.append(row);print(json.dumps(row),flush=True)
 trial(contract['controls'][0],lambda:m.Checker().run([root]),'Complete223case independent retained-byte/source/crypto/oracle replay')
 need(rows[-1]['passed'],'Positive control must pass')
 with tempfile.TemporaryDirectory(prefix='graph-byte-controls-',dir=pathlib.Path.home()/'.cache/pkgxray-optional-acceptance')as temp:
  temp=pathlib.Path(temp)
  def clone(case_id):
   target=pathlib.Path(tempfile.mkdtemp(prefix=case_id+'-',dir=temp));shutil.copytree(root/case_id,target/case_id);row=copy.deepcopy(next(r for r in report['rows']if r['id']==case_id));(target/(case_id+'-result.json')).write_text(json.dumps(row));(target/'archives').mkdir()
   for side in['before','after']:
    envelope=json.loads((root/case_id/(side+'-snapshot.json')).read_bytes())
    for artifact in envelope['body']['artifacts']:
     p=root/'archives'/(artifact['archiveSha256']+'.tgz');dest=target/'archives'/p.name
     if not dest.exists():shutil.copyfile(p,dest)
   return target,row
  def save(root,row):
   (root/(row['id']+'-result.json')).write_text(json.dumps(row))
  def check(root,row,item,outer=None):
   c=m.Checker();c.set_window(outer or execution);need(c.source_build(source_root,source)==source,'Protected source');c.case(root,item,row,source,models);c.signatures_valid()
  # Every mutation starts with a clean independent case-copy positive check.
  for item in contract['controls'][1:14]:
   cid='GRAPH-C01'if item['id']=='cleared-policy-hold'else'GRAPH-021';target,row=clone(cid);fixture=extra if cid=='GRAPH-C01'else models[cid];check(target,row,fixture);d=target/cid;kind=item['id']
   if kind in['altered-archive','missing-archive']:
    p=next((target/'archives').iterdir())
    if kind=='missing-archive':p.unlink()
    else:p.write_bytes(p.read_bytes()+b'INERT_MUTATION')
   elif kind in['altered-snapshot-signature','wrong-signed-source']:
    p=d/'before-snapshot.json';doc=json.loads(p.read_bytes())
    if kind=='altered-snapshot-signature':doc['signature']='A'*86+'=='
    else:doc['body']['scannerBuildId']='0'*64
    p.write_text(json.dumps(doc))
   elif kind=='altered-project-bytes':
    p=d/'before-project/package.json';p.write_bytes(p.read_bytes()+b' ')
   elif kind in['wrong-edge-target','wrong-edge-version','missing-graph-node']:
    p=d/'after-graph.json';doc=json.loads(p.read_bytes())
    if kind=='missing-graph-node':doc['nodes'].pop()
    elif kind=='wrong-edge-target':doc['edges'][0]['target']='node_modules/INERT_WRONG_TARGET'
    else:doc['edges'][0]['version']='9.0.0'
    p.write_text(json.dumps(doc))
   else:
    p=d/'compare-process.json';record=json.loads(p.read_bytes());data=copy.deepcopy(row['comparison']['data'])
    if kind=='wrong-change':data['changes'][0]['type']='removed'
    elif kind=='wrong-process-reason':data['reason']='INERT_WRONG_REASON'
    elif kind=='cleared-policy-hold':data.update(reason='UPDATE_REVIEW_COMPLETE',status='compared',verdict='safe');record['exit']=0
    elif kind=='missing-process-utc':record.pop('startedAt')
    elif kind=='future-process-utc':record.update(startedAt='2099-01-01T00:00:00.000Z',completedAt='2099-01-01T00:01:00.000Z')
    else:raise ValueError('Unknown mutation')
    stdout=(json.dumps(data,indent=2)+'\n').encode();(d/'compare.stdout').write_bytes(stdout);record['stdoutSha256']=m.digest(stdout);p.write_text(json.dumps(record));row['comparison']={**record,'data':data};save(target,row)
   trial(item,lambda:check(target,row,fixture),'Copied real signed case/project/archive/graph/process data; all pass flags preserved')
  item=contract['controls'][14];target=temp/'omitted-refusal';target.mkdir();doc=copy.deepcopy(report);doc['rows']=[r for r in doc['rows']if r['id']!='GRAPH-N13'];(target/'results.json').write_text(json.dumps(doc));shutil.copyfile(root/'execution.json',target/'execution.json');trial(item,lambda:m.Checker().run([target]),'Copied full report omits one mandatory source refusal while total/passed remain223')
  item=contract['controls'][15];target=temp/'source';shutil.copytree(source_root,target);(target/'src/auditor.js').unlink();trial(item,lambda:need(m.Checker().source_build(target,source)==source,'Protected source digest mismatch'),'Copied protected source missing actual scanner file')
  item=contract['controls'][16];target=temp/'extraexec';target.mkdir()
  for name in ['results.json','execution.json','runtime-status.before.txt','runtime-status.after.txt','runtime-mountinfo.before.txt','runtime-mountinfo.after.txt','network-exec.trace','stdout.log','stderr.log']:shutil.copyfile(root/name,target/name)
  p=target/'network-exec.trace';p.write_bytes(p.read_bytes()+b'999 execve("/usr/local/bin/node", ["/usr/local/bin/node", "/output/GRAPH-021/package/index.js"], 0x0) = 0\n')
  def runtime():
   out=temp/'unexpected-exec-audit.json';r=subprocess.run(['python3',str(CI/'validate-runtime.py'),'--report-root',str(target),'--output',str(out),'--expected-report-root',str(root)],capture_output=True);need(r.returncode==0,'Copied trace package-code execution refused')
  trial(item,runtime,'Copied actual global raw trace gains package Node execution; report pass flags unchanged')
  # Compiler closure shares this exact public-input digest set; expected is not
  # taken from a caller-supplied attachment ledger.
  checker=m.Checker();checker.run([root]);expected={p:x['sha256']for p,x in checker.reads.items()};attachments=[{'file':p,'sha256':h}for p,h in sorted(expected.items())]
  closure_spec=importlib.util.spec_from_file_location('closure',CI/'attachment-closure.py');closure_module=importlib.util.module_from_spec(closure_spec);closure_spec.loader.exec_module(closure_module)
  def closure(values):closure_module.validate(values,expected)
  trial(contract['controls'][17],lambda:closure(attachments[:-1]),'Copied complete consumed-byte attachment ledger omits one file')
  bad=copy.deepcopy(attachments);bad[0]['sha256']='0'*64;trial(contract['controls'][18],lambda:closure(bad),'Copied consumed-byte ledger alters a digest')
  # Additive v1.1 peer repros. The original37 input contract is pinned in
  # source; paired model+sidecar updates must never redefine original outcomes.
  for offset,name in enumerate(['cases-v1.json','refusals-v1.json','contract-v1.json','compare-controls-v1.1.json']):
   case=contract['controls'][19+offset];directory=pathlib.Path(tempfile.mkdtemp(prefix='matrix-',dir=temp))
   for filename in ['cases-v1.json','refusals-v1.json','contract-v1.json','compare-controls-v1.1.json']:
    shutil.copyfile(MODELS/filename,directory/filename);shutil.copyfile(MODELS/(filename+'.sha256'),directory/(filename+'.sha256'))
   doc=json.loads((directory/name).read_bytes())
   if isinstance(doc,list):doc[0]['INERT_DRIFT']=True
   else:doc['INERT_DRIFT']=True
   raw=(json.dumps(doc)+'\n').encode();(directory/name).write_bytes(raw);(directory/(name+'.sha256')).write_text(m.digest(raw)+'  '+name+'\n')
   trial(case,lambda directory=directory,name=name:m.Checker(matrix_root=directory).frozen(name),'Copied matrix and matching mutable sidecar changed; immutable original pin retained')
  for offset in range(3):
   item=contract['controls'][23+offset];target,row=clone('GRAPH-021');fixture=models['GRAPH-021'];check(target,row,fixture);d=target/'GRAPH-021';record=json.loads((d/'compare-process.json').read_bytes());outer=copy.deepcopy(execution)
   if offset==0:record.update(startedAt='2000-01-01T00:00:00.000Z',completedAt='2000-01-01T00:00:00.000Z')
   elif offset==1:
    instant=row['producers']['before']['completedAt'];record.update(startedAt=instant,completedAt=instant)
   else:
    instant=datetime.datetime.fromisoformat(row['producers']['before']['startedAt'].replace('Z','+00:00'))+datetime.timedelta(milliseconds=1);outer['startedAt']=instant.isoformat(timespec='milliseconds').replace('+00:00','Z')
   (d/'compare-process.json').write_text(json.dumps(record));row['comparison']={**record,'data':row['comparison']['data']};save(target,row)
   trial(item,lambda:check(target,row,fixture,outer),'Copied consistent per-child metadata violates real cohort window or producer-before-compare ordering')
  def copy_runtime():
   target=pathlib.Path(tempfile.mkdtemp(prefix='outer-',dir=temp))
   for name in ['results.json','execution.json','runtime-status.before.txt','runtime-status.after.txt','runtime-mountinfo.before.txt','runtime-mountinfo.after.txt','network-exec.trace','stdout.log','stderr.log']:shutil.copyfile(root/name,target/name)
   return target
  def check_runtime(target):
   output=target/'audit.json';result=subprocess.run(['python3',str(CI/'validate-runtime.py'),'--report-root',str(target),'--expected-report-root',str(root),'--output',str(output)],capture_output=True);need(result.returncode==0,'Outer bytes/launcher contract refused')
  outer_cases=contract['controls'][26:33]+[contract['controls'][35],contract['controls'][36]]
  for item in outer_cases:
   target=copy_runtime();check_runtime(target);doc=json.loads((target/'execution.json').read_bytes());kind=item['id']
   if kind=='outer-stdout-altered':(target/'stdout.log').write_bytes((target/'stdout.log').read_bytes()+b'INERT_OUTER_CHANGE')
   elif kind=='outer-stdout-missing':(target/'stdout.log').unlink()
   elif kind=='outer-stderr-altered':(target/'stderr.log').write_bytes(b'INERT_OUTER_ERROR')
   elif kind=='outer-launcher-args':doc['args']=['INERT-WRONG-LAUNCHER']
   elif kind=='outer-image':doc['imageId']='INERT-WRONG-IMAGE'
   elif kind=='outer-network-flag':doc['networkNone']=False
   elif kind=='outer-mount-plan':doc['args']=[arg.replace('target=/scanner,readonly','target=/scanner')for arg in doc['args']]
   elif kind=='outer-exit-bool':doc['exit']=False
   elif kind=='outer-combined-no-logs':
    doc.update(args=['INERT-WRONG-LAUNCHER'],imageId='INERT-WRONG-IMAGE',networkNone=False,stdoutSha256='0'*64,stderrSha256='0'*64);(target/'stdout.log').unlink();(target/'stderr.log').unlink()
   else:raise ValueError('Unknown outer mutation')
   (target/'execution.json').write_text(json.dumps(doc));trial(item,lambda:check_runtime(target),'Copied actual outer log/launcher/image/network fields; genuine child outcomes and pass flags untouched')
  qualification_spec=importlib.util.spec_from_file_location('qualification',CI/'control-qualification.py');qualification=importlib.util.module_from_spec(qualification_spec);qualification_spec.loader.exec_module(qualification)
  valid={'passed':39,'total':39,'skipped':0,'rows':[{'id':x['id'],'expected':x['expected'],'actual':x['expected'],'passed':True,'skipped':False}for x in contract['controls']]};qualification.validate(valid,contract['controls'])
  skipped=copy.deepcopy(valid);skipped['rows'][0]['skipped']=True;trial(contract['controls'][33],lambda:qualification.validate(skipped,contract['controls']),'Copied individual control skippedtrue despite aggregate0 and passedtrue')
  counters=copy.deepcopy(valid);counters['skipped']=False;trial(contract['controls'][34],lambda:qualification.validate(counters,contract['controls']),'Copied bool counter must not stand in for integer zero')
  for item in contract['controls'][37:39]:
   target,row=clone('GRAPH-021');fixture=models['GRAPH-021'];check(target,row,fixture);p=target/'GRAPH-021'/'before-archives.json'
   if item['id']=='missing-positive-archive-index':p.unlink()
   else:p.write_text('{"INERT-WRONG-LOCATION":"/output/archives/INERT-WRONG.tgz"}\n')
   trial(item,lambda:check(target,row,fixture),'Copied actual positive producer index missing or wrong mapping; valid signatures/source/archive/outcomes unchanged')
  order={case['id']:i for i,case in enumerate(contract['controls'])};rows.sort(key=lambda row:order[row['id']])
 result={'schemaVersion':1,'checkerSha256':m.digest((CI/'recheck-bytes.py').read_bytes()),'testSha256':m.digest(pathlib.Path(__file__).read_bytes()),'attachmentClosureSha256':m.digest((CI/'attachment-closure.py').read_bytes()),'qualificationSha256':m.digest((CI/'control-qualification.py').read_bytes()),'runtimeCheckerSha256':m.digest((CI/'validate-runtime.py').read_bytes()),'contractSha256':m.digest((CI/'byte-contract-v1.2.json').read_bytes()),'scope':'Copied harmless retained fixtures and raw metadata; no package code or paid provider execution','passed':sum(r['passed']for r in rows),'total':len(rows),'skipped':0,'rows':rows};v.output.write_text(json.dumps(result,indent=2)+'\n');need(result['passed']==result['total']==39,'Control failure retained')
if __name__=='__main__':main()

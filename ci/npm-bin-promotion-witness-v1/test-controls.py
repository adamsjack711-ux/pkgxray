#!/usr/bin/env python3
"""Benign copied-data source-witness controls. No npm, Node or package execution."""
import argparse,copy,hashlib,importlib.util,json,os,pathlib,shutil,subprocess,tempfile
HERE=pathlib.Path(__file__).resolve().parent;ROOT=HERE.parents[1]
s=importlib.util.spec_from_file_location('witness',HERE/'run.py');m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
def main():
 a=argparse.ArgumentParser();a.add_argument('--output',type=pathlib.Path,required=True);v=a.parse_args();assert not v.output.exists();doc=m.contract();source=m.source_snapshot(ROOT);assert source['buildId']==doc['sourceSelections']['candidate']['buildId'];original=json.loads((ROOT/'validation/npm-bin-promotion-v1/candidate-v1/result.json').read_bytes());rows=[]
 with tempfile.TemporaryDirectory(prefix='bin-source-witness-controls-')as t:
  root=pathlib.Path(t).resolve()
  def copied(name):
   dest=root/name;dest.mkdir()
   for name in source['files']:
    target=dest/name;target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(ROOT/name,target)
   return dest
  for item in doc['controls']:
   variants=item.get('subcases',[None]);subrows=[]
   for n,variant in enumerate(variants):
    fixture=copied(item['id']+'-'+str(n));calls=[]
    if item['id']=='BW002':(fixture/'src/artifact.js').write_text("module.exports={BUILD_ID:'"+source['buildId']+"'};\n")
    if variant=='symlink-file':
     p=fixture/'src/auditor.js';p.unlink();p.symlink_to(ROOT/'src/auditor.js')
    if variant=='symlink-dir':(fixture/'src/linked-runtime').symlink_to(ROOT/'src',target_is_directory=True)
    if variant=='fifo':p=fixture/'src/auditor.js';p.unlink();os.mkfifo(p)
    def runner(argv,**kwargs):
     calls.append(list(argv));report=copy.deepcopy(original);report['source']=str(fixture)
     if item['id']=='BW005':report['buildId']=doc['sourceSelections']['baseline']['buildId']
     pathlib.Path(argv[-1]).write_text(json.dumps(report)+'\n')
     if item['id']=='BW004':
      p=fixture/'src/auditor.js';p.write_bytes(p.read_bytes()+b'\n// inert post-operation fixture mutation\n')
     out=('TAP version 13\n1..8\n'+'\n'.join('ok '+str(i)+' - '+r['id']+' '+r['fault']for i,r in enumerate(report['rows'],1))+'\n').encode();return subprocess.CompletedProcess(argv,0,out,b'')
    record=m.execute(fixture,'candidate',root/(item['id']+'-out-'+str(n)),runner=runner);expected=item['expected'];actual='accept'if record['witnessPassed']else'refuse-'+record['phase'];passed=actual==expected and len(calls)==item['childCalls'];subrows.append({'variant':variant,'passed':passed,'expected':expected,'actual':actual,'reason':record['reason'],'childCalls':len(calls),'sourceBeforeBuild':record.get('sourceBefore',{}).get('buildId'),'childIsTrustedStub':True})
   rows.append({'id':item['id'],'passed':all(r['passed']for r in subrows),'skipped':False,'subcases':subrows})
 result={'schemaVersion':1,'scope':'Copied runtime data and copied consistent childreport; trusted Python stub only, zero npm/Node/package/provider execution','contractSha256':m.CONTRACT_SHA256,'wrapperSha256':m.sha((HERE/'run.py').read_bytes()),'testSha256':m.sha(pathlib.Path(__file__).read_bytes()),'passed':sum(r['passed']for r in rows),'total':len(rows),'subcasesPassed':sum(r['passed']for row in rows for r in row['subcases']),'subcasesTotal':sum(len(row['subcases'])for row in rows),'skipped':0,'rows':rows};v.output.parent.mkdir(parents=True,exist_ok=True);v.output.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps({k:v for k,v in result.items()if k!='rows'}));assert result['passed']==result['total']==5 and result['subcasesPassed']==result['subcasesTotal']==7
if __name__=='__main__':main()

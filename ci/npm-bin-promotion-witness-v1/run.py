#!/usr/bin/env python3
"""Independent Python source witness. Fixed trusted probe; no package/source imports."""
import argparse,datetime,hashlib,json,os,pathlib,re,shutil,stat,subprocess,tempfile
ROOT=pathlib.Path(__file__).resolve().parents[2];HERE=pathlib.Path(__file__).resolve().parent
CONTRACT_SHA256='b4dd5dc2a19905f293300cae22d3d8acac56e6436927235f1e868f79ba4172c5'
sha=lambda raw:hashlib.sha256(raw).hexdigest()
now=lambda:datetime.datetime.now(datetime.timezone.utc).isoformat()
class Refusal(ValueError):pass
def need(value,reason):
 if not value:raise Refusal(reason)
def regular(path):
 path=pathlib.Path(path).absolute()
 for p in [path,*path.parents]:need(not p.is_symlink(),'SYMLINK_INPUT')
 need(stat.S_ISREG(path.lstat().st_mode),'NONREGULAR_INPUT');return path.read_bytes()
def contract():
 raw=regular(HERE/'contract-v1.json');need(sha(raw)==CONTRACT_SHA256,'WITNESS_CONTRACT_CHANGED');doc=json.loads(raw)
 for name,want in doc['pinnedInputs'].items():need(sha(regular(ROOT/name))==want,'PROBE_INPUT_CHANGED')
 return doc

def source_snapshot(root):
 root=pathlib.Path(root).absolute();need(root.is_dir(),'SOURCE_MISSING')
 for p in [root,*root.parents]:need(not p.is_symlink(),'SOURCE_SYMLINK')
 names=['package.json','components/compose/package.json','components/compose/LICENSE']
 def walk(directory):
  need(stat.S_ISDIR(directory.lstat().st_mode),'SOURCE_DIRECTORY_INVALID')
  for child in sorted(directory.iterdir()):
   mode=child.lstat().st_mode
   need(not stat.S_ISLNK(mode),'SOURCE_SYMLINK')
   if stat.S_ISDIR(mode):walk(child)
   else:need(stat.S_ISREG(mode),'SOURCE_NONREGULAR');names.append(child.relative_to(root).as_posix())
 for name in ['src','bin','components/compose/src','components/compose/bin']:walk(root/name)
 digest=hashlib.sha256();files={}
 for name in sorted(names):
  raw=regular(root/name);digest.update((name+'\0'+str(len(raw))+'\0').encode());digest.update(raw);files[name]={'sha256':sha(raw),'bytes':len(raw)}
 return {'sourceRoot':str(root),'buildId':digest.hexdigest(),'files':files}

def validate_report(report,probe_contract,selection,source,exit_code,stdout):
 need(type(exit_code)is int and exit_code in [0,1],'CHILD_EXIT_INVALID')
 need(report.get('buildId')==selection['buildId']and report.get('source')==str(source),'CHILD_SOURCE_DISAGREEMENT')
 need(report.get('contractSha256')==sha(regular(ROOT/'ci/npm-bin-promotion-v1/contract-v1.json')),'CHILD_CONTRACT_DISAGREEMENT')
 rows=report.get('rows');expected=probe_contract['cases'];need(isinstance(rows,list)and len(rows)==8 and [r.get('id')for r in rows]==[r['id']for r in expected],'CHILD_CASE_POPULATION_INVALID')
 for row,want in zip(rows,expected):
  need(row.get('expected')==want['expected']and row.get('fault')==want['fault']and row.get('fixture')==want['fixture'],'CHILD_EXPECTATION_CHANGED')
  actual=row.get('actual');need(isinstance(actual,dict)and type(actual.get('realNpmRuns'))is int and actual['realNpmRuns']==1 and actual.get('mutationApplied')is True,'CHILD_OPERATION_INVALID')
  matched=all(type(actual.get(k))is type(v)and actual.get(k)==v for k,v in want['expected'].items());need(type(row.get('passed'))is bool and row['passed']==matched,'CHILD_PASSED_FLAG_INVALID')
  need(all(flag in row.get('npmArgv',[])for flag in ['ci','--offline','--ignore-scripts','--no-audit','--no-fund']),'CHILD_NPM_FLAGS_INVALID')
 for k,value in [('total',8),('skipped',0),('passed',sum(r['passed']for r in rows))]:need(type(report.get(k))is int and report[k]==value,'CHILD_COUNTER_INVALID')
 for key,kind,total in [('positive','returned',2),('negative','threw',6)]:
  data=report.get(key);need(isinstance(data,dict)and type(data.get('passed'))is int and type(data.get('total'))is int and data['total']==total and data['passed']==sum(r['passed']for r in rows if r['expected']['outcome']==kind),'CHILD_GROUP_INVALID')
 need(exit_code==(0 if report['passed']==8 else 1),'CHILD_EXIT_DISAGREEMENT')
 lines=stdout.decode().splitlines();tap=[line for line in lines if re.match(r'^(?:not )?ok \d+ - ',line)];need(len(tap)==8,'CHILD_TAP_INVALID')
 for n,(line,row)in enumerate(zip(tap,rows),1):need(line==('ok 'if row['passed']else'not ok ')+str(n)+' - '+row['id']+' '+row['fault'],'CHILD_TAP_DISAGREEMENT')
 return {'caseIds':[r['id']for r in rows],'passed':report['passed'],'total':8,'skipped':0,'positive':report['positive'],'negative':report['negative']}

def execute(source,mode,output,runner=None):
 output=pathlib.Path(output).absolute();need(not output.exists(),'OUTPUT_EXISTS');output.mkdir(parents=True,mode=0o700)
 record={'schemaVersion':1,'scope':'Local ordinary installer source witness only; no protected Linux/signed bundle/network/release gate credit','registrationApproved':False,'readinessGateClaim':False,'startedAt':now(),'mode':mode,'witnessPassed':False,'phase':'before-child','source':str(pathlib.Path(source).absolute()),'wrapperSha256':sha(regular(pathlib.Path(__file__))),'contractSha256':CONTRACT_SHA256}
 try:
  doc=contract();need(mode in doc['sourceSelections'],'MODE_INVALID');selection=doc['sourceSelections'][mode];record['expectedSource']=selection;record['sourceHashStartedAt']=now();before=source_snapshot(source);record['sourceHashCompletedAt']=now();record['sourceBefore']=before;need(before['buildId']==selection['buildId'],'SOURCE_BUILD_MISMATCH')
  node=shutil.which('node',path='/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin');need(node is not None,'NODE_MISSING');node=pathlib.Path(node).resolve();record['nodeExecutable']={'path':str(node),'sha256':sha(regular(node))}
  report_file=output/'result.json';argv=[str(node),str(ROOT/'ci/npm-bin-promotion-v1/probe.cjs'),str(report_file)];record['command']=argv
  with tempfile.TemporaryDirectory(prefix='pkgxray-bin-witness-home-')as home:
   env={'PATH':'/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin','HOME':str(pathlib.Path(home).resolve()),'LANG':'C.UTF-8','LC_ALL':'C.UTF-8','PKGXRAY_PROBE_SOURCE':str(pathlib.Path(source).absolute())}
   record['environmentNames']=sorted(env);record['childStartedAt']=now();record['phase']='after-child';p=(runner or subprocess.run)(argv,capture_output=True,env=env,timeout=120);record['childCompletedAt']=now();need(type(p.returncode)is int,'CHILD_EXIT_INVALID');record['exit']=p.returncode
   (output/'actual.stdout').write_bytes(p.stdout);(output/'actual.stderr').write_bytes(p.stderr);record['stdoutSha256']=sha(p.stdout);record['stderrSha256']=sha(p.stderr)
  record['sourceAfterHashStartedAt']=now();after=source_snapshot(source);record['sourceAfterHashCompletedAt']=now();record['sourceAfter']=after;need(after==before,'SOURCE_CHANGED_DURING_OPERATION')
  # Re-read every pinned harness/fixture byte too; runtime and test payloads stable.
  contract();need(sha(regular(pathlib.Path(__file__)))==record['wrapperSha256'],'WRAPPER_CHANGED_DURING_OPERATION')
  report_raw=regular(report_file);record['resultSha256']=sha(report_raw);report=json.loads(report_raw);probe_contract=json.loads(regular(ROOT/'ci/npm-bin-promotion-v1/contract-v1.json'));record['actualCounts']=validate_report(report,probe_contract,selection,pathlib.Path(source).absolute(),p.returncode,p.stdout);need(not p.stderr,'UNEXPECTED_CHILD_STDERR');record['witnessPassed']=True;record['reason']='SOURCE_WITNESS_VALID';record['phase']='complete';record['nodeVersionReported']=report['node'];record['platform']=os.sys.platform
 except (Refusal,OSError,ValueError,subprocess.TimeoutExpired)as error:
  record['reason']=str(error)if isinstance(error,Refusal)else type(error).__name__;record['witnessPassed']=False
 finally:
  record['completedAt']=now();(output/'witness.json').write_text(json.dumps(record,indent=2)+'\n')
 return record

def main():
 p=argparse.ArgumentParser();p.add_argument('--source',type=pathlib.Path,required=True);p.add_argument('--mode',choices=['baseline','candidate'],required=True);p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args();record=execute(a.source,a.mode,a.output);print(json.dumps({k:record[k]for k in ['witnessPassed','reason','phase']}));return(0 if record['witnessPassed']else 2)
if __name__=='__main__':raise SystemExit(main())

#!/usr/bin/env python3
"""Frozen optional matrix, real pinned Linux/npm; no product source mutation."""
import argparse,hashlib,json,pathlib,subprocess,tempfile,time,re,os,uuid
ROOT=pathlib.Path(__file__).resolve().parents[2];SUITE=ROOT/'ci/npm-bundle-v1';OPTIONAL=ROOT/'ci/npm-optional-contract-v1';IMAGE='pkgxray-bundle-pilot:local'
def run(args,check=True,**options):
 r=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=120,**options)
 if check and r.returncode:raise RuntimeError(r.stderr[-2000:])
 return r
def load(p):return json.loads(p.read_text())
def sha(b):return hashlib.sha256(b).hexdigest()
def mount(source,target,ro=False):return ['--mount',f'type=bind,source={source},target={target}'+(',readonly'if ro else'')]
PREVIOUS_BYTES=b'previous install sentinel\n'
def previous_state(modules):
 expected=sha(PREVIOUS_BYTES);file=modules/'PREVIOUS';observed=None
 try:
  entries=list(modules.iterdir());regular=file.is_file()and not file.is_symlink();exact=modules.is_dir()and not modules.is_symlink()and len(entries)==1 and entries[0].name=='PREVIOUS'and regular
  if regular and file.stat().st_size<1024:observed=sha(file.read_bytes())
 except OSError:exact=False
 return {'expectedSha256':expected,'actualSha256':observed,'exactSingleRegularFileTree':exact,'unchanged':exact and observed==expected}
def boundary_valid(proof,command):
 if not proof or set(proof)!={'before','after'}:return False
 for when in ['before','after']:
  observations=proof[when].get('aliases',{})
  if set(observations)!={'/operator','/work/operator'}:return False
  for alias,value in observations.items():
   if value.get('directory')!={'uid':0,'mode':'0755','regular':True}:return False
   if set(value.get('files',{}))!={'policy.json','trust.json','evidence.json','runner.json'}:return False
   for name,info in value['files'].items():
    if info.get('chmodBlocked')is not True or info.get('chmodErrorCode')not in ['EROFS','EPERM','EACCES']or info.get('uid')!=0 or info.get('mode')!='0444'or info.get('regular')is not True or info.get('writable')is not False:return False
    if info.get('sha256')!=proof['before']['aliases']['/operator']['files'][name].get('sha256'):return False
   key=value.get('key',{})
   if command=='prepare':
    if key.get('present')is not True or key.get('uid')!=1000 or key.get('mode')!='0600'or key.get('regular')is not True or key.get('chmodBlocked')is not True or key.get('chmodErrorCode')not in ['EROFS','EPERM','EACCES']:return False
   elif key!={'present':False}:return False
 return True
def raw_boundary_valid(work,proof,stage):
 try:return bool(proof)and all(proof[w].get(k)==stage+suffix+'.'+w+'.txt'and sha((work/proof[w][k]).read_bytes())==proof[w].get(h)for w in ['before','after']for k,h,suffix in [('statusFile','statusSha256','-runtime-status'),('mountinfoFile','mountinfoSha256','-mountinfo')])
 except (KeyError,OSError,TypeError):return False
def main():
 a=argparse.ArgumentParser();a.add_argument('--source',required=True);a.add_argument('--label',required=True);a.add_argument('--case');args=a.parse_args()
 boundary_contract=OPTIONAL/'harness-boundary-v1.json';assert sha(boundary_contract.read_bytes())==boundary_contract.with_suffix('.sha256').read_text().split()[0],'Frozen harness boundary changed'
 boundary_supplement=OPTIONAL/'harness-boundary-v1.1.json';assert sha(boundary_supplement.read_bytes())==boundary_supplement.with_suffix('.sha256').read_text().split()[0],'Frozen chmod regression changed'
 matrix_path=OPTIONAL/'matrix-v1.json';matrix=load(matrix_path);assert sha(matrix_path.read_bytes())==matrix_path.with_suffix('.sha256').read_text().split()[0],'Frozen matrix changed'
 cases=[c for c in matrix['cases']if not args.case or c['id']==args.case];assert cases,'Unknown case'
 source=run(['git','-C',str(ROOT),'rev-parse',args.source+'^{commit}']).stdout.strip();baseline=source==matrix['frozenBaseline']
 reportdir=ROOT/'validation/npm-optional-contract-v1'/args.label;reportdir.mkdir(parents=True,exist_ok=True);assert not(reportdir/'results.json').exists(),'Never overwrite evidence'
 cache=pathlib.Path.home()/'.cache/pkgxray-optional-acceptance';cache.mkdir(parents=True,exist_ok=True);workroot=pathlib.Path(tempfile.mkdtemp(prefix=args.label+'-',dir=cache));scanner=workroot/'scanner';scanner.mkdir()
 archive=subprocess.check_output(['git','-C',str(ROOT),'archive',source,'src','bin','package.json','components/compose']);subprocess.run(['tar','-xf','-','-C',str(scanner)],input=archive,check=True)
 build=run(['node','-e',f'console.log(require({json.dumps(str(scanner/"src/artifact"))}).BUILD_ID)']).stdout.strip();image=run(['docker','image','inspect',IMAGE,'--format','{{.Id}}']).stdout.strip()
 registry=workroot/'registry';registry.mkdir();control=workroot/'control';control.mkdir();public=workroot/'public';public.mkdir()
 common=[*mount(SUITE,'/suite',True),*mount(OPTIONAL,'/optional',True),*mount(registry,'/registry'),*mount(control,'/control')]
 run(['docker','run','--rm','--pull=never','--network','none',*common,'--entrypoint','node',IMAGE,'/suite/setup-fixtures.js']);(public/'ca.pem').write_bytes((control/'ca.pem').read_bytes())
 operator_roots={};operator_parent=workroot/'operator-sources';operator_parent.mkdir();rows=[];report={'schemaVersion':1,'harnessCommit':run(['git','-C',str(ROOT),'rev-parse','HEAD']).stdout.strip(),'harnessFilesSha256':{p.name:sha(p.read_bytes())for p in OPTIONAL.iterdir()if p.name in ['run.py','setup-case.js','registry.js','job.js','build-fixture.js','entrypoint.sh']},'contractId':matrix['contractId'],'matrixSha256':sha(matrix_path.read_bytes()),'harnessBoundaryContractSha256':sha(boundary_contract.read_bytes()),'harnessBoundarySupplementSha256':sha(boundary_supplement.read_bytes()),'sourceCommit':source,'sourceBuildId':build,'imageId':image,'workRoot':str(workroot),'preparationNetwork':'none with in-container 127.0.0.1:8443 HTTPS fixture','offlineNetwork':'none; no registry/private key mounts','operatorSources':operator_roots,'operatorVolumes':{},'rows':rows}
 def save():
  report.update(total=len(rows),passed=sum(r['passed']for r in rows),unsupported=sum(r.get('unsupported',False)for r in rows),skipped=0);(reportdir/'results.json').write_text(json.dumps(report,indent=2)+'\n')
 def helper(work,phase):
  operator=operator_roots.get(work.name);extra=mount(operator,'/work/operator')if operator else[]
  return run(['docker','run','--rm','--pull=never','--network','none',*common,*mount(work,'/work'),*extra,*mount(scanner,'/scanner',True),'--entrypoint','node',IMAGE,'/optional/setup-case.js',phase])
 def sealed_operator(work,command):
  snapshot=workroot/'operator-public-snapshots'/work.name/command;snapshot.mkdir(parents=True);volume='pkgxray-optional-operator-'+uuid.uuid4().hex;run(['docker','volume','create',volume]);key=work.name+'/'+command;record={'name':volume,'source':operator_roots[work.name],'sourceOutsideWork':not pathlib.Path(operator_roots[work.name]).is_relative_to(work),'readOnlyAliases':['/operator','/work/operator'],'removed':False,'publicSnapshot':str(snapshot)};report['operatorVolumes'][key]=record
  script="const fs=require('fs');fs.chownSync('/sealed',0,0);fs.chmodSync('/sealed',0o755);for(const n of ['policy.json','trust.json','evidence.json','runner.json']){fs.copyFileSync('/source/'+n,'/sealed/'+n);fs.chownSync('/sealed/'+n,0,0);fs.chmodSync('/sealed/'+n,0o444);fs.copyFileSync('/sealed/'+n,'/public/'+n);}if(fs.existsSync('/source/signing.key')){fs.copyFileSync('/source/signing.key','/sealed/signing.key');fs.chownSync('/sealed/signing.key',1000,1000);fs.chmodSync('/sealed/signing.key',0o600);}"
  try:run(['docker','run','--rm','--pull=never','--network','none',*mount(operator_roots[work.name],'/source',True),*mount(snapshot,'/public'),'--mount',f'type=volume,source={volume},target=/sealed','--entrypoint','node',IMAGE,'-e',script])
  except Exception:
   run(['docker','volume','rm',volume],False);raise
  record['publicFilesSha256']={p.name:sha(p.read_bytes())for p in snapshot.iterdir()};return volume,record
 def execute(work,command,fault=False):
  mounts=[*mount(SUITE,'/suite',True),*mount(OPTIONAL,'/optional',True),*mount(scanner,'/scanner',True),*mount(work,'/work'),*mount(work/'home','/home/node'),*mount(public,'/control',True)]
  if command=='prepare':mounts+=mount(registry,'/registry',True)
  if fault:mounts+=mount(work/'fault-node','/fault-node',True)+mount(work/'fault-npm','/fault-npm',True)
  volume,volume_record=sealed_operator(work,command);mounts+=['--mount',f'type=volume,source={volume},target=/operator,readonly','--mount',f'type=volume,source={volume},target=/work/operator,readonly']
  try:
   r=run(['docker','run','--rm','--pull=never','--network','none','--add-host','registry.fixture:127.0.0.1','--read-only','--cap-drop','ALL','--cap-add','SETUID','--cap-add','SETGID','--cap-add','SETPCAP','--security-opt','no-new-privileges','--tmpfs','/tmp:rw,nosuid,nodev,size=256m',*mounts,'--entrypoint','/bin/sh',IMAGE,'/optional/entrypoint.sh',command,'fault'if fault else'normal'],False)
  finally:
   removed=run(['docker','volume','rm',volume],False);volume_record['removed']=removed.returncode==0
   if not volume_record['removed']:raise RuntimeError('Private operator volume cleanup failed')
  process=work/(command+'-process.json')
  if not process.exists():raise RuntimeError('Infrastructure failure '+command+': '+r.stderr[-1000:])
  result=load(process)
  try:receipt=json.loads(result['stdout'])
  except Exception:receipt={}
  return result,receipt
 try:
  for c in cases:
   work=workroot/c['id'];work.mkdir();(control/'scenario.json').write_text(json.dumps(c));helper(work,'setup');operator=operator_parent/c['id'];os.rename(work/'operator',operator);operator_roots[work.name]=str(operator)
   # Commit-bound policy and fixtures exist before either baseline/candidate CLI.
   prep,prep_receipt=execute(work,'prepare');actual,receipt=prep,prep_receipt;setup_failed=prep['exitCode']!=0;fault=c['id']=='OC-026'
   if not setup_failed and c['stage']!='prepare':
    helper(work,'mutate')
    if fault:helper(work,'fault')
    actual,receipt=execute(work,c['stage'],fault)
   stage='prepare'if setup_failed or c['stage']=='prepare'else c['stage'];info=load(work/'fixture-inputs.json');modules=work/'project/node_modules'
   previous_proof=previous_state(modules);previous=previous_proof['unchanged']
   actual_files={p.relative_to(work/'project').as_posix():sha(p.read_bytes())for p in modules.rglob('*')if p.is_file()}if modules.exists()else{}
   expected_files={loc+'/'+file:digest for loc,files in info['fileMaps'].items()for file,digest in files.items()}
   expected_names=set(expected_files)|{'node_modules/.pkgxray-install.json'};complete=set(actual_files)==expected_names and all(actual_files.get(f)==digest for f,digest in expected_files.items())
   installed_receipt=load(modules/'.pkgxray-install.json')if(modules/'.pkgxray-install.json').is_file()else None
   missing=[loc for loc in info['locations']if not(work/'project'/loc).is_dir()];skipped=installed_receipt.get('skipped',[])if installed_receipt else[]
   lifecycle=(work/'LIFECYCLE-RAN').exists();built=(work/'BUILD-RAN').exists();invoked=(work/'BUILD-INVOKED').exists()
   traces={name:(work/(name+'.trace')).read_text()for name in ['prepare',c['stage']]if(work/(name+'.trace')).exists()}
   trace=traces.get(stage,'');inet=[l for l in trace.splitlines()if re.search(r'\b(?:socket|bind|connect|sendto|sendmsg)\(.*(?:AF_INET|sin_port)',l)]
   addresses=re.findall(r'inet_addr\("([^"]+)"\)', '\n'.join(inet));prep_network=all(ip=='127.0.0.1'for ip in addresses)and not any('AF_INET6'in line for line in inet)
   network=(prep_network if stage=='prepare'else not inet)and actual.get('networkInterfaces')==['lo']
   auditfile=work/(stage+'-audit.jsonl');audits=[json.loads(line)for line in auditfile.read_text().splitlines()]if auditfile.exists()else[]
   audit_ok=bool(audits)and audits[-1]==receipt and all(isinstance(d.get('artifactSha256'),str)and re.fullmatch('[a-f0-9]{64}',d['artifactSha256'])for d in receipt.get('decisions',[]))
   expected=c['expected'];reason_ok=receipt.get('reason')==expected['reason'];fsok=complete and not missing and skipped==[]if c['group']=='positive'else previous
   requests=[json.loads(line)for line in(work/'requests.jsonl').read_text().splitlines()]if(work/'requests.jsonl').exists()else[]
   lock=load(work/'project/package-lock.json');allowed={__import__('urllib.parse',fromlist=['urlparse']).urlparse(e['resolved']).path for loc,e in lock['packages'].items()if loc};route=all(q['host']=='registry.fixture:8443'and q['path']in allowed for q in requests)
   prep_boundary=prep.get('boundaryProof');prep_runtime=boundary_valid(prep_boundary,'prepare')and raw_boundary_valid(work,prep_boundary,'prepare')and prep.get('uid')==1000 and prep.get('capabilities')=='0000000000000000'and prep.get('noNewPrivileges')=='1'
   boundary=actual.get('boundaryProof');raw_boundary=raw_boundary_valid(work,boundary,stage);runtime=raw_boundary and boundary_valid(boundary,stage)and actual.get('uid')==1000 and actual.get('capabilities')=='0000000000000000'and actual.get('noNewPrivileges')=='1'and actual.get('operatorMountReadOnly')is True and(stage=='prepare'or actual.get('signingKeyAbsent')is True)
   proof=load(work/'npm-fault-proof.json')if(work/'npm-fault-proof.json').exists()else None
   fault_ok=not fault or bool(proof and proof['realNpmExit']==0 and proof.get('missingAfter')is True and proof.get('removed')in{loc for loc,e in lock['packages'].items()if loc and e.get('optional')is True} and len(proof.get('selectedBefore',[]))==len(info['locations']) and {x['location']for x in proof.get('selectedBefore',[])}==set(info['locations']) and all(x['present']is True for x in proof['selectedBefore']) and len(proof.get('selectedAfter',[]))==len(info['locations']) and {x['location']for x in proof.get('selectedAfter',[])}==set(info['locations']) and all(x['present']is(x['location']!=proof['removed'])for x in proof['selectedAfter']))
   unsupported=baseline and prep['exitCode']==3 and prep_receipt.get('reason')=='UNSUPPORTED_INPUT';passed=not unsupported and not setup_failed if c['stage']!='prepare'else not unsupported
   passed=passed and actual['exitCode']==expected['exitCode']and reason_ok and fsok and not lifecycle and built==expected['buildMarker']and invoked==expected['buildMarker']and network and route and runtime and prep_runtime and audit_ok and fault_ok
   row={'id':c['id'],'stage':c['stage'],'group':c['group'],'cache':c['cache'],'expected':expected,'actualStage':stage,'actualExit':actual['exitCode'],'actualReason':receipt.get('reason'),'unsupported':unsupported,'unsupportedReason':'Baseline lacks policy-bound optional capability; actual refusal retained.'if unsupported else None,'passed':bool(passed),'skipped':False,'preparation':{'exit':prep['exitCode'],'reason':prep_receipt.get('reason')},'reasonPass':reason_ok,'filesystemPass':fsok,'completeSelectedTree':complete,'missingSelectedLocations':missing,'skippedLocations':skipped,'previousUnchanged':previous,'previousSentinel':previous_proof,'boundaryProof':boundary,'preparationBoundaryProof':prep_boundary,'preparationRuntimePass':prep_runtime,'preparationProcessSha256':sha((work/'prepare-process.json').read_bytes()),'operationProcessSha256':sha((work/(stage+'-process.json')).read_bytes()),'operatorVolume':report['operatorVolumes'][work.name+'/'+stage],'installedFiles':actual_files,'expectedFiles':expected_files,'lifecycleRan':lifecycle,'buildRan':built,'buildInvoked':invoked,'networkPass':network,'inetAttempts':len(inet),'preparationLoopbackOnly':prep_network,'registryRequests':requests,'exactRegistryRoute':route,'runtimePass':runtime,'auditPass':audit_ok,'audit':receipt,'warmCacheEvidence':info['warmArchives'],'npmFaultProof':proof,'npmFaultProofPass':fault_ok,'elapsedMs':actual['elapsedMs'],'stderr':actual['stderr'][-1000:]}
   rows.append(row);save();print(json.dumps({'id':c['id'],'passed':row['passed'],'unsupported':unsupported,'exit':row['actualExit'],'reason':row['actualReason']}),flush=True)
 except Exception as error:
  report['infrastructureFailure']=str(error);save();raise
 print(json.dumps({'total':len(rows),'passed':report['passed'],'unsupported':report['unsupported'],'skipped':0,'report':str(reportdir/'results.json')}));return 0 if report['passed']==len(cases)else 1
if __name__=='__main__':raise SystemExit(main())

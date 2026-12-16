# External bounded original-Action evaluation orchestrator. No execution without hash-bound authority.
import pathlib,os,sys,stat,time,json,hashlib,re
P=pathlib.Path(__file__).parent.resolve();END=time.monotonic()+300;H=lambda b:hashlib.sha256(b).hexdigest()
def ident(s):return tuple(getattr(s,k) for k in ['st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns','st_mode','st_nlink','st_uid'])
def read(file,cap=4194304,private=True,deadline=None):
 deadline=END if deadline is None else deadline
 if time.monotonic()>=deadline:raise TimeoutError('EVAL_READ_DEADLINE')
 file=pathlib.Path(file);a=file.lstat()
 if not file.is_absolute() or file.resolve()!=file or not stat.S_ISREG(a.st_mode) or a.st_nlink!=1 or a.st_size>cap or private and (a.st_uid!=os.getuid() or stat.S_IMODE(a.st_mode)!=0o600 or stat.S_IMODE(file.parent.stat().st_mode)!=0o700):raise ValueError('EVAL_STABLE_FILE')
 fd=os.open(file,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 try:
  if ident(a)!=ident(os.fstat(fd)):raise ValueError('EVAL_OPENED_CHANGED')
  parts=[];n=0
  while True:
   if time.monotonic()>=deadline:raise TimeoutError('EVAL_READ_DEADLINE')
   b=os.read(fd,min(65536,cap+1-n))
   if not b:break
   n+=len(b);parts.append(b)
   if n>cap:raise ValueError('EVAL_FILE_CAP')
  if n!=a.st_size or ident(a)!=ident(os.fstat(fd)) or ident(a)!=ident(file.lstat()) or file.resolve()!=file:raise ValueError('EVAL_FINAL_CHANGED')
  if time.monotonic()>=deadline:raise TimeoutError('EVAL_READ_DEADLINE')
  return b''.join(parts),ident(a)
 finally:os.close(fd)
def overlaps(a,b):return a==b or a in b.parents or b in a.parents
def validate_case_layout(c):
 seenIds=set();seenRoots=set();seenRevisions=set();seenProofs=set();output=pathlib.Path(c['outputRoot']);candidate=pathlib.Path(c['candidate']['root'])
 if not output.is_absolute() or output.resolve()!=output or not candidate.is_absolute() or candidate.resolve()!=candidate or overlaps(output,candidate):raise ValueError('EVAL_OUTPUT_LAYOUT')
 if not re.fullmatch('[a-f0-9]{40}',c['candidate']['revision']) or not re.fullmatch('[a-f0-9]{64}',c['candidate']['buildId']):raise ValueError('EVAL_FREEZE_ID')
 for item in c['cases']:
  caseId=item.get('id');source=pathlib.Path(item['input']['root']);revision=item['input']['revision'];proof=item['input']['proofSha256']
  if not isinstance(caseId,str) or not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_-]{0,63}',caseId) or caseId in seenIds or source in seenRoots or revision in seenRevisions or proof in seenProofs:raise ValueError('EVAL_DUPLICATE_CASE')
  if not source.is_absolute() or source.resolve()!=source or overlaps(source,candidate) or overlaps(output,source) or any(overlaps(source,other) for other in seenRoots):raise ValueError('EVAL_CASE_LAYOUT')
  for file in [c['candidate']['manifestPath'],c['candidate']['archivePath'],item['input']['proofPath']]+[x['path'] for x in c['opaqueSeals']]:
   target=pathlib.Path(file)
   if not target.is_absolute() or target.resolve()!=target or output==target or output in target.parents:raise ValueError('EVAL_INPUT_OUTPUT_OVERLAP')
  seenIds.add(caseId);seenRoots.add(source);seenRevisions.add(revision);seenProofs.add(proof)
def parse_git_inventory(raw):
 if len(raw)>1048576 or not raw.endswith(b'\0'):raise ValueError('EVAL_GIT_INVENTORY_CAP')
 entries=[];seen=set()
 for record in raw[:-1].split(b'\0'):
  header,name=record.split(b'\t',1);mode,kind,oid=header.decode('ascii').split(' ');name=name.decode('utf-8');rel=pathlib.PurePosixPath(name)
  if mode not in ['100644','100755'] or kind!='blob' or not re.fullmatch('[a-f0-9]{40}',oid) or rel.is_absolute() or '..' in rel.parts or '.git' in rel.parts or str(rel)!=name or name in seen or len(name.encode())>4096:raise ValueError('EVAL_GIT_INVENTORY_ENTRY')
  seen.add(name);entries.append({'path':name,'mode':mode,'oid':oid})
 if not 1<=len(entries)<=4000:raise ValueError('EVAL_GIT_INVENTORY_COUNT')
 return entries
def verify_inventory(candidate,manifest,entries,reader):
 if not isinstance(manifest,list) or len(manifest)!=len(entries) or len({x['path'] for x in manifest})!=len(manifest) or {x['path'] for x in manifest}!={x['path'] for x in entries}:raise ValueError('EVAL_CANDIDATE_INVENTORY_SET')
 byName={x['path']:x for x in manifest};result=[]
 for entry in entries:
  item=byName[entry['path']];file=pathlib.Path(candidate)/entry['path'];raw,_=reader(file,max(1,item['bytes']),False)
  if len(raw)!=item['bytes'] or H(raw)!=item['sha256'] or hashlib.sha1(('blob '+str(len(raw))+'\0').encode()+raw).hexdigest()!=entry['oid']:raise ValueError('EVAL_CANDIDATE_GIT_BYTES')
  if bool(file.stat().st_mode&0o111)!=(entry['mode']=='100755'):raise ValueError('EVAL_CANDIDATE_GIT_MODE')
  result.append({**entry,'bytes':len(raw),'sha256':H(raw)})
 return result
def retention_deadline():return min(time.monotonic()+30,END+35)
def teardown_uncertain(capture):return capture.get('directChildClosed') is not True or capture.get('processGroupGone') is not True
def validate_case_terminal(terminal,capture,rawReadyPresent,providedCount):
 if terminal.get('status') not in ['result','error'] or any(type(terminal.get(k)) is not bool for k in ['sdkInvoked','sdkReturned','rawResultReady']):raise ValueError('EVAL_TERMINAL_SCHEMA')
 if terminal['sdkReturned'] and not terminal['sdkInvoked'] or terminal['rawResultReady'] and not terminal['sdkReturned'] or terminal['rawResultReady']!=rawReadyPresent:raise ValueError('EVAL_TERMINAL_COHERENCE')
 if terminal['status']=='result' and (not all(terminal[k] for k in ['sdkInvoked','sdkReturned','rawResultReady']) or terminal.get('error') is not None or not terminal.get('afterChecks') or not all(x['passed'] for x in terminal['afterChecks'])):raise ValueError('EVAL_RESULT_COHERENCE')
 if terminal['status']=='result':
  if capture.get('childStarted') is not True or capture.get('exitCode')!=0 or capture.get('error') or teardown_uncertain(capture):raise ValueError('EVAL_RESULT_CAPTURE_COHERENCE')
  comparison=terminal.get('sourceComparison')
  if not isinstance(comparison,dict) or comparison.get('provided')!=providedCount or type(comparison.get('captured')) is not int or comparison['captured']<1 or comparison.get('overlap')!=comparison['captured'] or comparison.get('mismatch')!=[] or comparison.get('extra')!=[] or not isinstance(comparison.get('uncaptured'),list) or len(comparison['uncaptured'])!=providedCount-comparison['captured']:raise ValueError('EVAL_RESULT_SOURCE_COHERENCE')
 if terminal['status']=='error' and not isinstance(terminal.get('error'),str):raise ValueError('EVAL_ERROR_COHERENCE')
 return True
def verify_raw_ready(caseRoot,deadline,reader=read):
 try:readyRaw,_=reader(caseRoot/'raw-ready.json',4194304,True,deadline)
 except (OSError,TimeoutError,ValueError) as exc:return {'verified':None,'reason':'EVAL_RAW_RETENTION_UNREADABLE','errorType':type(exc).__name__}
 try:
  ready=json.loads(readyRaw)
  if not isinstance(ready,dict) or set(ready)!=set(['sha256','bytes']) or not isinstance(ready['sha256'],str) or not re.fullmatch('[a-f0-9]{64}',ready['sha256']) or type(ready['bytes']) is not int or not 0<ready['bytes']<=67108864:return {'verified':False,'reason':'EVAL_RAW_READY_SCHEMA'}
 except (ValueError,KeyError,TypeError) as exc:return {'verified':False,'reason':'EVAL_RAW_READY_INVALID','errorType':type(exc).__name__}
 try:raw,_=reader(caseRoot/'raw-result.json',67108864,True,deadline)
 except (OSError,TimeoutError,ValueError) as exc:return {'verified':None,'reason':'EVAL_RAW_RETENTION_UNREADABLE','errorType':type(exc).__name__}
 observed=H(raw)
 if observed!=ready['sha256'] or len(raw)!=ready['bytes']:return {'verified':False,'reason':'EVAL_RAW_RETENTION_MISMATCH','observedSha256':observed,'observedBytes':len(raw)}
 return {'verified':True,'sha256':observed,'bytes':len(raw),'readySha256':H(readyRaw)}
def case_error(row,message,retention=False):
 row['status']='error';row.setdefault('errorsObserved',[]).append(message)
 if not row.get('error'):row['error']=message
 if retention:row.setdefault('retentionErrors',[]).append(message)
def main():
 if len(sys.argv)!=5:raise ValueError('EVAL_ARGUMENTS')
 contractPath,contractSha,authorityPath,authoritySha=sys.argv[1:];raw,ci=read(contractPath);authority,ai=read(authorityPath)
 if H(raw)!=contractSha or H(authority)!=authoritySha:raise ValueError('EVAL_AUTHORITY_PIN')
 c=json.loads(raw);a=json.loads(authority);selfRaw,_=read(pathlib.Path(__file__).resolve(),1048576,False)
 if a.get('kind')!='approved-actions-repository-sdk-evaluation-run' or a.get('approved') is not True or a.get('contractSha256')!=contractSha or a.get('controllerSha256')!=H(selfRaw):raise ValueError('EVAL_AUTHORITY_SCOPE')
 if c.get('schemaVersion')!=1 or c.get('kind')!='frozen-actions-repository-sdk-evaluation' or not isinstance(c.get('cases'),list) or not 1<=len(c['cases'])<=8:raise ValueError('EVAL_CONTRACT')
 validate_case_layout(c);candidate=c['candidate'];root=pathlib.Path(c['outputRoot'])
 if str(pathlib.Path(sys.executable).resolve())!=c['tools']['python']['path'] or a.get('candidateRevision')!=candidate['revision'] or a.get('candidateBuildId')!=candidate['buildId'] or a.get('candidateArchiveSha256')!=candidate['archiveSha256']:raise ValueError('EVAL_FREEZE_SCOPE')
 if root.resolve()!=root or stat.S_IMODE(root.parent.stat().st_mode)!=0o700:raise ValueError('EVAL_OUTPUT_PARENT')
 closure={};names=['actions-repository-evaluation-capture.py','actions-repository-evaluation-guard.cjs','evaluate-actions-repository-input.cjs']
 for name in names:
  b,i=read(P/name,1048576,False)
  if H(b)!=a['helperSha256'][name]:raise ValueError('EVAL_HELPER_PIN')
  closure[str(P/name)]={'hash':H(b),'identity':i,'cap':1048576,'private':False}
 U={'__name__':'trusted_capture','__file__':str(P/'actions-repository-evaluation-capture.py')};exec(compile(read(P/'actions-repository-evaluation-capture.py',1048576,False)[0],str(P/'actions-repository-evaluation-capture.py'),'exec'),U)
 root.mkdir(mode=0o700);U['P']=root;U['W']=pathlib.Path(candidate['root']);U['END']=END
 record={'schemaVersion':1,'kind':'frozen-actions-repository-sdk-evaluation-terminal','passed':False,'contractSha256':contractSha,'authoritySha256':authoritySha,'candidate':candidate,'cases':[{'id':item['id'],'status':'not-run','sdkInvoked':False,'sdkReturned':False,'rawResultReady':False,'parentVerifiedRawReady':False,'childReportedRawReady':None,'error':None} for item in c['cases']],'captures':[],'afterChecks':{},'labelsParsed':False,'automaticRetries':0,'workspacePreserved':True};frozen=closure.copy();used=0;cohortStopped=False
 def pin(file,sha,cap=4194304,private=True):
  b,i=read(file,cap,private)
  if H(b)!=sha:raise ValueError('EVAL_INPUT_PIN')
  frozen[str(file)]={'hash':sha,'identity':i,'cap':cap,'private':private};return b
 def save(name,value,deadline=END):U['js'](name,value,deadline)
 def run(name,command,env,seconds):
  nonlocal used,cohortStopped
  if cohortStopped:raise ValueError(record.get('cohortStopReason','EVAL_COHORT_STOPPED_TEARDOWN'))
  U['CAPTURE_PIPE_BYTES']=max(0,4194304-used);r,out=U['capture'](name,command,env,seconds);used+=r['capturedBytes'];record['captures'].append(r)
  if teardown_uncertain(r):cohortStopped=True;record['cohortStoppedForTeardownUncertainty']=True;record['cohortStopReason']='EVAL_COHORT_STOPPED_TEARDOWN'
  return r,out
 def success(r):return r['exitCode']==0 and not r['error'] and r['directChildClosed'] and r['processGroupGone'] and r['partialOutputRetentionConfirmed']
 def git(stage,manifest):
  env={'PATH':'/usr/bin:/bin','HOME':str(root/'home'),'TMPDIR':str(root/'tmp'),'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null','GIT_TERMINAL_PROMPT':'0','GIT_OPTIONAL_LOCKS':'0','GIT_NO_REPLACE_OBJECTS':'1'}
  flags=['--no-optional-locks','-c','core.hooksPath=/dev/null','-c','core.fsmonitor=false','-c','core.untrackedCache=false','-C',candidate['root']]
  for command in ['head','status']:
   args=['rev-parse','--verify','HEAD'] if command=='head' else ['status','--porcelain','--untracked-files=all'];r,out=run(stage+'-'+command,[c['tools']['git']['path']]+flags+args,env,10)
   if not success(r) or out['stdout'].decode().strip()!=(candidate['revision'] if command=='head' else ''):raise ValueError('EVAL_CANDIDATE_GIT')
  r,out=run(stage+'-inventory',[c['tools']['git']['path']]+flags+['ls-tree','-r','-z','--full-tree',candidate['revision']],env,10)
  if not success(r):raise ValueError('EVAL_GIT_INVENTORY_CAPTURE')
  entries=parse_git_inventory(out['stdout']);verified=verify_inventory(candidate['root'],manifest,entries,read)
  value={'schemaVersion':1,'root':candidate['root'],'revision':candidate['revision'],'entries':verified,'trackedCount':len(verified),'exactInventoryVerified':True,'gitListingSha256':H(out['stdout'])};save(stage+'-candidate-inventory.json',value);return value
 for name in ['home','tmp']:(root/name).mkdir(mode=0o700)
 try:
  pin(contractPath,contractSha);pin(authorityPath,authoritySha);pin(pathlib.Path(__file__).resolve(),H(selfRaw),1048576,False)
  for role,item in c['tools'].items():pin(item['path'],item['sha256'],item['bytes'],False)
  m=json.loads(pin(candidate['manifestPath'],candidate['manifestSha256']))
  if len(m)>4000 or sum(x['bytes'] for x in m)>134217728:raise ValueError('EVAL_SOURCE_MANIFEST_CAP')
  for item in m:
   rel=pathlib.PurePosixPath(item['path'])
   if rel.is_absolute() or '..' in rel.parts:raise ValueError('EVAL_CANDIDATE_PATH')
   pin(pathlib.Path(candidate['root'])/item['path'],item['sha256'],max(1,item['bytes']),False)
  pin(candidate['archivePath'],candidate['archiveSha256'],33554432)
  for item in c['opaqueSeals']:pin(item['path'],item['sha256']) # opaque only; never JSON/UTF8 parse labels or reviews
  beforeInventory=git('before',m);inventoryPath=root/'before-candidate-inventory.json';candidateJob={**candidate,'inventoryPath':str(inventoryPath),'inventorySha256':H(read(inventoryPath)[0])};save('case-plan.json',{'cases':record['cases']})
  for index,item in enumerate(c['cases']):
   row=record['cases'][index]
   if cohortStopped:row['status']='not-run';row['error']=record.get('cohortStopReason','EVAL_COHORT_STOPPED_TEARDOWN');continue
   if time.monotonic()>=END:row['status']='not-run';row['error']='EVAL_WHOLE_DEADLINE';continue
   caseRetention=None;row['status']='running';caseRoot=root/('case-'+str(index));setupComplete=False
   try:
    caseRoot.mkdir(mode=0o700)
    for name in ['home','tmp','xdg']:(caseRoot/name).mkdir(mode=0o700)
    for name in ['denied.log','workers.log']:U['seal']('case-'+str(index)+'/'+name,b'',END)
    setupComplete=True
    pin(item['input']['proofPath'],item['input']['proofSha256'],6291456)
    for source in item['input']['files']:
     rel=pathlib.PurePosixPath(source['path'])
     if rel.is_absolute() or '..' in rel.parts:raise ValueError('EVAL_SOURCE_PATH')
     pin(pathlib.Path(item['input']['root'])/source['path'],source['sha256'],4194304)
    nonce=os.urandom(32).hex();workers=[]
    for kind,name in [('flows','actions-input-flows.js'),('large','actions-large-entrypoints.js')]:
     file=pathlib.Path(candidate['root'])/'src'/name;b,i=read(file,8388608,False);workers.append({'kind':kind,'file':str(file),'sha256':H(b)})
    config={'schemaVersion':1,'nonce':nonce,'candidateRoot':candidate['root'],'workers':workers,'denialLog':str(caseRoot/'denied.log'),'workerLog':str(caseRoot/'workers.log')}
    job={'schemaVersion':1,'kind':'approved-actions-repository-single-sdk-case','nonce':nonce,'candidate':candidateJob,'input':item['input'],'outputRoot':str(caseRoot),'opaqueSeals':c['opaqueSeals']}
    configRaw=(json.dumps(config,indent=2)+'\n').encode();jobRaw=(json.dumps(job,indent=2)+'\n').encode();U['seal']('case-'+str(index)+'/guard.json',configRaw,END);U['seal']('case-'+str(index)+'/job.json',jobRaw,END)
    env={'PATH':'/usr/bin:/bin','HOME':str(caseRoot/'home'),'TMPDIR':str(caseRoot/'tmp'),'XDG_CONFIG_HOME':str(caseRoot/'xdg'),'XDG_CACHE_HOME':str(caseRoot/'xdg'),'LANG':'C.UTF-8','PKGXRAY_JEV_REVIEW':'0','PKGXRAY_JEV_GATE':'0','PKGXRAY_ACTION_EVAL_GUARD_CONFIG':str(caseRoot/'guard.json'),'PKGXRAY_ACTION_EVAL_GUARD_SHA256':H(configRaw)}
    capture,out=run('case-'+str(index),[c['tools']['node']['path'],'--require',str(P/'actions-repository-evaluation-guard.cjs'),str(P/'evaluate-actions-repository-input.cjs'),str(caseRoot/'job.json'),H(jobRaw)],env,90)
    caseRetention=retention_deadline();row['capturePassed']=success(capture)
    try:
     terminalRaw,_=read(caseRoot/'case-terminal.json',4194304,deadline=caseRetention);terminal=json.loads(terminalRaw);row['childTerminalSha256']=H(terminalRaw);row['childReportedRawReady']=terminal.get('rawResultReady') if type(terminal.get('rawResultReady')) is bool else None
     validate_case_terminal(terminal,capture,(caseRoot/'raw-ready.json').exists(),len(item['input']['files']));row.update({k:terminal[k] for k in ['status','sdkInvoked','sdkReturned','error']});row['terminalMetadataVerified']=True
     if not success(capture):case_error(row,'EVAL_CAPTURE_FAILED')
    except Exception as exc:case_error(row,str(exc)[:120])
   except Exception as exc:
    case_error(row,str(exc)[:120])
    if not setupComplete:cohortStopped=True;record['cohortStoppedForPreparationFailure']=True;record['cohortStopReason']='EVAL_COHORT_STOPPED_PREPARATION'
   finally:
    if caseRetention is None:caseRetention=retention_deadline()
    row['retentionDeadlineMonotonic']=caseRetention
    try:startedPresent=(caseRoot/'sdk-call-started.json').exists();readyPresent=(caseRoot/'raw-ready.json').exists()
    except OSError as exc:startedPresent=None;readyPresent=None;case_error(row,'EVAL_MARKER_PROBE_'+type(exc).__name__,True)
    if not row.get('terminalMetadataVerified') and startedPresent:
     row['sdkInvoked']=None;row['sdkReturned']=None;row['invocationUncertainty']='started marker without verified final terminal; no retry permitted'
     try:
      returned=json.loads(read(caseRoot/'sdk-call-returned.json',deadline=caseRetention)[0])
      if returned=={'sdkReturned':True}:row['sdkReturned']=True
     except Exception as exc:row.setdefault('retentionErrors',[]).append('EVAL_RETURN_MARKER_'+type(exc).__name__)
    # A child's claim never marks parent readiness. Recovery is independent of terminal bookkeeping.
    if row['childReportedRawReady'] is True or readyPresent:
     verification=verify_raw_ready(caseRoot,caseRetention,read);row['rawRetentionVerification']=verification;row['parentVerifiedRawReady']=verification['verified'];row['rawResultReady']=verification['verified']
     if verification['verified'] is True:row['rawResultSha256']=verification['sha256']
     else:case_error(row,verification['reason'],True)
    elif not row.get('terminalMetadataVerified') and startedPresent:
     row['parentVerifiedRawReady']=None;row['rawResultReady']=None;case_error(row,'EVAL_RAW_READY_UNKNOWN_WITHOUT_TERMINAL',True)
    if row.get('terminalMetadataVerified') and (row['childReportedRawReady'] is not True or row['parentVerifiedRawReady'] is True):row['caseTerminalSha256']=row['childTerminalSha256']
    if row['status']=='result' and row['parentVerifiedRawReady'] is not True:case_error(row,'EVAL_RESULT_RAW_NOT_VERIFIED',True)
    try:save('case-'+str(index)+'-terminal.json',row,caseRetention)
    except Exception as exc:case_error(row,'EVAL_CASE_TERMINAL_RETENTION_'+type(exc).__name__,True);cohortStopped=True;record['cohortStopReason']='EVAL_COHORT_STOPPED_RETENTION'
    if row['status']!='result':cohortStopped=True;record.setdefault('cohortStopReason','EVAL_COHORT_STOPPED_NONRESULT')
  record['workCompleted']=True
 except Exception as exc:record['error']=str(exc)[:160]
 finally:
  for file,item in frozen.items():
   try:b,i=read(file,item['cap'],item['private']);record['afterChecks'][file]={'passed':H(b)==item['hash'] and i==item['identity']}
   except Exception as exc:record['afterChecks'][file]={'passed':False,'error':type(exc).__name__}
  try:
   afterInventory=git('after',m)
   if afterInventory!=beforeInventory:raise ValueError('EVAL_GIT_INVENTORY_CHANGED')
   record['gitAfterPassed']=True
  except Exception as exc:record['gitAfterPassed']=False;record['gitAfterError']=str(exc)[:120]
  record['combinedCapturedPipeBytes']=used;record['sdkInvoked']=sum(x['sdkInvoked'] is True for x in record['cases']);record['sdkReturned']=sum(x['sdkReturned'] is True for x in record['cases']);record['sdkInvocationUnknown']=sum(x['sdkInvoked'] is None for x in record['cases']);record['sdkReturnUnknown']=sum(x['sdkReturned'] is None for x in record['cases']);record['rawResultsReady']=sum(x['rawResultReady'] is True for x in record['cases']);record['rawResultsUnknown']=sum(x['rawResultReady'] is None for x in record['cases']);record['notRun']=sum(x['status']=='not-run' for x in record['cases']);record['errors']=sum(x['status']=='error' for x in record['cases'])
  record['passed']=record.get('workCompleted') is True and all(x['status']=='result' for x in record['cases']) and all(x['passed'] for x in record['afterChecks'].values()) and record.get('gitAfterPassed') is True
  finalRetention=retention_deadline();record['finalRetentionDeadlineMonotonic']=finalRetention
  try:save('evaluation-terminal.json',record,finalRetention)
  except Exception as exc:record['passed']=False;record['terminalRetentionError']=type(exc).__name__
 print(json.dumps({k:record.get(k) for k in ['passed','sdkInvoked','sdkReturned','sdkInvocationUnknown','sdkReturnUnknown','rawResultsReady','rawResultsUnknown','notRun','errors','terminalRetentionError']}));return 0 if record['passed'] else 1
if __name__=='__main__':
 try:sys.exit(main())
 except Exception as exc:print(json.dumps({'passed':False,'bootstrapError':type(exc).__name__}));sys.exit(1)

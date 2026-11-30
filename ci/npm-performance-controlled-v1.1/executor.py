"""Retaining executor mechanics. Only a sealed live permit admits child dispatch.
No provider exists in this version: the public live entrypoint cannot time work.
Synthetic dispatch is a separate pure simulation, never a subprocess adapter.
"""
import copy,datetime
from common import need,sha,parse,number
from live import require_permit
from workload import schedule,summarize,verify_command,A

def authority(documents,now):
 """Byte bindings and fixed validity; never rewrites IDs or refreshes authority."""
 need(type(now)is datetime.datetime and now.tzinfo is not None,'AUTHORITY_CLOCK_INVALID')
 for key,expected in [('grants',A['evaluation']['overridesOnly']['fixedFixtureGrantFileSha256']),('review',A['evaluation']['rootGrantReview']['sha256']),('inventory',A['evaluation']['inventory']['sha256'])]:
  need(key in documents and type(documents[key])is bytes and sha(documents[key])==expected,'AUTHORITY_BYTES_CHANGED')
 expiry=datetime.datetime.fromisoformat(A['evaluation']['rootGrantReview']['validUntil'])
 issued=datetime.datetime.fromisoformat(parse(documents['review'])['reviewedAt'])
 need(issued<=now<expiry,'AUTHORITY_EXPIRED_OR_NOT_YET_VALID')
 need(documents.get('sourceCommit')==A['sourceCommit']and documents.get('sourceBuildId')==A['sourceBuildId'],'SOURCE_CHANGED')
 need(documents.get('scanSha256')==A['actualScanSha256'],'SCAN_IDENTITIES_CHANGED')
 return {'valid':True,'validUntil':expiry.isoformat(),'grantSha256':sha(documents['grants'])}

def correctness(proof):
 """Structural preflight requirement, not an independent artifact verifier.
 Actual retained-byte correctness remains a separately reviewed checker input.
 This function cannot mint a live permit or authorize a timing record.
 """
 need(type(proof)is dict,'CORRECTNESS_MISSING')
 exact={'network':'none','offlineKeyPresent':False,'registryPresent':False,'lifecycleMarkers':[], 'signatureVerified':True,'archiveCount':100,'installedLocations':100,'installedFiles':500,'receiptSkipped':[],'sourceBuildId':A['sourceBuildId'],'mounts':['/scanner:ro','/fixtures:ro','/control:ro','/operator:ro','/work:rw'],'configUnchanged':True}
 need(set(proof)==set(exact),'CORRECTNESS_SCHEMA_CHANGED')
 for k,v in exact.items():need(type(proof[k])is type(v)and proof[k]==v,'CORRECTNESS_'+k.upper())
 return True

def prepare_state(group,cache):
 need(group in ['cold-preparation','warm-preparation','added-offline-install'],'UNKNOWN_GROUP')
 need(type(cache)is dict and set(cache)=={'primeExit','before','after','verifiedContents'},'CACHE_STATE_INVALID')
 if group=='cold-preparation':need(cache['before']=={} and cache['primeExit']is None,'COLD_CACHE_NOT_EMPTY')
 else:need(type(cache['primeExit'])is int and cache['primeExit']==0 and cache['verifiedContents']is True and cache['before']==cache['after'],'WARM_CACHE_CHANGED_OR_PRIME_FAILED')
 return True

def retain_simulation(outcomes):
 """Exact ordered plan including unattempted tail; no retries, no survivors p95."""
 need(type(outcomes)is list and len(outcomes)<=300,'TOO_MANY_ATTEMPTS')
 rows=[];invalid=False
 for i,p in enumerate(schedule()):
  row={**p,'kind':'synthetic-unit','attempted':False,'success':False,'eligible':False,'elapsedMs':None,'baselineMs':None,'candidateMs':None}
  if not invalid and i<len(outcomes):
   outcome=copy.deepcopy(outcomes[i]);need(type(outcome)is dict,'INVALID_OUTCOME');need(not(set(outcome)-{'success','eligible','elapsedMs','baselineMs','candidateMs','exit','order'}),'UNKNOWN_OUTCOME_FIELD')
   row.update(outcome);row['attempted']=True
   invalid=outcome.get('success')is not True or outcome.get('eligible')is not True or type(outcome.get('exit'))is not int or outcome['exit']!=0
   if not invalid:
    values=[row.get('baselineMs'),row.get('candidateMs')]if p['group']=='added-offline-install'else[row.get('elapsedMs')]
    invalid=any(not number(v)or v<0 for v in values)or(p['group']=='added-offline-install'and row.get('order')!=p['order'])
  rows.append(row)
 if invalid or len(outcomes)!=300:return {'status':'invalid','performanceEvidence':False,'attempted':sum(r['attempted']for r in rows),'planned':300,'records':rows,'statistics':None}
 return {'status':'synthetic-complete','performanceEvidence':False,'attempted':300,'planned':300,'records':rows,'statistics':summarize(rows)}

def dispatch(permit,operation):
 """Future native bridge must be reviewed separately; no arbitrary callback."""
 require_permit(permit)
 need(type(operation)is dict and set(operation)=={'side','operation'},'OPERATION_INVALID')
 return timed_child(permit,operation['side'],operation['operation'])

def timed_child(permit,side,operation='install'):
 """Fixed child primitive for a future reviewed native worker; never on live CLI.
 No path/environment/command/callback input is accepted. Nonzero/null exits
 retain timings and diagnostics; they cannot qualify a sample by themselves.
 """
 require_permit(permit)
 import os,pathlib,subprocess,time,platform
 need(platform.system()=='Linux'and os.getuid()!=0,'NATIVE_CONTEXT_INVALID')
 need(pathlib.Path('/work/project').is_dir(),'NATIVE_CONTEXT_INVALID')
 from workload import command
 args=command(side,operation);verify_command(side,args,operation)
 # A future provider must separately attest mounts/network/capabilities before
 # issuing a seal. This primitive is not a context verifier or a permit issuer.
 env={'PATH':'/usr/local/bin:/usr/bin:/bin','HOME':'/work/home','XDG_CACHE_HOME':'/work/xdg-cache','npm_config_cache':'/work/npm-cache','npm_config_userconfig':'/control/empty-user.npmrc','npm_config_globalconfig':'/control/empty-global.npmrc','npm_config_ignore_scripts':'true','LANG':'C','LC_ALL':'C'}
 if operation=='prepare':env['NODE_EXTRA_CA_CERTS']='/control/ca.pem'
 before=time.monotonic_ns();out=b'';err=b'';code=None;failure=None
 try:
  p=subprocess.run(args,cwd='/work/project',env=env,capture_output=True,timeout=300,check=False);out=p.stdout;err=p.stderr;code=p.returncode
 except subprocess.TimeoutExpired as e:out=e.stdout or b'';err=e.stderr or b'';failure='TIMEOUT'
 except OSError:failure='SPAWN_ERROR'
 end=time.monotonic_ns()
 return {'exit':code,'failure':failure,'elapsedNs':end-before,'stdout':out,'stderr':err,'stdoutSha256':sha(out),'stderrSha256':sha(err),'command':args,'eligible':False,'success':False,'reason':'POSTCHECK_AND_MONITOR_REQUIRED'}

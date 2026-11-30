"""Deterministic schedule, child commands, cache integrity and full-population statistics."""
import hashlib,math,pathlib
from common import assets,need,number,regular,parse
A,W=assets();SOURCE=A['sourceBuildId'];IMAGE=W['runtime']['imageId']
def schedule():
 out=[]
 for group,prefix in [('cold-preparation','P-COLD'),('warm-preparation','P-WARM'),('added-offline-install','P-PAIR')]:
  for n in range(1,101):out.append({'id':f'{prefix}-{n:03}','group':group,'order':['baseline','candidate']if n%2 else['candidate','baseline']})
 return out
def command(side,operation='install',bundle='/work/bundle'):
 need(side in ['baseline','candidate'],'UNKNOWN_SIDE')
 if side=='baseline':
  need(operation=='install','UNKNOWN_OPERATION');return ['/usr/local/bin/node','/usr/local/lib/node_modules/npm/bin/npm-cli.js',*W['baselineNpm']['flags'],'--cache=/work/npm-cache','--userconfig=/control/empty-user.npmrc','--globalconfig=/control/empty-global.npmrc']
 need(operation in ['prepare','install'],'UNKNOWN_OPERATION');args=['/usr/local/bin/node','/scanner/bin/audit.js','bundle',operation,'/work/project','--bundle',bundle,'--policy','/operator/policy.json','--trust','/operator/trust.json','--audit','/work/'+operation+'-audit.jsonl']
 if operation=='prepare':args+=['--evidence','/operator/evidence.json','--key','/operator/signing.key','--signer','fixture','--review-grants','/control/grants.json']
 return args
def verify_command(side,args,operation='install',bundle='/work/bundle'):
 need(args==command(side,operation,bundle),'COMMAND_CHANGED');need('--jev-review'not in args,'AI_NOT_DISABLED')
 if side=='baseline':need('--offline'in args and'--ignore-scripts'in args,'LIFECYCLE_OR_NETWORK_FLAGS')
def cache_inventory(root):
 root=pathlib.Path(root);need(root.is_dir()and not root.is_symlink(),'CACHE_DIRECTORY_INVALID');out={}
 for p in sorted(root.rglob('*')):
  need(not p.is_symlink(),'CACHE_SYMLINK')
  if p.is_file():data=regular(p,64*1024*1024);out[p.relative_to(root).as_posix()]={'sha256':hashlib.sha256(data).hexdigest(),'bytes':len(data)}
 return out
def required_cache_contents(inventory,cache):
 expected={p['archiveSha256']for p in inventory['packages']};actual={v['sha256']for name,v in cache.items()if name.startswith('_cacache/content-v2/')};need(actual==expected and len(expected)==100,'CACHE_CONTENT_SET_MISMATCH')
def percentile(values):
 need(len(values)==100 and all(number(v)for v in values),'INCOMPLETE_OR_NONFINITE_POPULATION');return sorted(values)[94]
def summarize(records):
 planned=schedule();need(len(records)==300 and[r['id']for r in records]==[r['id']for r in planned],'INCOMPLETE_SAMPLE_POPULATION');groups={k:[]for k in ['cold-preparation','warm-preparation','added-offline-install']}
 for expected,r in zip(planned,records):
  need(r.get('group')==expected['group']and r.get('success')is True and r.get('eligible')is True,'FAILED_OR_INELIGIBLE_SAMPLE');need(r.get('kind')in ['synthetic-unit','actual-qualified-worker'],'UNKNOWN_SAMPLE_KIND')
  if r['group']=='added-offline-install':
   need(r.get('order')==expected['order'],'PAIR_ORDER_MISMATCH');a=r.get('baselineMs');b=r.get('candidateMs');need(number(a)and number(b)and a>=0 and b>=0,'NULL_PAIR');value=b-a
  else:value=r.get('elapsedMs');need(number(value)and value>=0,'NULL_DURATION')
  groups[r['group']].append(value)
 result={k:{'count':len(v),'p95Ms':percentile(v)}for k,v in groups.items()};result['performanceEvidence']=False;result['qualification']='Reducer alone never issues performance evidence or a live permit';return result

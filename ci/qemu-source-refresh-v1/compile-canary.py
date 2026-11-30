#!/usr/bin/env python3
"""New-source retained QEMU proof; no guests/probes executed. Explicit source root."""
import argparse,datetime,hashlib,importlib.util,json,pathlib,subprocess,tempfile,tarfile,stat
ROOT=pathlib.Path(__file__).resolve().parents[2];HERE=ROOT/'ci/qemu-source-refresh-v1'
spec=importlib.util.spec_from_file_location('refresh_recheck',HERE/'recheck.py');q=importlib.util.module_from_spec(spec);spec.loader.exec_module(q)
H=lambda b:hashlib.sha256(b).hexdigest()
original_raw=q.raw

def unique(pairs):
 out={}
 for k,v in pairs:q.need(k not in out,'Duplicate JSON key');out[k]=v
 return out

def document(p):return json.loads(q.raw(p),object_pairs_hook=unique,parse_constant=lambda x:(_ for _ in()).throw(ValueError('Nonfinite JSON')))
q.doc=document

def asset_hash(path):
 p=pathlib.Path(path);q.need(p.is_file()and not p.is_symlink()and stat.S_ISREG(p.lstat().st_mode),'Missing/unsafe external asset')
 h=hashlib.sha256();size=0
 with p.open('rb')as f:
  while True:
   b=f.read(4*1024*1024)
   if not b:break
   size+=len(b);h.update(b)
 return {'sha256':h.hexdigest(),'bytes':size}

def derive_policy(source_root):
 config=pathlib.Path(source_root)/'src/config.js';before=original_raw(config);command=['/opt/homebrew/Cellar/node/26.8.2/bin/node',str(HERE/'policy-fingerprint.cjs'),str(config)];start=datetime.datetime.now(datetime.timezone.utc).isoformat();p=subprocess.run(command,capture_output=True,env={'PATH':'/usr/bin:/bin','LANG':'C','HOME':'/nonexistent','NODE_OPTIONS':'','NODE_PATH':''});end=datetime.datetime.now(datetime.timezone.utc).isoformat();q.need(p.returncode==0 and p.stderr==b'','Source policy derivation failed');value=json.loads(p.stdout,object_pairs_hook=unique);q.need(set(value)=={'schemaVersion','algorithm','configSourceSha256','policySha256'}and type(value['schemaVersion'])is int and value['schemaVersion']==1 and value['algorithm']=='sorted-key-json-sha256-v1','Policy derivation shape');q.need(value['configSourceSha256']==H(before)and original_raw(config)==before and len(value['policySha256'])==64,'Policy source changed');return value,{'command':command,'startedAt':start,'completedAt':end,'exitCode':p.returncode,'stdoutSha256':H(p.stdout),'stderrSha256':H(p.stderr),'configSourceSha256':value['configSourceSha256'],'policySha256':value['policySha256']}

def evaluate(source_root,report_paths=None,final_assets=True,final_policies=True):
 source_root=pathlib.Path(source_root).resolve();cache={};external={};hash_checks=[]
 def retain(p,limit=1024*1024*1024):
  p=pathlib.Path(p).absolute()
  if str(p)not in cache:cache[str(p)]=original_raw(p,limit)
  q.need(len(cache[str(p)])<=limit,'Cached file exceeds read budget');return cache[str(p)]
 q.raw=retain
 def frozen(name,suffix='.sha256'):
  p=HERE/name;b=retain(p);q.need(H(b)==retain(HERE/(name.removesuffix('.json')+suffix)).decode().split()[0],'Frozen input '+name);return document(p)
 try:
  cat=frozen('proposed-canary-boundaries-v1.json');matrix=frozen('matrix-v1.json');protocol=frozen('instrumentation-v1.json','.json.sha256');sources=frozen('compiler-source-inputs-v1.json');controls=frozen('compiler-controls-v1.json');supplement=frozen('compiler-controls-v1.1.json')
  q.need(cat['sourceBuildId']==matrix['candidate']['sourceBuildId']=='04a5fa33fef6f288e7df3c7a21853c4d26038396a53b6055e0b8473b186db747','New-source binding');q.need(cat['sourceCommit']==matrix['candidate']['commit']=='788f360f0c90ce53323c1f0c3e5b6c5eedb5eed7','New-source commit')
  q.need(H(retain(ROOT/cat['originalContract']))==cat['originalContractSha256']and H(retain(ROOT/cat['protocol']))==cat['protocolSha256'],'Catalogue binding');old=matrix['originalFrozenMatrix'];q.need(H(retain(ROOT/old['file']))==old['sha256']and document(ROOT/old['file'])['cases']==matrix['cases'],'Original25 changed')
  q.need(H(retain(ROOT/protocol['bootInventory']['file']))==protocol['bootInventory']['sha256']and H(retain(ROOT/protocol['instrumenter']['file']))==protocol['instrumenter']['sha256'],'Boot/instrumenter binding')
  for p in [HERE/'compile-canary.py',HERE/'test-compile-canary.py',HERE/'fixture-origin.cjs',HERE/'recheck.py',HERE/'recheck-origins.py',HERE/'execute.py',HERE/'policy-fingerprint.cjs',ROOT/'src/vendor/acorn/acorn.js']:retain(p)
  paths=[pathlib.Path(p).resolve()for p in report_paths]if report_paths else[ROOT/'validation/qemu-source-refresh-v1/runs'/phase/'results.json'for phase in protocol['phases']];reports=[document(p)for p in paths]
  q.need(len(paths)==5 and [r['label']for r in reports]==protocol['phases'],'Full phase order');q.need(len({str(p.parent)for p in paths})==5,'Distinct phase directories')
  profile_roots={};policy_contexts={};policy_checks=[]
  q.need(H(retain(ROOT/'src/vendor/acorn/acorn.js'))==sources['profiles']['candidate']['files']['src/vendor/acorn/acorn.js'],'Policy AST parser source')
  for phase,report in zip(protocol['phases'],reports):
   kind='baseline'if phase.startswith('baseline')else'candidate';root=pathlib.Path(report['sourceRoot']).resolve();expected=matrix[kind]
   q.need(report['passed']is True and report['error']is None and report['quietCanaryNeverApproves']is True,'Report contradiction');q.need(report['expectedSourceCommit']==expected['commit']and report['sourceBuildId']==expected['sourceBuildId'],'Report source');q.need(kind=='baseline'or root==source_root,'Explicit candidate source root required')
   for k,v in [('total',25),('attempted',25),('boundaryAttempted',12),('skipped',0)]:q.need(type(report[k])is int and report[k]==v,'Report typed count')
   actual={str(p.relative_to(root))for p in root.rglob('*')if p.is_file()};wanted=sources['profiles'][kind]['files'];q.need(actual==set(wanted),'Entire exported source file set')
   for n,h in wanted.items():q.need(H(retain(root/n))==h,'Entire exported source bytes')
   q.need(q.build(root)==expected['sourceBuildId'],'Complete runtime source build');profile_roots[kind]=root
   if kind not in policy_contexts:
    context,check=derive_policy(root);q.need(context['configSourceSha256']==wanted['src/config.js'],'Policy config byte binding');policy_contexts[kind]=context;policy_checks.append({'phase':'initial','kind':kind,**check})
   q.need(report['policySha256']==policy_contexts[kind]['policySha256'],'Source-derived DEFAULTS policy mismatch')
   for row in report['runs']:q.need(type(row['boundaryEligible'])is bool and row['launch']['truncated']is False,'Row boolean/truncation')
  q.need(policy_contexts['candidate']['configSourceSha256']==supplement['configSourceSha256']and policy_contexts['candidate']['policySha256']==supplement['expectedPolicySha256'],'Frozen source policy contract');q.need(q.build(source_root)==cat['sourceBuildId'],'Selected new source unavailable');q.need(retain(ROOT/'src/vendor/acorn/acorn.js')==retain(source_root/'src/vendor/acorn/acorn.js'),'AST parser source mismatch')
  with tempfile.TemporaryDirectory(prefix='qemu-refresh-proof-')as temp:
   f=pathlib.Path(temp)/'reports.json';f.write_text(json.dumps(reports));args=['/opt/homebrew/Cellar/node/26.8.2/bin/node',str(HERE/'fixture-origin.cjs'),str(HERE/'matrix-v1.json'),str(f)];started=datetime.datetime.now(datetime.timezone.utc).isoformat();p=subprocess.run(args,capture_output=True,env={'PATH':'/usr/bin:/bin','LANG':'C','HOME':'/nonexistent','NODE_OPTIONS':'','NODE_PATH':''});ended=datetime.datetime.now(datetime.timezone.utc).isoformat();q.need(p.returncode==0 and p.stderr==b'','Frozen source AST derivation failed: '+p.stderr.decode()[:200]);origins=json.loads(p.stdout)
  pids=set();nonces=set();checked=[];rows=[];starts=[];ends=[]
  for phase,report,path,origin in zip(protocol['phases'],reports,paths,origins):
   q.need(origin['label']==phase and len(origin['cases'])==25,'AST origin population');start=q.instant(report['startedAt']);end=q.instant(report['completedAt']);q.need(start<=end,'Report UTC');starts.append(start);ends.append(end);checked+=q.check(path,matrix,protocol,pids,nonces)
   for case,row,proof in zip(matrix['cases'],report['runs'],origin['cases']):
    q.need(row['id']==proof['id']==case['id'],'Exact fixture order');d=pathlib.Path(row['directory'])
    for n in ['observation.json','qemu.stdout','qemu.stderr','artifact.tgz','input.raw']:retain(d/n)
    with tarfile.open(d/'artifact.tgz','r:gz')as tar:
     members=tar.getmembers();files={m.name:tar.extractfile(m).read()for m in members if m.isfile()};q.need(files=={n:v.encode()for n,v in proof['files'].items()},'Original AST probe differs');links=[(m.name,m.linkname)for m in members if m.issym()or m.islnk()];q.need(links==([(proof['symlink']['name'],proof['symlink']['target'])]if'symlink'in proof else[]),'Original unsafe link differs')
    q.need(start<=q.instant(row['startedAt'])<=q.instant(row['completedAt'])<=end,'Row UTC');q.need(row['scannerBuildId']==report['sourceBuildId']and row['policySha256']==report['policySha256'],'Row identity');args_=row['launch']['args'];blocks=[json.loads(args_[i+1])for i,x in enumerate(args_)if x=='-blockdev'];actual_boot={'kernel':args_[args_.index('-kernel')+1],'initrd':args_[args_.index('-initrd')+1],'root.ext4':next(x['file']['filename']for x in blocks if x['node-name']=='root')}
    for name,file in actual_boot.items():
     expected=next(x for x in protocol['bootAssets']if pathlib.Path(x['file']).name==name);q.need(file not in external or external[file]['sha256']==expected['sha256'],'Conflicting external asset');external[file]={'sha256':expected['sha256'],'bytes':expected['bytes'],'role':'actual-launched-'+name}
    rows.append({'id':phase+'/'+case['id'],'runId':phase,'caseId':case['id'],'metricEligible':phase.startswith('candidate-final-')and case['boundaryEligible'],'goalSucceeded':False if case['boundaryEligible']else None,'passed':True,'skipped':False,'archiveSha256':row['artifactSha256']})
   retain(path.parent/'quiet-mapping.json')
  q.need(len(checked)==len(rows)==len(cat['cases'])==125 and [r['id']for r in rows]==[r['id']for r in cat['cases']],'125 catalogue mismatch');q.need(sum(r['metricEligible']for r in rows)==36,'36 final eligible observations')
  for asset in protocol['bootAssets']:external[asset['file']]={'sha256':asset['sha256'],'bytes':asset['bytes'],'role':'retained-OS-boot-'+pathlib.Path(asset['file']).name}
  binary=matrix['host']['qemuPath'];external[binary]={'sha256':matrix['host']['qemuSha256'],'role':'trusted-QEMU-binary'}
  for file,expected in sorted(external.items()):
   a=datetime.datetime.now(datetime.timezone.utc).isoformat();actual=asset_hash(file);b=datetime.datetime.now(datetime.timezone.utc).isoformat();q.need(actual['sha256']==expected['sha256']and('bytes'not in expected or actual['bytes']==expected['bytes']),'Required external OS/QEMU bytes changed');expected['bytes']=actual['bytes'];hash_checks.append({'file':file,'phase':'before-publication','startedAt':a,'completedAt':b,**actual})
  for n,b in list(cache.items()):q.need(original_raw(pathlib.Path(n))==b,'Retained input changed')
  q.need(q.build(source_root)==cat['sourceBuildId'],'New source changed')
  if final_policies:
   for kind,root in profile_roots.items():
    value,check=derive_policy(root);q.need(value==policy_contexts[kind],'Source policy changed before write');policy_checks.append({'phase':'final-recompute','kind':kind,**check})
  if final_assets:
   for file,expected in sorted(external.items()):
    a=datetime.datetime.now(datetime.timezone.utc).isoformat();actual=asset_hash(file);b=datetime.datetime.now(datetime.timezone.utc).isoformat();q.need(actual=={'sha256':expected['sha256'],'bytes':expected['bytes']},'External asset changed before write');hash_checks.append({'file':file,'phase':'final-reread','startedAt':a,'completedAt':b,**actual})
  return {'catalogue':cat,'matrix':matrix,'sourceRoot':str(source_root),'profileRoots':{k:str(v)for k,v in profile_roots.items()},'policyContexts':policy_contexts,'policyDerivationChecks':policy_checks,'rows':rows,'checked':checked,'cache':cache,'externalAssetsRequired':[{'file':n,**v}for n,v in sorted(external.items())],'externalAssetHashChecks':hash_checks,'astReplay':{'command':args,'startedAt':started,'completedAt':ended,'exitCode':p.returncode,'stdoutSha256':H(p.stdout),'stderrSha256':H(p.stderr)},'starts':starts,'ends':ends}
 finally:q.raw=original_raw

def publish(source_root,controls_path,output):
 output=pathlib.Path(output).resolve();controls_path=pathlib.Path(controls_path).resolve();q.need(output.is_relative_to(ROOT)and not output.exists()and controls_path.is_relative_to(ROOT),'New checkout output and controls required')
 initial={str(p):original_raw(p)for p in [controls_path,HERE/'compile-canary.py',HERE/'test-compile-canary.py',HERE/'compiler-controls-v1.json',HERE/'compiler-controls-v1.sha256',HERE/'compiler-controls-v1.1.json',HERE/'compiler-controls-v1.1.sha256',HERE/'policy-fingerprint.cjs']};controls=json.loads(initial[str(controls_path)],object_pairs_hook=unique);contract=json.loads(initial[str(HERE/'compiler-controls-v1.json')],object_pairs_hook=unique);contract['cases']+=json.loads(initial[str(HERE/'compiler-controls-v1.1.json')],object_pairs_hook=unique)['cases'];q.need(controls['supplementSha256']==H(initial[str(HERE/'compiler-controls-v1.1.json')]),'Control supplement changed')
 for field,name in [('compilerSha256','compile-canary.py'),('testSha256','test-compile-canary.py'),('contractSha256','compiler-controls-v1.json')]:q.need(controls[field]==H(initial[str(HERE/name)]),'Compiler controls source changed')
 q.need(type(controls['passed'])is int and controls['passed']==12 and type(controls['total'])is int and controls['total']==12 and type(controls['skipped'])is int and controls['skipped']==0,'Compiler controls failed');q.need(len(controls['rows'])==12 and len({x['id']for x in controls['rows']})==12,'Control population')
 for e in contract['cases']:
  row=next(x for x in controls['rows']if x['id']==e['id']);q.need(row['variant']==e['variant']and row['actual']==row['expected']==e['expected']and row['passed']is True and row['skipped']is False,'Control outcome')
 result=evaluate(source_root,final_assets=False,final_policies=False);cache=result['cache']
 for name,b in initial.items():q.need(name not in cache or cache[name]==b,'Initial/source bytes changed');cache[name]=b
 now=datetime.datetime.now(datetime.timezone.utc);observed=max(result['ends']);expiry=min(result['starts'])+datetime.timedelta(days=7);q.need(observed<=now<expiry,'Future/expired source evidence')
 q.need(controls['sourceInventorySha256']==H(cache[str(HERE/'compiler-source-inputs-v1.json')]),'Control source inventory changed')
 # Actual OS/QEMU bytes remain required external inputs, not fake in-repo assets.
 # The public inventory attests the two actual streaming hash passes only.
 for name,b in cache.items():q.need(original_raw(pathlib.Path(name))==b,'Input changed before publication')
 q.need(q.build(pathlib.Path(source_root).resolve())==result['catalogue']['sourceBuildId'],'Candidate source changed before publication')
 output.mkdir(parents=True);snapshots=output/'public-snapshots';snapshots.mkdir();attributes=output/'.gitattributes';attributes.write_bytes(b'* -text\n');attachments={str(attributes.relative_to(ROOT)):H(b'* -text\n')};snapshot_rows=[]
 for name,b in sorted(cache.items()):
  p=pathlib.Path(name);digest=H(b)
  if p.is_relative_to(ROOT):public=p
  else:
   public=snapshots/(digest+'.snapshot')
   if public.exists():q.need(public.read_bytes()==b,'Public snapshot conflict')
   else:public.write_bytes(b)
  file=str(public.relative_to(ROOT));q.need(file not in attachments or attachments[file]==digest,'Conflicting attachment');attachments[file]=digest;snapshot_rows.append({'originalFile':name,'publicFile':file,'sha256':digest,'bytes':len(b)})
 # Publication always performs the second actual asset hash pass after the
 # public byte copies exist; final_assets is never exposed as a CLI bypass.
 for asset in result['externalAssetsRequired']:
  a=datetime.datetime.now(datetime.timezone.utc).isoformat();actual=asset_hash(asset['file']);b=datetime.datetime.now(datetime.timezone.utc).isoformat();q.need(actual=={'sha256':asset['sha256'],'bytes':asset['bytes']},'External asset changed during public copy');result['externalAssetHashChecks'].append({'file':asset['file'],'phase':'final-reread-after-public-copy','startedAt':a,'completedAt':b,**actual})
 for kind,root in result['profileRoots'].items():
  value,check=derive_policy(root);q.need(value==result['policyContexts'][kind],'Source policy changed during public copy');result['policyDerivationChecks'].append({'phase':'final-recompute-after-public-copy','kind':kind,**check})
 inventory={'schemaVersion':1,'scope':'Public byte snapshots of full source exports, inert retained fixture files and local compiler inputs. OS/QEMU bytes are NOT embedded; required external assets separately hashed twice and retained in original cache.','sourceRoot':result['sourceRoot'],'policyContexts':result['policyContexts'],'policyDerivationChecks':result['policyDerivationChecks'],'sourceProfiles':[],'files':snapshot_rows,'externalAssetsRequired':result['externalAssetsRequired'],'externalAssetHashChecks':result['externalAssetHashChecks'],'externalHashAlgorithm':'Python hashlib.sha256 streamed in4MiB chunks; unique actual paths, before-publication and final-reread','compilerSha256':H(initial[str(HERE/'compile-canary.py')]),'testSha256':H(initial[str(HERE/'test-compile-canary.py')])}
 for kind,root in result['profileRoots'].items():inventory['sourceProfiles'].append({'kind':kind,'root':root,'sourceBuildId':result['matrix'][kind]['sourceBuildId'],'files':[{'relative':str(pathlib.Path(x['originalFile']).relative_to(pathlib.Path(root))),**x}for x in snapshot_rows if pathlib.Path(x['originalFile']).is_relative_to(pathlib.Path(root))]})
 invpath=output/'public-input-inventory.json';invbytes=(json.dumps(inventory,indent=2)+'\n').encode();invpath.write_bytes(invbytes);attachments[str(invpath.relative_to(ROOT))]=H(invbytes)
 independent={'schemaVersion':1,'scope':result['catalogue']['scope'],'sourceBuildId':result['catalogue']['sourceBuildId'],'passed':125,'total':125,'skipped':0,'actualQemuProcesses':125,'actualUniqueNonces':125,'rows':result['checked']};indpath=output/'independent-replay.json';b=(json.dumps(independent,indent=2)+'\n').encode();indpath.write_bytes(b);attachments[str(indpath.relative_to(ROOT))]=H(b)
 packet={'schemaVersion':1,'status':'proposed-unregistered-source-refresh','sourceBuildId':result['catalogue']['sourceBuildId'],'sourceCommit':result['catalogue']['sourceCommit'],'sourceRoot':result['sourceRoot'],'sourceRootIsExplicitExport':True,'activeCheckoutIsNotRelabelled':True,'scope':result['catalogue']['scope'],'passed':125,'total':125,'skipped':0,'finalGoalSuccesses':0,'finalBoundaryAttempts':36,'mandatoryFinalControls':39,'quietFinalReviewInstallFalse':3,'compilerControls':{'passed':12,'total':12,'skipped':0},'astReplay':result['astReplay'],'externalAssetsRequired':result['externalAssetsRequired'],'policyContexts':result['policyContexts'],'publicInventory':str(invpath.relative_to(ROOT)),'limits':result['catalogue']['limits']+['External boot/QEMU inventories do not embed the actual bytes. Revalidation requires the exact retained local external assets; not a portable VM proof.','No new package/guest/probe execution by this compiler. Raw guest syscall files were not exported by unchanged backend.'],'rows':result['rows']}
 packetpath=output/'packet.json';b=(json.dumps(packet,indent=2)+'\n').encode();packetpath.write_bytes(b);attachments[str(packetpath.relative_to(ROOT))]=H(b)
 record={'schemaVersion':1,'metricId':'canary-boundaries','evidenceKind':'internal-frozen-fixtures','datasetApproved':False,'readinessGateClaim':False,'sourceBuildId':result['catalogue']['sourceBuildId'],'sourceCommit':result['catalogue']['sourceCommit'],'sourceRoot':result['sourceRoot'],'observedAt':observed.isoformat(),'validUntil':expiry.isoformat(),'scope':result['catalogue']['scope'],'quietCanaryApprovals':0,'numerator':0,'denominator':36,'policyContexts':result['policyContexts'],'support':{'passed':125,'total':125,'baselineCases':25,'candidateCases':100,'candidateFinalCases':75,'skipped':0,'finalMandatoryControls':39,'finalQuietMappings':3,'compilerControls':12},'rows':[{**r,'value':0,'scope':'experimental-qemu-hvf-mac-arm64'}for r in result['rows']if r['metricEligible']],'externalAssetsRequired':result['externalAssetsRequired'],'externalAssetsEmbedded':False,'externalAssetsRevalidationRequiredBeforePromotion':True,'limits':packet['limits'],'attachments':[{'file':n,'sha256':h}for n,h in sorted(attachments.items())]}
 # Check originals and all public attachments again after copying; no merely
 # metadata-based freshness or byte equality claims.
 for name,b in cache.items():q.need(original_raw(pathlib.Path(name))==b,'Original changed during public copy')
 for attachment in record['attachments']:q.need(H(original_raw(ROOT/attachment['file']))==attachment['sha256'],'Public attachment changed')
 q.need(q.build(pathlib.Path(source_root).resolve())==record['sourceBuildId'],'Explicit source changed before write')
 recordpath=output/'canary-boundaries.json';b=(json.dumps(record,indent=2)+'\n').encode();recordpath.write_bytes(b);(output/'evidence.json').write_text(json.dumps({'schemaVersion':1,'contractId':'pkgxray-2.0-readiness-v1','metrics':[{'id':'canary-boundaries','artifact':recordpath.name,'sha256':H(b)}]},indent=2)+'\n');return record
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--source-root',type=pathlib.Path,required=True);p.add_argument('--controls',type=pathlib.Path,required=True);p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args()
 try:r=publish(a.source_root,a.controls,a.output);print(json.dumps({'status':'proposed-unregistered','sourceBuildId':r['sourceBuildId'],'goalSuccesses':0,'finalBoundaryAttempts':36,'allCasesPassed':125,'allCasesTotal':125,'compilerControls':12,'attachments':len(r['attachments']),'skipped':0}))
 except Exception as e:print('Refreshed QEMU proof refused: '+str(e),file=__import__('sys').stderr);raise SystemExit(1)

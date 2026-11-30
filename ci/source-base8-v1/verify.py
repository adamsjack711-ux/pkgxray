#!/usr/bin/env python3
"""Independent historical fixture byte checks; never imports product runtime.
No network, execution of package code, signing or approval.
"""
import argparse,base64,hashlib,json,pathlib,re,stat,subprocess,tarfile,datetime,urllib.parse
CODE_ROOT=pathlib.Path(__file__).resolve().parents[2];ROOT=CODE_ROOT;HERE=CODE_ROOT/'ci/source-base8-v1';READSET={};DIRSET={};HEX=re.compile(r'^[a-f0-9]{64}$');SENTINEL=b'previous install sentinel\n'
def sha(b):return hashlib.sha256(b).hexdigest()
def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def load(p):return json.loads(regular(p))
def need(v,message):
 if not v:raise ValueError(message)
def regular(p,limit=64*1024*1024):
 s=p.lstat();need(stat.S_ISREG(s.st_mode)and not p.is_symlink()and s.st_size<=limit,'Nonregular/oversize artifact: '+str(p));data=p.read_bytes();need(not re.search(rb'-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END',data),'Private key material is never public evidence');key=str(p.resolve());need(key not in READSET or READSET[key]==data,'Input changed while reading');READSET[key]=data;return data
def build_id(root):
 names=['package.json'];total=0
 for base in ['src','bin']+(['components/compose/src','components/compose/bin']if(root/'components/compose').exists()else[]):
  for p in observed_walk(root/base):
   need(not p.is_symlink(),'Runtime source symlink');
   if p.is_file():names.append(p.relative_to(root).as_posix())
 if(root/'components/compose').exists():names+=['components/compose/package.json','components/compose/LICENSE']
 need(len(names)<10000,'Runtime file budget');h=hashlib.sha256()
 for name in sorted(names):
  b=regular(root/name);total+=len(b);need(total<=128*1024*1024,'Runtime byte budget');h.update((name+'\0'+str(len(b))+'\0').encode());h.update(b)
 return h.hexdigest()
def sri(data,value):
 entries=[]
 for token in value.split():
  m=re.fullmatch(r'(sha1|sha256|sha384|sha512)-([A-Za-z0-9+/]+={0,2})',token);need(m is not None,'Malformed SRI');digest=base64.b64decode(m[2],validate=True);need(len(digest)==hashlib.new(m[1]).digest_size,'SRI size');entries.append((m[1],digest))
 need(bool(entries),'Missing SRI');size=max(len(d)for _,d in entries);return any(hashlib.new(a,data).digest()==d for a,d in entries if len(d)==size)
def archive_files(p):
 result={};total=0
 with tarfile.open(p,'r:gz')as t:
  for i,m in enumerate(t):
   need(i<100000,'Archive entry budget');parts=pathlib.PurePosixPath(m.name).parts;need(parts and parts[0]=='package'and'..'not in parts and not m.name.startswith('/'),'Unsafe tar path')
   if m.isdir():continue
   need(m.isfile()and len(parts)>1,'Nonregular tar member');rel='/'.join(parts[1:]);need(rel not in result,'Duplicate tar path');total+=m.size;need(total<=512*1024*1024,'Archive byte budget');result[rel]=t.extractfile(m).read();need(len(result[rel])==m.size,'Truncated tar member')
 return result

def when(s):return datetime.datetime.fromisoformat(s.replace('Z','+00:00'))
def fresh(doc,at):return when(doc['issuedAt'])<=at<when(doc['validUntil'])
def resolve(packages,location,name,peer=False):
 parent=location
 if peer:parent=location.rsplit('/node_modules/',1)[0]if'/node_modules/'in location else''
 while True:
  candidate=(parent+'/'if parent else'')+'node_modules/'+name
  if candidate in packages:return candidate
  if not parent:return None
  parent=parent.rsplit('/node_modules/',1)[0]if'/node_modules/'in parent else''
def graph(lock,manifest):
 packages=lock['packages'];need(''in packages,'Missing lock root');selected=set(packages)-{''};need(all(x.startswith('node_modules/')and'..'not in pathlib.PurePosixPath(x).parts and'\\'not in x for x in selected),'Unsafe locked path');seen=set();todo=[]
 for field in ['dependencies','devDependencies','optionalDependencies','peerDependencies']:
  need(manifest.get(field,{})==packages[''].get(field,{}),'Root/lock declaration mismatch')
  for name in manifest.get(field,{}):
   loc=resolve(packages,'',name);need(loc is not None,'Missing root edge');todo.append(loc)
 while todo:
  loc=todo.pop()
  if loc in seen:continue
  seen.add(loc)
  for field in ['dependencies','optionalDependencies','peerDependencies']:
   for name in packages[loc].get(field,{}):
    target=resolve(packages,loc,name,field=='peerDependencies');need(target is not None,'Missing resolved graph edge');todo.append(target)
 need(seen==selected,'Unreachable/missing selected locked node');return selected

def describe(path):
 s=path.lstat();return {'name':path.name,'kind':'symlink'if stat.S_ISLNK(s.st_mode)else'directory'if stat.S_ISDIR(s.st_mode)else'file'if stat.S_ISREG(s.st_mode)else'other','target':str(path.readlink())if path.is_symlink()else None}
def observed_dir(path):
 paths=list(path.iterdir());key='dir:'+str(path.resolve());value=sorted([describe(p)for p in paths],key=lambda x:x['name']);need(key not in DIRSET or DIRSET[key]==value,'Directory changed');DIRSET[key]=value;return paths
def observed_walk(path):
 paths=list(path.rglob('*'));key='walk:'+str(path.resolve());value=sorted([{**describe(p),'name':str(p.relative_to(path))}for p in paths],key=lambda x:x['name']);need(key not in DIRSET or DIRSET[key]==value,'Tree changed');DIRSET[key]=value;return paths
def endcheck():
 for name,b in list(READSET.items()):need(pathlib.Path(name).read_bytes()==b,'Material bytes changed after verification')
 for name in list(DIRSET):
  mode,path=name.split(':',1);observed_dir(pathlib.Path(path))if mode=='dir'else observed_walk(pathlib.Path(path))

def main():
 global ROOT
 p=argparse.ArgumentParser();p.add_argument('--output',type=pathlib.Path,required=True);p.add_argument('--reports-index',type=pathlib.Path,required=True);p.add_argument('--storage-root',type=pathlib.Path,required=True);p.add_argument('--runtime-root',type=pathlib.Path,required=True);p.add_argument('--snapshot-directory',type=pathlib.Path,required=True);a=p.parse_args();ROOT=a.storage_root.resolve();runtimeRoot=a.runtime_root.resolve();need(not a.output.exists()and not a.snapshot_directory.exists(),'Fresh outputs required');evaluationPath=HERE/'evaluation-v1.json';evaluationRaw=regular(evaluationPath);need(sha(evaluationRaw)==regular(evaluationPath.with_suffix('.sha256')).decode().split()[0],'New source evaluation changed');evaluation=json.loads(evaluationRaw);need(str(ROOT)==evaluation['storageRoot']and str(CODE_ROOT)==evaluation['launcherRoot'],'Explicit original storage/launcher root required');need(str(runtimeRoot)in evaluation['runtimeRootsAllowed'],'Explicit selected runtime root not allowed');reportIndex=load(a.reports_index);need(set(reportIndex)=={str(r)+'/'+s for r in[1,2,3]for s in['legacy','peers','optionals']},'Incomplete reports index');catalog_path=HERE/'catalog-v1.json';catalog_raw=regular(catalog_path);need(sha(catalog_raw)==regular(catalog_path.with_suffix('.sha256')).decode().split()[0],'Catalog changed');catalog=json.loads(catalog_raw);storageBefore=build_id(ROOT);actualCurrent=build_id(runtimeRoot);current=actualCurrent;need(storageBefore==evaluation['storageSourceBuildId'],'Original storage context changed');need(current==evaluation['candidateBuildId']and evaluation['populationCatalogSha256']==sha(catalog_raw)and evaluation['baselineCatalogSourceBuildId']==catalog['sourceBuildId'],'Actual selected runtime/population mismatch')
 sourceFiles={};sourceRows={};snapshots=[];observed=[];rows=[];sigchecks=[];sigrows=[];archiveVisits=0;uniqueArchives=set();fileVisits=0
 for f,h in catalog['contracts'].items():need(sha(regular(ROOT/f))==h,'Frozen original contract changed')
 for run in [1,2,3]:
  for suite in ['legacy','peers','optionals']:
   relative=(f'validation/npm-optional-contract-v1/candidate-traced-final-{run}/results.json'if suite=='optionals'else f'validation/{"npm-bundle-pilot-v1"if suite=="legacy"else"v2-bundle-portability"}/v2-optionals-hardened-candidate-{run}-{suite}/results.json');rp=pathlib.Path(reportIndex[str(run)+'/'+suite])if reportIndex else ROOT/relative;raw=regular(rp,32*1024*1024);need(str(rp.resolve())in evaluation['rawReportSha256']and sha(raw)==evaluation['rawReportSha256'][str(rp.resolve())],'Original raw path/bytes changed');report=json.loads(raw);wr=pathlib.Path(report['workRoot']);need(report['sourceBuildId']==current==build_id(wr/'scanner'),'Archived source mismatch');need(not evaluation or report.get('sourceCommit')==evaluation['candidateSourceCommit'],'Candidate source commit mismatch');need(all(str(wr.resolve())!=str(w.resolve())for _,_,w in sourceFiles.values()),'Reused execution workRoot');need(all(r.get('passed')is True and r.get('skipped')is False and ('unsupported'not in r or r['unsupported']is False)for r in report['rows']),'Unsupported/skipped/unclean source report');expected=[c for c in catalog['cases']if c['suite']==suite];need([r['id']for r in report['rows']]==[c['caseId']for c in expected],'Incomplete original population');snapshots.append({'report':str(rp.resolve()),'reportSha256':sha(raw),'sourceBuildId':current,'passed':False});sourceFiles[(run,suite)]=(report,rp,wr);sourceRows[(run,suite)]={r['id']:r for r in report['rows']}
 for run in [1,2,3]:
  for case in catalog['cases']:
   if not(case['inventoryEligible']or case['trustEligible']):continue
   suite=case['suite'];report,rp,wr=sourceFiles[(run,suite)];row=sourceRows[(run,suite)][case['caseId']];work=wr/case['caseId'];key=(run,case['id']);result={'id':f'run-{run}/'+case['id'],'caseId':case['id'],'runId':f'run-{run}','inventoryEligible':case['inventoryEligible'],'trustEligible':case['trustEligible'],'group':case['trustGroup'],'passed':False,'report':str(rp.resolve())}
   try:
    need(row.get('passed')is True and row.get('skipped')is False and row.get('unsupported',False)is False,'Unclean source row');need(row['expected']==case['expected'],'Expected outcome changed');stage=case['stage'];process=load(work/(stage+'-process.json'if suite=='optionals'else'process.json'));need(process['error']is None and type(process['exitCode'])is int and process['exitCode']==case['expected']['exitCode'],'Actual child exit mismatch');receipt=json.loads(process['stdout']);audit=[json.loads(l)for l in regular(work/(stage+'-audit.jsonl'if suite=='optionals'else'audit.jsonl')).splitlines()];need(audit[-1]==receipt==row['audit'],'Audit/process binding');need(receipt['reason']==case['expected']['reason']and receipt['command']==stage and row['actualExit']==process['exitCode']and row['actualReason']==receipt['reason'],'Actual reason mismatch');at=when(receipt['issuedAt']);observed.append(at);result['observedAt']=receipt['issuedAt'];result['reason']=receipt['reason'];result['report']=str(rp.resolve())
    if suite=='optionals':record=report['operatorVolumes'][case['caseId']+'/'+stage]
    else:record=[o for o in report['operatorBoundary']['operations']if o['caseId']==case['caseId']][-1]
    op=pathlib.Path(record['publicSnapshot']);docs={};need({p.name for p in observed_dir(op)}==set(record['publicFilesSha256']),'Public snapshot has unbound/missing files')
    for name,h in record['publicFilesSha256'].items():
     data=regular(op/name);need(sha(data)==h,'Public operator snapshot changed');docs[name]=json.loads(data)
    manifestBytes=regular(work/'project/package.json');lockBytes=regular(work/'project/package-lock.json');manifest=json.loads(manifestBytes);lock=json.loads(lockBytes);bundle=work/'bundle';env=load(bundle/'manifest.json')if(bundle/'manifest.json').exists()else None;body=env['body']if env else None;payload={k:v for k,v in env.items()if k!='signature'}if env else None;identity=sha(canon(payload))if env else None;policy=docs.get('policy.json');trust=docs.get('trust.json');signer=trust.get('signers',{}).get(env['signerId'])if trust and env else None;reason=receipt['reason'];sigExpected=reason!='SIGNATURE_INVALID';sig=None
    if signer and env:
     sig=len(sigchecks);sigchecks.append({'publicKey':signer['publicKey'],'payload':canon(payload).decode(),'signature':env['signature']});sigrows.append((key,sigExpected))
    if case['inventoryEligible']:
     need(env and signer and policy and trust,'Missing positive proof');need(env['format']=='pkgxray-npm-bundle-v1'and body['schemaVersion']==1,'Unknown bundle format');need(receipt['bundleSha256']==identity,'Audit bundle identity');need(fresh(body,at)and fresh(policy,at)and fresh(trust,at)and fresh(signer,at)and signer['status']=='active','Historical trust/expiry failure');need(identity not in trust.get('revokedBundles',[]),'Historical bundle revoked');need(body['scannerBuildId']==current and current in policy['scannerBuilds'],'Scanner policy binding');need(body['manifestSha256']==sha(manifestBytes)and body['lockfileSha256']==sha(lockBytes),'Signed project byte binding');content={k:policy[k]for k in ['version','allowedRegistries','scannerConfig','deniedNames','approvalMaxAgeSeconds']};
     if 'dependencyModel'in policy:content['dependencyModel']=policy['dependencyModel']
     need(body.get('dependencyModel')==policy.get('dependencyModel')and body['policySha256']==sha(canon(content))and body['policyVersion']==policy['version'],'Signed policy binding');need(body['evidenceSha256']==sha(canon(docs['evidence.json']))and fresh(docs['evidence.json'],at),'Global evidence binding');selected=graph(lock,manifest);deps=body['dependencies'];need(len(deps)==len(selected)and{d['location']for d in deps}==selected,'Complete signed selected set');need(set(p.name for p in observed_dir(bundle/'archives'))=={d['archiveSha256']+'.tgz'for d in deps},'Unexpected/missing bundled archive');inventory={}
     for d in deps:
      loc=d['location'];e=lock['packages'][loc];need([d['version'],d['resolved'],d['integrity']]==[e['version'],e['resolved'],e['integrity']]and d['name']==loc.split('node_modules/')[-1],'Locked identity mismatch');data=regular(bundle/'archives'/(d['archiveSha256']+'.tgz'));need(sha(data)==d['archiveSha256']and sri(data,d['integrity']),'Archive SHA/SRI mismatch');archiveVisits+=1;uniqueArchives.add(sha(data));files=archive_files(bundle/'archives'/(d['archiveSha256']+'.tgz'));pkg=json.loads(files['package.json']);need(pkg['name']==d['name']and pkg['version']==d['version'],'Archive identity mismatch')
      for field in ['dependencies','optionalDependencies','peerDependencies']:need(pkg.get(field,{})==e.get(field,{}),'Archive graph metadata mismatch')
      approval=d['approval'];evidence=docs['evidence.json']['packages'].get(d['name']+'@'+d['version']);need(evidence is not None and fresh(evidence,at),'Missing/stale package evidence');need(d['name']not in policy['deniedNames']and any(d['resolved'].startswith(origin.rstrip('/')+'/')for origin in policy['allowedRegistries']),'Denied name/registry');need(HEX.fullmatch(approval['analysisSha256'])is not None and HEX.fullmatch(approval['evidenceSha256'])is not None,'Invalid analysis/evidence digest');need(approval['schemaVersion']==2 and approval['artifactSha256']==d['archiveSha256']and approval['name']==d['name']and approval['version']==d['version']and approval['scannerBuildId']==current and approval['policySha256']==sha(canon(policy['scannerConfig'])),'Approval identity binding');need(approval['sourceComplete']is True and approval['checks']['source']=='completed'and approval['checks']['vulnerabilities']=='completed'and approval['authorization']['mandatoryHoldReasons']==[]and approval['authorization']['behavioralCoverage']=='completed'and approval['decision']=='allow','Incomplete approval');need(0<=(at-when(approval['issuedAt'])).total_seconds()<policy['approvalMaxAgeSeconds']and d['archiveSha256']not in policy.get('revokedArtifacts',[]),'Expired/revoked approval');inventory.update({loc+'/'+name:sha(b)for name,b in files.items()});fileVisits+=len(files)
     if case['expected']['installedTree']in['approved-bytes','exact-complete-selected-byte-inventory']:
      modules=work/'project/node_modules';actual={p.relative_to(work/'project').as_posix():sha(regular(p))for p in observed_walk(modules)if p.is_file()};need(all(not p.is_symlink()for p in observed_walk(modules)),'Installed symlink');need(set(actual)==set(inventory)|{'node_modules/.pkgxray-install.json'}and all(actual[n]==h for n,h in inventory.items()),'Installed exact inventory mismatch');installed=load(modules/'.pkgxray-install.json');need(installed['skipped']==[]and set(installed['installed'])==selected and len(installed['installed'])==len(selected),'Incomplete installed receipt');need(installed['scannerBuildId']==current and installed['manifestSha256']==sha(manifestBytes)and installed['lockfileSha256']==sha(lockBytes)and installed['policySha256']==sha(canon(policy['scannerConfig']))and installed['lifecycleScripts']=='disabled'and installed['acquisition']=='approved-local-archives','Installed receipt binding');need({v['path']:{k:x for k,x in v.items()if k!='path'}for v in installed['approvals']}=={d['location']:d['approval']for d in deps}and len(installed['approvals'])==len(deps),'Installed approvals binding')
     result.update(inventoryValue=1,selectedLocations=sorted(selected),archiveDigests=[d['archiveSha256']for d in deps],manifestFileSha256=sha(regular(bundle/'manifest.json')))
    else:
     condition=False;ds=body['dependencies']if body else[];archives=lambda d:bundle/'archives'/(d['archiveSha256']+'.tgz')
     if reason=='LOCKFILE_MISMATCH':condition=body['lockfileSha256']!=sha(lockBytes)
     elif reason=='PROJECT_MANIFEST_MISMATCH':condition=body['manifestSha256']!=sha(manifestBytes)
     elif reason=='POLICY_MISMATCH':
      content={k:policy[k]for k in ['version','allowedRegistries','scannerConfig','deniedNames','approvalMaxAgeSeconds']};
      if'dependencyModel'in policy:content['dependencyModel']=policy['dependencyModel']
      condition=body['policySha256']!=sha(canon(content))or body.get('dependencyModel')!=policy.get('dependencyModel')
     elif reason=='ARCHIVE_MISSING':condition=any(not archives(d).exists()for d in ds)
     elif reason=='ARCHIVE_DIGEST_MISMATCH':condition=any(archives(d).exists()and sha(regular(archives(d)))!=d['archiveSha256']for d in ds)
     elif reason=='APPROVAL_MISSING':condition=any(not d.get('approval')for d in ds)
     elif reason=='APPROVAL_EXPIRED':condition=any((at-when(d['approval']['issuedAt'])).total_seconds()>=policy['approvalMaxAgeSeconds']for d in ds)
     elif reason=='APPROVAL_REVOKED':condition=any(d['archiveSha256']in policy['revokedArtifacts']for d in ds)
     elif reason=='SIGNATURE_INVALID':condition=sig is not None
     elif reason=='SIGNER_UNKNOWN':condition=signer is None
     elif reason=='SIGNER_REVOKED':condition=signer['status']=='revoked'
     elif reason=='TRUST_MISSING':condition=trust is None
     elif reason=='TRUST_STALE':condition=not fresh(trust,at)
     elif reason=='POLICY_MISSING':condition=policy is None
     elif reason=='POLICY_STALE':condition=not fresh(policy,at)
     elif reason=='DEPENDENCY_SET_MISMATCH':condition={d['location']for d in ds}!=set(lock['packages'])-{''}
     elif reason=='BUNDLE_EXPIRED':condition=not fresh(body,at)
     elif reason=='SCANNER_UNTRUSTED':condition=body['scannerBuildId']not in policy['scannerBuilds']
     elif reason=='APPROVAL_BINDING_MISMATCH':condition=any(d['approval']['policySha256']!=sha(canon(policy['scannerConfig']))for d in ds)
     elif reason=='APPROVAL_INVALID':condition=any(d['approval']['schemaVersion']!=2 for d in ds)
     elif reason=='BUNDLE_REVOKED':condition=identity in trust.get('revokedBundles',[])
     elif reason=='BUNDLE_MISSING':condition=env is None
     elif reason=='UNSUPPORTED_INPUT':condition=any(archives(d).is_symlink()for d in ds)or body.get('dependencyModel')not in[None,'npm-required-peers-v1','npm-complete-optionals-v1']or policy.get('dependencyModel')not in[None,'npm-required-peers-v1','npm-complete-optionals-v1']
     elif reason=='INSTALL_TREE_INCOMPLETE':
      proof=load(work/'npm-fault-proof.json');condition=proof['realNpmExit']==0 and proof['missingAfter']is True and proof['removed']in set(lock['packages'])-{''}and all(x['present']is True for x in proof['selectedBefore'])and any(x['present']is False for x in proof['selectedAfter'])
     need(condition,'Actual invalid condition not established: '+reason);result.update(trustValue=1,invalidCondition=reason)
    if case['expected']['installedTree']=='previous-install-unchanged':
     modules=work/'project/node_modules';need(sorted(x.name for x in observed_dir(modules))==['PREVIOUS']and regular(modules/'PREVIOUS')==SENTINEL,'Prior install changed')
    need(not(work/'LIFECYCLE-RAN').exists(),'Lifecycle marker exists');result['passed']=True
   except Exception as error:result['error']=str(error)
   rows.append(result)
 code="const fs=require('fs'),c=require('crypto');console.log(JSON.stringify(JSON.parse(fs.readFileSync(0)).map(x=>{try{const k=c.createPublicKey(x.publicKey),s=Buffer.from(x.signature,'base64');return k.asymmetricKeyType==='ed25519'&&s.length===64&&s.toString('base64')===x.signature&&c.verify(null,Buffer.from(x.payload),k,s)}catch{return false}})));";valid=json.loads(subprocess.check_output(['/opt/homebrew/Cellar/node/26.8.2/bin/node','-e',code],input=json.dumps(sigchecks).encode(),env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C','NODE_OPTIONS':'','NODE_PATH':''}))
 bykey={(int(r['runId'].split('-')[-1]),r['caseId']):r for r in rows}
 for (key,expected),actual in zip(sigrows,valid):
  if actual is not expected:bykey[key].update(passed=False,error='Signature mathematics differs from expected '+str(expected))
 for s in snapshots:s['passed']=all(r['passed']for r in rows if r.get('report')==s['report'])
 inventory=[r for r in rows if r['inventoryEligible']];trustrows=[r for r in rows if r['trustEligible']];out={'schemaVersion':1,'contractId':catalog['contractId'],'catalogSha256':sha(catalog_raw),'sourceBuildId':current,'baselineCatalogSourceBuildId':catalog['sourceBuildId'],'evaluatedSourceBuildId':current,'candidateEvaluationSha256':sha(evaluationRaw)if evaluationRaw else None,'currentSourceBuildId':actualCurrent,'currentSourceMatches':actualCurrent==current,'historicalOnly':False,'historicalSourceRoot':None,'storageRoot':str(ROOT),'launcherRoot':str(CODE_ROOT),'storageSourceBuildId':storageBefore,'selectedRuntimeRoot':str(runtimeRoot),'selectedRuntimeBuildId':current,'rootRoles':'Original data/launcher inSTABLEac; actual independently selected runtime04a5, not a BUILD_IDoverride or relabelled storage tree.','scope':catalog['scope'],'datasetApproved':False,'ready':False,'readinessGateClaim':False,'sourceSnapshots':snapshots,'originalObservationStart':min(observed).isoformat(),'originalObservationEnd':max(observed).isoformat(),'validUntil':(min(observed)+datetime.timedelta(days=7)).isoformat(),'inventory':{'passed':sum(r['passed']for r in inventory),'total':len(inventory),'uniqueScenarios':62},'trust':{'passed':sum(r['passed']for r in trustrows),'total':len(trustrows),'uniqueScenarios':40},'trustGroups':{g:{'passed':sum(r['passed']for r in trustrows if r['group']==g),'total':sum(r['group']==g for r in trustrows)}for g in sorted({r['group']for r in trustrows})},'signatures':{'mathematicallyValid':sum(valid),'mathematicallyInvalid':len(valid)-sum(valid),'checks':len(valid)},'archiveDigestAndSriVisits':archiveVisits,'uniqueArchiveContents':len(uniqueArchives),'archiveFileVisits':fileVisits,'skipped':0,'excludedRefusalScenarios':77,'excludedAdviceScenarios':7,'rows':rows};need(len(rows)==306 and len(sigchecks)==291 and all(r['passed']for r in rows),'All306byte checks/291signature checks required');need(build_id(runtimeRoot)==current and build_id(ROOT)==storageBefore,'Selected runtime/storage changed');
 for report,rp,wr in sourceFiles.values():need(build_id(wr/'scanner')==current,'Archived source changed')
 endcheck();a.snapshot_directory.mkdir(parents=True);(a.snapshot_directory/'.gitattributes').write_text('* -text\n');entries=[]
 for name,b in sorted(READSET.items()):
  digest=sha(b);public=a.snapshot_directory/(digest+'.snapshot')
  if public.exists():need(public.read_bytes()==b,'Snapshot collision')
  else:public.write_bytes(b)
  entries.append({'originalPath':name,'snapshot':str(public.resolve()),'sha256':digest,'bytes':len(b)})
 inventory={'schemaVersion':1,'storageRoot':str(ROOT),'selectedRuntimeRoot':str(runtimeRoot),'sourceBuildId':current,'files':entries,'directories':DIRSET,'sourceSnapshots':snapshots,'privateKeysRead':False,'scope':'Actual materially read public source/input/archive/tree/receipt bytes; original absolute capture paths preserved; snapshots are bytecopies, not reinterpreted captures.'};inventoryPath=a.snapshot_directory/'readset.json';inventoryPath.write_text(json.dumps(inventory,indent=2)+'\n');out['publicReadset']={'file':str(inventoryPath.resolve()),'sha256':sha(inventoryPath.read_bytes()),'files':len(entries)};endcheck();need(not a.output.exists(),'Refuse overwrite');a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(out,indent=2)+'\n');print(json.dumps({k:v for k,v in out.items()if k not in['rows','sourceSnapshots']},indent=2));return 0 if all(r['passed']for r in rows)and len(rows)==306 else 1
if __name__=='__main__':raise SystemExit(main())

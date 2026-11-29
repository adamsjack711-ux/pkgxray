#!/usr/bin/env python3
"""Independent recheck of retained hardened optional artifacts. No product/harness imports.
Historical fixture evidence only: not current authorization, registry identity attestation,
or proof against a malicious trusted host. Requires retained workRoot and local Node.
"""
import argparse,base64,hashlib,json,pathlib,re,stat,subprocess,tarfile,datetime,urllib.parse
ROOT=pathlib.Path(__file__).resolve().parents[2];HEX=re.compile(r'^[a-f0-9]{64}$');SENTINEL=b'previous install sentinel\n'
def sha(b):return hashlib.sha256(b).hexdigest()
def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def load(p):return json.loads(p.read_bytes())
def need(v,message):
 if not v:raise ValueError(message)
def regular(p,limit=64*1024*1024):
 s=p.lstat();need(stat.S_ISREG(s.st_mode)and not p.is_symlink()and s.st_size<=limit,'Nonregular/oversize artifact: '+str(p));return p.read_bytes()
def build_id(root):
 names=['package.json'];total=0
 for base in ['src','bin']+(['components/compose/src','components/compose/bin']if(root/'components/compose').exists()else[]):
  for p in (root/base).rglob('*'):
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
def inet(trace):
 found=[]
 for line in trace.splitlines():
  m=re.match(r'^\s*(?:\d+\s+)?(socket|bind|connect|sendto|sendmsg)\((.*)',line)
  if not m:continue
  family=re.search(r'(?:^|sa_family=)(AF_[A-Z0-9]+)\b',m[2])if m[1]=='socket'else re.search(r'sa_family=(AF_[A-Z0-9]+)\b',m[2])
  if family and family[1]in['AF_INET','AF_INET6']:found.append((m[1],family[1],line))
 return found
def boundary(work,stage,process):
 proof=process['boundaryProof'];first=None
 for when in ['before','after']:
  snap=proof[when]
  for key,suffix in [('status','runtime-status'),('mountinfo','mountinfo')]:
   name=f'{stage}-{suffix}.{when}.txt';need(snap[key+'File']==name,'Boundary filename');raw=regular(work/name,1024*1024);need(sha(raw)==snap[key+'Sha256'],'Boundary raw hash')
   if key=='status':
    fields=dict(line.split(':',1)for line in raw.decode().splitlines()if':'in line)
    for k in ['Uid','Gid']:need(fields[k].split()==['1000']*4,'Unexpected actor')
    for k in ['CapEff','CapPrm','CapInh','CapBnd','CapAmb']:need(int(fields[k].strip(),16)==0,'Nonzero capability')
    need(fields['NoNewPrivs'].strip()=='1','NoNewPrivs disabled')
   else:
    mounts=[line.split()for line in raw.decode().splitlines()];aliases=[next((x for x in mounts if x[4]==name),None)for name in ['/operator','/work/operator']];need(all(x and 'ro'in x[5].split(',')for x in aliases),'Operator alias mount writable');need(aliases[0][2:4]==aliases[1][2:4],'Operator aliases are not the same sealed source');need(not any(x[2:4]==aliases[0][2:4]and'rw'in x[5].split(',')for x in mounts),'Writable sealed-source alias')
  for alias in ['/operator','/work/operator']:
   a=snap['aliases'][alias];need(a['directory']=={'uid':0,'mode':'0755','regular':True},'Writable operator alias directory')
   hashes={}
   for name in ['policy.json','trust.json','evidence.json','runner.json']:
    f=a['files'][name];need(f['uid']==0 and f['mode']=='0444'and f['regular']is True and f['writable']is False and f.get('chmodBlocked')is True and f.get('chmodErrorCode')in['EROFS','EPERM','EACCES'],'Writable operator alias file');need(HEX.fullmatch(f['sha256'])is not None,'Invalid operator hash');hashes[name]=f['sha256']
   if first is None:first=hashes
   need(hashes==first,'Operator alias or bytes changed during command')
   key=a['key'];need(key.get('present')is(stage=='prepare'),'Unexpected signing-key access')
   if stage=='prepare':need(key['uid']==1000 and key['mode']=='0600'and key['regular']is True and key.get('chmodBlocked')is True and key.get('chmodErrorCode')in['EROFS','EPERM','EACCES'],'Fixture signer key protection')
 # Root-authorized between-phase revocation may change policy after prepare.
 # The tested operation must match current retained operator data; prepare's
 # own pair of immutable snapshots is checked independently above.
 return first

def main():
 parser=argparse.ArgumentParser();parser.add_argument('reports',nargs='+',type=pathlib.Path);parser.add_argument('--output',type=pathlib.Path);parser.add_argument('--diagnostic-case');a=parser.parse_args();matrix_path=ROOT/'ci/npm-optional-contract-v1/matrix-v1.json';matrix=load(matrix_path);need(sha(matrix_path.read_bytes())==matrix_path.with_suffix('.sha256').read_text().split()[0],'Frozen matrix mismatch');selected=[c for c in matrix['cases']if not a.diagnostic_case or c['id']==a.diagnostic_case];need(len(selected)==(1 if a.diagnostic_case else 32),'Unknown diagnostic case');current=build_id(ROOT);npm_references={};rows=[];snapshots=[];signatures=[];signature_rows=[];unique_sigs=set();unique_archives=set();archive_visits=0;expected_bad_archives=0;missing_archives=0;altered_archives=0;cache_checks=0;unique_cached=set();unique_claims=set();unique_signature_values=set();seen_roots=set()
 need(len({str(p.resolve())for p in a.reports})==len(a.reports),'Duplicate source report');
 for report_file in a.reports:
  raw=regular(report_file,32*1024*1024);report=json.loads(raw);workroot=pathlib.Path(report['workRoot']);need(str(workroot.resolve())not in seen_roots,'Reused execution workRoot');seen_roots.add(str(workroot.resolve()));need(report['contractId']==matrix['contractId'],'Wrong contract identity');need(all(sha(regular(ROOT/'ci/npm-optional-contract-v1'/n))==h for n,h in report['harnessFilesSha256'].items())and set(report['harnessFilesSha256'])=={'run.py','setup-case.js','registry.js','job.js','build-fixture.js','entrypoint.sh'},'Harness byte identity changed');need(report['harnessBoundaryContractSha256']==sha(regular(ROOT/'ci/npm-optional-contract-v1/harness-boundary-v1.json'))and report['harnessBoundarySupplementSha256']==sha(regular(ROOT/'ci/npm-optional-contract-v1/harness-boundary-v1.1.json')),'Boundary contract binding');need(report['matrixSha256']==sha(matrix_path.read_bytes()),'Report contract changed');need(report['sourceBuildId']==current==build_id(workroot/'scanner'),'Wrong archived source build');need(len(report['rows'])==len(selected),'Incomplete matrix');need([r['id']for r in report['rows']]==[c['id']for c in selected],'Case identities/order changed');need(report.get('skipped')==0 and report.get('unsupported')==0,'Skipped/unsupported candidate cases')
  for frozen,row in zip(selected,report['rows']):
   try:
    need(row.get('passed')is True,'Harness did not record a clean case');need(row['expected']==frozen['expected'],'Expected outcome changed');need(row.get('skipped')is False and row.get('unsupported')is False,'Unknown/skipped case flags');work=workroot/frozen['id'];operator_root=pathlib.Path(report['operatorSources'][frozen['id']]);need(not operator_root.resolve().is_relative_to(work.resolve()),'Operator source aliases writable work');need(operator_root.resolve()==(workroot/'operator-sources'/frozen['id']).resolve(),'Unexpected operator source path');need(load(work/'scenario.json')==frozen,'Wrong retained scenario');stage=frozen['stage'];need(row['actualStage']==stage,'Tested wrong phase');need(row['preparationProcessSha256']==sha(regular(work/'prepare-process.json'))and row['operationProcessSha256']==sha(regular(work/(stage+'-process.json'))),'Process raw hash mismatch');process=load(work/(stage+'-process.json'));need(row['boundaryProof']==process['boundaryProof']and row['preparationBoundaryProof']==load(work/'prepare-process.json')['boundaryProof'],'Report/process boundary mismatch');receipt=json.loads(process['stdout']);need(process['error']is None and type(process['exitCode'])is int and process['exitCode']==frozen['expected']['exitCode'],'Wrong actual child exit');need(receipt['reason']==frozen['expected']['reason']and receipt['schemaVersion']==1 and receipt['command']==stage and receipt['decision']==('allow'if frozen['expected']['exitCode']==0 else'deny'),'Wrong actual process reason/verdict');need(row['actualExit']==process['exitCode']and row['actualReason']==receipt['reason']and row['audit']==receipt,'Row/process disagreement')
    audit=[json.loads(line)for line in regular(work/(stage+'-audit.jsonl'),16*1024*1024).splitlines()];need(audit and audit[-1]==receipt,'Audit/process receipt mismatch');need(receipt.get('inputSha256')==sha(regular(work/'project/package-lock.json')),'Audit input digest mismatch');need(all(isinstance(d.get('artifactSha256'),str)and HEX.fullmatch(d['artifactSha256'])for d in receipt.get('decisions',[])),'Invalid artifact decision digest')
    phase_hashes={};probe_checks=[]
    for phase in sorted(set(['prepare',stage])):
     p=load(work/(phase+'-process.json'));record=report['operatorVolumes'][frozen['id']+'/'+phase];need(record['removed']is True and pathlib.Path(record['source']).resolve()==operator_root.resolve()and record['readOnlyAliases']==['/operator','/work/operator'],'Unsealed operator volume');snapshot=pathlib.Path(record['publicSnapshot']);need(sorted(x.name for x in snapshot.iterdir())==['evidence.json','policy.json','runner.json','trust.json'],'Public snapshot includes unexpected/private files');need(all(record['publicFilesSha256'][n]==sha(regular(snapshot/n))for n in ['policy.json','trust.json','evidence.json','runner.json']),'Native snapshot bytes changed');phase_hashes[phase]=boundary(work,phase,p);need(phase_hashes[phase]==record['publicFilesSha256'],'Native snapshot/boundary mismatch');trace=regular(work/(phase+'.trace'),32*1024*1024).decode();calls=inet(trace)
     for alias in ['/operator','/work/operator']:
      for name in ['policy.json','trust.json','evidence.json','runner.json']:
       matches=[line for line in trace.splitlines()if re.search(r'\b(?:chmod\(|fchmodat\(AT_FDCWD,\s*)\"'+re.escape(alias+'/'+name)+r'\",\s*0444(?:,\s*0)?\).*?= -1 (?:EROFS|EPERM|EACCES)\b',line)];probe_checks.append(len(matches)==2)
     if phase!='prepare':need(not calls,'Unexpected offline INET syscall')
     else:
      need(all(family=='AF_INET'for _,family,_ in calls),'Non-IPv4 preparation route')
      for op,_,line in calls:
       if op!='socket':need(re.findall(r'inet_addr\("([^"]+)"\)',line)==['127.0.0.1']and re.findall(r'htons\((\d+)\)',line)==['8443'],'Nonfixture preparation endpoint')
    tested_operator=pathlib.Path(report['operatorVolumes'][frozen['id']+'/'+stage]['publicSnapshot']);operator={name:load(tested_operator/name)for name in ['policy.json','trust.json','evidence.json','runner.json']};need(all(phase_hashes[stage][n]==sha(regular(operator_root/n))for n in phase_hashes[stage]),'Retained operator differs from tested phase')
    manifest_bytes=regular(work/'project/package.json');lock_bytes=regular(work/'project/package-lock.json');lock=json.loads(lock_bytes);locations=set(lock['packages'])-{''};need(all(loc.startswith('node_modules/')and'..'not in pathlib.PurePosixPath(loc).parts and'\\'not in loc for loc in locations),'Unsafe locked location');urls=[urllib.parse.urlsplit(e['resolved'])for loc,e in lock['packages'].items()if loc];need(all(u.scheme=='https'and u.hostname=='registry.fixture'and u.port==8443 and not u.username and not u.password and not u.query and not u.fragment for u in urls),'Unexpected locked registry origin');allowed_paths={u.path for u in urls};request_file=work/'requests.jsonl';requests=[json.loads(line)for line in regular(request_file).splitlines()]if request_file.exists()else[];need(request_file.exists()or not any(op=='connect'for op,_,_ in inet(regular(work/'prepare.trace',32*1024*1024).decode())),'Missing log after prep connection');need(all(q.get('method')=='GET'and q.get('host')=='registry.fixture:8443'and q.get('path')in allowed_paths for q in requests),'Unexpected registry request route')
    prep_process=load(work/'prepare-process.json');prep_receipt=json.loads(prep_process['stdout']);prepared=prep_process['exitCode']==0;need(prepared or frozen['fixture']=='archive-lock-optional-mismatch'or not requests,'Refused preflight fetched an unrelated artifact');need(prepared or stage=='prepare','Offline prerequisite failed');bundle=work/'bundle';file_maps={}
    if prepared:
     need(prep_receipt['reason']=='PREPARE_APPROVED','Preparation reason');env_bytes=regular(bundle/'manifest.json');envelope=json.loads(env_bytes);body=envelope['body'];need(envelope['format']=='pkgxray-npm-bundle-v1'and body['schemaVersion']==1,'Unknown signed format');payload={k:v for k,v in envelope.items()if k!='signature'};identity=sha(canon(payload));need(body['dependencyModel']==frozen['capability'],'Wrong signed model');need(body['scannerBuildId']==current and body['manifestSha256']==sha(manifest_bytes)and body['lockfileSha256']==sha(lock_bytes),'Signed source/input mismatch')
     policy=operator['policy.json'];need(current in policy['scannerBuilds']and policy['allowedRegistries']==['https://registry.fixture:8443'],'Untrusted scanner/registry policy');at=datetime.datetime.fromisoformat(receipt['issuedAt'].replace('Z','+00:00'));historical=lambda doc:datetime.datetime.fromisoformat(doc['issuedAt'].replace('Z','+00:00'))<=at<datetime.datetime.fromisoformat(doc['validUntil'].replace('Z','+00:00'));need(all(historical(doc)for doc in[policy,operator['trust.json'],operator['evidence.json'],body]),'Invalid historical validity window');content={k:policy[k]for k in ['version','allowedRegistries','scannerConfig','deniedNames','approvalMaxAgeSeconds','dependencyModel']};need(body['policySha256']==sha(canon(content))and body['policyVersion']==policy['version'],'Policy content binding');need(body['evidenceSha256']==sha(canon(operator['evidence.json'])),'Evidence binding');signer=operator['trust.json']['signers'][envelope['signerId']];need(signer['status']=='active'and historical(signer),'Signer status/validity');need(signer['publicKey'].startswith('-----BEGIN PUBLIC KEY-----\n'),'Nonpublic signer material');signatures.append({'publicKey':signer['publicKey'],'payload':canon(payload).decode(),'signature':envelope['signature']});signature_rows.append((str(report_file.resolve()),frozen['id']));unique_sigs.add(sha(env_bytes));unique_claims.add(identity);unique_signature_values.add((signer['publicKey'],envelope['signature']));need(set(d['location']for d in body['dependencies'])==locations and len(body['dependencies'])==len(locations),'Incomplete signed dependency set');need(len(requests)==len(locations),'Not every selected archive fetched during preparation')
     for d in body['dependencies']:
      need(HEX.fullmatch(d['archiveSha256'])is not None,'Unsafe archive digest');e=lock['packages'][d['location']];need([d['version'],d['resolved'],d['integrity']]==[e['version'],e['resolved'],e['integrity']],'Locked archive identity mismatch');need(d['name']==d['location'].split('node_modules/')[-1],'Locked name mismatch');approval=d['approval'];need(approval['artifactSha256']==d['archiveSha256']and approval['name']==d['name']and approval['version']==d['version']and approval['scannerBuildId']==current and approval['policySha256']==sha(canon(policy['scannerConfig'])),'Approval binding');need(approval['schemaVersion']==2 and approval['sourceComplete']is True and approval['checks']['source']=='completed'and approval['checks']['vulnerabilities']=='completed'and approval['authorization']['behavioralCoverage']=='completed'and approval['authorization']['mandatoryHoldReasons']==[],'Incomplete scan approval');need(approval['decision']=='allow'and not d.get('reviewGrant'),'Unexpected fixture review grant');age=(at-datetime.datetime.fromisoformat(approval['issuedAt'].replace('Z','+00:00'))).total_seconds();need(0<=age<policy['approvalMaxAgeSeconds'],'Expired historical approval')
      revoked=d['archiveSha256']in policy['revokedArtifacts'];need(not revoked or frozen['fixture']=='revoked-approval','Unexpected revocation');archive=bundle/'archives'/(d['archiveSha256']+'.tgz');bad=False
      if not archive.exists():need(frozen['fixture']=='missing-archive-warm-cache','Unexpected missing archive');bad=True;missing_archives+=1
      else:
       data=regular(archive);good=sha(data)==d['archiveSha256']and sri(data,d['integrity']);need(good or frozen['fixture']=='altered-archive-warm-cache','Unexpected invalid archive');bad=not good
       if bad:altered_archives+=1
       if good:
        archive_visits+=1;unique_archives.add(sha(data));files=archive_files(archive);pkg=json.loads(files['package.json']);need(pkg['name']==d['name']and pkg['version']==d['version']and pkg.get('dependencies',{})==e.get('dependencies',{})and pkg.get('optionalDependencies',{})==e.get('optionalDependencies',{}),'Tar/lock metadata mismatch');file_maps[d['location']]={rel:sha(b)for rel,b in files.items()}
      if bad:expected_bad_archives+=1
      if frozen['cache']=='warm':
       cache_file=work/'home/.cache/pkgxray/npm-tarballs'/(re.sub(r'[^A-Za-z0-9._-]','_',d['integrity'])+'.tgz');cached=regular(cache_file);need(sha(cached)==d['archiveSha256']and sri(cached,d['integrity']),'Warm cache not populated with original approved bytes');npm_cache=work/'home/.npm/_cacache/content-v2';need(npm_cache.is_dir()and any(sha(regular(f))==d['archiveSha256']for f in npm_cache.rglob('*')if f.is_file()),'Npm cache lacks actual approved archive payload');cache_checks+=1;unique_cached.add(sha(cached))
     need(receipt.get('bundleSha256')==identity and receipt['artifactSha256']==identity,'Audit bundle identity mismatch');need(all(d['artifactSha256']in{identity}|{x['archiveSha256']for x in body['dependencies']}for d in receipt.get('decisions',[])),'Decision digest not in signed bundle')
    else:need(not bundle.exists(),'Refused preparation published a bundle');need(receipt['artifactSha256']==sha(lock_bytes),'Denied input digest mismatch')
    modules=work/'project/node_modules';need(not modules.is_symlink()and modules.is_dir(),'Missing/aliased install tree')
    if frozen['group']=='positive':
     expected={loc+'/'+name:digest for loc,files in file_maps.items()for name,digest in files.items()};actual={}
     for file in modules.rglob('*'):
      need(not file.is_symlink(),'Unexpected fixture installed symlink')
      if file.is_file():actual[file.relative_to(work/'project').as_posix()]=sha(regular(file))
     receipt_path='node_modules/.pkgxray-install.json';need(set(actual)==set(expected)|{receipt_path},'Installed file set differs from approved archives');need(all(actual[n]==h for n,h in expected.items()),'Installed byte mismatch');installed=load(work/'project'/receipt_path);need(installed['skipped']==[]and set(installed['installed'])==locations and len(installed['installed'])==len(locations),'Skipped/incomplete installed receipt');need(installed['manifestSha256']==sha(manifest_bytes)and installed['lockfileSha256']==sha(lock_bytes)and installed['scannerBuildId']==current and installed['policySha256']==sha(canon(operator['policy.json']['scannerConfig'])),'Installed receipt input binding');expected_approvals={d['location']:d['approval']for d in body['dependencies']};need(len(installed['approvals'])==len(locations)and{p['path']:{k:v for k,v in p.items()if k!='path'}for p in installed['approvals']}==expected_approvals,'Installed approvals differ from signed proof');need(installed['lifecycleScripts']=='disabled'and installed['acquisition']=='approved-local-archives','Unsafe install mode');need(regular(work/'BUILD-RAN')==b'complete approved offline tree'and regular(work/'BUILD-INVOKED')==b'trusted build entered','Missing/wrong trusted build markers')
    else:
     need(sorted(p.name for p in modules.iterdir())==['PREVIOUS']and regular(modules/'PREVIOUS')==SENTINEL,'Previous install sentinel bytes/tree changed');need(not(work/'BUILD-RAN').exists()and not(work/'BUILD-INVOKED').exists(),'Denied case invoked build')
    need(not(work/'LIFECYCLE-RAN').exists(),'Lifecycle script ran')
    if frozen['fixture']=='post-npm-selected-node-missing':
     image=report['imageId'];need(re.fullmatch(r'sha256:[a-f0-9]{64}',image)is not None,'Invalid reference image');
     if image not in npm_references:
      program="const fs=require('fs'),c=require('crypto');console.log(JSON.stringify({npm:JSON.parse(fs.readFileSync('/usr/local/lib/node_modules/npm/package.json')).version,node:process.version,cliSha256:c.createHash('sha256').update(fs.readFileSync('/usr/local/lib/node_modules/npm/bin/npm-cli.js')).digest('hex')}));"
      npm_references[image]=json.loads(subprocess.check_output(['docker','run','--rm','--pull=never','--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--user','1000:1000','--entrypoint','/usr/local/bin/node',image,'-e',program],timeout=15))
     reference=npm_references[image];need(reference['npm']=='10.9.9'and reference['node'].startswith('v22.'),'Wrong pinned npm reference');proof=load(work/'npm-fault-proof.json');need(proof['realNpmCliSha256']==reference['cliSha256'],'Fault did not identify actual pinned npm CLI');trace=regular(work/(stage+'.trace'),32*1024*1024).decode();need(any('execve('in l and'/usr/local/lib/node_modules/npm/'in l and'\"ci\"'in l and'\"--offline\"'in l and'\"--ignore-scripts\"'in l for l in trace.splitlines()),'Missing actual npm execution trace');need(proof['realNpmExit']==0 and proof['missingAfter']is True and proof['removed']in locations,'Fault not exercised');before={x['location']:x['present']for x in proof['selectedBefore']};after={x['location']:x['present']for x in proof['selectedAfter']};need(set(before)==locations==set(after)and all(x is True for x in before.values())and all(x is(loc!=proof['removed'])for loc,x in after.items()),'Incomplete fault before/after evidence')
    need(all(probe_checks),'Missing raw blocked chmod probes');rows.append({'report':str(report_file.resolve()),'id':frozen['id'],'passed':True,'preparedBundle':prepared,'currentAuthorizationClaim':False,'reason':receipt['reason']})
   except Exception as error:rows.append({'report':str(report_file.resolve()),'id':frozen['id'],'passed':False,'error':str(error)})
  snapshots.append({'report':str(report_file.resolve()),'reportSha256':sha(raw),'sourceBuildId':report['sourceBuildId'],'passed':all(r['passed']for r in rows if r['report']==str(report_file.resolve()))})
 # Node's crypto is used only for Ed25519 mathematics, never executing retained code.
 code="const fs=require('fs'),c=require('crypto');const xs=JSON.parse(fs.readFileSync(0));console.log(JSON.stringify(xs.map(x=>{try{const k=c.createPublicKey(x.publicKey),sig=Buffer.from(x.signature,'base64');return k.asymmetricKeyType==='ed25519'&&sig.length===64&&sig.toString('base64')===x.signature&&c.verify(null,Buffer.from(x.payload),k,sig)}catch{return false}})));"
 verified=json.loads(subprocess.check_output(['node','-e',code],input=json.dumps(signatures).encode()))if signatures else[];need(len(verified)==len(signatures),'Signature checker output length');sig_ok=all(v is True for v in verified)
 for (report_name,case_id),valid in zip(signature_rows,verified):
  if valid is not True:
   for row in rows:
    if row['report']==report_name and row['id']==case_id:row.update(passed=False,error='Retained manifest signature invalid')
 for snapshot in snapshots:snapshot['passed']=all(r['passed']for r in rows if r['report']==snapshot['report'])
 result={'schemaVersion':1,'diagnostic':bool(a.diagnostic_case),'releaseGateEligible':not bool(a.diagnostic_case)and len(a.reports)==3,'scope':'Historical retained fixture source/policy/input/signature/archive/tree/audit/syscall recheck, not current trust authorization or external-registry identity proof.','sourceSnapshots':snapshots,'sourceBuildId':current,'pinnedNpmReferences':npm_references,'passed':sum(r['passed']for r in rows),'total':len(rows),'skipped':0,'signaturesVerified':sum(v is True for v in verified),'signatureChecks':len(verified),'uniqueSignedManifestsChecked':len(unique_sigs),'uniqueSignedClaimsChecked':len(unique_claims),'uniqueSignatureValuesVerified':len(unique_signature_values),'archiveDigestAndSriChecks':archive_visits,'uniqueArchiveContentsChecked':len(unique_archives),'intentionallyMissingOrAlteredArchives':expected_bad_archives,'missingBundleArchiveObservations':missing_archives,'alteredBundleArchiveObservations':altered_archives,'warmOriginalCacheDigestAndSriChecks':cache_checks,'uniqueWarmOriginalArchiveContentsChecked':len(unique_cached),'limits':{'archiveCompressedBytes':64*1024*1024,'archiveUnpackedBytes':512*1024*1024,'archiveEntries':100000,'singleFileBytes':64*1024*1024,'reportBytes':32*1024*1024},'rows':rows}
 text=json.dumps(result,indent=2)+'\n'
 if a.output:a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(text)
 else:print(text,end='')
 return 0 if sig_ok and result['passed']==result['total']and result['total']==len(selected)*len(a.reports)else 1
if __name__=='__main__':raise SystemExit(main())

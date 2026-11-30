#!/usr/bin/env python3
"""Independent retained inert fixture input/signature/output checks (not scan recall).
Does not import the scanner, execute package code or contact any service.
"""
import argparse,base64,datetime,hashlib,json,pathlib,re,stat,subprocess,tarfile
p=argparse.ArgumentParser();p.add_argument('--output',type=pathlib.Path,required=True);p.add_argument('--expected-build',required=True);p.add_argument('--contract',type=pathlib.Path);p.add_argument('--source-root',type=pathlib.Path,required=True);p.add_argument('reports',type=pathlib.Path,nargs='+');a=p.parse_args()
ROOT=pathlib.Path(__file__).resolve().parents[2]
contractPath=a.contract or ROOT/'ci/v2-engineering-evidence-v1/authenticated-risk-contract-v1.json'
rawContract=contractPath.read_bytes();digest=lambda b:hashlib.sha256(b).hexdigest()
assert digest(rawContract)==pathlib.Path(str(contractPath)+'.sha256').read_text().split()[0]
contract=json.loads(rawContract);cases=contract['cases'];signatures=[];rows=[]
def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def when(value):return datetime.datetime.fromisoformat(value.replace('Z','+00:00'))
def fresh_at(value,at):return when(value['issuedAt'])<=at<when(value['validUntil'])

def source_build(root):
 names=['package.json'];size=0
 prefixes=['src','bin']
 if (root/'components/compose').exists():
  prefixes+=['components/compose/src','components/compose/bin'];names+=['components/compose/package.json','components/compose/LICENSE']
 for prefix in prefixes:
  current=root
  for part in pathlib.PurePosixPath(prefix).parts:
   current=current/part;assert current.is_dir()and not current.is_symlink(),'Unsafe source prefix'
  for file in current.rglob('*'):
   assert not file.is_symlink(),'Unsafe source symlink'
   if file.is_file():names.append(file.relative_to(root).as_posix())
 assert len(names)<10000
 h=hashlib.sha256()
 for name in sorted(names):
  file=root/name;assert stat.S_ISREG(file.lstat().st_mode)and not file.is_symlink()
  b=file.read_bytes();size+=len(b);assert size<=128*1024*1024
  h.update((name+'\0'+str(len(b))+'\0').encode());h.update(b)
 return h.hexdigest()
assert re.fullmatch('[a-f0-9]{64}',a.expected_build)and source_build(a.source_root)==a.expected_build,'Expected source build mismatch'

for reportPath in a.reports:
 report=json.loads(reportPath.read_bytes());retained=reportPath.with_suffix('');retained=retained.with_name(retained.name+'-retained')
 inventory=json.loads(pathlib.Path(str(retained)+'.inventory.json').read_bytes())
 assert inventory['inputReportSha256']==digest(reportPath.read_bytes())
 assert report['contractSha256']==digest(rawContract) and report['runtimeStable']is True
 assert report['scannerBuildId']==a.expected_build==inventory['scannerBuildId'],'Report source binding mismatch'
 assert [r['id']for r in report['rows']]==[c['id']for c in cases]
 files={x['path']:x for x in inventory['files']};actual={x.relative_to(retained).as_posix():x for x in retained.rglob('*')if x.is_file()}
 assert len(files)==len(inventory['files'])and set(files)==set(actual)
 for name,file in actual.items():
  assert not file.is_symlink()and not name.endswith('.key')
  data=file.read_bytes();assert digest(data)==files[name]['sha256']and len(data)==files[name]['bytes']
  assert b'-----BEGIN PRIVATE KEY-----'not in data
 for case,row in zip(cases,report['rows']):
  expected=case['expected'];directory=retained/case['id'];comparison=json.loads((directory/'comparison.json').read_bytes())
  assert row['expected']==expected and row['actual']['exit']==expected['exit']
  assert comparison['reason']==expected['reason']
  if expected['verdict']is not None:assert comparison['verdict']==expected['verdict']
  assert not(directory/'network-attempts').exists()
  assert not list(directory.rglob('LIFECYCLE_RAN'))
  facts=comparison.get('facts',[])
  assert all(any(all(fact.get(k)==v for k,v in needed.items())for fact in facts)for needed in expected['requiredFacts'])
  if case['fixture'].endswith('-unchanged'):
   category={'network':'network-access','lifecycle':'lifecycle-script-change','license':'license-change'}[case['fixture'].split('-')[0]]
   assert not any(f['category']==category for f in facts)
  if case['stage']=='compare':assert comparison['advisoryOnly']is True and comparison['installationApproved']is False
  for side in ['before','after']:
   directorySide=directory/side;lockBytes=(directorySide/'project/package-lock.json').read_bytes();lock=json.loads(lockBytes);manifestBytes=(directorySide/'project/package.json').read_bytes()
   data=(directorySide/'alpha.tgz').read_bytes();sri='sha512-'+base64.b64encode(hashlib.sha512(data).digest()).decode();assert lock['packages']['node_modules/alpha']['integrity']==sri
   with tarfile.open(directorySide/'alpha.tgz','r:gz')as archive:
    members=archive.getmembers();assert len(members)==3 and all(m.isfile()and m.name.startswith('package/')and'..'not in pathlib.PurePosixPath(m.name).parts for m in members)
    assert {m.name for m in members}=={'package/package.json','package/index.js','package/lifecycle-marker.js'}
    package=json.loads(archive.extractfile('package/package.json').read());source=archive.extractfile('package/index.js').read().decode()
   changed=side=='after'and case['fixture'].endswith('-change')
   assert package['license']==('ISC'if changed and case['fixture']=='license-change'else'MIT')
   command='node lifecycle-marker.js'+(' benign-argument'if changed and case['fixture']=='lifecycle-change'else'')
   assert package['scripts']=={'postinstall':command}
   intended="require('https').get('https://example.invalid/inert');\n"if side=='after'and case['fixture']=='network-change'else"require('fs').readFileSync(require('os').homedir()+'/.config/gcloud/application_default_credentials.json');\n"if side=='after'and case['fixture']in['ignore-introduced','credential-block','credential-warn']else'module.exports = 42; // inert fixture\n'
   assert source==intended
   snapshot=directorySide/'snapshot.json'
   if case['stage']=='produce':
    assert not snapshot.exists()
    feed=json.loads((directorySide/'evidence.json').read_bytes());vulns=feed['packages']['alpha@'+package['version']]['vulnerabilities'];assert len(vulns)==1 and vulns[0]['id']=='CVE-2099-0001'
    assert set(json.loads((directory/'before/policy.json').read_bytes())['rules'].values())=={'ignore'}
    continue
   envelope=json.loads(snapshot.read_bytes());body=envelope['body'];artifact=body['artifacts'];assert len(artifact)==1 and artifact[0]['archiveSha256']==digest(data)and artifact[0]['integrity']==sri
   assert body['scannerBuildId']==report['scannerBuildId']and body['manifestSha256']==digest(manifestBytes)and body['lockfileSha256']==digest(lockBytes)
   scanPolicy=json.loads((directory/'before/scan-policy.json').read_bytes());reviewPolicy=json.loads((directory/'before/policy.json').read_bytes());feedBytes=(directorySide/'evidence.json').read_bytes();feed=json.loads(feedBytes)
   assert body['scanPolicySha256']==digest(canonical(scanPolicy))and body['reviewPolicySha256']==digest(canonical(reviewPolicy))and body['vulnerabilityEvidenceSha256']==digest(feedBytes)
   at=when(body['issuedAt']);evaluated=when(report['evaluatedAt']);assert fresh_at(body,at)and fresh_at(body,evaluated)and fresh_at(scanPolicy,at)
   packageFeed=feed['packages']['alpha@'+package['version']];assert fresh_at(feed,at)and fresh_at(packageFeed,at)and packageFeed['vulnerabilities']==[]
   for fact in expected['requiredFacts']:assert reviewPolicy['rules'][fact['category']]==fact['action']
   evidence=body['snapshot']['evidence']['node_modules/alpha'];assert evidence['binding']['artifactSha256']==digest(data)
   assert evidence['metadataCoverage']=={'ownership':'unavailable','provenance':'unavailable'}and evidence['manifest']['maintainers']==[]and evidence['manifest']['provenance']=={'status':'unavailable'}
   assert evidence['manifest']['scripts']=={'postinstall':'sha256:'+digest(command.encode())}
   assessment=evidence['outcome']['assessment'];assert assessment['checks']['source']=='completed'and assessment['checks']['vulnerabilities']=='completed'
   assert assessment['engine']['buildId']==a.expected_build and assessment['policySha256']==digest(canonical(scanPolicy['scannerConfig']))
   assert assessment['authorization']['behavioralCoverage']=='completed'and assessment['authorization']['explicitOverride']is False and assessment['authorization']['mandatoryHoldReasons']==[]
   observation=evidence['observationReceipt'];assert set(observation)=={'analysisSha256','evidenceSha256'}and all(re.fullmatch('[a-f0-9]{64}',v)for v in observation.values())
   trust=json.loads((directory/'before/trust.json').read_bytes());signer=trust['signers'][envelope['signerId']];assert fresh_at(trust,evaluated)and fresh_at(signer,evaluated)and signer['status']=='active'and signer['purposes']==['dependency-review'];signature=envelope.pop('signature');payload=json.dumps(envelope,sort_keys=True,separators=(',',':'),ensure_ascii=False)
   signatures.append({'publicKey':trust['signers'][envelope['signerId']]['publicKey'],'signature':signature,'payload':payload})
  rows.append({'report':str(reportPath),'reportSha256':digest(reportPath.read_bytes()),'id':case['id'],'passed':True,'skipped':False})
code="const c=require('crypto'),f=require('fs');console.log(JSON.stringify(JSON.parse(f.readFileSync(0)).map(x=>c.verify(null,Buffer.from(x.payload),c.createPublicKey(x.publicKey),Buffer.from(x.signature,'base64')))));"
verified=json.loads(subprocess.check_output(['node','-e',code],input=json.dumps(signatures).encode()));assert len(verified)==len(signatures)and all(verified)
out={'schemaVersion':1,'checkerSha256':digest(pathlib.Path(__file__).read_bytes()),'expectedBuildId':a.expected_build,'sourceRoot':str(a.source_root.resolve()),'sourceContentVerified':True,'authorizationScope':'Historical validity at original evaluation only; no current install authorization.','contractSha256':digest(rawContract),'passed':len(rows),'total':len(cases)*len(a.reports),'skipped':0,'signaturesVerified':len(verified),'method':'Independent retained file SHA/SRI/tar inputs, exact inert source construction, public signature mathematics, structured facts and honest unavailable metadata; no product imports.','limits':'No independent labels, scanner implementation proof, kernel network isolation or package harmlessness claim. Mock network/marker observations remain harness-scoped.','rows':rows}
assert not a.output.exists();a.output.write_text(json.dumps(out,indent=2)+'\n');print(json.dumps({k:v for k,v in out.items()if k!='rows'}))

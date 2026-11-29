#!/usr/bin/env python3
"""Independently read retained native-volume and write-denial observations."""
import hashlib,json,pathlib,re,subprocess,sys
ROOT=pathlib.Path(__file__).resolve().parents[2]
contract=ROOT/'ci/npm-optional-contract-v1/legacy-boundary-v1.json'
sha=lambda b:hashlib.sha256(b).hexdigest()
assert sha(contract.read_bytes())==contract.with_suffix('.sha256').read_text().split()[0]
REQUIRED=['nativeVolumeRemoved','sourceOutsideWork','publicSnapshotDigests','uidMode','readOnlyMounts','writeAccessDenied','chmodDenied','rawChmodDenials','writeOpenDenied','keyScope','publicHashesUnchanged','statusBound','mountInfoBound']
sourceBuild=None
names=['policy.json','trust.json','evidence.json','runner.json'];rows=[];snapshots=[];operations=0;aliases=0;denials=0
for supplied in sys.argv[1:]:
 file=pathlib.Path(supplied).absolute();raw=file.read_bytes();report=json.loads(raw);workroot=pathlib.Path(report['workRoot'])
 assert report['operatorBoundary']['contractSha256']==sha(contract.read_bytes())
 actual_build=subprocess.check_output(['node','-e',f"console.log(require({json.dumps(str(workroot/'scanner/src/artifact.js'))}).BUILD_ID)"],text=True).strip()
 assert actual_build==report['sourceBuildId']
 if sourceBuild is None:sourceBuild=actual_build
 assert sourceBuild==actual_build
 seen=set()
 for op in report['operatorBoundary']['operations']:
  assert op['id'] not in seen;seen.add(op['id']);work=workroot/op['caseId']
  assert not pathlib.Path(op['source']).is_relative_to(work)
  expected=op['publicFilesSha256'];snapshot=pathlib.Path(op['publicSnapshot'])
  assert set(expected)<=set(names) and {p.name for p in snapshot.iterdir()}==set(expected)
  assert all(sha((snapshot/n).read_bytes())==value for n,value in expected.items())
  assert op['removed'] is True and re.fullmatch('pkgxray-legacy-operator-[a-f0-9]{32}',op['volume'])
  inspect=subprocess.run(['docker','volume','inspect',op['volume']],capture_output=True,text=True)
  assert inspect.returncode==1 and 'no such volume' in inspect.stderr.lower(),'Volume absence unavailable or not confirmed'
  for when in ['before','after']:
   p=pathlib.Path(op['proofs'][when]['file']);proof_raw=p.read_bytes();assert sha(proof_raw)==op['proofs'][when]['sha256'];proof=json.loads(proof_raw)
   assert proof['uid']==1000 and proof['capabilities']=='0000000000000000' and proof['noNewPrivileges']=='1'
   status=work/pathlib.Path(proof['statusFile']).name;mounts=work/pathlib.Path(proof['mountinfoFile']).name
   assert sha(status.read_bytes())==proof['statusSha256'] and sha(mounts.read_bytes())==proof['mountinfoSha256']
   text=status.read_text();assert re.search(r'^Uid:\s+1000\s+1000\s+1000\s+1000$',text,re.M) and re.search(r'^CapEff:\s+0+$',text,re.M) and re.search(r'^NoNewPrivs:\s+1$',text,re.M)
   trace=p.with_suffix('.trace').read_text()
   assert set(proof['aliases'])=={'/operator','/work/operator'}
   for alias,value in proof['aliases'].items():
    aliases+=1;assert value['directory']=={'uid':0,'mode':'755','regular':True}
    line=[line for line in mounts.read_text().splitlines() if line.split(' ')[4]==alias];assert len(line)==1 and 'ro' in line[0].split(' ')[5].split(',')
    assert set(value['files'])==set(names)
    for name,info in value['files'].items():
     assert info['present']==(name in expected)
     if not info['present']:continue
     assert info['uid']==0 and info['mode']=='444' and info['regular'] is True and info['writable'] is False and info['openWriteDenied'] is True
     assert info['chmodDenied'] is True and info['chmodError'] in ['EROFS','EPERM','EACCES'] and info['sha256']==expected[name]
     assert any(alias+'/'+name in l and re.search(r'= -1 (?:EROFS|EPERM|EACCES)',l) for l in trace.splitlines()),'missing raw chmod denial'
     denials+=1
    key=value['key'];assert key['present']==op['online']
    if key['present']:assert key=={'present':True,'uid':1000,'mode':'600','regular':True}
  operations+=1
 for row in report['rows']:
  relevant=[o for o in report['operatorBoundary']['operations'] if o['caseId']==row['id']]
  assert relevant,'missing case boundary observations';rows.append({'report':str(file),'id':row['id'],'passed':True,'skipped':False,'checks':{k:True for k in REQUIRED},'operations':len(relevant)})
 snapshots.append({'report':str(file),'reportSha256':sha(raw),'sourceBuildId':actual_build,'passed':True})
print(json.dumps({'schemaVersion':1,'checkerSha256':sha(pathlib.Path(__file__).read_bytes()),'sourceBuildId':sourceBuild,'method':'Retained native-volume snapshots, uid/mode/status/mountinfo, raw chmod-denial traces and exact volume cleanup; no runtimePass flags trusted.','passed':len(rows),'total':len(rows),'skipped':0,'operationsChecked':operations,'aliasObservations':aliases,'rawChmodDenials':denials,'sourceSnapshots':snapshots,'rows':rows},indent=2))

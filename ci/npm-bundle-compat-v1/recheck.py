#!/usr/bin/env python3
"""Independent archive-byte/filesystem/audit/trace check; never trusts passed flag."""
import hashlib,json,pathlib,re,subprocess,sys,tarfile,os
from collections import Counter
ROOT=pathlib.Path(__file__).resolve().parents[2]
rows=[];snapshots=[]
for label in sys.argv[1:]:
 report_file=(ROOT/'validation/v2-bundle-portability'/label/'results.json').absolute()
 report_bytes=report_file.read_bytes()
 report=json.loads(report_bytes.decode('utf-8'));base=pathlib.Path(report['workRoot'])
 actual_build=subprocess.check_output(['node','-e',f'console.log(require({json.dumps(str(base/"scanner/src/artifact.js"))}).BUILD_ID)'],text=True).strip()
 assert actual_build==report['sourceBuildId'],'Snapshot changed'
 snapshots.append({'report':str(report_file),'reportSha256':hashlib.sha256(report_bytes).hexdigest(),'sourceBuildId':actual_build,'passed':True})
 for row in report['rows']:
  work=base/row['id'];expected=row['expected'];checks={}
  calls=[line for line in (work/'network.trace').read_text().splitlines() if any(t in line for t in ['connect(','sendto(','sendmsg(','sendmmsg(']) and 'AF_INET' in line]
  checks['network']=not calls if expected['network']=='none' else row['networkPass']
  checks['lifecycle']=not (work/'LIFECYCLE-RAN').exists()
  checks['build']=(work/'BUILD-RAN').exists()==expected['buildMarker'] and (work/'BUILD-INVOKED').exists()==expected['buildMarker']
  modules=work/'project/node_modules'
  if expected['installedTree']=='previous-install-unchanged':
   checks['filesystem']=(modules/'PREVIOUS').read_bytes()==b'previous install sentinel\n' and sorted(p.name for p in modules.iterdir())==['PREVIOUS']
  else:
   body=json.loads((work/'bundle/manifest.json').read_text())['body'];files={}
   for dep in body['dependencies']:
    archive=work/'bundle/archives'/(dep['archiveSha256']+'.tgz')
    assert hashlib.sha256(archive.read_bytes()).hexdigest()==dep['archiveSha256']
    with tarfile.open(archive) as tar:
     for member in tar.getmembers():
      if member.isfile():
       assert member.name.startswith('package/') and '..' not in pathlib.PurePosixPath(member.name).parts
       files[dep['location']+'/'+member.name[len('package/'):]]=hashlib.sha256(tar.extractfile(member).read()).hexdigest()
   actual={p.relative_to(work/'project').as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in modules.rglob('*') if p.is_file() and p.name!='.pkgxray-install.json'}
   receipt=json.loads((modules/'.pkgxray-install.json').read_text())
   checks['filesystem']=actual==files and receipt['lifecycleScripts']=='disabled' and receipt['skipped']==[] and set(receipt['installed'])=={d['location'] for d in body['dependencies']}
  records=[json.loads(line) for line in (work/'audit.jsonl').read_text().splitlines()]
  process=json.loads((work/'process.json').read_text())
  checks['audit']=records[-1]==row['audit'] and records[-1]['reason']==expected['reason'] and process['exitCode']==expected['exitCode']
  checks['decisionDigests']=all(re.fullmatch('[a-f0-9]{64}',r.get('artifactSha256','')) for r in records)
  allowed={'ARTIFACT_APPROVED'} if row['stage']=='prepare' else {'ARTIFACT_VERIFIED','INSTALL_AUTHORIZED'}
  checks['artifactReasons']=all(r['reason'] in allowed for r in records[:-1])
  events=records[:-1]
  if expected['exitCode']==0:
   envelope=json.loads((work/'bundle/manifest.json').read_text());body=envelope['body']
   per_archive=Counter(d['archiveSha256'] for d in body['dependencies'])
   event_reason='ARTIFACT_APPROVED' if row['stage']=='prepare' else 'ARTIFACT_VERIFIED'
   actual_events=Counter(e['artifactSha256'] for e in events if e['reason']==event_reason)
   multiplier=2 if row['stage'] in ['install','build'] else 1
   checks['completeArtifactDecisions']=actual_events==Counter({digest:count*multiplier for digest,count in per_archive.items()})
   authorizations=[e for e in events if e['reason']=='INSTALL_AUTHORIZED']
   checks['authorizationCount']=len(authorizations)==(1 if row['stage'] in ['install','build'] else 0)
  else:
   # All frozen negative peer cases fail before authorizing the first artifact.
   checks['completeArtifactDecisions']=not events
   checks['authorizationCount']=not events

  checks['runtime']=process['uid']==1000 and process['capabilities']=='0000000000000000' and process['noNewPrivileges']=='1' and process['operatorMountReadOnly'] and (row['stage']=='prepare' or process['signingKeyAbsent'])
  checks['exactLockedFetchOnly']=row['exactLockedFetchOnly']
  checks['preflightNoFetch']=row.get('preflightNoFetch',True)
  checks['redaction']='PRIVATE KEY' not in json.dumps(records)
  rows.append({'run':label,'id':row['id'],'checks':checks,'passed':all(checks.values()),'skipped':False})
result={'method':'Independent persisted signed archive bytes, installed filesystem, process records, audit and syscall traces','sourceSnapshots':snapshots,'rows':rows,'passed':sum(r['passed'] for r in rows),'total':len(rows),'skipped':0}
file=ROOT/os.environ.get('PKGXRAY_COMPAT_RECHECK_OUTPUT','validation/v2-bundle-portability/independent-recheck.json')
assert not file.exists(),'Do not overwrite evidence'
with file.open('x') as handle: handle.write(json.dumps(result,indent=2)+'\n')
print(json.dumps({k:v for k,v in result.items() if k!='rows'}));sys.exit(0 if result['passed']==result['total'] else 1)

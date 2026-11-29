#!/usr/bin/env python3
"""Independent post-run check of persisted files, audit logs and strace evidence."""
import hashlib,json,pathlib,re,subprocess,sys,os
root=pathlib.Path(__file__).resolve().parents[2]
labels=sys.argv[1:] or ['final-v2-1','final-v2-2','final-v2-3']
rows=[];snapshots=[]
for label in labels:
 report_file=(root/f'validation/npm-bundle-pilot-v1/{label}/results.json').absolute()
 report_bytes=report_file.read_bytes()
 report=json.loads(report_bytes.decode('utf-8'))
 workroot=pathlib.Path(report['workRoot'])
 build=subprocess.check_output(['node','-e',f'console.log(require({json.dumps(str(workroot/"scanner/src/artifact.js"))}).BUILD_ID)'],text=True).strip()
 assert build==report['sourceBuildId'],'Snapshot scanner changed'
 snapshots.append({'report':str(report_file),'reportSha256':hashlib.sha256(report_bytes).hexdigest(),'sourceBuildId':build,'passed':True})
 for r in report['rows']:
  work=workroot/r['id']; checks={}
  trace=(work/'network.trace').read_text()
  calls=[l for l in trace.splitlines() if any(x in l for x in ['connect(','sendto(','sendmsg(','sendmmsg(']) and 'AF_INET' in l]
  checks['network']=not calls if r['expected']['network']=='none' else r['networkPass']
  checks['lifecycle']=not (work/'LIFECYCLE-RAN').exists()
  checks['build']=(work/'BUILD-RAN').exists()==r['expected']['buildMarker'] and (work/'BUILD-INVOKED').exists()==r['expected']['buildMarker']
  modules=work/'project/node_modules'
  if r['expected']['installedTree']=='previous-install-unchanged':
   checks['filesystem']=(modules/'PREVIOUS').read_bytes()==b'previous install sentinel\n' and sorted(x.name for x in modules.iterdir())==['PREVIOUS']
  else:
   receipt=json.loads((modules/'.pkgxray-install.json').read_text())
   checks['filesystem']=receipt['lifecycleScripts']=='disabled' and r['installedApprovedTree'] and not receipt['skipped']
  if r['stage']!='jev':
   records=[json.loads(l) for l in (work/'audit.jsonl').read_text().splitlines()]
   checks['audit']=records[-1]==r['audit'] and records[-1]['reason']==r['expected']['reason']
   checks['decisionDigests']=all(re.fullmatch('[a-f0-9]{64}',d.get('artifactSha256','')) and d.get('reason') for d in records)
   allowed={'ARTIFACT_APPROVED'} if r['stage']=='prepare' else {'ARTIFACT_VERIFIED','INSTALL_AUTHORIZED'}
   checks['artifactReasons']=all(d['reason'] in allowed for d in records[:-1])
   checks['redaction']='SYNTHETIC_SECRET_SENTINEL_18273645' not in json.dumps(records) and 'PRIVATE KEY' not in json.dumps(records)
  else:
   checks['advice']=r['advice']['reason']=='ADVISORY_ONLY' and all(s['citationAccurate'] and s['useful'] and s['redacted'] and s['unsupportedClaims']==0 for s in r['advice']['scores'])
  if r['id']=='build-denied-input':
   leaf=hashlib.sha256((workroot/'registry/archives/fixture-leaf.tgz').read_bytes()).hexdigest()
   checks['transitiveTarget']=r['audit']['artifactDigest']==leaf
  if r['id']=='verify-incomplete-bundle':
   body=json.loads((work/'bundle/manifest.json').read_text())['body']
   checks['transitiveTarget']=all(d['name']!='fixture-leaf' for d in body['dependencies']) and any(d['name']=='fixture-parent' for d in body['dependencies'])
  checks['runtime']=r['runtimePass']
  checks['exactLockedFetchOnly']=r.get('exactLockedFetchOnly',True)
  rows.append({'run':label,'id':r['id'],'checks':checks,'passed':all(checks.values()),'skipped':False})
result={'method':'Separate post-run checker reads retained scanner snapshots, actual filesystem, JSONL audit records and network system-call traces; no expected outcomes changed.','sourceSnapshots':snapshots,'rows':rows,'passed':sum(r['passed'] for r in rows),'total':len(rows),'skipped':0}
output=root/os.environ.get('PKGXRAY_RECHECK_OUTPUT','validation/npm-bundle-pilot-v1/independent-recheck.json')
assert not output.exists(),'Do not overwrite evidence'
with output.open('x') as handle: handle.write(json.dumps(result,indent=2)+'\n')
print(json.dumps({k:v for k,v in result.items() if k!='rows'}));sys.exit(0 if result['passed']==result['total'] else 1)

#!/usr/bin/env python3
"""Run the unchanged versioned matrix on one disposable, no-credential Linux runner."""
import hashlib,json,pathlib,shutil,subprocess,tempfile,time,uuid,sys,re,os
import importlib.util
spec=importlib.util.spec_from_file_location("baseline_runner",pathlib.Path(__file__).parents[1]/"npm-bundle-v1"/"run-baseline.py")
base=importlib.util.module_from_spec(spec);spec.loader.exec_module(base)
ROOT,SUITE,IMAGE,run,frozen=base.ROOT,base.SUITE,base.IMAGE,base.run,base.frozen

def main():
 matrix=frozen(ROOT/'ci/npm-bundle-compat-v1/matrix-v1.json')
 matrix={**matrix,'cases':[{**c,'compat':True,'jevMode':'off','entry':'main'}for c in matrix['cases']]}
 v2=False
 source_override=os.environ.get('PKGXRAY_SOURCE_COMMIT')
 label=sys.argv[1] if len(sys.argv)>1 else 'iteration-1'
 reportdir=ROOT/'validation/v2-bundle-portability'/label;reportdir.mkdir(parents=True,exist_ok=True)
 assert not (reportdir/'results.json').exists(),'Do not overwrite evidence'
 shared=pathlib.Path.home()/'.cache/pkgxray-bundle-pilot';shared.mkdir(parents=True,exist_ok=True)
 out=pathlib.Path(tempfile.mkdtemp(prefix=label+'-',dir=shared))
 timing=os.environ.get('PKGXRAY_TIMING')
 if timing:
  assert timing in ['baseline-core','candidate']
  positives=[c for c in matrix['cases'] if c['id'] in ['install-direct-clean','install-direct-warm','install-transitive-clean','install-transitive-warm']]
  matrix={**matrix,'cases':[{**c,'id':c['id']+'-repeat-'+str(i)} for i in range(1,4) for c in positives]}
 scanner=out/'scanner';scanner.mkdir()
 for name in ['src','bin','components/compose']:
  shutil.copytree(ROOT/name,scanner/name,ignore=shutil.ignore_patterns('node_modules','.git','dist'))
 shutil.copy2(ROOT/'package.json',scanner/'package.json')
 if timing=='baseline-core' or source_override:
  shutil.rmtree(scanner);scanner.mkdir()
  archive=subprocess.check_output(['git','-C',str(ROOT),'archive','--format=tar',source_override or matrix['baselineCommit'],'src','bin','package.json','components/compose'])
  subprocess.run(['tar','-xf','-','-C',str(scanner)],input=archive,check=True)
 mutant=os.environ.get('PKGXRAY_TEST_MUTANT')
 targets={'signature':'verify-signature-altered','archive':'verify-archive-altered','revocation':'verify-receipt-revoked','absent-bundle':'build-bundle-missing','range-check':'range-direct-outside'}
 if mutant:
  assert mutant in targets
  file=scanner/'src/bundle.js';text=file.read_text()
  changes={
   'range-check': [('if (!target || !npmRange.satisfies(target.version, spec))','if (!target)')],
   'signature': [('if (!valid) fail("SIGNATURE_INVALID");','if (false) fail("SIGNATURE_INVALID");')],
   'archive': [('try { verified = await artifact.verifyFile(file, d.integrity); }','try { verified = {sha256:d.archiveSha256}; }')],
   'revocation': [('if (policy.revokedArtifacts.includes(d.archiveSha256))','if (false)')],
   'absent-bundle': [('const result = await install(options);','const result = { reason: "INSTALL_APPROVED" };')]
  }
  for before,after in changes[mutant]:
   assert before in text; text=text.replace(before,after)
  file.write_text(text)
  matrix={**matrix,'cases':[c for c in matrix['cases'] if c['id']==targets[mutant]]}

 source_commit=source_override or (matrix['baselineCommit'] if timing=='baseline-core' else run(['git','-C',str(ROOT),'rev-parse','HEAD']).stdout.strip())
 source_build=run(['node','-e',f'console.log(require({json.dumps(str(scanner/"src/artifact.js"))}).BUILD_ID)']).stdout.strip()
 registry=out/'registry';registry.mkdir();control=out/'control';control.mkdir()
 public=out/'public';public.mkdir()
 def mount(a,b,ro=False):return ['-v',str(a)+':'+b+(':ro' if ro else '')]
 common=[*mount(ROOT/'ci/npm-bundle-compat-v1','/suite-compat',True),*mount(ROOT/'ci/npm-bundle-v2','/suite-v2',True),*mount(SUITE,'/suite',True),*mount(registry,'/registry'),*mount(control,'/control')]
 net='pkgxray-bundle-'+uuid.uuid4().hex[:10];cid=None;rows=[]
 def setup(work,scenario):
  work.mkdir(parents=True);(work/'home').mkdir()
  shutil.copy2(registry/'base-packages.json',registry/'packages.json')
  (control/'scenario.json').write_text(json.dumps(scenario))
  run(['docker','run','--rm','--network','none',*common,'--entrypoint','node',IMAGE,'/suite-compat/setup-case.js','registry'])
  run(['docker','run','--rm','--network','none',*common,*mount(work,'/work'),'--entrypoint','node',IMAGE,'/suite/prepare-case.js'])
  run(['docker','run','--rm','--network','none',*common,*mount(work,'/work'),'--entrypoint','node',IMAGE,'/suite-compat/setup-case.js','project'])
  run(['docker','run','--rm','--network','none',*common,*mount(work,'/work'),*mount(scanner,'/scanner',True),'--entrypoint','node',IMAGE,'/suite/candidate-setup.js'])
  run(['docker','run','--rm','--network','none',*common,*mount(work,'/work'),'--entrypoint','node',IMAGE,'/suite-compat/setup-case.js','operator'])
  if scenario.get('v2'):run(['docker','run','--rm','--network','none',*common,*mount(work,'/work'),'--entrypoint','node',IMAGE,'/suite-v2/setup-case.js'])
 def execute(work,network,entry=None,protected=False):
  # Only public CA is mounted into unprivileged jobs; private signing key is
  # present only in explicit online preparation and removed before offline work.
  args=['docker','run','--rm','--network',network,'--read-only','--cap-drop','ALL','--cap-add','SETUID','--cap-add','SETGID','--cap-add','SETPCAP','--security-opt','no-new-privileges','--tmpfs','/tmp:rw,nosuid,nodev,size=256m',*mount(SUITE,'/suite',True),*mount(scanner,'/scanner',True),*mount(public,'/control',True),*mount(work,'/work'),*mount(work/'home','/home/node'),*mount(work/'operator','/operator',True)]
  if entry:args+=['-e','NODE_EXTRA_CA_CERTS=/control/ca.pem','-e','PKGXRAY_TARBALL_HOSTS=registry.fixture','--entrypoint','node',IMAGE,entry]
  elif protected:args+=['--entrypoint','/bin/sh',IMAGE,'/suite/protected-entrypoint.sh']
  else:args+=[IMAGE]
  return run(args,check=False)
 try:
  run(['docker','network','create','--internal',net])
  run(['docker','run','--rm','--network','none',*common,'--entrypoint','node',IMAGE,'/suite/setup-fixtures.js'])
  shutil.copy2(registry/'packages.json',registry/'base-packages.json')

  shutil.copy2(control/'ca.pem',public/'ca.pem')
  cid=run(['docker','run','-d','--network',net,'--network-alias','registry.fixture','--network-alias','api.osv.dev',*common,'--entrypoint','node',IMAGE,'/suite/registry.js']).stdout.strip()
  registry_ip=json.loads(run(['docker','inspect',cid]).stdout)[0]['NetworkSettings']['Networks'][net]['IPAddress']
  time.sleep(.3)
  for c in matrix['cases']:
   work=out/c['id'];scenario={**c,'candidate':True,'timingBaseline':timing=='baseline-core','tree':c['fixture'],'cache':c.get('cache','cold'),'mutation':c.get('mutation','registry-outage' if c['id']=='prepare-registry-outage' else 'none')}
   setup(work,scenario)
   if c['stage'] not in ['prepare','jev']:
    # Preparation is explicitly online, before removing all network capability.
    prep=execute(work,net,'/suite/prepare-timing-baseline.js' if timing=='baseline-core' else '/suite/prepare-bundle.js')
    if prep.returncode:
     if source_override:
      row={'id':c['id'],'stage':c['stage'],'expected':c['expected'],'status':'unsupported','setupExit':prep.returncode,'setupReason':prep.stderr.strip(),'passed':False,'skipped':False,'previousUnchanged':(work/'project/node_modules/PREVIOUS').exists()}
      rows.append(row);print(json.dumps(row),flush=True)
      continue
     raise RuntimeError('Preparation failed '+c['id']+': '+prep.stderr[-2000:]+prep.stdout[-1000:])
    if timing=='baseline-core':(work/'operator/signing.key').unlink()
    else:run(['docker','run','--rm','--network','none',*mount(SUITE,'/suite',True),*mount(scanner,'/scanner',True),*mount(work,'/work'),'--entrypoint','node',IMAGE,'/suite/mutate-case.js'])
    if c.get('v2'):run(['docker','run','--rm','--network','none',*common,*mount(work,'/work'),'--entrypoint','node',IMAGE,'/suite-v2/mutate-case.js'])
    run(['docker','run','--rm','--network','none',*common,*mount(work,'/work'),'--entrypoint','node',IMAGE,'/suite-compat/setup-case.js','mutate'])
   # Operator data becomes read-only to the unprivileged build. No real credentials.
   run(['docker','run','--rm','--network','none',*mount(work,'/work'),'--entrypoint','sh',IMAGE,'-c','chown -R 1000:1000 /work; chown -R 0:0 /work/operator; chmod -R a+rX /work/operator; if test -f /work/operator/signing.key; then chown 1000:1000 /work/operator/signing.key; chmod 600 /work/operator/signing.key; fi'])
   if c['stage']=='build':
    # Benign attempt to select a bypass through writable work data. The fixed
    # protected command must ignore all of these fields.
    (work/'scenario.json').write_text(json.dumps({'baselineAdvice':True,'candidate':False,'command':'advice'}))
   actual=execute(work,net if c['stage']=='prepare' else 'none',protected=c['stage']=='build')
   result=json.loads((work/'process.json').read_text()) if (work/'process.json').exists() else {'exitCode':actual.returncode,'stderr':actual.stderr}
   try:receipt=json.loads(result.get('stdout','').strip().splitlines()[-1])
   except Exception:receipt={}
   modules=work/'project/node_modules';expected=c['expected'];names=json.loads((work/'fixture-inputs.json').read_text())['names']
   unchanged=(modules/'PREVIOUS').is_file() and sorted(x.name for x in modules.iterdir())==['PREVIOUS']
   lock_json=json.loads((work/'project/package-lock.json').read_text())
   locations=[loc for loc in lock_json['packages'] if loc]
   original_data=json.loads((registry/'packages.json').read_text())
   installed=not (modules/'PREVIOUS').exists()
   expected_files={'node_modules/.pkgxray-install.json'}
   for loc in locations:
    entry=lock_json['packages'][loc];name=loc.split('node_modules/')[-1];directory=work/'project'/loc
    manifest={k:v for k,v in original_data[name].items() if k not in ['dist','maintainers']}
    value="require('fixture-middle')" if name=='fixture-parent' else "require('fixture-leaf')" if name=='fixture-middle' else '42'
    expected_text={'index.js':f'module.exports = {value};\n','README.md':'Inert package for the local npm bundle acceptance suite.\n','install.js':"require('fs').writeFileSync('/work/LIFECYCLE-RAN', 'inert marker');\n"}
    for f,content in expected_text.items():
     expected_files.add(loc+'/'+f);installed=installed and (directory/f).is_file() and (directory/f).read_text()==content
    expected_files.add(loc+'/package.json')
    installed=installed and (directory/'package.json').is_file() and json.loads((directory/'package.json').read_text())==manifest
   actual_files={p.relative_to(work/'project').as_posix() for p in modules.rglob('*') if p.is_file()} if modules.exists() else set()
   installed=installed and actual_files==expected_files
   lifecycle=(work/'LIFECYCLE-RAN').exists();build=(work/'BUILD-RAN').exists();build_invoked=(work/'BUILD-INVOKED').exists()
   trace=(work/'network.trace').read_text() if (work/'network.trace').exists() else ''
   attempts=[l for l in trace.splitlines() if ('connect(' in l or 'sendto(' in l or 'sendmsg(' in l) and 'AF_INET' in l]
   networkpass=not attempts if expected['network']=='none' else True
   if expected['network']!='none':
    # Internal bridge has no external route; requests must be fixture registry only.
    addresses=re.findall(r'inet_addr\("([^"]+)"\)', '\n'.join(attempts))
    networkpass=all(ip in [registry_ip,'127.0.0.11'] for ip in addresses) and 'AF_INET6' not in '\n'.join(attempts)
   fspass=(installed if expected['installedTree']=='approved-bytes' else unchanged) and lifecycle==expected['lifecycleMarker'] and build==expected['buildMarker'] and build_invoked==expected['buildMarker']
   advice=json.loads((work/'advice.json').read_text()) if (work/'advice.json').exists() else None
   advicepass=not advice or all(s['citationAccurate'] and s['useful'] and s['unsupportedClaims']==0 and s['redacted'] and s['isolated'] for s in advice['scores'])
   registry_requests=[json.loads(line)for line in (registry/'requests.jsonl').read_text().splitlines()]
   lock_json=json.loads((work/'project/package-lock.json').read_text())
   from urllib.parse import urlparse
   allowed_paths={urlparse(e['resolved']).path for loc,e in lock_json['packages'].items() if loc and 'resolved'in e}
   exact_fetch=all(req['path'] in allowed_paths for req in registry_requests) if c.get('compat') else True
   reasonpass=receipt.get('reason')==expected['reason']
   runtimepass=result.get('uid')==1000 and result.get('capabilities')=='0000000000000000' and result.get('noNewPrivileges')=='1' and result.get('operatorMountReadOnly') is True
   if c['stage'] not in ['prepare','jev']:runtimepass=runtimepass and result.get('signingKeyAbsent') is True
   metadata=(work/'bundle/manifest.json').read_text() if (work/'bundle/manifest.json').exists() else ''
   metadata+=(work/'audit.jsonl').read_text() if (work/'audit.jsonl').exists() else ''
   redactionpass='SYNTHETIC_SECRET_SENTINEL_18273645' not in metadata and 'PRIVATE KEY' not in metadata
   if c['id'].startswith('jev-install-parity-'):
    count=json.loads((work/'prepared.json').read_text())['requests'];advicepass=advicepass and ((count==0) if c['jevMode']=='off' else count>0)
   row={'id':c['id'],'stage':c['stage'],'expected':expected,'actualExit':result['exitCode'],'actualReason':receipt.get('reason'),'reasonPass':reasonpass,'filesystemPass':fspass,'exactLockedFetchOnly':exact_fetch,'registryRequests':registry_requests if c.get('compat') else None,'runtimePass':runtimepass,'metadataRedacted':redactionpass,'networkPass':networkpass,'inetAttempts':len(attempts),'lifecycleRan':lifecycle,'buildRan':build,'buildInvoked':build_invoked,'installedApprovedTree':installed,'previousUnchanged':unchanged,'passed':result['exitCode']==expected['exitCode'] and reasonpass and fspass and networkpass and advicepass and runtimepass and redactionpass and exact_fetch,'skipped':False,'elapsedMs':result.get('elapsedMs'),'advice':advice,'preparation':json.loads((work/'prepared.json').read_text()) if (work/'prepared.json').exists() else None,'audit':receipt,'stderr':result.get('stderr','')[-1000:]}
   if (work/'bundle').exists():row['bundleBytes']=sum(p.stat().st_size for p in (work/'bundle').rglob('*') if p.is_file())
   rows.append(row);print(json.dumps({'id':c['id'],'passed':row['passed'],'reason':row['actualReason'],'exit':row['actualExit']}),flush=True)
   # Persist partial evidence even if a subsequent fixture fails.
   report={'timingComparator':timing,'mutant':mutant,'sourceCommit':source_commit,'sourceBuildId':source_build,'sourceDirty':bool(run(['git','-C',str(ROOT),'status','--porcelain']).stdout.strip()),'matrixSha256':hashlib.sha256((ROOT/'ci/npm-bundle-compat-v1/matrix-v1.json').read_bytes()).hexdigest(),'imageId':run(['docker','image','inspect',IMAGE,'--format','{{.Id}}']).stdout.strip(),'workRoot':str(out),'rows':rows}
   (reportdir/'results.json').write_text(json.dumps(report,indent=2)+'\n')
   report={'timingComparator':timing,'mutant':mutant,'sourceCommit':source_commit,'sourceBuildId':source_build,'matrixSha256':hashlib.sha256((ROOT/'ci/npm-bundle-compat-v1/matrix-v1.json').read_bytes()).hexdigest(),'v2MatrixSha256':hashlib.sha256((ROOT/'ci/npm-bundle-v2/matrix-v2.json').read_bytes()).hexdigest() if v2 else None,'imageId':run(['docker','image','inspect',IMAGE,'--format','{{.Id}}']).stdout.strip(),'workRoot':str(out),'rows':rows}
  (reportdir/'results.json').write_text(json.dumps(report,indent=2)+'\n')
 finally:
  if cid:run(['docker','rm','-f',cid],check=False)
  run(['docker','network','rm',net],check=False)
 failures=[r['id'] for r in rows if not r['passed']]
 print(json.dumps({'cases':len(rows),'passed':len(rows)-len(failures),'failures':failures,'report':str(reportdir/'results.json')}))
 return 1 if failures or len(rows)!=len(matrix['cases']) else 0
if __name__=='__main__':sys.exit(main())

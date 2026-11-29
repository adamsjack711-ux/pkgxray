#!/usr/bin/env python3
"""Hermetic infrastructure adapter; original frozen suite assertions unchanged."""
import argparse,hashlib,json,os,pathlib,sys,re,uuid,shutil
ROOT=pathlib.Path(__file__).resolve().parents[2]
ADAPTER=pathlib.Path(__file__).resolve().parent

OPERATIONS=[]
PUBLIC_NAMES=['policy.json','trust.json','evidence.json','runner.json']

def execute_adapter(work,entry,protected,SUITE,scanner,public,registry,IMAGE,run,mount):
 scenario=json.loads((work/'scenario.json').read_text())
 online=bool(entry) or (not protected and scenario.get('command')=='prepare')
 ident=uuid.uuid4().hex;volume='pkgxray-legacy-operator-'+ident
 source=work.parent/'legacy-operator-sources'/ident;source.parent.mkdir(exist_ok=True)
 shutil.copytree(work/'operator',source)
 snapshot=work.parent/'legacy-operator-public'/ident;snapshot.mkdir(parents=True)
 record={'caseId':work.name,'id':ident,'online':online,'privateKeyMounted':online,'sourceOutsideWork':not source.is_relative_to(work),'source':str(source),'publicSnapshot':str(snapshot),'volume':volume,'removed':False}
 OPERATIONS.append(record)
 run(['docker','volume','create',volume])
 seal="const fs=require('fs');fs.chownSync('/sealed',0,0);fs.chmodSync('/sealed',0o755);for(const n of ['policy.json','trust.json','evidence.json','runner.json']){if(!fs.existsSync('/source/'+n))continue;fs.copyFileSync('/source/'+n,'/sealed/'+n);fs.chownSync('/sealed/'+n,0,0);fs.chmodSync('/sealed/'+n,0o444);fs.copyFileSync('/sealed/'+n,'/public/'+n);}if(fs.existsSync('/source/signing.key')){fs.copyFileSync('/source/signing.key','/sealed/signing.key');fs.chownSync('/sealed/signing.key',1000,1000);fs.chmodSync('/sealed/signing.key',0o600);}"
 seal=seal.replace("if(fs.existsSync('/source/signing.key'))","if("+str(online).lower()+"&&fs.existsSync('/source/signing.key'))")
 try:
  run(['docker','run','--rm','--network','none',*mount(source,'/source',True),*mount(snapshot,'/public'),'-v',volume+':/sealed','--entrypoint','node',IMAGE,'-e',seal])
  expected={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in snapshot.iterdir()}
  record['publicFilesSha256']=expected
  args=['docker','run','--rm','--network','none','--read-only','--cap-drop','ALL','--cap-add','SETUID','--cap-add','SETGID','--cap-add','SETPCAP','--security-opt','no-new-privileges','--tmpfs','/tmp:rw,nosuid,nodev,size=256m',*mount(SUITE,'/suite',True),*mount(scanner,'/scanner',True),*mount(public,'/control',True),*mount(work,'/work'),*mount(work/'home','/home/node'),'-v',volume+':/operator:ro','-v',volume+':/work/operator:ro',*mount(ADAPTER,'/legacy',True)]
  if online:args+=['--cap-add','NET_BIND_SERVICE','--add-host','registry.fixture:127.0.0.1','--add-host','api.osv.dev:127.0.0.1',*mount(registry,'/registry')]
  mode='entry' if entry else 'main' if online else 'protected' if protected else 'offline'
  args+=['--entrypoint','/usr/local/bin/node',IMAGE,'/legacy/legacy-launch.js',mode,entry or '-',ident]
  result=run(args,check=False)
  proofs={}
  for when in ['before','after']:
   file=work/f'legacy-boundary-{ident}-{when}.json';proof=json.loads(file.read_text());assert proof['passed'] is True,'Immutable operator boundary failed'
   for alias in ['/operator','/work/operator']:
    value=proof['aliases'][alias];assert value['mountReadOnly'] is True
    for name in PUBLIC_NAMES:
     observation=value['files'][name];assert observation['present']==(name in expected)
     if observation['present']:assert observation['sha256']==expected[name]
   proofs[when]={'file':str(file),'sha256':hashlib.sha256(file.read_bytes()).hexdigest()}
  assert result.returncode not in [4,137], 'Boundary infrastructure refused'
  record['proofs']=proofs;record['passed']=True
  return result
 finally:
  removed=run(['docker','volume','rm',volume],check=False);record['removed']=removed.returncode==0
  if not record['removed']:raise RuntimeError('Private operator volume cleanup failed')

EXECUTE=""" def execute(work,network,entry=None,protected=False):
  return LEGACY_EXECUTE(work,entry,protected,SUITE,scanner,public,registry,IMAGE,run,mount)
"""

def replace_once(source,before,after):
 assert source.count(before)==1,'Original infrastructure layout changed; review adapter: '+before[:80]
 return source.replace(before,after)

def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument('--suite',choices=['legacy','peers'],required=True)
 parser.add_argument('--label',required=True)
 parser.add_argument('--case')
 parser.add_argument('--source',help='Exact committed source snapshot; never inferred from a dirty checkout')
 args=parser.parse_args()
 assert args.label and all(c.isalnum() or c in '-_' for c in args.label),'Invalid evidence label'
 forbidden=['PKGXRAY_TIMING','PKGXRAY_COMPAT_TIMING','PKGXRAY_TEST_MUTANT','PKGXRAY_COMPAT_MUTANT','PKGXRAY_REGRESSION_ONLY','PKGXRAY_SOURCE_COMMIT']
 assert not any(os.environ.get(k) for k in forbidden),'Use clean, unmutated current source for this adapter'
 if args.source:
  assert re.fullmatch('[a-f0-9]{40}',args.source),'Source must be an exact commit ID'
  os.environ['PKGXRAY_SOURCE_COMMIT']=args.source
 original=ROOT/('ci/npm-bundle-v1/run-candidate.py' if args.suite=='legacy' else 'ci/npm-bundle-compat-v1/run.py')
 source=original.read_text();original_hash=hashlib.sha256(original.read_bytes()).hexdigest()
 start=source.index(' def execute(work,network,entry=None,protected=False):');end=source.index('\n try:',start)
 old_execute=source[start:end];source=source[:start]+EXECUTE.rstrip()+source[end:]
 source=replace_once(source,"  run(['docker','network','create','--internal',net])","  pass # adapter uses no Docker bridge")
 server="  cid=run(['docker','run','-d','--network',net,'--network-alias','registry.fixture','--network-alias','api.osv.dev',*common,'--entrypoint','node',IMAGE,'/suite/registry.js']).stdout.strip()\n  registry_ip=json.loads(run(['docker','inspect',cid]).stdout)[0]['NetworkSettings']['Networks'][net]['IPAddress']"
 source=replace_once(source,server,"  registry_ip='127.0.0.1' # actual legacy-registry.js bind address")
 source=replace_once(source,"  run(['docker','network','rm',net],check=False)","  pass # no Docker bridge to remove")
 if args.suite=='legacy':
  os.environ['PKGXRAY_BUNDLE_V2']='all'
  source=replace_once(source," source_override=os.environ.get('PKGXRAY_SOURCE_COMMIT')"," source_override=os.environ.get('PKGXRAY_SOURCE_COMMIT')\n if LEGACY_CASE:\n  assert any(c['id']==LEGACY_CASE for c in matrix['cases'])\n  matrix={**matrix,'cases':[c for c in matrix['cases'] if c['id']==LEGACY_CASE]}")
 else:
  if args.case:os.environ['PKGXRAY_COMPAT_CASE']=args.case
  else:os.environ.pop('PKGXRAY_COMPAT_CASE',None)
 # Original __file__ keeps original ROOT/SUITE/frozen imports. All scenario,
 # mutation, byte-tree, reason, runtime, audit and network assertions are intact.
 namespace={'__name__':'legacy_infrastructure_adapter','__file__':str(original),'LEGACY_ADAPTER':ADAPTER,'LEGACY_CASE':args.case,'LEGACY_EXECUTE':execute_adapter}
 exec(compile(source,str(original), 'exec'),namespace)
 sys.argv=[str(original),args.label]
 result=namespace['main']()
 directory=ROOT/('validation/npm-bundle-pilot-v1' if args.suite=='legacy' else 'validation/v2-bundle-portability')/args.label
 report_file=directory/'results.json';report=json.loads(report_file.read_text())
 report['operatorBoundary']={'contractSha256':hashlib.sha256((ADAPTER/'legacy-boundary-v1.json').read_bytes()).hexdigest(),'operations':OPERATIONS,'passed':bool(OPERATIONS) and all(x.get('passed') is True and x.get('removed') is True for x in OPERATIONS)}
 for row in report['rows']:row['immutableOperatorBoundary']=all(x.get('passed') is True and x.get('removed') is True for x in OPERATIONS if x['caseId']==row['id'])
 report['infrastructureAdapter']={'version':2,'method':'Original runner assertions unchanged; native operator volume readonly at both aliases, real before/after write-authority probes; bridge registry replaced by real same-container HTTPS443 loopback service before capability-dropping worker. Offline container has no registry service/mount.','network':'Docker network none for every job; explicit preparation loopback only','subset':args.case,'originalRunner':str(original.relative_to(ROOT)),'originalRunnerSha256':original_hash,'removedExecuteSha256':hashlib.sha256(old_execute.encode()).hexdigest(),'adaptedRunnerSha256':hashlib.sha256(source.encode()).hexdigest(),'adapterFiles':{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in ADAPTER.glob('legacy-*') if p.is_file()}}
 report_file.write_text(json.dumps(report,indent=2)+'\n')
 return result

if __name__=='__main__':sys.exit(main())

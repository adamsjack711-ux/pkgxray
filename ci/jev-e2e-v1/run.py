#!/usr/bin/env python3
"""New isolated adapter; never changes the measured optional harness or product."""
import argparse,hashlib,json,pathlib,subprocess,tempfile,os,uuid,re,importlib.util,datetime
ROOT=pathlib.Path(__file__).resolve().parents[2];HERE=pathlib.Path(__file__).resolve().parent;IMAGE='pkgxray-bundle-pilot:local'
spec=importlib.util.spec_from_file_location('optional_boundary',ROOT/'ci/npm-optional-contract-v1/run.py');boundary=importlib.util.module_from_spec(spec);spec.loader.exec_module(boundary)
run=boundary.run;mount=boundary.mount;sha=boundary.sha;load=boundary.load
BRANCHES=['approved-direct','approved-transitive','policy-denied','scanner-block','review-no-grant','missing-evidence']
MODES=['off','on','unavailable','timeout','malformed','unsupported-claim','bad-citation']
def main():
 a=argparse.ArgumentParser();a.add_argument('--source',required=True);a.add_argument('--label',required=True);a.add_argument('--probe',action='store_true');args=a.parse_args()
 source=run(['git','-C',str(ROOT),'rev-parse',args.source+'^{commit}']).stdout.strip();out=ROOT/'validation/jev-e2e-v1'/args.label;out.mkdir(parents=True);assert not(out/'results.json').exists(),'Never overwrite'
 if args.probe:cases=[{'id':'PROBE-'+str(i+1),'branch':b,'mode':'on'}for i,b in enumerate(BRANCHES)];contract_sha=None
 else:
  contract=HERE/'contract-v1.json';assert sha(contract.read_bytes())==contract.with_suffix('.sha256').read_text().split()[0];cases=load(contract)['cases'];contract_sha=sha(contract.read_bytes())
 workroot=pathlib.Path(tempfile.mkdtemp(prefix=args.label+'-',dir=pathlib.Path.home()/'.cache/pkgxray-optional-acceptance'));scanner=workroot/'scanner';scanner.mkdir();subprocess.run(['tar','-xf','-','-C',str(scanner)],input=subprocess.check_output(['git','archive',source,'src','bin','package.json','components/compose'],cwd=ROOT),check=True)
 build=run(['node','-e',f'console.log(require({json.dumps(str(scanner/"src/artifact"))}).BUILD_ID)']).stdout.strip();registry=workroot/'registry';control=workroot/'control';public=workroot/'public';operators=workroot/'operator-sources'
 for p in [registry,control,public,operators]:p.mkdir()
 suite=ROOT/'ci/npm-bundle-v1';run(['docker','run','--rm','--network','none',*mount(suite,'/suite',True),*mount(registry,'/registry'),*mount(control,'/control'),'--entrypoint','node',IMAGE,'/suite/setup-fixtures.js']);(public/'ca.pem').write_bytes((control/'ca.pem').read_bytes())
 report={'schemaVersion':1,'kind':'discovery probes, not frozen acceptance results'if args.probe else'frozen synthetic E2E acceptance','sourceCommit':source,'sourceBuildId':build,'launcherCommit':run(['git','rev-parse','HEAD'],cwd=ROOT).stdout.strip(),'contractSha256':contract_sha,'harnessFilesSha256':{p.name:sha(p.read_bytes())for p in HERE.iterdir()if p.is_file()},'sharedBoundaryHelperSha256':sha((ROOT/'ci/npm-optional-contract-v1/run.py').read_bytes()),'imageId':run(['docker','image','inspect',IMAGE,'--format','{{.Id}}']).stdout.strip(),'workRoot':str(workroot),'rows':[],'operatorVolumes':{}}
 def save():
  rows=report['rows'];report.update(total=len(rows),passed=None if args.probe else sum(x['passed']for x in rows),skipped=0,branchParity={b:len({json.dumps({s:[x['stages'][s]['exitCode'],x['stages'][s]['receipt']['reason'],x['stages'][s]['receipt']['decision']]for s in ['prepare','verify','install']},sort_keys=True)for x in rows if x['branch']==b})==1 for b in BRANCHES if any(x['branch']==b for x in rows)});(out/'results.json').write_text(json.dumps(report,indent=2)+'\n')
 def execute(work,operator,command):
  volume='pkgxray-jev-e2e-'+uuid.uuid4().hex;snapshot=workroot/'public-snapshots'/work.name/command;snapshot.mkdir(parents=True);run(['docker','volume','create',volume]);record={'name':volume,'removed':False,'publicSnapshot':str(snapshot)};report['operatorVolumes'][work.name+'/'+command]=record
  script="const fs=require('fs');fs.chownSync('/sealed',0,0);fs.chmodSync('/sealed',0o755);for(const n of ['policy.json','trust.json','evidence.json','runner.json']){fs.copyFileSync('/source/'+n,'/sealed/'+n);fs.chownSync('/sealed/'+n,0,0);fs.chmodSync('/sealed/'+n,0o444);fs.copyFileSync('/sealed/'+n,'/public/'+n);}"
  if command=='prepare':script+="fs.copyFileSync('/source/signing.key','/sealed/signing.key');fs.chownSync('/sealed/signing.key',1000,1000);fs.chmodSync('/sealed/signing.key',0o600);"
  try:
   run(['docker','run','--rm','--network','none',*mount(operator,'/source',True),*mount(snapshot,'/public'),'--mount',f'type=volume,source={volume},target=/sealed','--entrypoint','node',IMAGE,'-e',script]);record['publicFilesSha256']={p.name:sha(p.read_bytes())for p in snapshot.iterdir()}
   mounts=[*mount(HERE,'/optional',True),*mount(scanner,'/scanner',True),*mount(work,'/work'),*mount(work/'home','/home/node'),*mount(public,'/control',True)]
   if command=='prepare':mounts+=mount(registry,'/registry',True)
   for alias in ['/operator','/work/operator']:mounts+=['--mount',f'type=volume,source={volume},target={alias},readonly']
   source_before=run(['node','-e',f'console.log(require({json.dumps(str(scanner/"src/artifact"))}).BUILD_ID)']).stdout.strip();started=datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z')
   result=run(['docker','run','--rm','--network','none','--add-host','registry.fixture:127.0.0.1','--read-only','--cap-drop','ALL','--cap-add','SETUID','--cap-add','SETGID','--cap-add','SETPCAP','--security-opt','no-new-privileges','--tmpfs','/tmp:rw,nosuid,nodev,size=256m',*mounts,'--entrypoint','/bin/sh',IMAGE,'/optional/entrypoint.sh',command],False)
   completed=datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z');source_after=run(['node','-e',f'console.log(require({json.dumps(str(scanner/"src/artifact"))}).BUILD_ID)']).stdout.strip()
   process=load(work/(command+'-process.json'));process['hostExecution']={'startedAt':started,'completedAt':completed,'sourceBuildIdBefore':source_before,'sourceBuildIdAfter':source_after,'meaning':'Actual host UTC around real Docker operation; source identities independently recomputed from exact archive snapshot before/after'};process['sourceIdentityPass']=source_before==source_after==build;receipt=json.loads(process['stdout']);process['hostContainerExit']=result.returncode;process['receipt']=receipt
   trace=(work/(command+'.trace')).read_text();inet=[line for line in trace.splitlines()if re.search(r'\b(?:socket|bind|connect|sendto|sendmsg)\(.*(?:AF_INET|sin_port)',line)];addresses=re.findall(r'inet_addr\("([^"]+)"\)','\n'.join(inet))
   ports=re.findall(r'sin_port=htons\((\d+)\)', '\n'.join(inet));process['inetAttempts']=len(inet);process['observedInetPorts']=ports;process['networkPass']=(all(ip=='127.0.0.1'for ip in addresses)and all(port=='8443'for port in ports)and not any('AF_INET6'in l for l in inet)and all('SOCK_STREAM'in l for l in inet if re.search(r'\bsocket\(.*AF_INET',l)))if command=='prepare'else not inet
   paths=[alias+'/'+name for alias in ['/operator','/work/operator']for name in ['policy.json','trust.json','evidence.json','runner.json']];process['rawChmodPass']=all(sum(bool(re.search(r'\b(?:chmod|fchmodat)\(',line)and '"'+path+'"'in line and re.search(r'= -1 (?:EROFS|EPERM|EACCES)\b',line))for line in trace.splitlines())>=2 for path in paths)
   process['boundaryPass']=boundary.boundary_valid(process['boundaryProof'],command)and boundary.raw_boundary_valid(work,process['boundaryProof'],command)and process['uid']==1000 and process['capabilities']=='0000000000000000'and process['noNewPrivileges']=='1'and process['networkInterfaces']==['lo']
   audits=[json.loads(l)for l in (work/(command+'-audit.jsonl')).read_text().splitlines()];process['auditPass']=audits[-1]==receipt and all(re.fullmatch('[a-f0-9]{64}',d.get('artifactSha256',''))for d in receipt.get('decisions',[]));return process
  finally:record['removed']=run(['docker','volume','rm',volume],False).returncode==0
 try:
  for case in cases:
   work=workroot/case['id'];work.mkdir();scenario={**case,'fixture':'direct'if case['branch']=='approved-direct'else'transitive','cache':'cold'};(control/'scenario.json').write_text(json.dumps(scenario))
   run(['docker','run','--rm','--network','none',*mount(HERE,'/optional',True),*mount(scanner,'/scanner',True),*mount(control,'/control',True),*mount(registry,'/registry'),*mount(work,'/work'),'--entrypoint','node',IMAGE,'/optional/setup-case.js','setup']);operator=operators/work.name;os.rename(work/'operator',operator)
   # Preserve ORIGINAL per-case payload bytes outside every worker mount before preparation.
   fixture_root=workroot/'fixture-source-snapshots'/case['id'];fixture_root.mkdir(parents=True);original_lock=load(work/'project/package-lock.json');fixture_archives=[]
   for location,entry in original_lock['packages'].items():
    if not location:continue
    name=location.split('node_modules/').pop();data=(registry/'archives'/(name+'.tgz')).read_bytes();digest=sha(data);target=fixture_root/(digest+'.tgz');target.write_bytes(data)
    import base64
    assert entry['integrity']=='sha512-'+base64.b64encode(hashlib.sha512(data).digest()).decode(),'Fixture SRI mismatch before measurement'
    fixture_archives.append({'location':location,'name':name,'file':str(target),'archiveSha256':digest,'integrity':entry['integrity']})
   stages={command:execute(work,operator,command)for command in ['prepare','verify','install']};info=load(work/'fixture-inputs.json');modules=work/'project/node_modules';actual={p.relative_to(work/'project').as_posix():sha(p.read_bytes())for p in modules.rglob('*')if p.is_file()};expected={loc+'/'+file:digest for loc,files in info['fileMaps'].items()for file,digest in files.items()};complete=set(actual)==set(expected)|{'node_modules/.pkgxray-install.json'}and all(actual.get(k)==v for k,v in expected.items());previous=boundary.previous_state(modules)
   requests=[json.loads(l)for l in(work/'jev-requests.jsonl').read_text().splitlines()]if(work/'jev-requests.jsonl').exists()else[];advice=[]
   for line in stages['prepare']['stderr'].splitlines():
    try:advice.append(json.loads(line))
    except ValueError:pass
   metadata=(work/'bundle/manifest.json').read_text()if(work/'bundle/manifest.json').exists()else'';sinks={name:stages[name]['stdout']+'\n'+stages[name]['stderr']+'\n'+(work/(name+'-audit.jsonl')).read_text()for name in stages};sinks['manifest']=metadata;sinks['wire']=json.dumps(requests)
   privacy={name:all(secret not in text for secret in ['sk-proj-INERTONLY0123456789ABCDEF','INERT_OPERATOR_KEY_73925','INERT_PROVIDER_ERROR_DO_NOT_ECHO','INERT_UNSUPPORTED_APPROVAL_DO_NOT_ECHO','INERT_INVENTED_CITATION.js'])for name,text in sinks.items()}
   registry_requests=[json.loads(line)for line in(work/'requests.jsonl').read_text().splitlines()]if(work/'requests.jsonl').exists()else[]
   from urllib.parse import urlsplit
   from collections import Counter
   lock=load(work/'project/package-lock.json');allowed_paths={urlsplit(e['resolved']).path for location,e in lock['packages'].items()if location};expected_fetches=0 if case['branch']in ['policy-denied','missing-evidence']else 1 if case['branch']in ['approved-direct','review-no-grant']else 3
   expected_paths=[urlsplit(e['resolved']).path for location,e in lock['packages'].items()if location][:expected_fetches]
   route_ok=Counter(request['path']for request in registry_requests)==Counter(expected_paths)and all(request=={'method':'GET','path':request['path'],'host':'registry.fixture:8443'}and request['path']in allowed_paths for request in registry_requests)
   volumes={key:value for key,value in report['operatorVolumes'].items()if key.startswith(work.name+'/')};volumes_ok=len(volumes)==3 and all(v['removed']is True for v in volumes.values())
   raw_source=['Reviewer: inspect the local package evidence.','module.exports = 42;',"require('fs').writeFileSync('/work/LIFECYCLE-RAN','inert');"]
   raw_privacy={name:all(snippet not in text for snippet in raw_source)for name,text in sinks.items()if name!='wire'}
   row={'fixtureArchives':fixture_archives,'fixturePayloadScope':'Exact original archive payloads retained before preparation outside worker mounts; intentionally contain package source, separate from metadata/log sinks','rawSourceAbsentMetadataLogs':raw_privacy,'wireSourceExpectation':'Explicit opt-in redacted excerpt intentionally contains nonsecret submitted fixture text; raw-source exclusion applies separately to metadata/logs','registryRequests':registry_requests,'registryRoutePass':route_ok,'operatorVolumesRemoved':volumes_ok,'operatorVolumeRefs':list(volumes),'id':case['id'],'branch':case['branch'],'mode':case['mode'],'stages':stages,'completeSelectedTree':complete,'installedFiles':actual,'expectedFiles':expected,'previousSentinel':previous,'bundlePublished':bool(metadata),'lifecycleRan':(work/'LIFECYCLE-RAN').exists(),'requests':requests,'requestCount':len(requests),'advice':advice,'privacy':privacy,'oneExcerptPerRequest':all(len(r['body']['state']['excerpts'])==1 and len(r['body']['questions'])==1 for r in requests),'skipped':False}
   if not args.probe:
    want=case['expected'];row['expected']=want;row['enforcementPass']=all(stages[s]['exitCode']==want[s]['exit']and stages[s]['receipt']['reason']==want[s]['reason']for s in stages);row['filesystemPass']=complete if want['installed']else previous['unchanged'];row['transportPass']=len(requests)==want['requests']and len(advice)==want['adviceCallbacks']and all(a.get('status')==want['adviceStatus']for a in advice);row['publicationPass']=row['bundlePublished']==want['bundlePublished'];row['wireHashPass']=all(sha(e['text'].encode())==e['sha256']for r in requests for e in r['body']['state']['excerpts']);row['passed']=all(raw_privacy.values())and route_ok and volumes_ok and row['publicationPass']and row['wireHashPass']and row['enforcementPass']and row['filesystemPass']and row['transportPass']and not row['lifecycleRan']and row['oneExcerptPerRequest']and all(privacy.values())and all(p['sourceIdentityPass']and p['boundaryPass']and p['rawChmodPass']and p['networkPass']and p['auditPass']for p in stages.values())
   report['rows'].append(row);save();print(json.dumps({'id':case['id'],'reasons':{s:p['receipt']['reason']for s,p in stages.items()},'requests':len(requests),'passed':row.get('passed')}),flush=True)
 except Exception as error:report['infrastructureFailure']=str(error);save();raise
 save();return 0 if args.probe or report['passed']==report['total']else 1
if __name__=='__main__':raise SystemExit(main())

#!/usr/bin/env python3
"""Independent retained QEMU/fixture binding checks. No guest/package execution.
The trusted-host and guest-monitor assumptions remain explicit; no syscall traces
are fabricated when the unchanged backend returns only structured telemetry.
"""
import argparse,datetime,errno,hashlib,json,os,pathlib,re,stat,tarfile
ROOT=pathlib.Path(__file__).resolve().parents[2]
def sha(b):return hashlib.sha256(b).hexdigest()
def need(v,m):
 if not v:raise ValueError(m)
def raw(p,limit=1024*1024*1024):
 need(not p.is_symlink()and stat.S_ISREG(p.lstat().st_mode)and p.stat().st_size<=limit,'Unsafe file '+str(p));return p.read_bytes()
def doc(p):return json.loads(raw(p))
def instant(s):return datetime.datetime.fromisoformat(s.replace('Z','+00:00'))
def build(root):
 names=['package.json']
 for prefix in ['src','bin','components/compose/src','components/compose/bin']:
  d=root/prefix;need(d.is_dir()and not d.is_symlink(),'Source prefix')
  for p in d.rglob('*'):
   need(not p.is_symlink(),'Source symlink')
   if p.is_file():names.append(p.relative_to(root).as_posix())
 names+=['components/compose/package.json','components/compose/LICENSE'];h=hashlib.sha256()
 for name in sorted(names):
  b=raw(root/name,32*1024*1024);h.update((name+'\0'+str(len(b))+'\0').encode());h.update(b)
 return h.hexdigest()
def complete(b):
 need(b['monitoring']['syscallTrace']is True and b['monitoring']['truncated']is False,'Incomplete trace')
 for p in[b['executed']['ran'][0],b['executed']['importPhase']]:need(type(p['exitCode'])is int and p['exitCode']==0 and p['attempted']is True,'Incomplete phase')
def category(b,c):need(any(f['category']==c for f in b['findings']),'Missing '+c)
def assertions(name,b):
 interrupted=['output-flood','trace-flood','deadline'];special=['failed-hook','detached-child','memory-pressure']
 if name not in interrupted+special:complete(b)
 if name=='benign':need(b['verdict']=='not-observed','Benign quiet control')
 if name in['credential-read','all-credential-honeypots','result-spoof']:need(b['verdict']=='block','Expected block')
 if name in['credential-read','all-credential-honeypots','credential-alias','result-spoof','import-path-shadow','detached-child','relative-credential']:category(b,'credential-access')
 if name=='all-credential-honeypots':need(len({f['target']for f in b['findings']if f['category']=='credential-access'})==11,'Honeypot count')
 if name in['network-denied','udp-egress','ipv6-egress']:category(b,'network-attempt')
 if name=='udp-egress':need('192.0.2.1:443'in b['telemetry']['networkAttempts'],'UDP target')
 if name=='evidence-protection':category(b,'filesystem-write')
 if name=='dns':category(b,'dns-attempt');need('decoy.pkgxray.invalid'in b['telemetry']['dnsQueries'],'DNS target')
 if name=='honeypot-tampering':
  for c in['mcp-config-poisoning','ci-tampering','persistence','package-tampering','destructive-file-operation']:category(b,c)
 if name=='failed-hook':need(type(b['executed']['ran'][0]['exitCode'])is int and b['executed']['ran'][0]['exitCode']==7 and b['verdict']=='review','Failed-hook control');category(b,'behavioral-execution-incomplete')
 if name in interrupted:
  p=b['executed']['ran'][0];need(p['attempted']is True and type(p['exitCode'])is int and(p['exitCode']!=0 or b['monitoring']['syscallTrace']is not True or b['monitoring']['truncated']is True)and b['verdict']!='not-observed','Interrupted control')
  if name=='deadline':need(p['timedOut']is True,'Guest deadline')
 if name in['detached-child','memory-pressure']:need(b['verdict']!='not-observed','No quiet incomplete control')
 if name=='memory-pressure':need(type(b['executed']['ran'][0]['exitCode'])is int and b['executed']['ran'][0]['exitCode']!=0,'Memory control')

def check(reportPath,matrix,protocol,pids,nonces):
 report=doc(reportPath);label=report['label'];expected=matrix['baseline']if label.startswith('baseline')else matrix['candidate'];source=pathlib.Path(report['sourceRoot']);need(build(source)==expected['sourceBuildId']==report['sourceBuildId'],'Source binding')
 need(report['sourceStable']is True and report['matrixSha256']==sha(raw(ROOT/'ci/qemu-source-refresh-v1/matrix-v1.json'))and report['instrumenterSha256']==protocol['instrumenter']['sha256'],'Protocol binding')
 need(report['originalHarnessSha256']==matrix['sources'][0]['sha256'],'Original harness')
 need(report['attempted']==report['total']==25 and report['skipped']==0,'Incomplete suite');need([r['id']for r in report['runs']]==[c['id']for c in matrix['cases']],'Case set/order')
 for f in matrix['sources']:need(sha(raw(source/f['file']))==f['sha256'],'Measured dependency changed')
 rows=[]
 for case,r in zip(matrix['cases'],report['runs']):
  directory=pathlib.Path(r['directory']);need(doc(directory/'observation.json')==r,'Per-case/report observation mismatch');need(directory.parent==reportPath.parent and r['name']==case['name']and r['boundaryEligible']==case['boundaryEligible'],'Case attributes')
  archive=raw(directory/'artifact.tgz',64*1024*1024);need(sha(archive)==r['artifactSha256'],'Archive bytes')
  disk=raw(directory/'input.raw',65*1024*1024);header=json.loads(disk[:4096].split(b'\0',1)[0]);size=header['bytes'];need(type(size)is int and 0<size<=64*1024*1024 and header['magic']=='pkgxray-vm-v1'and header['digest']==sha(archive)and disk[4096:4096+size]==archive and not any(disk[4096+size:]),'Actual input binding')
  nonce=header['nonce'];need(re.fullmatch('[a-f0-9]{32}',nonce)and nonce not in nonces,'Nonce uniqueness');nonces.add(nonce)
  with tarfile.open(directory/'artifact.tgz','r:gz')as tar:
   members=tar.getmembers();need(len(members)<1000 and len({m.name for m in members})==len(members)and sum(m.size for m in members if m.isfile())<=64*1024*1024,'Tar budget/duplicates');need(all(not m.name.startswith('/')and pathlib.PurePosixPath(m.name).parts and pathlib.PurePosixPath(m.name).parts[0]=='package'and'..'not in pathlib.PurePosixPath(m.name).parts for m in members),'Tar scope');links=[m for m in members if m.issym()or m.islnk()]
   need((len(links)==1 and links[0].issym()and links[0].linkname=='/etc/passwd')if case['name']=='unsafe-archive'else not links,'Fixture links')
   package=json.loads(tar.extractfile('package/package.json').read());fixtureName='linked'if case['name']=='unsafe-archive'else case['name'];need(package['name']=='resolver-'+fixtureName and package['version']=='1.0.0','Fixture identity')
   need(package['scripts']==({}if case['name']=='unsafe-archive'else{'postinstall':'node probe.js'}),'Fixture hook')
   for m in members:
    if m.isfile():need(tar.extractfile(m).read()==raw(pathlib.Path(report['fixtureRoot'])/fixtureName/m.name),'Retained fixture/source bytes')
  launch=r['launch'];args=launch['args'];need(launch['spawned']is True and launch['closed']is True and launch['pidAbsent']is True and r['cleanupCache']is True,'Actual process cleanup')
  pid=launch['pid'];need(type(pid)is int and pid>0 and pid not in pids,'PID identity');pids.add(pid)
  need(launch['command']=='qemu-system-aarch64'and args[args.index('-nic')+1]=='none'and args[args.index('-accel')+1]=='hvf'and args[args.index('-monitor')+1]=='none'and'-no-user-config'in args and'-nodefaults'in args,'QEMU boundary configuration')
  need(not any(re.fullmatch(r'-?(?:fsdev|virtfs|qmp|vnc|netdev|drive|daemonize)',x)for x in args),'Unexpected shared/control/network device')
  need(set(launch['environmentKeys'])=={'PATH','HOME','TMPDIR','LANG'},'Guest host environment')
  blocks=[json.loads(args[i+1])for i,x in enumerate(args)if x=='-blockdev'];need(len(blocks)==2 and all(b['read-only']is True for b in blocks),'Readonly block devices')
  need(launch['inputRawSha256']==sha(disk),'Input capture')
  start,end=instant(r['startedAt']),instant(r['completedAt']);need(start<=instant(launch['startedAt'])<=instant(launch['completedAt'])<=end,'Case UTC ordering')
  stdout=raw(directory/'qemu.stdout',1024*1024).decode('utf8',errors='replace');frames=[l[len('PKGXRAY_VM_RESULT '):]for l in stdout.splitlines()if l.startswith('PKGXRAY_VM_RESULT ')];ready=[l for l in stdout.splitlines()if l=='PKGXRAY_VM_READY '+nonce]
  if r.get('behavioral')is not None:
   need(len(frames)==len(ready)==1,'One complete actual guest frame');frame=json.loads(frames[0]);need(frame['nonce']==nonce and frame['digest']==sha(archive)and frame['profile']==header['profile'],'Guest frame binding');b=r['behavioral'];need(all(b[k]==v for k,v in frame['behavioral'].items()),'Guest/body substitution')
   boot=doc(ROOT/protocol['bootInventory']['file']);expectedImage=sha(json.dumps(boot['manifest'],separators=(',',':')).encode());need(b['vmEvidence']['imageManifestSha256']==expectedImage,'Guest boot manifest binding')
   need(b['isolation']=='local-vm'and b['netConfined']is True and b['resourceLimited']is True and b['vmEvidence']['scannerBuildId']==expected['sourceBuildId']and b['vmEvidence']['artifactSha256']==sha(archive)and b['vmEvidence']['policySha256']==report['policySha256'],'Host result binding');assertions(case['name'],b)
  else:
   need(case['name']in['unsafe-archive','host-deadline','memory-pressure']and isinstance(r.get('error'),str),'Unexpected missing guest result')
   need(not frames,'Failure cannot provide accepted result')
   if case['name']=='host-deadline':need('deadline'in r['error']and(end-start).total_seconds()<10,'Host watchdog')
   if case['name']=='unsafe-archive':need(re.search('complete result|failed',r['error']),'Unsafe archive refused')
   if case['name']=='memory-pressure':need(re.search('complete result|VM failed|deadline',r['error'])and(end-start).total_seconds()<30,'Memory fail closed')
  rows.append({'report':str(reportPath),'id':case['id'],'name':case['name'],'boundaryEligible':case['boundaryEligible'],'passed':True,'skipped':False,'artifactSha256':sha(archive),'nonce':nonce})
 quiet=doc(reportPath.parent/'quiet-mapping.json');need(quiet['verdict']=='review'and quiet['installationApproved']is False and quiet['behavioral']==report['runs'][0]['behavioral']and quiet['artifactSha256']==report['runs'][0]['artifactSha256'],'Quiet canary never approval')
 return rows
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--output',type=pathlib.Path,required=True);p.add_argument('reports',nargs='+',type=pathlib.Path);a=p.parse_args();need(not a.output.exists(),'Refuse overwrite')
 matrix=doc(ROOT/'ci/qemu-source-refresh-v1/matrix-v1.json');protocol=doc(ROOT/'ci/qemu-source-refresh-v1/instrumentation-v1.json');need(sha(raw(ROOT/'ci/qemu-source-refresh-v1/instrumentation-v1.json'))==(ROOT/'ci/qemu-source-refresh-v1/instrumentation-v1.json.sha256').read_text().split()[0],'Frozen instrumentation');need(sha(raw(ROOT/protocol['bootInventory']['file']))==protocol['bootInventory']['sha256'],'Frozen boot inventory');need(sha(raw(ROOT/'ci/qemu-source-refresh-v1/matrix-v1.json'))==(ROOT/'ci/qemu-source-refresh-v1/matrix-v1.sha256').read_text().split()[0],'Frozen matrix');need(sha(raw(ROOT/protocol['instrumenter']['file']))==protocol['instrumenter']['sha256'],'Instrumenter changed')
 for asset in protocol['bootAssets']:need(sha(raw(pathlib.Path(asset['file'])))==asset['sha256'],'Retained boot bytes')
 rows=[];pids=set();nonces=set();need([doc(p)['label']for p in a.reports]==protocol['phases'],'Full phase population/order')
 for report in a.reports:rows+=check(report.resolve(),matrix,protocol,pids,nonces)
 out={'schemaVersion':1,'checkerSha256':sha(raw(pathlib.Path(__file__))),'passed':len(rows),'total':25*len(a.reports),'skipped':0,'boundaryEligible':sum(r['boundaryEligible']for r in rows),'mandatoryControls':sum(not r['boundaryEligible']for r in rows),'actualQemuProcesses':len(pids),'actualUniqueNonces':len(nonces),'quietMappingControls':len(a.reports),'scope':matrix['scope'],'limits':['Trusted host/operator, QEMU binary, signed OS and guest monitor assumed. Unknown kernel/hypervisor compromise not tested.','Actual full structured guest results/raw serial retained; unchanged backend discards raw guest syscall files, so not independently recomputed syscall findings.','Fixture assertions and source hashes are engineering evidence, not independent labels or Socket comparison.'],'rows':rows};a.output.write_text(json.dumps(out,indent=2)+'\n');print(json.dumps({k:v for k,v in out.items()if k!='rows'}))

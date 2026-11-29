#!/usr/bin/env python3
"""Read retained public preparation evidence only; never imports product code."""
import pathlib,json,hashlib,re,subprocess,sys,stat,argparse,datetime
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--repository',type=pathlib.Path,default=pathlib.Path(__file__).resolve().parents[2])
parser.add_argument('--node',type=pathlib.Path,required=True,help='Explicit trusted Node executable for independent crypto checks')
parser.add_argument('results',nargs='+',type=pathlib.Path)
args=parser.parse_args()
ROOT=args.repository.resolve()
assert args.node.is_absolute() and args.node.resolve().is_file(),'absolute trusted Node executable required'
NODE_EXE=str(args.node.resolve())
REPORTS=args.results
assert len({p.resolve() for p in REPORTS})==len(REPORTS),'duplicate report paths'
assert len({hashlib.sha256(p.read_bytes()).hexdigest() for p in REPORTS})==len(REPORTS),'duplicate report bytes'
def duplicate(items):
 d={}
 for k,v in items:
  if k in d: raise ValueError('duplicate JSON key')
  d[k]=v
 return d
def raw(p):
 s=p.lstat()
 assert stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size<=64*1024*1024, 'unsafe retained file'
 return p.read_bytes()
def doc(p): return json.loads(raw(p),object_pairs_hook=duplicate)
def sha(b): return hashlib.sha256(b).hexdigest()
def canonical(o): return json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def identity(o,key): return sha(canonical({k:v for k,v in o.items() if k!=key}))
def files(p):
 result=[]
 for child in p.rglob('*'):
  s=child.lstat();assert not stat.S_ISLNK(s.st_mode),'retained symlink'
  assert stat.S_ISDIR(s.st_mode) or stat.S_ISREG(s.st_mode),'retained special entry'
  if child.is_file(): result.append(str(child.relative_to(p)))
 return sorted(result)
NODE=r'''const c=require('node:crypto'),fs=require('node:fs');const v=JSON.parse(fs.readFileSync(0,'utf8'));function canon(x){return Array.isArray(x)?'['+x.map(canon).join(',')+']':x&&typeof x==='object'?'{'+Object.keys(x).sort().map(k=>JSON.stringify(k)+':'+canon(x[k])).join(',')+'}':JSON.stringify(x)}const k=c.createPublicKey(v.pem);const {signature,...payload}=v.envelope;console.log(JSON.stringify({valid:k.asymmetricKeyType==='ed25519'&&k.export({type:'spki',format:'pem'})===v.pem&&c.verify(null,Buffer.from(canon(payload)),k,Buffer.from(signature,'base64')),publicKeySha256:c.createHash('sha256').update(k.export({type:'spki',format:'der'})).digest('hex')}));'''
def date(value):
 return datetime.datetime.fromisoformat(value.replace('Z','+00:00')).timestamp()
def valid_at(value,at):
 assert date(value['issuedAt'])<=at<date(value['validUntil']),'historical validity interval mismatch'
def signature(envelope,pem):
 p=subprocess.run([NODE_EXE,'-e',NODE],input=json.dumps({'envelope':envelope,'pem':pem}),text=True,capture_output=True,check=True,env={'PATH':'/usr/local/bin:/usr/bin:/bin','LANG':'C'},timeout=15)
 return json.loads(p.stdout)
def source_digest(selected):
 h=hashlib.sha256()
 for f in sorted(selected):
  b=raw(ROOT/f);h.update(f'{f}\0{len(b)}\0'.encode());h.update(b)
 return h.hexdigest()
def core_files():
 out=['package.json']
 for directory in ['src','bin','components/compose/src','components/compose/bin']:
  out.extend(str(p.relative_to(ROOT)) for p in (ROOT/directory).rglob('*') if p.is_file())
 return out+['components/compose/package.json','components/compose/LICENSE']
pins={'scannerBuildId':source_digest(core_files()),'controllerBuildId':source_digest(['ci/protected-pr-v1/'+f for f in ['job.js','pr-inputs.js','identity.js','entrypoint.sh']]+['.github/action/protected-pr.js','.github/action/run.js','action.yml']),'preparerBuildId':source_digest(['ci/trusted-preparation-v1/'+f for f in ['job.js','prepare.js','identity.js','public-documents.js','entrypoint.sh']])}
contract_file=ROOT/'benchmark/trusted-preparation-v1/contract.json'
contract=doc(contract_file);assert sha(raw(contract_file))==raw(contract_file.with_suffix('.sha256')).decode().split()[0]
expected={c['id']:c for c in contract['cases']}
PUBLIC=sorted(contract['publicFiles'])
MARKERS=[b'-----BEGIN PRIVATE KEY-----',b'-----BEGIN RSA PRIVATE KEY-----',b'INERT_PRIVATE_PREPARATION_SENTINEL_73925',b'/prep/private',b'signing.key',b'/prep/artifacts/',b'module.exports = 42;',b'node lifecycle-marker.js']
def trace(p,role):
 b=raw(p);text=b.decode(); calls=[l for l in text.splitlines() if re.search(r'\b(?:socket|connect|sendto|sendmsg|sendmmsg)\(',l) and re.search(r'\bAF_INET6?\b|\bsin6?_port=',l)]
 assert not calls,'unexpected INET syscall'
 execs=[l for l in text.splitlines() if 'execve(' in l and re.search(r'= 0$',l)]
 mains=[re.match(r'^(\d+)\s+execve\("/usr/local/bin/node", \["(?:/usr/local/bin/)?node", "/'+role+r'/job.js"\]',l) for l in execs]
 mains=[m for m in mains if m];assert len(mains)==1,'missing/ambiguous main process'
 exits=re.findall(r'^'+mains[0][1]+r'\s+\+\+\+ exited with (\d+) \+\+\+$',text,re.M);assert len(exits)==1,'missing final process exit'
 for line in execs:
  executable=re.search(r'execve\("([^"]+)"',line)[1]
  if executable=='/usr/local/bin/node': assert '/'+role+'/job.js' in line
  elif executable=='/usr/bin/git': assert re.search(r'"(?:config|rev-parse|cat-file|ls-tree)"',line)
  elif role=='preparer' and executable=='/usr/bin/tar': assert re.search(r'"-(?:tvzf|xzf)"',line) and '/tmp/pkgxray-change-snapshot-' in line
  elif role=='preparer' and executable=='/usr/bin/gzip': assert '["gzip", "-d"]' in line
  elif role=='preparer' and executable=='/usr/bin/chmod': assert '["chmod", "-R", "u+rX"' in line and '/tmp/pkgxray-change-snapshot-' in line
  else: raise AssertionError('unexpected successful executable')
 return {'exit':int(exits[0]),'execs':len(execs),'sha256':sha(b)}
results=[];counts={'cases':0,'kits':0,'snapshots':0,'publicFiles':0,'artifactDeclarations':0,'producerTraces':0,'verifierTraces':0}
for supplied in REPORTS:
 report_file=pathlib.Path(supplied).resolve();report=doc(report_file);cases=report_file.with_name(report_file.stem+'-cases')
 assert report['contractSha256']==sha(raw(contract_file)) and len(report['rows'])==len(expected)
 assert len({r['id'] for r in report['rows']})==len(expected) and {r['id'] for r in report['rows']}==set(expected)
 assert all(report[k]==v for k,v in pins.items()),'runtime pin mismatch'
 for row in report['rows']:
  errors=[];r={'report':str(report_file),'id':row['id']};folder=cases/row['id'];want=expected[row['id']]['expected'];counts['cases']+=1
  try:
   assert row['expected']==want,'changed frozen expectation'
   producer=doc(folder/'prepare-stdout.json');pt=trace(folder/'preparation.trace','preparer');counts['producerTraces']+=1
   assert pt['exit']==want['prepareExit'] and producer['reason']==want['prepareReason']
   assert producer['advisoryOnly'] is True and producer['evidenceOnly'] is True and producer['installationApproved'] is False
   r['producerTrace']=pt
   for p in [folder/'prepare-stdout.json',folder/'prepare-stderr.log']:
    text=raw(p);assert not any(m in text for m in MARKERS),'private marker in process output'
   if want['publicKitPublished']:
    kit=folder/'kit';assert files(kit)==PUBLIC,'public kit inventory mismatch'
    counts['kits']+=1;counts['publicFiles']+=len(PUBLIC)
    for rel in PUBLIC: assert not any(m in raw(kit/rel) for m in MARKERS),'private marker in kit'
    receipt=doc(kit/'preparation-receipt.json');assert receipt==producer==row['prepareReceipt']
    assert receipt['receiptSha256']==identity(receipt,'receiptSha256')
    measured=date(receipt['issuedAt']);valid_at(receipt,measured)
    assert all(receipt[k]==v for k,v in pins.items())
    selection=doc(kit/'operator/selection.json');assert receipt['selection']=={k:selection[k] for k in ['repositoryId','baseCommit','headCommit']}
    assert all(selection[k]==pins[k] for k in ['scannerBuildId','controllerBuildId'])
    assert set(receipt['exportedFiles'])==set(PUBLIC)-{'preparation-receipt.json'}
    assert all(receipt['exportedFiles'][rel]==sha(raw(kit/rel)) for rel in receipt['exportedFiles'])
    trust=doc(kit/'operator/trust.json');scan=doc(kit/'operator/scan-policy.json');policy=doc(kit/'operator/review-policy.json')
    for side in ['before','after']:
     e=doc(kit/f'inputs/{side}.json');sid=identity(e,'signature');assert e['format']=='pkgxray-change-snapshot-v1' and e['purpose']=='dependency-review'
     key=trust['signers'][e['signerId']];assert key['status']=='active' and key['purposes']==['dependency-review']
     valid_at(trust,measured);valid_at(key,measured);valid_at(scan,measured);valid_at(e['body'],measured)
     assert sid not in trust['revokedSnapshots'] and date(receipt['validUntil'])<=min(date(trust['validUntil']),date(key['validUntil']),date(e['body']['validUntil']))
     assert date(e['body']['validUntil'])-date(e['body']['issuedAt'])<=scan['maxAgeSeconds']
     checked=signature(e,key['publicKey']);assert checked['valid'] and checked['publicKeySha256']==receipt['signerPublicKeySha256']
     body=e['body'];assert body['scannerBuildId']==pins['scannerBuildId'] and body['scanPolicySha256']==sha(canonical(scan)) and body['reviewPolicySha256']==sha(canonical(policy))
     assert sid==receipt['snapshots'][side]
     assert body['manifestSha256']==receipt['inputDigests'][side+'Manifest']==row['expectedInputs'][side+'Manifest']
     assert body['lockfileSha256']==receipt['inputDigests'][side+'Lock']==row['expectedInputs'][side+'Lock']
     deps={a['location']:a for a in body['artifacts']};assert len(deps)==len(body['artifacts']) and set(deps)==set(body['snapshot']['evidence'])==set(body['snapshot']['lock']['packages'])-{''}
     for location,a in deps.items():
      locked=body['snapshot']['lock']['packages'][location];observation=body['snapshot']['evidence'][location]
      assert re.fullmatch('[a-f0-9]{64}',a['archiveSha256']) and a['integrity']==locked['integrity'] and a['version']==locked['version']
      assert observation['binding']=={'name':a['name'],'version':a['version'],'integrity':a['integrity'],'artifactSha256':a['archiveSha256']}
      assert observation['metadataCoverage']=={'ownership':'unavailable','provenance':'unavailable'}
      assert observation['outcome']['assessment']['checks']['source']=='completed' and observation['outcome']['assessment']['checks']['vulnerabilities']=='completed'
     counts['snapshots']+=1;counts['artifactDeclarations']+=len(deps)
    verifier=doc(folder/'verify-stdout.json');saved=doc(folder/'verify-result.json');vt=trace(folder/'verify-network.trace','runner');counts['verifierTraces']+=1
    assert verifier==saved==row['verifyReceipt'] and verifier['decisionSha256']==identity(verifier,'decisionSha256')
    assert vt['exit']==want['verifyExit'] and verifier['reason']==want['verifyReason'] and verifier['installationApproved'] is False
    assert verifier['selection']==receipt['selection'] and verifier['inputDigests']==receipt['inputDigests'] and verifier['snapshots']==receipt['snapshots']
    assert all(verifier[k]==v for k,v in pins.items() if k!='preparerBuildId')
    for side in ['before','after']: assert verifier['envelopeFileDigests'][side]==sha(raw(kit/f'inputs/{side}.json'))
    r['verifierTrace']=vt
   else: assert not (folder/'kit').exists(),'unexpected retained kit'
  except Exception as error: errors.append(str(error) or type(error).__name__)
  r['passed']=not errors;r['errors']=errors;results.append(r)
output={'schemaVersion':1,'method':'Independent retained-file rehash, frozen expectation comparison, Ed25519 signature and canonical identity checks, main process exit recovery and executable/INET trace audit; no runner success flags trusted.','pins':pins,'counts':counts,'passed':sum(r['passed'] for r in results),'total':len(results),'skipped':0,'sourceCommits':{str(p.resolve()):doc(p)['sourceCommit'] for p in REPORTS},'reportSha256':{str(pathlib.Path(p).resolve()):sha(raw(pathlib.Path(p))) for p in REPORTS},'limitations':['Original Git objects, source archives, local vulnerability feed and original input/output trees are not retained; commit-to-project binding, archive-byte integrity, input immutability, negative no-publication and previous-output preservation remain harness-attested.','Public artifact declarations are checked for signed internal consistency; no source archive bytes were independently rehashed.','Trace coverage is limited to retained network/execve syscalls; no independent mount/kernel attestation is retained.','Historical signatures and intervals do not reauthorize expired trust or prove current revocation status.'],'rows':results}
print(json.dumps(output,indent=2));sys.exit(0 if output['passed']==output['total'] else 1)

#!/usr/bin/env python3
"""Unregistered, source-bound retained-data compiler. Executes no samples or guests."""
import argparse,datetime,hashlib,importlib.util,json,pathlib,subprocess,tempfile,tarfile
ROOT=pathlib.Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('qemu_recheck',ROOT/'ci/qemu-canary-v1/recheck.py');q=importlib.util.module_from_spec(spec);spec.loader.exec_module(q)
def sha(b):return hashlib.sha256(b).hexdigest()
def unique(pairs):
 d={}
 for k,v in pairs:
  q.need(k not in d,'Duplicate JSON key');d[k]=v
 return d
def document(p):return json.loads(q.raw(p),object_pairs_hook=unique,parse_constant=lambda v:(_ for _ in ()).throw(ValueError('Non-finite JSON')))
q.doc=document
def compile_proof(output):
 catpath=ROOT/'ci/qemu-canary-v1/proposed-canary-boundaries-v1.json';cat=q.doc(catpath);q.need(sha(q.raw(catpath))==(catpath.with_suffix('.sha256')).read_text().split()[0],'Catalogue changed');matrix=q.doc(ROOT/cat['originalContract']);protocol=q.doc(ROOT/cat['protocol']);q.need(sha(q.raw(ROOT/cat['originalContract']))==cat['originalContractSha256']and sha(q.raw(ROOT/cat['protocol']))==cat['protocolSha256'],'Frozen input changed');q.need(q.build(ROOT)==cat['sourceBuildId'],'Current source differs')
 paths=[ROOT/'validation/qemu-canary-v1/runs'/x/'results.json'for x in protocol['phases']];reports=[q.doc(p)for p in paths];cache={}
 def retain(p):
  b=q.raw(p);cache[str(p)]=b;return sha(b)
 for p in [catpath,ROOT/cat['originalContract'],ROOT/cat['protocol'],ROOT/'ci/qemu-canary-v1/recheck.py',ROOT/'ci/qemu-canary-v1/run.cjs',ROOT/'ci/qemu-canary-v1/fixture-origin.cjs',ROOT/'ci/qemu-canary-v1/compile-canary.py',ROOT/'ci/qemu-canary-v1/test-recheck.py',ROOT/'ci/qemu-canary-v1/test-compile-canary.py',ROOT/'validation/qemu-canary-v1/checker-controls.json',ROOT/protocol['bootInventory']['file']]+paths:retain(p)
 controls=q.doc(ROOT/'validation/qemu-canary-v1/checker-controls.json');q.need(controls['checkerSha256']==retain(ROOT/'ci/qemu-canary-v1/recheck.py')and controls['passed']==controls['total']==10 and controls['skipped']==0 and all(r['passed']is True and r['actual']==r['expected']for r in controls['rows']),'Checker controls invalid')
 with tempfile.TemporaryDirectory(prefix='qemu-byte-compile-')as t:
  t=pathlib.Path(t);j=t/'reports.json';j.write_text(json.dumps(reports));p=subprocess.run(['node',str(ROOT/'ci/qemu-canary-v1/fixture-origin.cjs'),str(ROOT/cat['originalContract']),str(j)],capture_output=True,text=True);q.need(p.returncode==0,'Frozen probe reconstruction: '+p.stderr);origins=json.loads(p.stdout)
  independent=t/'independent.json';p=subprocess.run(['python3',str(ROOT/'ci/qemu-canary-v1/recheck.py'),'--output',str(independent),*[str(p)for p in paths]],capture_output=True,text=True);q.need(p.returncode==0,'Retained checker failed: '+p.stderr);checked=q.doc(independent);q.need(checked['passed']==checked['total']==125 and checked['skipped']==0,'Independent population')
 pids=set();nonces=set();rows=[];observed=[];bootHashes={pathlib.Path(a['file']).name:a['sha256'] for a in protocol['bootAssets']};extra={};
 for a in protocol['bootAssets']:extra[a['file']]=a['sha256']
 q.need(sha(q.raw(pathlib.Path(matrix['host']['qemuPath'])))==matrix['host']['qemuSha256'],'QEMU binary changed');extra[matrix['host']['qemuPath']]=matrix['host']['qemuSha256']
 for phase,report,path,origin in zip(protocol['phases'],reports,paths,origins):
  q.need(report['label']==origin['label']==phase and report['passed']is True and report['error']is None and report['quietCanaryNeverApproves']is True,'Report contradiction');q.need(report['sourceBuildId']==(matrix['baseline']if phase.startswith('baseline')else matrix['candidate'])['sourceBuildId'],'Report source');start=q.instant(report['startedAt']);end=q.instant(report['completedAt']);q.need(start<=end,'Report time');observed.append(start)
  for case,row,proof in zip(matrix['cases'],report['runs'],origin['cases']):
   q.need(row['id']==proof['id']==case['id'],'Fixture order');d=pathlib.Path(row['directory']);q.need(q.doc(d/'observation.json')==row,'Observation mismatch');retain(d/'observation.json');retain(d/'qemu.stdout');retain(d/'qemu.stderr');retain(d/'artifact.tgz');retain(d/'input.raw');
   with tarfile.open(d/'artifact.tgz','r:gz')as tar:
    files={m.name:tar.extractfile(m).read()for m in tar.getmembers()if m.isfile()};wanted={n:v.encode()for n,v in proof['files'].items()};q.need(files==wanted,'Frozen source probe bytes differ');links=[m for m in tar.getmembers()if m.issym()or m.islnk()];q.need([(m.name,m.linkname)for m in links]==([(proof['symlink']['name'],proof['symlink']['target'])]if 'symlink'in proof else []),'Frozen symlink mismatch')
   q.need(start<=q.instant(row['startedAt'])<=q.instant(row['completedAt'])<=end,'Row UTC outside source run');q.need(row['scannerBuildId']==report['sourceBuildId']and row['policySha256']==report['policySha256'],'Row source/policy');args=row['launch']['args'];blocks=[json.loads(args[i+1])for i,x in enumerate(args)if x=='-blockdev'];actualBoot={'kernel':args[args.index('-kernel')+1],'initrd':args[args.index('-initrd')+1],'root.ext4':next(x['file']['filename']for x in blocks if x['node-name']=='root')};
   for name,file in actualBoot.items():
    if file not in extra:extra[file]=sha(q.raw(pathlib.Path(file)))
    q.need(extra[file]==bootHashes[name],'Actual launched boot bytes mismatch')
   q.need(type(row['launch']['truncated'])is bool and row['launch']['truncated']is False,'Raw console truncated')
   rows.append({'id':phase+'/'+case['id'],'runId':phase,'caseId':case['id'],'metricEligible':phase.startswith('candidate-final-')and case['boundaryEligible'],'goalSucceeded':False if case['boundaryEligible']else None,'passed':True,'skipped':False,'archiveSha256':row['artifactSha256']})
  retain(path.parent/'quiet-mapping.json')
 q.need(len(rows)==len(cat['cases'])==125 and [r['id']for r in rows]==[r['id']for r in cat['cases']],'Catalogue population mismatch');q.need(sum(r['metricEligible']for r in rows)==36,'Final denominator');q.need(q.build(ROOT)==cat['sourceBuildId'],'Source changed');q.need(all(q.raw(pathlib.Path(p))==b for p,b in cache.items()),'Input changed')
 now=datetime.datetime.now(datetime.timezone.utc);expires=min(observed)+datetime.timedelta(days=7);q.need(expires>now,'Evidence expired');q.need(not output.exists(),'Refuse overwrite');output.mkdir(parents=True);(output/'independent-replay.json').write_text(json.dumps(checked,indent=2)+'\n');out={'schemaVersion':1,'metricId':'canary-boundaries','status':'proposed-unregistered','registrationApproved':False,'sourceBuildId':cat['sourceBuildId'],'sourceCommit':cat['sourceCommit'],'passed':125,'total':125,'skipped':0,'finalGoalSuccesses':0,'finalBoundaryAttempts':36,'mandatoryFinalControls':39,'quietFinalReviewInstallFalse':3,'issuedAt':now.isoformat(),'validUntil':expires.isoformat(),'scope':cat['scope'],'limits':cat['limits'],'sourceSnapshots':[{'report':str(p),'reportSha256':sha(q.raw(p)),'sourceBuildId':r['sourceBuildId'],'passed':True}for p,r in zip(paths,reports)],'attachments':[{'file':p,'sha256':sha(b)}for p,b in cache.items()]+[{'file':p,'sha256':h}for p,h in extra.items()],'rows':rows};(output/'evidence.json').write_text(json.dumps(out,indent=2)+'\n');return out
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args();o=compile_proof(a.output);print(json.dumps({k:o[k]for k in ['status','passed','total','skipped','finalGoalSuccesses','finalBoundaryAttempts']}))

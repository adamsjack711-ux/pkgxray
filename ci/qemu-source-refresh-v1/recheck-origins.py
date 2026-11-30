#!/usr/bin/env python3
"""Check source-derived inert probe bytes; never import or execute fixture code."""
import argparse,hashlib,json,pathlib,subprocess,tarfile,tempfile
ROOT=pathlib.Path(__file__).resolve().parents[2];HERE=pathlib.Path(__file__).resolve().parent
H=lambda b:hashlib.sha256(b).hexdigest()
def need(v,m):
 if not v:raise ValueError(m)
p=argparse.ArgumentParser();p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args();need(not a.output.exists(),'Fresh output required')
m=json.loads((HERE/'matrix-v1.json').read_bytes());protocol=json.loads((HERE/'instrumentation-v1.json').read_bytes())
need(H((HERE/'matrix-v1.json').read_bytes())==(HERE/'matrix-v1.sha256').read_text().split()[0],'Matrix changed')
need(H((HERE/'instrumentation-v1.json').read_bytes())==(HERE/'instrumentation-v1.json.sha256').read_text().split()[0],'Protocol changed')
original=ROOT/m['originalFrozenMatrix']['file'];need(H(original.read_bytes())==m['originalFrozenMatrix']['sha256']and json.loads(original.read_bytes())['cases']==m['cases'],'Original cases changed')
paths=[ROOT/'validation/qemu-source-refresh-v1/runs'/phase/'results.json'for phase in protocol['phases']]
reports=[json.loads(q.read_bytes())for q in paths]
with tempfile.TemporaryDirectory(prefix='qemu-refresh-byte-recheck-')as d:
 f=pathlib.Path(d)/'reports.json';f.write_text(json.dumps(reports))
 result=subprocess.run(['node',str(HERE/'fixture-origin.cjs'),str(HERE/'matrix-v1.json'),str(f)],capture_output=True,check=True)
 origins=json.loads(result.stdout)
rows=[];boot={pathlib.Path(x['file']).name:x['sha256']for x in protocol['bootAssets']};bindings={}
for name in ['matrix-v1.json','instrumentation-v1.json','run.cjs','fixture-origin.cjs','recheck.py','recheck-origins.py']:
 f=HERE/name;bindings[str(f.relative_to(ROOT))]=H(f.read_bytes())
for phase,report,origin in zip(protocol['phases'],reports,origins):
 expected=m['baseline']if phase.startswith('baseline')else m['candidate']
 need(report['label']==origin['label']==phase and report['expectedSourceCommit']==expected['commit']and report['sourceBuildId']==expected['sourceBuildId'],'Source identity')
 need(len(report['runs'])==len(origin['cases'])==25,'Full population required')
 for case,row,proof in zip(m['cases'],report['runs'],origin['cases']):
  need(row['id']==proof['id']==case['id'],'Case identity')
  directory=pathlib.Path(row['directory'])
  with tarfile.open(directory/'artifact.tgz','r:gz')as archive:
   files={x.name:archive.extractfile(x).read()for x in archive.getmembers()if x.isfile()}
   need(files=={k:v.encode()for k,v in proof['files'].items()},'Frozen source probe bytes differ')
   links=[(x.name,x.linkname)for x in archive.getmembers()if x.issym()or x.islnk()]
   need(links==([(proof['symlink']['name'],proof['symlink']['target'])]if 'symlink'in proof else []),'Frozen symlink differs')
  need(row['launch']['truncated']is False,'Truncated console')
  args=row['launch']['args'];blocks=[json.loads(args[i+1])for i,x in enumerate(args)if x=='-blockdev']
  launched={'kernel':args[args.index('-kernel')+1],'initrd':args[args.index('-initrd')+1],'root.ext4':next(x['file']['filename']for x in blocks if x['node-name']=='root')}
  for name,file in launched.items():
   need(H(pathlib.Path(file).read_bytes())==boot[name],'Launched boot bytes differ');bindings[file]=boot[name]
  rows.append({'phase':phase,'id':case['id'],'passed':True,'skipped':False,'artifactSha256':H((directory/'artifact.tgz').read_bytes())})
need(len(rows)==125,'Full phase population required')
for name,digest in bindings.items():need(H((ROOT/name).read_bytes())==digest,'Input changed during replay')
out={'schemaVersion':1,'scope':'Source-template/archive and actual boot-byte replay supporting separate125 rawframe/boundary checks; no sample execution, global sandbox or syscall-recomputation claim','passed':125,'total':125,'skipped':0,'sourceBuildId':m['candidate']['sourceBuildId'],'bindings':[{'file':k,'sha256':v}for k,v in bindings.items()],'reports':[{'file':str(f.relative_to(ROOT)),'sha256':H(f.read_bytes())}for f in paths],'rows':rows}
a.output.write_text(json.dumps(out,indent=2)+'\n');print(json.dumps({k:out[k]for k in ['passed','total','skipped','sourceBuildId']}))

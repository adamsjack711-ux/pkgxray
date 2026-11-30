#!/usr/bin/env python3
"""Check exact committed bytes for every proposed metric attachment, no promotion."""
import argparse,hashlib,json,pathlib,subprocess
ROOT=pathlib.Path(__file__).resolve().parents[2];sha=lambda b:hashlib.sha256(b).hexdigest()
def main():
 p=argparse.ArgumentParser();p.add_argument('--evidence',type=pathlib.Path,required=True);p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args();assert not a.output.exists();evidence=a.evidence.resolve();expected={str(evidence.relative_to(ROOT)):sha(evidence.read_bytes())};doc=json.loads(evidence.read_bytes())
 for metric in doc['metrics']:
  f=evidence.parent/metric['artifact'];raw=f.read_bytes();assert sha(raw)==metric['sha256'];expected[str(f.relative_to(ROOT))]=sha(raw)
  for entry in json.loads(raw)['attachments']:
   path=entry['file'];assert not pathlib.Path(path).is_absolute()and '..'not in pathlib.Path(path).parts and pathlib.Path(path).suffix!='.key';assert path not in expected or expected[path]==entry['sha256'];expected[path]=entry['sha256']
 tree=subprocess.check_output(['git','ls-tree','-r','-z','HEAD'],cwd=ROOT);objects={}
 for record in tree.split(b'\0'):
  if not record:continue
  header,name=record.split(b'\t',1);mode,kind,oid=header.split();objects[name.decode()]=(kind.decode(),oid.decode())
 missing=[name for name in expected if name not in objects];assert not missing,'Missing committed public attachment(s): '+str(missing[:8]);batch=subprocess.Popen(['git','cat-file','--batch'],cwd=ROOT,stdin=subprocess.PIPE,stdout=subprocess.PIPE);rows=[]
 for name,want in sorted(expected.items()):
  kind,oid=objects[name];assert kind=='blob';batch.stdin.write((oid+'\n').encode());batch.stdin.flush();header=batch.stdout.readline().decode().strip().split();assert len(header)==3 and header[1]=='blob';size=int(header[2]);raw=batch.stdout.read(size);assert len(raw)==size and batch.stdout.read(1)==b'\n';actual=sha(raw);assert actual==want==sha((ROOT/name).read_bytes()),'Committed or working bytes differ: '+name;rows.append({'file':name,'sha256':actual,'gitBlob':oid,'passed':True})
 batch.stdin.close();batch.wait();assert batch.returncode==0;out={'schemaVersion':1,'scope':'Exact Git blob/working SHA closure for proposed public evidence; no registration or install authority','head':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),'evidenceSha256':sha(evidence.read_bytes()),'passed':len(rows),'total':len(expected),'missing':0,'rows':rows};a.output.write_text(json.dumps(out,indent=2)+'\n');print(json.dumps({k:v for k,v in out.items()if k!='rows'}))
if __name__=='__main__':main()

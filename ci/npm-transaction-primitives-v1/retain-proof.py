#!/usr/bin/env python3
"""Serialize owned inert test trees without following links; no replay or cleanup."""
import argparse, hashlib, json, os, pathlib, stat
p=argparse.ArgumentParser();p.add_argument('--output',required=True);p.add_argument('reports',nargs='+');a=p.parse_args();out=pathlib.Path(a.output);out.mkdir();cas=out/'blobs';cas.mkdir();records=[];count=0;total=0
for report in a.reports:
 raw=pathlib.Path(report).read_bytes();d=json.loads(raw);root=pathlib.Path(d['root']) if 'root' in d else pathlib.Path(d['tool']['binary']).parent;assert root.is_absolute() and root.resolve()==root and root.is_dir();assert any(root.name.startswith(x)for x in ['transaction-full-','rollback-cuts-','generation-publish-','broker-preservation-']);entries=[]
 def walk(path,rel=''):
  global count,total
  s=path.lstat();count+=1;assert count<=150000
  e={'path':rel,'device':str(s.st_dev),'inode':str(s.st_ino),'mode':stat.S_IMODE(s.st_mode),'nlink':s.st_nlink}
  if stat.S_ISLNK(s.st_mode):e.update(type='symlink',linkText=os.readlink(path))
  elif stat.S_ISDIR(s.st_mode):
   e['type']='directory';entries.append(e)
   for n in sorted(os.listdir(path)):assert n not in ['.','..'];walk(path/n,n if not rel else rel+'/'+n)
   return
  elif stat.S_ISREG(s.st_mode):
   assert s.st_size<=8*1024*1024 # inert hardlink-negative fixtures are recorded as bytes/data only
   fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
   with os.fdopen(fd,'rb')as f:before=os.fstat(f.fileno());b=f.read(8*1024*1024+1);after=os.fstat(f.fileno())
   assert len(b)==s.st_size and (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns)==(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns)
   total+=len(b);assert total<=256*1024*1024
   digest=hashlib.sha256(b).hexdigest();target=cas/digest
   if target.exists():assert target.read_bytes()==b
   else:target.write_bytes(b)
   e.update(type='regular',bytes=len(b),sha256=digest,blob='blobs/'+digest)
  elif stat.S_ISFIFO(s.st_mode):e['type']='fifo-data-only'
  else:raise AssertionError('Unsupported test object')
  entries.append(e)
 walk(root)
 records.append({'report':str(pathlib.Path(report).resolve()),'reportSha256':hashlib.sha256(raw).hexdigest(),'root':str(root),'entries':entries})
(out/'manifest.json').write_text(json.dumps({'schemaVersion':1,'scope':'Literal public inert filesystem proof; links/FIFOs serialized as data, never materialized or traversed. Actual roots retained separately. No private keys.','fileCount':count,'regularBytes':total,'records':records},indent=2)+'\n');print(json.dumps({'objects':count,'regularBytes':total,'reports':len(records)}))

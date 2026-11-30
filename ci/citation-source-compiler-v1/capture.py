#!/usr/bin/env python3
"""Record exact public bytes returned to unchanged independent checker file reads."""
import argparse,gzip,hashlib,json,pathlib,runpy,sys,re,stat,io
ROOT=pathlib.Path(__file__).resolve().parents[2]
def main():
 p=argparse.ArgumentParser();p.add_argument('--inventory',type=pathlib.Path,required=True);p.add_argument('--payload-root',type=pathlib.Path,required=True);p.add_argument('command',nargs=argparse.REMAINDER);a=p.parse_args();cmd=a.command;cmd=cmd[1:]if cmd and cmd[0]=='--'else cmd;assert cmd and not a.inventory.exists()
 original_bytes=pathlib.Path.read_bytes;original_text=pathlib.Path.read_text;seen={};a.payload_root.mkdir(parents=True,exist_ok=True)
 def record(path,data):
  path=path.resolve();assert path.is_file()and path.suffix!='.key','Unexpected private/non-file read';assert len(data)<=32*1024*1024,'Read budget';assert not re.search(rb'-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----\s+[A-Za-z0-9+/=\s]{32,}-----END (?:[A-Z]+ )?PRIVATE KEY-----',data),'Private material cannot be retained'
  digest=hashlib.sha256(data).hexdigest();key=str(path);assert key not in seen or seen[key]['rawSha256']==digest,'Read changed during checker'
  compressed=gzip.compress(data,mtime=0);destination=a.payload_root/(digest+'.gz')
  if not destination.exists():destination.write_bytes(compressed)
  else:assert original_bytes(destination)==compressed,'Payload collision'
  seen[key]={'original':key,'file':str(destination.resolve().relative_to(ROOT)),'rawSha256':digest,'rawBytes':len(data),'sha256':hashlib.sha256(compressed).hexdigest(),'codec':'gzip'}
 def check(path):
  path=path.absolute();assert path.suffix!='.key'and all(not p.is_symlink()for p in [path,*path.parents]),'Private/symlinked read';st=path.lstat();assert stat.S_ISREG(st.st_mode)and st.st_size<=32*1024*1024,'Read budget/type'
 def read_bytes(path):
  check(path);data=original_bytes(path);record(path,data);return data
 def read_text(path,encoding=None,errors=None,newline=None):
  check(path);data=original_bytes(path);record(path,data)
  with io.TextIOWrapper(io.BytesIO(data),encoding=io.text_encoding(encoding),errors=errors,newline=newline)as stream:return stream.read()
 pathlib.Path.read_bytes=read_bytes;pathlib.Path.read_text=read_text;old=sys.argv;sys.argv=cmd;exit_code=0
 try:runpy.run_path(cmd[0],run_name='__main__')
 except SystemExit as error:exit_code=error.code or 0
 finally:pathlib.Path.read_bytes=original_bytes;pathlib.Path.read_text=original_text;sys.argv=old
 a.inventory.parent.mkdir(parents=True,exist_ok=True);a.inventory.write_text(json.dumps({'schemaVersion':1,'method':'Exact bytes returned by Path.read_bytes/read_text during unchanged checker; submitted code never executed','command':cmd,'exit':exit_code,'files':[seen[k]for k in sorted(seen)]},indent=2)+'\n');return exit_code
if __name__=='__main__':raise SystemExit(main())

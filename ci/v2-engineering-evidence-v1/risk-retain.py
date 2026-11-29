#!/usr/bin/env python3
"""Retain generated inert inputs/public outputs after the runner removes private keys.
This inventories bytes; it does not independently establish verdict correctness.
"""
import argparse,hashlib,json,pathlib,shutil,stat
p=argparse.ArgumentParser();p.add_argument('report',type=pathlib.Path);p.add_argument('destination',type=pathlib.Path);a=p.parse_args()
doc=json.loads(a.report.read_bytes());root=pathlib.Path(doc['workRoot']);assert not a.destination.exists()
files=[]
for path in sorted(root.rglob('*')):
 assert not path.is_symlink(),'Unexpected symlink'
 if path.is_dir():continue
 assert stat.S_ISREG(path.stat().st_mode) and not path.name.endswith('.key'),'Unexpected file/key retained'
 data=path.read_bytes();assert b'-----BEGIN PRIVATE KEY-----'not in data and b'-----BEGIN RSA PRIVATE KEY-----'not in data,'Private key marker'
 files.append({'path':path.relative_to(root).as_posix(),'sha256':hashlib.sha256(data).hexdigest(),'bytes':len(data)})
shutil.copytree(root,a.destination)
report={'schemaVersion':1,'inputReport':str(a.report),'inputReportSha256':hashlib.sha256(a.report.read_bytes()).hexdigest(),'retainedRoot':str(a.destination),'originalWorkRoot':str(root),'scannerBuildId':doc['scannerBuildId'],'privateKeysAbsent':True,'files':files,'limits':'Synthetic fixture inputs include inert archive/source by design; no private signing keys; this inventory is not independent verdict validation.'}
a.destination.with_suffix('.inventory.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps({'files':len(files),'report':str(a.report),'retained':str(a.destination)}))

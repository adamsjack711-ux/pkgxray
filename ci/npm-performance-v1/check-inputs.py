#!/usr/bin/env python3
"""Check exact inert archive inventory without importing generator or scanner."""
import argparse,base64,hashlib,json,pathlib,tarfile
p=argparse.ArgumentParser();p.add_argument('directory',type=pathlib.Path);a=p.parse_args();d=a.directory
sha=lambda b:hashlib.sha256(b).hexdigest();raw=(d/'inventory.json').read_bytes();inventory=json.loads(raw)
manifest=json.loads((d/'project/package.json').read_bytes());lock=json.loads((d/'project/package-lock.json').read_bytes())
assert sha((d/'project/package.json').read_bytes())==inventory['manifestSha256']and sha((d/'project/package-lock.json').read_bytes())==inventory['lockfileSha256']
assert lock['lockfileVersion']==3 and lock['packages']['']==manifest
marker='require("node:fs").writeFileSync("/work/LIFECYCLE-RAN", "inert lifecycle marker\\n");\n'
assert set(manifest)=={'name','version','dependencies','scripts'}and manifest['scripts']=={'preinstall':'node -e '+json.dumps(marker)}
parents={f'px-perf-parent-{i:02}'for i in range(10)};leaves={f'px-perf-leaf-{i:02}-{j}'for i in range(10)for j in range(9)}
assert set(manifest['dependencies'])==parents and all(v=='1.0.0'for v in manifest['dependencies'].values())
assert len(inventory['packages'])==100 and set(p['name']for p in inventory['packages'])==parents|leaves
assert set(lock['packages'])=={''}|{'node_modules/'+n for n in parents|leaves}
files=0;archives=0;total=0;uncompressed=0
for item in inventory['packages']:
 file=d/item['archive'];assert file.is_file()and not file.is_symlink();data=file.read_bytes();assert sha(data)==item['archiveSha256']and len(data)==item['archiveBytes']
 assert 'sha512-'+base64.b64encode(hashlib.sha512(data).digest()).decode()==item['integrity'];entry=lock['packages'][item['location']]
 assert entry['resolved']==item['resolved']and entry['integrity']==item['integrity']and entry['version']=='1.0.0'and entry['hasInstallScript']is True
 with tarfile.open(file,'r:gz')as archive:
  members=archive.getmembers();assert len(members)==5 and all(m.isfile()and m.uid==m.gid==m.mtime==0 and m.mode==0o644 for m in members)
  assert {m.name for m in members}=={'package/'+n for n in ['package.json','index.js','README.md','data.json','lifecycle-marker.js']}
  content={m.name.removeprefix('package/'):archive.extractfile(m).read()for m in members}
 assert {f:{'sha256':sha(b),'bytes':len(b)}for f,b in content.items()}==item['files']
 package=json.loads(content['package.json']);name=item['name'];assert package['name']==name and package['version']=='1.0.0'and package['license']=='MIT'and package['scripts']=={'postinstall':'node lifecycle-marker.js'}
 assert set(package)=={'name','version','license','main','scripts'}|({'dependencies'}if name in parents else set())and package['main']=='index.js'
 expected={}if name in leaves else{f'px-perf-leaf-{int(name.rsplit("-",1)[1]):02}-{j}':'1.0.0'for j in range(9)}
 assert package.get('dependencies',{})==entry.get('dependencies',{})==expected
 assert content['lifecycle-marker.js']==b'require("node:fs").writeFileSync("/work/LIFECYCLE-RAN", "inert lifecycle marker\\n");\n'
 assert content['index.js']==('module.exports = Object.freeze({id: '+json.dumps(name)+', value: 42});\n').encode()
 assert len(content['README.md'])==2049 and set(content['README.md'].strip())<=set(b'0123456789abcdef')
 assert len(json.loads(content['data.json']))==8192 and set(json.loads(content['data.json']))<=set('0123456789abcdef')
 archives+=1;files+=len(content);total+=len(data);uncompressed+=sum(map(len,content.values()))
assert total==inventory['totalArchiveBytes']and uncompressed==inventory['totalUncompressedFileBytes']and files==inventory['totalPackageFiles']==500
print(json.dumps({'scope':'Independent inert fixture input/inventory check only; no scanner accuracy, approval or timing claim','inventorySha256':sha(raw),'archives':archives,'archiveBytes':total,'files':files,'uncompressedFileBytes':uncompressed,'graphLocations':100,'direct':10,'transitive':90,'skipped':0},indent=2))

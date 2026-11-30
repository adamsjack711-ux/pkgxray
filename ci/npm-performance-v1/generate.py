#!/usr/bin/env python3
"""Generate inert, deterministic artifacts only. Never scans or executes packages."""
import argparse,base64,gzip,hashlib,io,json,pathlib,tarfile
ROOT=pathlib.Path(__file__).resolve().parents[2]
def sha(b):return hashlib.sha256(b).hexdigest()
def encoded(value):return (json.dumps(value,sort_keys=True,separators=(',',':'))+'\n').encode()
def hexes(name,kind,size):
    out='';counter=0
    while len(out)<size:
        seed=f'{name}:{counter}'if kind=='readme'else f'{name}:data:{counter}'
        out+=sha(seed.encode());counter+=1
    return out[:size]
def generate(destination):
    if destination.exists()or destination.is_symlink():raise ValueError('Refuse existing output')
    workload=ROOT/'ci/npm-performance-v1/workload-v1.json';raw=workload.read_bytes()
    if sha(raw)!=(pathlib.Path(str(workload)+'.sha256').read_text().split()[0]):raise ValueError('Workload digest changed')
    destination.mkdir(parents=True);registry=destination/'registry';registry.mkdir();project=destination/'project';project.mkdir()
    marker='require("node:fs").writeFileSync("/work/LIFECYCLE-RAN", "inert lifecycle marker\\n");\n'
    parents=[f'px-perf-parent-{i:02}'for i in range(10)]
    leaves={p:[f'px-perf-leaf-{i:02}-{j}'for j in range(9)]for i,p in enumerate(parents)}
    manifest={'name':'px-perf-project','version':'1.0.0','dependencies':{p:'1.0.0'for p in parents},'scripts':{'preinstall':'node -e '+json.dumps(marker)}}
    lock={'name':manifest['name'],'version':manifest['version'],'lockfileVersion':3,'packages':{'':manifest}}
    packages={};inventory=[]
    for name in sorted(parents+[n for values in leaves.values()for n in values]):
        deps={n:'1.0.0'for n in leaves.get(name,[])}
        package={'name':name,'version':'1.0.0','license':'MIT','main':'index.js','scripts':{'postinstall':'node lifecycle-marker.js'},**({'dependencies':deps}if deps else{})}
        files={'package.json':encoded(package),'index.js':('module.exports = Object.freeze({id: '+json.dumps(name)+', value: 42});\n').encode(),'README.md':(hexes(name,'readme',2048)+'\n').encode(),'data.json':encoded(hexes(name,'data',8192)),'lifecycle-marker.js':marker.encode()}
        tarbytes=io.BytesIO()
        with tarfile.open(fileobj=tarbytes,mode='w',format=tarfile.USTAR_FORMAT)as archive:
            for file,data in sorted(files.items()):
                info=tarfile.TarInfo('package/'+file);info.size=len(data);info.mode=0o644;info.uid=info.gid=info.mtime=0;info.uname=info.gname='';archive.addfile(info,io.BytesIO(data))
        zipped=io.BytesIO()
        with gzip.GzipFile(filename='',mode='wb',fileobj=zipped,compresslevel=9,mtime=0)as writer:writer.write(tarbytes.getvalue())
        data=zipped.getvalue();archiveFile=registry/(name+'.tgz');archiveFile.write_bytes(data)
        sri='sha512-'+base64.b64encode(hashlib.sha512(data).digest()).decode();url=f'https://registry.fixture:8443/{name}/-/{name}-1.0.0.tgz'
        lock['packages']['node_modules/'+name]={'version':'1.0.0','resolved':url,'integrity':sri,'hasInstallScript':True,**({'dependencies':deps}if deps else{})}
        packages[name]={'name':name,'version':'1.0.0','dist':{'tarball':url,'integrity':sri},'dependencies':deps}
        inventory.append({'location':'node_modules/'+name,'name':name,'version':'1.0.0','archive':archiveFile.relative_to(destination).as_posix(),'resolved':url,'integrity':sri,'archiveSha256':sha(data),'archiveBytes':len(data),'uncompressedFileBytes':sum(map(len,files.values())),'files':{f:{'sha256':sha(b),'bytes':len(b)}for f,b in sorted(files.items())}})
    (project/'package.json').write_bytes(encoded(manifest));(project/'package-lock.json').write_bytes(encoded(lock));(registry/'packages.json').write_bytes(encoded(packages))
    result={'schemaVersion':1,'workloadSha256':sha(raw),'generatorSha256':sha(pathlib.Path(__file__).read_bytes()),'scope':'Frozen-input generation only, no scanner approval or timing result','dependencyCount':len(inventory),'directDependencyCount':len(parents),'transitiveDependencyCount':90,'manifestSha256':sha(encoded(manifest)),'lockfileSha256':sha(encoded(lock)),'totalArchiveBytes':sum(r['archiveBytes']for r in inventory),'totalUncompressedFileBytes':sum(r['uncompressedFileBytes']for r in inventory),'totalPackageFiles':sum(len(r['files'])for r in inventory),'packages':inventory}
    (destination/'inventory.json').write_bytes(encoded(result));return result
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('output',type=pathlib.Path);a=p.parse_args();result=generate(a.output);print(json.dumps({k:v for k,v in result.items()if k!='packages'},indent=2))

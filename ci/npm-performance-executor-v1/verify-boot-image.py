#!/usr/bin/env python3
"""Read-only checksum/GPT/UEFI inspection of existing public Colima cache; never boots/mounts."""
import argparse,datetime,gzip,hashlib,json,pathlib,struct,uuid,zlib
CACHE=pathlib.Path('/Users/jackadamslovell/Library/Caches/colima/caches/b0992ab88f5a3c0c436bbb3065c01466f20dc1dd0eb0a60299d410176f21a1c3')
ROOT=pathlib.Path(__file__).resolve().parents[2]
def need(x,m):
 if not x:raise ValueError(m)
def main():
 p=argparse.ArgumentParser();p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args();base=ROOT/'validation/npm-performance-executor-v1';table=(base/'official-colima-v0.10.3-images.txt').read_bytes();line=next(x for x in table.decode().splitlines()if x.startswith('arm64 docker '));arch,runtime,url,expected512,*_=line.split();published=(base/'official-arm64-docker.raw.gz.sha512sum').read_bytes();need(hashlib.sha256(published).hexdigest()=='f7642be1ae2967d465242ab973028c375104f92117f5213353f358301f3665db','Official checksum asset SHA256 mismatch');need(published.decode().split()[0]==expected512,'Official checksum differs from version-tagged embedded table');need(hashlib.sha256(url.encode()).hexdigest()==CACHE.name,'Cache URL-key identity mismatch');binary=pathlib.Path('/opt/homebrew/Cellar/colima/0.10.3/bin/colima').read_bytes();need(url.encode()in binary and expected512.encode()in binary,'Installed Colima binary lacks exact embedded URL/checksum');compressed={name:hashlib.new(name)for name in['sha256','sha512']};compressedSize=0
 with CACHE.open('rb')as f:
  while chunk:=f.read(8*1024*1024):
   compressedSize+=len(chunk)
   for h in compressed.values():h.update(chunk)
 need(compressed['sha512'].hexdigest()==expected512 and compressed['sha256'].hexdigest()=='1fc0354f4f99734ce3886628cc7af8b0437c1a1d391b126bd09cba0df35ee53f','Compressed image mismatch')
 raw={name:hashlib.new(name)for name in['sha256','sha512']};size=0;prefix=b'';sample=bytearray();combined={name:hashlib.new(name)for name in['sha256','sha512']}
 class HashedInput:
  def __init__(self,f):self.f=f
  def read(self,n=-1):
   chunk=self.f.read(n)
   for h in combined.values():h.update(chunk)
   return chunk
 with CACHE.open('rb')as original,gzip.GzipFile(fileobj=HashedInput(original),mode='rb')as f:
  while chunk:=f.read(8*1024*1024):
   if not prefix:prefix=chunk[:65536]
   if len(sample)<128*1024**2:sample.extend(chunk[:128*1024**2-len(sample)])
   size+=len(chunk);need(size<=8*1024**3,'Decompression budget')
   for h in raw.values():h.update(chunk)
 need(all(combined[name].hexdigest()==compressed[name].hexdigest()for name in combined),'Raw stream not derived from validated compressed bytes')
 need(prefix[510:512]==b'\x55\xaa'and prefix[512:520]==b'EFI PART','Not raw GPT disk image');header=bytearray(prefix[512:1024]);headerSize=struct.unpack_from('<I',header,12)[0];expectedCRC=struct.unpack_from('<I',header,16)[0];header[16:20]=b'\0'*4;need(zlib.crc32(header[:headerSize])&0xffffffff==expectedCRC,'GPT header CRC mismatch');lba,count,entrySize,entryCRC=struct.unpack_from('<QIII',prefix,512+72);entries=prefix[lba*512:lba*512+count*entrySize];need(len(entries)==count*entrySize and zlib.crc32(entries)&0xffffffff==entryCRC,'GPT table CRC mismatch');parts=[]
 for i in range(count):
  e=entries[i*entrySize:(i+1)*entrySize]
  if e[:16]==b'\0'*16:continue
  start,end=struct.unpack_from('<QQ',e,32);parts.append({'typeGuid':str(uuid.UUID(bytes_le=e[:16])),'firstLBA':start,'lastLBA':end,'name':e[56:128].decode('utf-16-le').rstrip('\0')})
 esp=next(p for p in parts if p['typeGuid']=='c12a7328-f81f-11d2-ba4b-00a0c93ec93b');offset=esp['firstLBA']*512
 class PrefixView:
  def __enter__(self):return self
  def __exit__(self,*args):pass
 with PrefixView()as f:
  def readAt(at,n):
   need(at>=0 and at+n<=len(sample),'EFI inspection exceeded verified128MiB prefix');data=bytes(sample[at:at+n]);need(len(data)==n,'Truncated disk');return data
  boot=readAt(offset,512);bps=struct.unpack_from('<H',boot,11)[0];spc=boot[13];reserved=struct.unpack_from('<H',boot,14)[0];fats=boot[16];rootEntries=struct.unpack_from('<H',boot,17)[0];spf=struct.unpack_from('<I',boot,36)[0];rootCluster=struct.unpack_from('<I',boot,44)[0];need(rootEntries==0 and bps in[512,1024,2048,4096]and spc in[1,2,4,8,16,32,64,128]and spf*bps<=32*1024**2,'Unsupported FAT32 bounds');fat=readAt(offset+reserved*bps,spf*bps);dataOffset=offset+(reserved+fats*spf)*bps;clusterBytes=bps*spc
  def content(cluster,limit):
   seen=set();out=b''
   while cluster<0xffffff8:
    need(cluster>=2 and cluster not in seen and len(out)<=limit,'Unsafe FAT chain');seen.add(cluster);out+=readAt(dataOffset+(cluster-2)*clusterBytes,clusterBytes);cluster=struct.unpack_from('<I',fat,cluster*4)[0]&0xfffffff
   return out
  def find(cluster,name):
   data=content(cluster,4*1024**2)
   for i in range(0,len(data),32):
    e=data[i:i+32]
    if e[0]==0:break
    if e[0]==0xe5 or e[11]in[0xf,8]:continue
    short=e[:8].decode('ascii').rstrip() + ('.'+e[8:11].decode('ascii').rstrip()if e[8:11].strip()else'')
    if short==name:return((struct.unpack_from('<H',e,20)[0]<<16)|struct.unpack_from('<H',e,26)[0],struct.unpack_from('<I',e,28)[0])
   raise ValueError('Missing EFI path '+name)
  efi,_=find(rootCluster,'EFI');directory,_=find(efi,'BOOT');cluster,length=find(directory,'BOOTAA64.EFI');pe=content(cluster,16*1024**2)[:length];need(pe[:2]==b'MZ','EFI executable not PE');pos=struct.unpack_from('<I',pe,0x3c)[0];need(pe[pos:pos+4]==b'PE\0\0','Invalid EFI PE signature');machine=struct.unpack_from('<H',pe,pos+4)[0];need(machine==0xaa64,'EFI image not ARM64')
 out={'schemaVersion':1,'observedAt':datetime.datetime.now(datetime.timezone.utc).isoformat(),'scope':'Read-only existing public image integrity/format/bootloader-architecture corroboration, not boot execution, VM eligibility, OS security audit or timing.','cacheFile':str(CACHE),'officialRelease':'https://github.com/abiosoft/colima-core/releases/tag/v0.10.4','officialAssetURL':url,'embeddedTableURL':'https://raw.githubusercontent.com/abiosoft/colima/v0.10.3/embedded/images/images.txt','officialChecksumAssetURL':url+'.sha512sum','checksumAssetSha256':hashlib.sha256(published).hexdigest(),'embeddedTableSha256':hashlib.sha256(table).hexdigest(),'cacheNameEqualsUrlSha256':True,'installedBinaryContainsExactUrlAndSha512':True,'compressed':{'bytes':compressedSize,**{name:h.hexdigest()for name,h in compressed.items()}},'decompressed':{'bytes':size,'format':'raw GPT disk image','gzipCRCAndSizeChecked':True,'sameCompressedStreamVerified':True,'verifiedPrefixRetainedBytes':len(sample),**{name:h.hexdigest()for name,h in raw.items()}},'partitions':parts,'architecture':{'officialDescriptor':arch,'runtime':runtime,'efiPath':'EFI/BOOT/BOOTAA64.EFI','peMachine':hex(machine),'efiBytes':length,'efiSha256':hashlib.sha256(pe).hexdigest(),'bootTested':False,'guestKernelUserlandNotExecuted':True},'newVMCreated':False,'existingProfilesModified':False,'timedSamples':0}
 need(not a.output.exists(),'Refuse overwrite');a.output.write_text(json.dumps(out,indent=2)+'\n');print(json.dumps(out,indent=2))
if __name__=='__main__':main()

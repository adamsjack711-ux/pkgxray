#!/usr/bin/env python3
"""Read-only filtered aggregate IORegistry capability probe; not a quiet window."""
import pathlib,subprocess,plistlib,json,time,datetime,hashlib,argparse,urllib.request
ROOT=pathlib.Path(__file__).resolve().parents[2];p=argparse.ArgumentParser();p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args();assert not a.output.exists();a.output.mkdir(parents=True)
def sha(b):return hashlib.sha256(b).hexdigest()
def now():return datetime.datetime.now(datetime.timezone.utc).isoformat()
refs=[]
for url in ['https://raw.githubusercontent.com/apple-oss-distributions/IOStorageFamily/main/IOBlockStorageDriver.h','https://raw.githubusercontent.com/apple-oss-distributions/IOStorageFamily/main/IOBlockStorageDriver.cpp']:
 raw=urllib.request.urlopen(url,timeout=30).read();refs.append({'url':url,'sha256':sha(raw),'bytes':len(raw),'retrievedAt':now()})
commands=[]
for label,cmd in [('os-version',['/usr/bin/sw_vers','-productVersion']),('kernel',['/usr/bin/uname','-r']),('iostat-extended-capability',['/usr/sbin/iostat','-x','-c','1'])]:
 r=subprocess.run(cmd,capture_output=True);(a.output/(label+'.stdout')).write_bytes(r.stdout);(a.output/(label+'.stderr')).write_bytes(r.stderr);commands.append({'label':label,'command':cmd,'exitCode':r.returncode,'stdoutSha256':sha(r.stdout),'stderrSha256':sha(r.stderr)})
samples=[]
for i in [1,2]:
 started=time.monotonic_ns();r=subprocess.run(['/usr/sbin/ioreg','-l','-r','-c','IOBlockStorageDriver','-a'],capture_output=True);completed=time.monotonic_ns();assert r.returncode==0;roots=plistlib.loads(r.stdout);drivers={}
 def walk(node,parent=None):
  if not isinstance(node,dict):return
  if node.get('IOObjectClass')=='IOBlockStorageDriver':
   parent=node['IORegistryEntryID'];assert parent not in drivers;drivers[parent]={'entryId':parent,'class':node['IOObjectClass'],'statistics':node.get('Statistics'),'serviceBusyStateNotDiskBusy':node.get('IOServiceBusyState'),'serviceBusyTimeNotDiskBusy':node.get('IOServiceBusyTime'),'wholeBsdMedia':[]}
  if parent is not None and node.get('Whole')is True and'BSD Name'in node:drivers[parent]['wholeBsdMedia'].append(node['BSD Name'])
  for child in node.get('IORegistryEntryChildren',[]):walk(child,parent)
 for node in roots:walk(node)
 sample={'schemaVersion':1,'observedAt':now(),'collectionStartMonotonicNs':str(started),'collectionEndMonotonicNs':str(completed),'command':['/usr/sbin/ioreg','-l','-r','-c','IOBlockStorageDriver','-a'],'filteredActualNumericStatistics':list(drivers.values()),'filter':'Drop all other properties/volume labels/serials; retain entryIDs, whole BSD numbers and numeric stats only','quiet':False,'eligible':False};(a.output/f'ioreg-filtered-{i}.json').write_text(json.dumps(sample,indent=2)+'\n');samples.append(sample)
 if i==1:time.sleep(2)
keys={'Bytes (Read)','Bytes (Write)','Operations (Read)','Operations (Write)','Total Time (Read)','Total Time (Write)','Errors (Read)','Errors (Write)'};available=all(isinstance(d['statistics'],dict)and keys<=set(d['statistics'])and all(type(d['statistics'][k])is int and d['statistics'][k]>=0 for k in keys)for s in samples for d in s['filteredActualNumericStatistics']);out={'schemaVersion':1,'purpose':'READ-ONLY AGGREGATE STORAGE CAPABILITY ONLY','sourceSha256':sha(pathlib.Path(__file__).read_bytes()),'quiet':False,'eligible':False,'eligibilityWindowCollected':False,'timedSamples':0,'rootReportsGraphAcceptanceActive':True,'driverCounts':[len(s['filteredActualNumericStatistics'])for s in samples],'completedRequestCountersAvailable':available,'totalTimeUnit':'nanoseconds per official IOStorageFamily header; request-completion routine updates counters','pendingIoOrTrueBusyGaugeVerified':False,'serviceBusyFieldsAreNotDiskUtilization':True,'cannotClaimCompletedTimeIsUpperBoundForOutstandingRequests':True,'primarySources':refs,'commands':commands,'limitations':['Completed request total time omits in-flight requests until their completion; no verified aggregate pending/inflight gauge exposed here.','iostat-x unsupported on this host.','IOServiceBusyState/BusyTime describe IOService activity, not physical block busy time.','No logical PID-IO subtraction from physical counters; unavailable privileged-PID data remains unknown.','Filtered probe never records hardware serials/volume labels/process commandlines/credentials.']};(a.output/'SUMMARY.json').write_text(json.dumps(out,indent=2)+'\n');print(json.dumps({k:out[k]for k in ['purpose','driverCounts','completedRequestCountersAvailable','pendingIoOrTrueBusyGaugeVerified','eligible']}))

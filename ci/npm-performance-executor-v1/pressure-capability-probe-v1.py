#!/usr/bin/env python3
"""Read-only host/existing-own-VM capabilities; NEVER quiet/eligibility/timing evidence."""
import pathlib,subprocess,os,json,hashlib,datetime,time,ctypes,argparse
ROOT=pathlib.Path(__file__).resolve().parents[2];parser=argparse.ArgumentParser();parser.add_argument('--output',type=pathlib.Path,required=True);a=parser.parse_args();assert not a.output.exists();a.output.mkdir(parents=True);env={k:os.environ[k]for k in ['HOME','USER','LOGNAME','TMPDIR']if k in os.environ};env.update(PATH='/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin',LANG='C',LC_ALL='C',DOCKER_CONFIG='/Users/jackadamslovell/.cache/pkgxray-perf-v1-infra/results/docker-client')
def now():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def sha(b):return hashlib.sha256(b).hexdigest()
commands=[]
def run(label,cmd):
 start=now();p=subprocess.run(cmd,capture_output=True,env=env,timeout=30);(a.output/(label+'.stdout')).write_bytes(p.stdout);(a.output/(label+'.stderr')).write_bytes(p.stderr);commands.append({'label':label,'command':cmd,'startedAt':start,'completedAt':now(),'exitCode':p.returncode,'stdoutSha256':sha(p.stdout),'stderrSha256':sha(p.stderr),'capabilityOnly':True});return p
sdk=pathlib.Path(run('sdk',['/usr/bin/xcrun','--show-sdk-path']).stdout.decode().strip());headers=[sdk/'usr/include/libproc.h',sdk/'usr/include/sys/resource.h',sdk/'System/Library/Frameworks/Foundation.framework/Headers/NSProcessInfo.h'];headerhashes={str(p):sha(p.read_bytes())for p in headers}
run('host-config',['/usr/sbin/sysctl','hw.logicalcpu','hw.memsize','vm.loadavg','vm.swapusage','kern.memorystatus_vm_pressure_level']);run('host-vmstat',['/usr/bin/vm_stat']);run('host-thermal-cli',['/usr/bin/pmset','-g','therm']);run('host-iostat',['/usr/sbin/iostat','-d','-c','2','-w','1'])
class Usage(ctypes.Structure):
 _fields_=[('uuid',ctypes.c_ubyte*16)]+[(n,ctypes.c_uint64)for n in ['userTimeRaw','systemTimeRaw','pkgIdleWakes','interruptWakes','pageins','wiredBytes','residentBytes','physicalFootprintBytes','startAbsoluteRaw','exitAbsoluteRaw','childUserTimeRaw','childSystemTimeRaw','childIdleWakes','childInterruptWakes','childPageins','childElapsedAbsoluteRaw','diskReadBytes','diskWriteBytes']]
lib=ctypes.CDLL('/usr/lib/libproc.dylib',use_errno=True);lib.proc_pid_rusage.argtypes=[ctypes.c_int,ctypes.c_int,ctypes.c_void_p];lib.proc_pid_rusage.restype=ctypes.c_int
ownfiles=[pathlib.Path('/Users/jackadamslovell/.colima/_lima/colima-pkgxray-perf-v1')/name for name in ['ha.pid','vz.pid']];ownpids={str(p):int(p.read_text().strip())for p in ownfiles}
def hostsample(index):
 ps=run('host-pids-'+str(index),['/bin/ps','-axo','pid=,ppid=,uid=,time=,lstart=']);rows=[]
 for line in ps.stdout.decode().splitlines():
  parts=line.split(maxsplit=4)
  if len(parts)!=5:continue
  pid,ppid,uid=map(int,parts[:3]);record=Usage();ret=lib.proc_pid_rusage(pid,2,ctypes.byref(record));row={'pid':pid,'ppid':ppid,'uid':uid,'cpuTimeText':parts[3],'startText':parts[4],'rusageAvailable':ret==0}
  if ret==0:row.update({name:int(getattr(record,name))for name,_ in Usage._fields_ if name!='uuid'});row['uuidHex']=bytes(record.uuid).hex()
  else:row['rusageErrorNumber']=ctypes.get_errno()
  rows.append(row)
 thermal={'available':False}
 try:
  ctypes.CDLL('/System/Library/Frameworks/Foundation.framework/Foundation');objc=ctypes.CDLL('/usr/lib/libobjc.A.dylib');objc.objc_getClass.argtypes=[ctypes.c_char_p];objc.objc_getClass.restype=ctypes.c_void_p;objc.sel_registerName.argtypes=[ctypes.c_char_p];objc.sel_registerName.restype=ctypes.c_void_p;address=ctypes.cast(objc.objc_msgSend,ctypes.c_void_p).value;sendobject=ctypes.CFUNCTYPE(ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p)(address);sendinteger=ctypes.CFUNCTYPE(ctypes.c_longlong,ctypes.c_void_p,ctypes.c_void_p)(address);instance=sendobject(objc.objc_getClass(b'NSProcessInfo'),objc.sel_registerName(b'processInfo'));value=sendinteger(instance,objc.sel_registerName(b'thermalState'));thermal={'available':value in [0,1,2,3],'rawValue':value,'labels':{0:'nominal',1:'fair',2:'serious',3:'critical'}}
 except Exception as e:thermal['error']=type(e).__name__
 result={'observedAt':now(),'monotonicNs':str(time.monotonic_ns()),'ownPerfPidFiles':ownpids,'probePid':os.getpid(),'probeParentPid':os.getppid(),'thermal':thermal,'rusageStructBytes':ctypes.sizeof(Usage),'rusageFlavor':2,'cpuRawUnitsNotYetUsedForClassification':True,'processes':rows,'quiet':False,'eligible':False};(a.output/('host-sample-'+str(index)+'.json')).write_text(json.dumps(result,indent=2)+'\n');return result
GUEST=r'''import pathlib,json,os,time,datetime,subprocess

def read(file):
 try:return {'available':True,'text':pathlib.Path(file).read_text()}
 except OSError as e:return {'available':False,'errno':e.errno}
files=['/proc/stat','/proc/meminfo','/proc/vmstat','/proc/diskstats','/proc/loadavg','/proc/pressure/cpu','/proc/pressure/io','/proc/pressure/memory','/proc/sys/kernel/random/boot_id','/sys/fs/cgroup/cgroup.controllers','/sys/fs/cgroup/cpu.stat','/sys/fs/cgroup/io.stat','/sys/fs/cgroup/memory.events','/sys/fs/cgroup/system.slice/memory.events','/sys/fs/cgroup/system.slice/memory.current']
processes=[]
for p in pathlib.Path('/proc').iterdir():
 if not p.name.isdigit():continue
 processes.append({'pid':int(p.name),'stat':read(p/'stat'),'io':read(p/'io'),'cgroup':read(p/'cgroup')})
cgroups={}
for pattern in ['**/cpu.stat','**/io.stat','**/memory.events','**/memory.current','**/memory.pressure']:
 for p in pathlib.Path('/sys/fs/cgroup').glob(pattern):
  if len(cgroups)>=2048:raise RuntimeError('Cgroup capability budget exceeded')
  cgroups[str(p)]=read(p)
docker=subprocess.run(['docker','ps','-a','--no-trunc','--format','json'],capture_output=True,text=True)
print(json.dumps({'schemaVersion':1,'observedAt':datetime.datetime.now(datetime.timezone.utc).isoformat(),'monotonicNs':str(time.monotonic_ns()),'probePid':os.getpid(),'clockTicks':os.sysconf('SC_CLK_TCK'),'pageSize':os.sysconf('SC_PAGE_SIZE'),'files':{f:read(f)for f in files},'processes':processes,'cgroups':cgroups,'docker':{'exitCode':docker.returncode,'stdout':docker.stdout,'stderr':docker.stderr},'quiet':False,'eligible':False}))'''
(a.output/'guest-probe-source.py').write_text(GUEST+'\n');host=[];guest=[]
for i in [1,2]:
 host.append(hostsample(i));p=run('guest-'+str(i),['/opt/homebrew/bin/colima','--profile','pkgxray-perf-v1','ssh','--','python3','-B','-c',GUEST]);guest.append(json.loads(p.stdout)if p.returncode==0 else {'probeFailed':True,'exitCode':p.returncode})
 if i==1:time.sleep(2)
summary={'schemaVersion':1,'purpose':'READ-ONLY CAPABILITIES ONLY','sourceSha256':sha(pathlib.Path(__file__).read_bytes()),'eligible':False,'quiet':False,'timedSamples':0,'eligibilityWindowCollected':False,'blockers':['root-reported graph223 and three repeats active','two short capability samples are not300s quiet observation','no trusted executor implementation/mount/runtime eligibility approval'],'hostProcessCounts':[len(h['processes'])for h in host],'hostRusageMissingCounts':[sum(not p['rusageAvailable']for p in h['processes'])for h in host],'ownPerfRusageAvailable':[all(any(p['pid']==pid and p['rusageAvailable']for p in h['processes'])for pid in set(ownpids.values()))for h in host],'thermal':[h['thermal']for h in host],'guestProbesSucceeded':[not g.get('probeFailed',False)for g in guest],'guestMissingFixedFiles':[{f:v for f,v in g.get('files',{}).items()if not v['available']}for g in guest],'guestUnreadablePidIoCounts':[sum(not p['io']['available']for p in g.get('processes',[]))for g in guest],'headerSources':headerhashes,'commands':commands,'profileConfigOrMountChanges':False,'unrelatedProcessesStopped':False,'limits':['CPU raw libproc units retained but not assumed nanoseconds until primary definition verified; ps cumulative TIME independently available.','Unreadable PID/cgroup fields are explicit unavailable, never zero.','No unrelated commandlines/environments collected; host numeric PID/PPID/UID/CPU/start only, guest stat/io/cgroup only.']};(a.output/'SUMMARY.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps({k:summary[k]for k in ['purpose','eligible','quiet','hostRusageMissingCounts','ownPerfRusageAvailable','guestProbesSucceeded','guestUnreadablePidIoCounts']}))

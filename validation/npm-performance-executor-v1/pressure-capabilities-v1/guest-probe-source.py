import pathlib,json,os,time,datetime,subprocess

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
print(json.dumps({'schemaVersion':1,'observedAt':datetime.datetime.now(datetime.timezone.utc).isoformat(),'monotonicNs':str(time.monotonic_ns()),'probePid':os.getpid(),'clockTicks':os.sysconf('SC_CLK_TCK'),'pageSize':os.sysconf('SC_PAGE_SIZE'),'files':{f:read(f)for f in files},'processes':processes,'cgroups':cgroups,'docker':{'exitCode':docker.returncode,'stdout':docker.stdout,'stderr':docker.stderr},'quiet':False,'eligible':False}))

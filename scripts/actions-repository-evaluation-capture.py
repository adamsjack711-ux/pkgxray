# External evaluator owned-process capture, derived from reviewed V4 protocol. No SDK or target execution at import.
import pathlib, subprocess, os, signal, time, selectors, json, hashlib, sys, stat, shutil, errno
P=pathlib.Path(__file__).parent
W=pathlib.Path.cwd()
END=time.monotonic()+300
CAPTURE_PIPE_BYTES=4*1024*1024
sha=lambda value:hashlib.sha256(value).hexdigest()
identity=lambda s:tuple(getattr(s,k) for k in ['st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns','st_mode','st_nlink','st_uid'])
def within(deadline):
 if time.monotonic()>=deadline:raise TimeoutError('cooperative deadline expired')
def stable(file,cap,deadline,private=False):
 within(deadline);file=pathlib.Path(file)
 if not file.is_absolute() or file.resolve()!=file:raise ValueError('canonical path')
 a=file.lstat()
 if not stat.S_ISREG(a.st_mode) or a.st_nlink!=1 or a.st_size>cap:raise ValueError('regular bounded file')
 if private and (a.st_uid!=os.getuid() or stat.S_IMODE(a.st_mode)!=0o600 or stat.S_IMODE(file.parent.stat().st_mode)!=0o700):raise ValueError('private file')
 fd=os.open(file,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 try:
  if identity(a)!=identity(os.fstat(fd)):raise ValueError('opened identity')
  chunks=[];size=0
  while True:
   within(deadline);chunk=os.read(fd,min(65536,cap+1-size))
   if not chunk:break
   chunks.append(chunk);size+=len(chunk)
   if size>cap:raise ValueError('read cap')
  if size!=a.st_size or identity(a)!=identity(os.fstat(fd)) or identity(a)!=identity(file.lstat()) or file.resolve()!=file:raise ValueError('final identity')
  within(deadline);return b''.join(chunks),identity(a)
 finally:os.close(fd)
def seal(name,raw,deadline):
 # Cooperative checks cannot interrupt a blocked kernel write/fsync/close.
 within(deadline)
 if len(raw)>4*1024*1024:raise ValueError('retention cap')
 fd=os.open(P/name,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
 try:
  view=memoryview(raw);at=0
  while at<len(view):
   within(deadline);count=os.write(fd,view[at:at+65536])
   if count<=0:raise OSError('short write')
   at+=count
  within(deadline);os.fsync(fd);within(deadline)
 finally:os.close(fd)
 within(deadline)
def js(name,value,deadline):seal(name,(json.dumps(value,indent=2)+'\n').encode(),deadline)
def capture(name,command,env,maxSeconds=60):
 start=time.monotonic();deadline=min(END,start+maxSeconds);teardown=None
 proc=None;sel=None;streams={};chunks={'stdout':[],'stderr':[]};size=0;error=None;truncated=False;diagnostics=[];pipeEOF=set();signalAttempts=[];permissionFailures=[];groupPermissionChecks=0;groupProbeAttempts=[];nonEpermPermission=False
 def note(reason):
  nonlocal error
  error=error or reason
 def poll_child():
  if proc is None:return None
  try:return proc.poll()
  except Exception as exc:note('REAP_EXCEPTION');diagnostics.append(type(exc).__name__);return None
 def group_state():
  nonlocal groupPermissionChecks,nonEpermPermission
  if proc is None:return 'gone'
  row={'signal':0};groupProbeAttempts.append(row)
  try:os.killpg(proc.pid,0);row['outcome']='alive';return 'alive'
  except ProcessLookupError:row['outcome']='gone';return 'gone'
  except PermissionError as exc:
   row['outcome']='permission-error';row['errno']=exc.errno
   if exc.errno!=errno.EPERM:nonEpermPermission=True;note('GROUP_PERMISSION_NON_EPERM');diagnostics.append(type(exc).__name__);return 'permission-fatal'
   groupPermissionChecks+=1;return 'permission-unknown'
  except Exception as exc:row['outcome']='error';row['exceptionType']=type(exc).__name__;note('GROUP_CHECK_EXCEPTION');diagnostics.append(type(exc).__name__);return 'unknown'
 def kill():
  nonlocal nonEpermPermission
  if proc is not None:
   observed=poll_child();state=group_state()
   if state=='gone':
    signalAttempts.append({'signal':'SIGKILL','attempted':False,'reason':'group-already-absent','observedDirectExitCode':observed});return
   row={'signal':'SIGKILL','attempted':True,'observedDirectExitCode':observed,'observedGroupState':state};signalAttempts.append(row)
   try:os.killpg(proc.pid,signal.SIGKILL);row['outcome']='sent'
   except ProcessLookupError:row['outcome']='group-disappeared'
   except PermissionError as exc:
    row['outcome']='permission-error';row['errno']=exc.errno;diagnostics.append(type(exc).__name__)
    if exc.errno==errno.EPERM:permissionFailures.append(len(signalAttempts)-1)
    else:nonEpermPermission=True;note('GROUP_PERMISSION_NON_EPERM')
   except Exception as exc:row['outcome']='error';row['exceptionType']=type(exc).__name__;note('GROUP_KILL_ERROR');diagnostics.append(type(exc).__name__)
 def begin_teardown(reason=None):
  nonlocal teardown
  if reason:note(reason)
  if teardown is None:teardown=time.monotonic()+5
  # Normal EOF may precede waitpid visibility by a tiny scheduling interval.
  if reason is None and error is None and pipeEOF=={'stdout','stderr'} and proc is not None:
   grace=min(teardown,time.monotonic()+.05)
   while poll_child() is None and time.monotonic()<grace:time.sleep(min(.001,max(0,grace-time.monotonic())))
  kill()
 def collect(channel,value):
  nonlocal size,truncated
  left=CAPTURE_PIPE_BYTES-size
  if left>0:chunks[channel].append(value[:left]);size+=min(left,len(value))
  if len(value)>left:truncated=True;begin_teardown('OUTPUT_CAP')
 def read_one(stream,channel):
  try:value=os.read(stream.fileno(),65536)
  except BlockingIOError:return False
  if not value:
   pipeEOF.add(channel)
   streams.pop(channel,None)
   if sel is not None:
    try:sel.unregister(stream)
    except Exception:pass
   return True
  collect(channel,value);return True
 try:
  within(deadline)
  proc=subprocess.Popen(command,cwd=W,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
  streams={'stdout':proc.stdout,'stderr':proc.stderr}
  sel=selectors.DefaultSelector()
  for channel,stream in streams.items():os.set_blocking(stream.fileno(),False);sel.register(stream,selectors.EVENT_READ,channel)
  while streams:
   if time.monotonic()>=deadline:begin_teardown('CHILD_DEADLINE');break
   if teardown is not None:break
   for key,_ in sel.select(min(.05,max(0,deadline-time.monotonic()))):read_one(key.fileobj,key.data)
 except Exception as exc:note('CAPTURE_EXCEPTION');diagnostics.append(type(exc).__name__)
 finally:
  # Every exception after Popen reaches the same kill/drain/reap boundary.
  begin_teardown()
  for channel,stream in list(streams.items()):
   try:os.set_blocking(stream.fileno(),False)
   except Exception as exc:note('DRAIN_SETUP_EXCEPTION');diagnostics.append(type(exc).__name__);streams.pop(channel,None)
  while proc is not None and time.monotonic()<teardown:
   progress=False
   for channel,stream in list(streams.items()):
    try:progress=read_one(stream,channel) or progress
    except Exception as exc:note('DRAIN_EXCEPTION');diagnostics.append(type(exc).__name__);streams.pop(channel,None)
   closed=poll_child() is not None
   gone=group_state()=='gone'
   if closed and gone and not streams:break
   if not progress:time.sleep(min(.01,max(0,teardown-time.monotonic())))
  if proc is not None:
   for stream in [proc.stdout,proc.stderr]:
    try:stream.close()
    except Exception as exc:note('PIPE_CLOSE_EXCEPTION');diagnostics.append(type(exc).__name__)
   try:proc.wait(timeout=max(0,teardown-time.monotonic()))
   except Exception as exc:note('REAP_UNCONFIRMED');diagnostics.append(type(exc).__name__)
  if sel is not None:
   try:sel.close()
   except Exception as exc:note('SELECTOR_CLOSE_EXCEPTION');diagnostics.append(type(exc).__name__)
 closed=proc is None or poll_child() is not None;gone=group_state()=='gone'
 successfulKill=any(row.get('outcome')=='sent' for row in signalAttempts)
 naturalZero=proc is not None and proc.returncode==0 and not successfulKill
 benignPermissionRace=not nonEpermPermission and bool(permissionFailures or groupPermissionChecks) and naturalZero and closed and gone and pipeEOF=={'stdout','stderr'}
 if (permissionFailures or groupPermissionChecks) and not benignPermissionRace:note('GROUP_PERMISSION_UNCONFIRMED')
 if not closed or not gone:note('TEARDOWN_UNCONFIRMED')
 output={channel:b''.join(values) for channel,values in chunks.items()}
 result={'command':command,'exitCode':proc.returncode if proc is not None else None,'childStarted':proc is not None,'error':error,'diagnosticExceptionTypes':diagnostics,'directChildClosed':closed,'processGroupGone':gone,'outputTruncated':truncated,'capturedBytes':size,'elapsedSeconds':round(time.monotonic()-start,3),'partialOutputRetentionConfirmed':True,'retentionErrors':[],'childDeadlineRemainingWholeBound':True,'singleTeardownWindowMs':5000,'signalAttempts':signalAttempts,'groupProbeAttempts':groupProbeAttempts,'groupPermissionProbeCount':groupPermissionChecks,'nonEpermPermissionError':nonEpermPermission,'benignPermissionRaceProved':benignPermissionRace,'naturalZeroExitProved':naturalZero,'pipeEOFChannels':sorted(pipeEOF)}
 retention=min(time.monotonic()+30,END+35)
 for channel,raw in output.items():
  result[channel+'SHA256']=sha(raw);result[channel+'Bytes']=len(raw)
  try:seal(name+'.'+channel,raw,retention)
  except Exception as exc:result['partialOutputRetentionConfirmed']=False;result['retentionErrors'].append(channel+':'+type(exc).__name__)
 try:js(name+'-receipt-private.json',result,retention)
 except Exception as exc:result['partialOutputRetentionConfirmed']=False;result['retentionErrors'].append('receipt:'+type(exc).__name__)
 return result,output


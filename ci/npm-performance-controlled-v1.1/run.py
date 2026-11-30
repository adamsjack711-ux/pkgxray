#!/usr/bin/env python3
"""Public implementation-only gate. No VM, Docker, timer or telemetry overrides."""
import json,os,pathlib,sys
from common import HERE,Refusal,need,parse,regular,sha,assets
from live import current_gate

def manifest():
 raw=regular(HERE/'implementation-manifest-v1.json');expected=regular(HERE/'implementation-manifest-v1.sha256').decode().strip()
 need(sha(raw)==expected,'IMPLEMENTATION_MANIFEST_CHANGED');m=parse(raw)
 need(m['schemaVersion']==1 and m['implementationOnly']is True,'IMPLEMENTATION_MANIFEST_INVALID')
 actual={p.name for p in HERE.iterdir()if p.is_file()and p.name not in ['implementation-manifest-v1.json','implementation-manifest-v1.sha256']}
 need(actual==set(m['files']),'IMPLEMENTATION_FILE_SET_CHANGED')
 for name,h in m['files'].items():need('/'not in name and sha(regular(HERE/name))==h,'IMPLEMENTATION_BYTES_CHANGED')
 return expected

def main(args):
 out=None
 result={'schemaVersion':1,'status':'ineligible','eligible':False,'reason':'UNKNOWN_IO_BOUND','actualAttempts':0,'timedSamples':0,'cohortsStarted':0,'performanceEvidence':False,'plannedSamples':300,'plannedTimedChildInvocations':400,'p95':None,'metricsMet':False}
 try:
  need(not args or(len(args)==2 and args[0]=='--output'),'ARGUMENTS_INVALID')
  if args:out=pathlib.Path(args[1]);need(not out.exists()and not out.is_symlink(),'OUTPUT_EXISTS')
  result['implementationManifestSha256']=manifest();a,w=assets();result['selectedSource']={'commit':a['sourceCommit'],'buildId':a['sourceBuildId']};result['capability']=current_gate()
  need(result['capability']['eligible']is False and result['capability']['attempts']==0,'UNREVIEWED_PROVIDER')
 except (Refusal,ValueError,KeyError,OSError)as error:result['reason']=error.reason if isinstance(error,Refusal)else'IMPLEMENTATION_INVALID';out=None
 data=json.dumps(result,sort_keys=True,indent=2)+'\n'
 if out:
  try:
   with out.open('x')as f:f.write(data)
  except OSError:result['reason']='OUTPUT_INVALID';data=json.dumps(result,sort_keys=True,indent=2)+'\n'
 sys.stdout.write(data);return 3
if __name__=='__main__':sys.exit(main(sys.argv[1:]))

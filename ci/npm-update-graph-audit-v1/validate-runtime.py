#!/usr/bin/env python3
"""Independent raw boundary/exec audit; never executes package or scanner code."""
import argparse,hashlib,json,pathlib,re,datetime
ROOT=pathlib.Path(__file__).resolve().parents[2];CI=ROOT/'ci/npm-update-graph-v1';sha=lambda b:hashlib.sha256(b).hexdigest()
def main():
 a=argparse.ArgumentParser();a.add_argument('--report-root',type=pathlib.Path,required=True);a.add_argument('--output',type=pathlib.Path,required=True);v=a.parse_args();assert not v.output.exists();rroot=v.report_root.resolve();reportRaw=(rroot/'results.json').read_bytes();executionRaw=(rroot/'execution.json').read_bytes();r=json.loads(reportRaw);e=json.loads(executionRaw);contract=json.loads((CI/'contract-v1.json').read_bytes());selection=contract[e['sourceSelection']];assert e['selectedCommit']==r['sourceCommit']==selection['commit'];assert e['sourceBuildIdBefore']==e['sourceBuildIdAfter']==r['sourceBuildId']==r['sourceBuildIdAfter']==selection['buildId'];assert r['total']==r['passed']==223 and r['failed']==r['skipped']==0 and r['positiveTotal']==r['positivePassed']==206 and r['sourceRefusalTotal']==16 and r['compareRefusalTotal']==1
 expected=[x['id']for x in json.loads((CI/'cases-v1.json').read_bytes())]+[x['id']for x in json.loads((CI/'refusals-v1.json').read_bytes())]+[x['id']for x in json.loads((CI/'compare-controls-v1.1.json').read_bytes())['cases']];assert[rw['id']for rw in r['rows']]==expected;assert e['exit']==0 and e['harnessStable']is True and not e['diagnostic'];assert not(rroot/'GRAPH_LIFECYCLE_RAN').exists()and r['privateKeysRetained']is False and all(x['projectBytesUnchanged']is True and x['lifecycleAbsent']is True for x in r['rows']);bindings={'results.json':sha(reportRaw),'execution.json':sha(executionRaw)}
 for name,digest in e['harnessFilesSha256'].items():assert sha((CI/name).read_bytes())==digest,'Measured harness changed'
 for which in ['before','after']:
  status=(rroot/('runtime-status.'+which+'.txt')).read_bytes();mount=(rroot/('runtime-mountinfo.'+which+'.txt')).read_bytes();bindings['runtime-status.'+which+'.txt']=sha(status);bindings['runtime-mountinfo.'+which+'.txt']=sha(mount);fields=dict(line.split(':',1)for line in status.decode().splitlines()if ':'in line)
  assert fields['Uid'].split()==['1000']*4 and fields['Gid'].split()==['1000']*4 and fields['NoNewPrivs'].strip()=='1';assert all(int(fields[n].strip(),16)==0 for n in ['CapInh','CapPrm','CapEff','CapBnd','CapAmb'])
  for target in ['/','/scanner','/inputs','/harness']:
   entries=[line.split()for line in mount.decode().splitlines()if line.split()[4]==target];assert len(entries)==1 and'ro'in entries[0][5].split(',')
 raw=(rroot/'network-exec.trace').read_bytes();bindings['network-exec.trace']=sha(raw);trace=raw.decode();inet=[line for line in trace.splitlines()if re.search(r'\b(?:socket|bind|connect|sendto|sendmsg)\(.*(?:AF_INET6?\b|sin6?_port=)',line)];assert not inet and e['inetAttempts']==0
 tools={'/usr/local/bin/node','/usr/bin/tar','/usr/bin/gzip','/usr/bin/chmod','/usr/local/bin/chmod'};node=0;execs=0
 for line in trace.splitlines():
  found=re.search(r'\bexecve\("([^\"]+)",\s*\[(.*)',line)
  if not found:continue
  executable,argv=found.groups();assert executable in tools,'Unapproved executable: '+executable;execs+=1
  if executable=='/usr/local/bin/node':
   args=re.findall(r'"([^\"]*)"',argv);assert len(args)>=2 and args[1]in['/harness/job-v1.1.js','/scanner/bin/audit.js'],'Package/preload/eval Node argv';node+=1
 assert node==1+206*3+16+3,'Missing/extra genuine CLI processes'
 start=datetime.datetime.fromisoformat(e['startedAt'].replace('Z','+00:00'));end=datetime.datetime.fromisoformat(e['completedAt'].replace('Z','+00:00'));assert start<=end
 output={'schemaVersion':1,'scope':'Raw fixed Linux boundary, INET and allowed trusted executable/Node-script argv audit only; no arbitrary dynamic-eval/malware or protected-PR isolation claim','checkerSha256':sha(pathlib.Path(__file__).read_bytes()),'sourceCommit':selection['commit'],'sourceBuildId':selection['buildId'],'reportRoot':str(rroot),'inputSha256':bindings,'cases':223,'positiveCases':206,'refusalCases':17,'passed':223,'skipped':0,'inetAttempts':0,'nodeExecEntries':node,'allExecEntries':execs,'markerAbsent':True,'privateKeyMaterialRetained':False};v.output.parent.mkdir(parents=True,exist_ok=True);v.output.write_text(json.dumps(output,indent=2)+'\n');print(json.dumps(output))
if __name__=='__main__':main()

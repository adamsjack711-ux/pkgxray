#!/usr/bin/env python3
"""Benign OC026 control-removal sensitivity; never edits release source/harness."""
import argparse,hashlib,json,pathlib,subprocess,tempfile,os
ROOT=pathlib.Path(__file__).resolve().parents[2]
def sha(value):return hashlib.sha256(value).hexdigest()
def command(args,**options):
 r=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=180,**options)
 if r.returncode:raise RuntimeError('Trusted mutation setup command failed')
 return r.stdout

def main():
 p=argparse.ArgumentParser();p.add_argument('--source',default='583a289');p.add_argument('--label',required=True);a=p.parse_args()
 destination=ROOT/'validation/npm-optional-contract-v1'/a.label;destination.mkdir(parents=True,exist_ok=False)
 original=command(['git','-C',str(ROOT),'rev-parse',a.source+'^{commit}']).decode().strip();harness=command(['git','-C',str(ROOT),'rev-parse','HEAD']).decode().strip()
 cache=pathlib.Path.home()/'.cache/pkgxray-optional-mutants';cache.mkdir(parents=True,exist_ok=True);copy=pathlib.Path(tempfile.mkdtemp(prefix='remove-complete-tree-',dir=cache))
 for revision,paths in [(original,['src','bin','package.json','components/compose']),(harness,['ci/npm-bundle-v1','ci/npm-bundle-compat-v1','ci/npm-optional-contract-v1'])]:
  data=command(['git','-C',str(ROOT),'archive',revision,*paths]);command(['tar','-xf','-','-C',str(copy)],input=data)
 def build():return command(['node','-e','console.log(require('+json.dumps(str(copy/'src/artifact'))+').BUILD_ID)']).decode().strip()
 before_build=build();target=copy/'src/bundle.js';before=target.read_bytes();root_before=sha((ROOT/'src/bundle.js').read_bytes())
 text=before.decode();needle='requireCompleteTree: true,';assert text.count(needle)==1
 env={k:v for k,v in os.environ.items()if not k.startswith('GIT_')};env.update(GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_SYSTEM='/dev/null',GIT_CONFIG_GLOBAL='/dev/null')
 def git(args):return command(['git','-C',str(copy),'-c','user.name=Inert Fixture','-c','user.email=fixture@example.invalid',*args],env=env).decode().strip()
 git(['init','--quiet']);git(['add','--all']);git(['commit','--quiet','-m','Exact original core and unchanged final harness'])
 target.write_text(text.replace(needle,'requireCompleteTree: false,',1));git(['add','src/bundle.js']);git(['commit','--quiet','-m','Benign test-only disable complete-tree checkpoint']);mutant=git(['rev-parse','HEAD']);mutant_build=build();assert mutant_build!=before_build
 # Actual unmodified pinned-Linux harness prepares/signs under the new measured
 # source ID, then invokes real npm and the same post-success removal fixture.
 run=subprocess.run(['python3',str(copy/'ci/npm-optional-contract-v1/run.py'),'--source',mutant,'--label',a.label,'--case','OC-026'],capture_output=True,text=True,timeout=180)
 raw_file=copy/'validation/npm-optional-contract-v1'/a.label/'results.json';raw_bytes=raw_file.read_bytes();raw=json.loads(raw_bytes);assert raw['total']==1
 row=raw['rows'][0];detected=run.returncode==1 and row['id']=='OC-026'and row['actualExit']==0 and row['actualReason']=='INSTALL_APPROVED'and row['passed']is False and row['previousUnchanged']is False and row['npmFaultProofPass']is True and row['runtimePass']is True and row['networkPass']is True and raw['sourceBuildId']==mutant_build
 assert sha((ROOT/'src/bundle.js').read_bytes())==root_before
 (destination/'raw-results.json').write_bytes(raw_bytes)
 summary={'schemaVersion':1,'kind':'Benign source-control removal sensitivity, not original runtime acceptance','sourceMutated':True,'originalSourceCommit':original,'originalSourceBuildId':before_build,'mutantSourceCommit':mutant,'mutantSourceBuildId':mutant_build,'harnessSnapshotCommit':harness,'harnessFilesSha256':raw['harnessFilesSha256'],'retainedMutantRepository':str(copy),'controlledChange':{'file':'src/bundle.js','before':needle,'after':'requireCompleteTree: false,','beforeFileSha256':sha(before),'afterFileSha256':sha(target.read_bytes())},'rootSourceModified':False,'finalHarnessModified':False,'frozenContractModified':False,'rawReportFile':'raw-results.json','rawReportSha256':sha(raw_bytes),'childHarnessExit':run.returncode,'detected':int(detected),'total':1,'skipped':0,'releaseGateEligible':False,'actual':{'exit':row['actualExit'],'reason':row['actualReason'],'previousUnchanged':row['previousUnchanged'],'completeSelectedTree':row['completeSelectedTree'],'missingSelectedLocations':row['missingSelectedLocations'],'npmFaultProof':row['npmFaultProof'],'inetAttempts':row['inetAttempts'],'lifecycleRan':row['lifecycleRan']},'privateKeyBytesOrHashesRetainedInReport':False}
 (destination/'results.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps({'detected':int(detected),'total':1,'skipped':0,'actualReason':row['actualReason'],'sourceMutated':True,'report':str(destination/'results.json')}));return 0 if detected else 1
if __name__=='__main__':raise SystemExit(main())

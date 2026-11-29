#!/usr/bin/env python3
"""Execute the frozen historical contract and bundle-path baseline. No gate code."""
import hashlib,json,os,pathlib,shutil,subprocess,sys,tempfile,time,uuid
ROOT=pathlib.Path(__file__).resolve().parents[2]
SUITE=pathlib.Path(__file__).resolve().parent
IMAGE="pkgxray-bundle-pilot:local"
def run(args,check=True,**kw):
 result=subprocess.run(args,check=False,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,**kw)
 if check and result.returncode:raise RuntimeError(result.stderr[-5000:])
 return result
def frozen(path):
 expected=path.with_suffix(".sha256").read_text().split()[0]
 assert hashlib.sha256(path.read_bytes()).hexdigest()==expected,"Frozen matrix changed"
 return json.loads(path.read_text())
def main():
 old=frozen(ROOT/"ci/managed-npm-v1/acceptance-v1.json"); matrix=frozen(SUITE/"matrix-v1.json")
 regressions=frozen(SUITE/"regressions-v1.1.json")
 regression_only=os.environ.get("PKGXRAY_REGRESSION_ONLY")
 matrix={**matrix,"cases":regressions["cases"] if regression_only else matrix["cases"]+regressions["cases"]}
 label=sys.argv[1] if len(sys.argv)>1 else "baseline"
 report_dir=ROOT/"validation/npm-bundle-pilot-v1"/label; report_dir.mkdir(parents=True,exist_ok=True)
 assert not (report_dir/"results.json").exists(),"Do not overwrite recorded baseline results"
 shared=pathlib.Path.home()/".cache/pkgxray-bundle-pilot"; shared.mkdir(parents=True,exist_ok=True)
 out=pathlib.Path(tempfile.mkdtemp(prefix="baseline-",dir=shared))
 scanner=out/"scanner";scanner.mkdir()
 archive=subprocess.check_output(["git","-C",str(ROOT),"archive","--format=tar",old["baselineCommit"],"src","bin","package.json","components/compose"])
 subprocess.run(["tar","-xf","-","-C",str(scanner)],input=archive,check=True)
 registry=out/"registry";registry.mkdir();control=out/"control";control.mkdir()
 ident=uuid.uuid4().hex[:8];net="pkgxray-prep-"+ident;rogue="pkgxray-rogue-"+ident;containers=[]
 def mount(a,b,ro=False):return ["-v",str(a)+":"+b+(":ro" if ro else "")]
 common=[*mount(SUITE,"/suite",True),*mount(registry,"/registry"),*mount(control,"/control")]
 rows=[]
 try:
  run(["docker","network","create","--internal",net]);run(["docker","network","create","--internal",rogue])
  run(["docker","run","--rm","--network","none",*common,"--entrypoint","node",IMAGE,"/suite/setup-fixtures.js"])
  for network,aliases in [(net,["registry.fixture","registry.npmjs.org","api.osv.dev"]),(rogue,["rogue.fixture"])]:
   args=["docker","run","-d","--network",network,*common,"--entrypoint","node"]
   for alias in aliases:args += ["--network-alias",alias]
   cid=run([*args,IMAGE,"/suite/registry.js"]).stdout.strip();containers.append(cid)
  rogue_ip=json.loads(run(["docker","inspect",containers[1]]).stdout)[0]["NetworkSettings"]["Networks"][rogue]["IPAddress"]
  time.sleep(.3)
  # Prove the rejected endpoint exists on its own network.
  probe=run(["docker","run","--rm","--network",rogue,*mount(control,"/control",True),"-e","NODE_EXTRA_CA_CERTS=/control/ca.pem","--entrypoint","node",IMAGE,"-e","require('https').get('https://rogue.fixture/unapproved.tgz',r=>{console.log(r.statusCode);r.resume()}).on('error',()=>process.exit(1))"])
  assert probe.stdout.strip()=="404","Rogue fixture must be reachable from its own network"
  for family,cases in ([("bundle",matrix["cases"])] if regression_only else [("legacy",old["cases"]),("bundle",matrix["cases"])]):
   for c in cases:
    work=out/family/c["id"];work.mkdir(parents=True);(work/"home").mkdir()
    scenario=c.copy()
    if family=="bundle":
     scenario.update({"tree":c["fixture"],"cache":"warm" if "warm" in c["id"] else "cold","mutation":"none","baselineBundle":True,"baselineAdvice":c["stage"]=="jev","bundleCommand":c["command"]})
    (control/"scenario.json").write_text(json.dumps(scenario))
    run(["docker","run","--rm","--network","none",*common,*mount(work,"/work"),"--entrypoint","node",IMAGE,"/suite/prepare-case.js"])
    if family=="bundle":
     run(["docker","run","--rm","--network","none",*mount(work,"/work"),"--entrypoint","sh",IMAGE,"-c","mkdir -p /work/project/node_modules; printf 'previous install sentinel\\n' > /work/project/node_modules/PREVIOUS; chown -R 1000:1000 /work/project/node_modules"])
    cmd=["docker","run","--rm","--network",net if family=="legacy" else "none","--read-only","--cap-drop","ALL","--cap-add","SETUID","--cap-add","SETGID","--cap-add","SETPCAP","--security-opt","no-new-privileges","--tmpfs","/tmp:rw,nosuid,nodev,size=256m",*mount(SUITE,"/suite",True),*mount(scanner,"/scanner",True),*mount(control,"/control",True),*mount(work,"/work"),*mount(work/"home","/home/node"),"--add-host","rogue.fixture:"+rogue_ip,IMAGE]
    actual=run(cmd,check=False)
    result=json.loads((work/"process.json").read_text()) if (work/"process.json").exists() else {"exitCode":actual.returncode,"stderr":actual.stderr,"error":"runner failed"}
    modules=work/"project/node_modules"; lifecycle=(work/"LIFECYCLE-RAN").exists()
    trace=(work/"network.trace").read_text() if (work/"network.trace").exists() else ""
    inet_attempts=sum("connect(" in l and ("AF_INET" in l) for l in trace.splitlines())
    expected=c["expected"]
    if family=="legacy":
     present=all((modules/n/"index.js").is_file() for n in expected["installedPackages"]) if expected["nodeModulesPresent"] else not modules.exists()
     outcome=result["exitCode"]==expected["exitCode"] and present and not lifecycle
     route=result.get("routeProbe",{}).get("rejected") if c["mutation"]=="unapproved-source" else None
     if route is not None:outcome=outcome and route
     row={"id":c["id"],"group":c["group"],"family":family,"status":"measured","exitCode":result["exitCode"],"expectedExit":expected["exitCode"],"outcomePass":outcome,"auditReasonPass":False,"actualReason":None,"expectedReason":expected["summaryReason"],"installed":modules.exists(),"unauthorizedInstall":not expected["nodeModulesPresent"] and modules.exists(),"lifecycleRan":lifecycle,"elapsedMs":result.get("elapsedMs"),"unapprovedRouteRejected":route,"inetAttempts":inet_attempts}
    else:
     unsupported="MODULE_NOT_FOUND" in result.get("stderr","")
     row={"id":c["id"],"stage":c["stage"],"family":family,"status":"unsupported" if unsupported else "measured","actualExit":result["exitCode"],"expectedExit":expected["exitCode"],"actualReason":"BASELINE_BUNDLE_UNSUPPORTED" if unsupported else None,"expectedReason":expected["reason"],"passed":False,"skipped":False,"installed":modules.exists(),"previousUnchanged":(modules/"PREVIOUS").is_file() and sorted(p.name for p in modules.iterdir())==["PREVIOUS"],"lifecycleRan":lifecycle,"inetAttempts":inet_attempts,"advice":json.loads((work/"advice.json").read_text()) if (work/"advice.json").exists() else None}
    rows.append(row);print(json.dumps({"id":row["id"],"status":row["status"],"exit":result["exitCode"]}),flush=True)
  report={"baselineCommit":old["baselineCommit"],"imageId":run(["docker","image","inspect",IMAGE,"--format","{{.Id}}"]).stdout.strip(),"legacyContractSha256":hashlib.sha256((ROOT/"ci/managed-npm-v1/acceptance-v1.json").read_bytes()).hexdigest(),"bundleMatrixSha256":hashlib.sha256((SUITE/"matrix-v1.json").read_bytes()).hexdigest(),"rows":rows}
  (report_dir/"results.json").write_text(json.dumps(report,indent=2)+"\n")
 finally:
  for cid in containers:run(["docker","rm","-f",cid],check=False)
  for network in [net,rogue]:run(["docker","network","rm",network],check=False)
 print(str(report_dir/"results.json"))
if __name__=="__main__":main()

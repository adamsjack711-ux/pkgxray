#!/usr/bin/env python3
"""Build only a local test image, then execute immutable fixture expectations."""
import pathlib,subprocess,sys,uuid
root=pathlib.Path(__file__).resolve().parents[2]
def checked(args):subprocess.run(args,cwd=root,check=True)
network='pkgxray-demo-build-'+uuid.uuid4().hex[:8]
checked(['docker','network','create',network])
try:
 checked(['docker','build','--network',network,'-t','pkgxray-bundle-pilot:local','ci/npm-bundle-v1'])
finally:subprocess.run(['docker','network','rm',network],check=False,stdout=subprocess.DEVNULL)
label=sys.argv[1] if len(sys.argv)>1 else 'demo-'+uuid.uuid4().hex[:8]
checked([sys.executable,'ci/npm-bundle-v1/run-candidate.py',label])

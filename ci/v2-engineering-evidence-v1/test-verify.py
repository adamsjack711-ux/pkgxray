#!/usr/bin/env python3
"""Benign copied-artifact regression tests; measured originals are never changed."""
import importlib.util,json,pathlib,shutil,subprocess,tempfile,unittest,hashlib,os
ROOT=pathlib.Path(__file__).resolve().parents[2];SCRIPT=ROOT/'ci/v2-engineering-evidence-v1/verify.py'
spec=importlib.util.spec_from_file_location('evidence_checker',SCRIPT);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
def original(run,suite):return ROOT/(f'validation/npm-optional-contract-v1/candidate-traced-final-{run}/results.json'if suite=='optionals'else f'validation/{"npm-bundle-pilot-v1"if suite=="legacy"else"v2-bundle-portability"}/v2-optionals-hardened-candidate-{run}-{suite}/results.json')
class Checks(unittest.TestCase):
 def test_candidate_requires_index(self):
  with tempfile.TemporaryDirectory()as d:
   p=subprocess.run(['python3',str(SCRIPT),'--candidate-build-id','a'*64,'--output',d+'/out.json'],capture_output=True,text=True);self.assertNotEqual(p.returncode,0);self.assertIn('requires explicit reports index',p.stderr)
 def test_candidate_refuses_wrong_id_and_old_reports(self):
  with tempfile.TemporaryDirectory()as d:
   root=pathlib.Path(d);idx=root/'index.json';idx.write_text(json.dumps({f'{r}/{s}':str(original(r,s))for r in[1,2,3]for s in['legacy','peers','optionals']}));expected=json.loads((ROOT/'ci/v2-engineering-evidence-v1/evaluation-v1.json').read_text())['candidateBuildId']
   for value,message in[('a'*64,'Candidate runtime mismatch'),(expected,'Archived source mismatch')]:
    p=subprocess.run(['python3',str(SCRIPT),'--candidate-build-id',value,'--reports-index',str(idx),'--output',d+'/out.json'],capture_output=True,text=True);self.assertNotEqual(p.returncode,0);self.assertIn(message,p.stderr);self.assertFalse((root/'out.json').exists())
 def test_wrong_historical_source_refused(self):
  with tempfile.TemporaryDirectory(prefix='pkgxray-wrong-historical-')as name:
   root=pathlib.Path(name);(root/'package.json').write_text('{}');out=root/'result.json';p=subprocess.run(['python3',str(SCRIPT),'--historical-source-root',str(root),'--output',str(out)],capture_output=True,text=True);self.assertNotEqual(p.returncode,0);self.assertIn('Historical runtime mismatch',p.stderr);self.assertFalse(out.exists())
 def test_graph_orphan_refused(self):
  lock={'packages':{'':{'dependencies':{'parent':'1.0.0'}},'node_modules/parent':{},'node_modules/orphan':{}}}
  with self.assertRaisesRegex(ValueError,'Unreachable'):m.graph(lock,{'dependencies':{'parent':'1.0.0'}})
 def test_root_peer_only_traversal(self):
  lock={'packages':{'':{'peerDependencies':{'host':'1.0.0'}},'node_modules/host':{}}}
  self.assertEqual(m.graph(lock,lock['packages']['']),{'node_modules/host'})
 def test_graph_required_peer_and_optional_closure(self):
  lock={'packages':{'':{'dependencies':{'parent':'1.0.0','host':'1.0.0'},'optionalDependencies':{'leaf':'1.0.0'}},'node_modules/parent':{'peerDependencies':{'host':'1.0.0'}},'node_modules/host':{},'node_modules/leaf':{}}}
  self.assertEqual(m.graph(lock,lock['packages']['']),set(lock['packages'])-{''})
 def mutate(self,variant):
  with tempfile.TemporaryDirectory(prefix='pkgxray-engineering-check-')as name:
   temp=pathlib.Path(name);index={f'{r}/{s}':str(original(r,s))for r in[1,2,3]for s in['legacy','peers','optionals']};report=json.loads(original(1,'legacy').read_text());old=pathlib.Path(report['workRoot']);wr=temp/'work';wr.mkdir();case='verify-receipt-revoked'if variant=='revocation-condition'else'verify-trust-missing'if variant=='hidden-trust-file'else'prepare-direct-clean'
   for path in old.iterdir():
    if path.name==case:shutil.copytree(path,wr/path.name,ignore=shutil.ignore_patterns('signing.key','key.pem','private.key'))
    else:(wr/path.name).symlink_to(path,target_is_directory=path.is_dir())
   report['workRoot']=str(wr);work=wr/case
   if variant=='prepare-archive':
    archive=next((work/'bundle/archives').iterdir());archive.write_bytes(archive.read_bytes()+b'benign change')
   elif variant=='prepare-signature':
    p=work/'bundle/manifest.json';e=json.loads(p.read_text());e['signature']='A'+e['signature'][1:];p.write_text(json.dumps(e))
   elif variant=='revocation-condition':
    record=[x for x in report['operatorBoundary']['operations']if x['caseId']==case][-1];snapshot=temp/'public';shutil.copytree(record['publicSnapshot'],snapshot);p=snapshot/'policy.json';d=json.loads(p.read_text());d['revokedArtifacts']=[];p.chmod(0o600);p.write_text(json.dumps(d));record['publicSnapshot']=str(snapshot);record['publicFilesSha256']['policy.json']=hashlib.sha256(p.read_bytes()).hexdigest()
   elif variant=='hidden-trust-file':
    record=[x for x in report['operatorBoundary']['operations']if x['caseId']==case][-1];snapshot=temp/'public';shutil.copytree(record['publicSnapshot'],snapshot);(snapshot/'trust.json').write_text('{}');record['publicSnapshot']=str(snapshot)
   elif variant=='unknown-skipped':report['rows'][0]['skipped']=None
   path=temp/'report.json';path.write_text(json.dumps(report));index['1/legacy']=str(path);idx=temp/'index.json';idx.write_text(json.dumps(index));out=temp/'result.json';command=['python3',str(SCRIPT),'--reports-index',str(idx),'--output',str(out)];historical=os.environ.get('PKGXRAY_TEST_HISTORICAL_SOURCE_ROOT');command+=['--historical-source-root',historical]if historical else[];child=subprocess.run(command,text=True,capture_output=True);self.assertNotEqual(child.returncode,0)
   if variant!='unknown-skipped':
    d=json.loads(out.read_text());r=next(x for x in d['rows']if x['id']=='run-1/legacy/'+case);self.assertFalse(r['passed']);return r['error']
 def test_changed_prepare_archive_refused(self):self.assertIn('Archive SHA/SRI mismatch',self.mutate('prepare-archive'))
 def test_invalid_prepare_signature_refused(self):self.assertIn('Signature mathematics',self.mutate('prepare-signature'))
 def test_missing_actual_revocation_refused(self):self.assertIn('Actual invalid condition',self.mutate('revocation-condition'))
 def test_hidden_snapshot_file_refused(self):self.assertIn('unbound/missing',self.mutate('hidden-trust-file'))
 def test_unknown_skipped_flag_refused(self):self.mutate('unknown-skipped')
if __name__=='__main__':unittest.main()

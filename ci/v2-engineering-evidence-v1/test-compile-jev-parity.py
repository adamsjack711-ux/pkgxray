#!/usr/bin/env python3
import copy,datetime,importlib.util,json,pathlib,unittest
ROOT=pathlib.Path(__file__).resolve().parents[2];spec=importlib.util.spec_from_file_location('compiler',ROOT/'ci/v2-engineering-evidence-v1/compile-jev-parity.py');c=importlib.util.module_from_spec(spec);spec.loader.exec_module(c)
class CompilerTests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.expected=c.parse(c.regular(ROOT,c.EXPECTED));cls.contract=c.parse(c.regular(ROOT,c.CONTRACT));cls.raws=[c.regular(ROOT,p)for p in c.REPORTS];cls.peer=c.parse(c.regular(ROOT,c.INDEPENDENT));cls.controls=c.parse(c.regular(ROOT,c.CONTROLS));cls.source=c.source_build(ROOT);cls.harness={n:c.sha(c.regular(ROOT,'ci/jev-e2e-v1/'+n))for n in c.RUNTIME}
 def check(self,change=None,report_change=None,late=False):
  expected=copy.deepcopy(self.expected);contract=copy.deepcopy(self.contract);raws=list(self.raws);peer=copy.deepcopy(self.peer);controls=copy.deepcopy(self.controls)
  if report_change:
   r=c.parse(raws[0]);report_change(r);raws[0]=(json.dumps(r)+'\n').encode();peer['sourceSnapshots'][0]['reportSha256']=c.sha(raws[0])
  if change:change(expected,contract,raws,peer,controls)
  return c.validate(ROOT,expected,contract,raws,peer,controls,self.source,datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(days=8 if late else 0),self.harness)
 def test_honest126_and_original_freshness(self):
  rows,start,end,expiry=self.check();self.assertEqual(len(rows),126);self.assertEqual(expiry,start+datetime.timedelta(days=7));self.assertLess(start,end)
 def test_omitted_raw_case_refused(self):
  with self.assertRaises(c.Refused):self.check(report_change=lambda r:r['rows'].pop())
 def test_changed_expected_reason_refused(self):
  with self.assertRaises(c.Refused):self.check(lambda e,*_:e['cases'][0]['expectedPhases']['install'].update(reason='OTHER'))
 def test_omitted_expected_cell_refused(self):
  with self.assertRaises(c.Refused):self.check(lambda e,*_:e['cases'].pop())
 def test_duplicate_snapshot_refused(self):
  with self.assertRaises(c.Refused):self.check(lambda e,k,r,p,v:p['sourceSnapshots'].__setitem__(1,copy.deepcopy(p['sourceSnapshots'][0])))
 def test_wrong_raw_byte_hash_refused(self):
  with self.assertRaises(c.Refused):self.check(lambda e,k,r,p,v:p['sourceSnapshots'][0].update(reportSha256='0'*64))
 def test_skipped_case_refused(self):
  with self.assertRaises(c.Refused):self.check(report_change=lambda r:r['rows'][0].update(skipped=True))
 def test_missing_mandatory_phase_checks_refused(self):
  for key in ['sourceIdentityPass','boundaryPass','rawChmodPass','networkPass','auditPass']:
   with self.subTest(key=key),self.assertRaises(c.Refused):self.check(report_change=lambda r:r['rows'][0]['stages']['install'].pop(key))
 def test_mode_outcome_not_off_refused(self):
  with self.assertRaises(c.Refused):self.check(report_change=lambda r:r['rows'][1]['stages']['install']['receipt'].update(decision='deny'))
 def test_wrong_actual_host_source_refused(self):
  with self.assertRaises(c.Refused):self.check(report_change=lambda r:r['rows'][0]['stages']['install']['hostExecution'].update(sourceBuildIdAfter='0'*64))
 def test_dishonest_execution_window_refused(self):
  with self.assertRaises(c.Refused):self.check(report_change=lambda r:r['rows'][0]['stages']['install']['hostExecution'].update(completedAt='2000-01-01T00:00:00.000Z'))
 def test_expired_original_times_cannot_refresh(self):
  with self.assertRaises(c.Refused):self.check(late=True)
 def test_independent_rows_or_events_missing_refused(self):
  for key in ['terminalReasonsChecked','artifactDecisionReasonsChecked','hostTimedStagesChecked']:
   with self.subTest(key=key),self.assertRaises(c.Refused):self.check(lambda e,kc,r,p,v:p.update({key:0}))
  with self.assertRaises(c.Refused):self.check(lambda e,k,r,p,v:p['rows'].pop())
 def test_control_omission_refused(self):
  with self.assertRaises(c.Refused):self.check(lambda e,k,r,p,v:v['rows'].pop())
 def test_mislabelled_repeat_refused(self):
  with self.assertRaises(c.Refused):self.check(lambda e,*_:e['cases'][0].update(runId='run-3'))
 def test_independent_example_inflation_refused(self):
  with self.assertRaises(c.Refused):self.check(lambda e,*_:e.update(uniqueScenarios=126))
 def test_duplicate_json_key_rejected(self):
  with self.assertRaises(c.Refused):c.parse(b'{"a":1,"a":2}')
if __name__=='__main__':unittest.main()

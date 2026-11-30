#!/usr/bin/env python3
"""Benign input-control checks; not benchmark samples."""
import importlib.util,json,pathlib,shutil,subprocess,tempfile,unittest
HERE=pathlib.Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('perf_generator',HERE/'generate.py');generator=importlib.util.module_from_spec(spec);spec.loader.exec_module(generator)
class InputControls(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory(prefix='pkgxray-perf-input-check-');self.root=pathlib.Path(self.temp.name);self.fixture=self.root/'fixture';generator.generate(self.fixture)
 def tearDown(self):self.temp.cleanup()
 def check(self):return subprocess.run(['python3',str(HERE/'check-inputs.py'),str(self.fixture)],capture_output=True,text=True).returncode
 def test_deterministic_and_complete(self):
  other=self.root/'other';generator.generate(other)
  first={p.relative_to(self.fixture).as_posix():p.read_bytes()for p in self.fixture.rglob('*')if p.is_file()};second={p.relative_to(other).as_posix():p.read_bytes()for p in other.rglob('*')if p.is_file()}
  self.assertEqual(first,second);self.assertEqual(self.check(),0)
 def test_changed_archive_refused(self):
  p=next((self.fixture/'registry').glob('*.tgz'));p.write_bytes(p.read_bytes()+b'inert-change');self.assertNotEqual(self.check(),0)
 def test_changed_project_refused(self):
  p=self.fixture/'project/package-lock.json';p.write_bytes(p.read_bytes()+b'\n');self.assertNotEqual(self.check(),0)
 def test_missing_selected_archive_refused(self):
  next((self.fixture/'registry').glob('*.tgz')).unlink();self.assertNotEqual(self.check(),0)
 def test_existing_output_refused(self):
  with self.assertRaises(ValueError):generator.generate(self.fixture)
if __name__=='__main__':unittest.main()

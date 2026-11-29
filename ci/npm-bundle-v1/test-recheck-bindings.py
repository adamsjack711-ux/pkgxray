#!/usr/bin/env python3
"""Harmless temp-only report binding/audit regressions; no retained inputs mutate."""
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
BUILD = 'a' * 64


class BindingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='pkgxray-recheck-binding-')
        self.addCleanup(self.temp.cleanup)
        self.base = pathlib.Path(self.temp.name).resolve()

    def fixture(self, mode):
        repo = self.base / mode / 'repo'
        relative = 'ci/npm-bundle-v1/recheck-results.py' if mode == 'legacy' else 'ci/npm-bundle-compat-v1/recheck.py'
        script = repo / relative; script.parent.mkdir(parents=True)
        shutil.copyfile(ROOT / relative, script)
        workroot = self.base / mode / 'retained'; workroot.mkdir()
        (workroot / 'scanner/src').mkdir(parents=True)
        (workroot / 'scanner/src/artifact.js').write_text("module.exports={BUILD_ID:'" + BUILD + "'};\n")
        work = workroot / 'negative'
        (work / 'project/node_modules').mkdir(parents=True)
        (work / 'project/node_modules/PREVIOUS').write_bytes(b'previous install sentinel\n')
        (work / 'network.trace').write_text('')
        audit = {'schemaVersion': 1, 'reason': 'FIXTURE_REFUSED', 'artifactSha256': 'b' * 64, 'issuedAt': '2026-11-29T12:00:00.000Z'}
        (work / 'audit.jsonl').write_text(json.dumps(audit) + '\n')
        (work / 'process.json').write_text(json.dumps({'exitCode': 3, 'uid': 1000, 'capabilities': '0000000000000000',
            'noNewPrivileges': '1', 'operatorMountReadOnly': True, 'signingKeyAbsent': True}))
        row = {'id': 'negative', 'stage': 'install', 'audit': audit, 'runtimePass': True, 'exactLockedFetchOnly': True,
            'networkPass': True, 'expected': {'network': 'none', 'buildMarker': False, 'installedTree': 'previous-install-unchanged',
                'reason': 'FIXTURE_REFUSED', 'exitCode': 3}}
        location = 'validation/npm-bundle-pilot-v1' if mode == 'legacy' else 'validation/v2-bundle-portability'
        report = repo / location / 'binding-fixture/results.json'; report.parent.mkdir(parents=True)
        report.write_text(json.dumps({'sourceBuildId': BUILD, 'workRoot': str(workroot), 'note': 'UTF-8 fixture ∆', 'rows': [row]}, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        output = self.base / mode / 'checked.json'
        env = {k: v for k, v in os.environ.items() if k not in ('NODE_OPTIONS', 'NODE_PATH')}
        env['PKGXRAY_RECHECK_OUTPUT' if mode == 'legacy' else 'PKGXRAY_COMPAT_RECHECK_OUTPUT'] = str(output)
        return script, report, output, env

    def run_checker(self, script, env):
        return subprocess.run(['python3', str(script), 'binding-fixture'], env=env, capture_output=True, text=True, timeout=15)

    def test_both_emit_exact_report_bytes_and_verified_source_identity(self):
        for mode in ['legacy', 'peers']:
            with self.subTest(mode=mode):
                script, report, output, env = self.fixture(mode); original = report.read_bytes()
                result = self.run_checker(script, env); self.assertEqual(result.returncode, 0, result.stderr)
                checked = json.loads(output.read_text())
                self.assertEqual(checked['sourceSnapshots'], [{'report': str(report.absolute()),
                    'reportSha256': hashlib.sha256(original).hexdigest(), 'sourceBuildId': BUILD, 'passed': True}])
                self.assertEqual(report.read_bytes(), original)

    def test_both_parse_and_hash_one_buffer_even_if_report_changes_after_the_read(self):
        for mode in ['legacy', 'peers']:
            with self.subTest(mode=mode):
                script, report, output, env = self.fixture(mode); original = report.read_bytes()
                counts = self.base / mode / 'read-count.txt'
                wrapper = self.base / mode / 'wrapper.py'
                wrapper.write_text('''import pathlib,runpy,sys
report=pathlib.Path(%r);original=pathlib.Path.read_bytes;reads=0
def changed_after_read(self):
 global reads
 data=original(self)
 if self==report:
  reads+=1
  self.write_bytes(data+b'\\n')
 return data
pathlib.Path.read_bytes=changed_after_read
sys.argv=[%r,'binding-fixture']
try:runpy.run_path(%r,run_name='__main__')
finally:pathlib.Path(%r).write_text(str(reads))
''' % (str(report), str(script), str(script), str(counts)))
                result = subprocess.run(['python3', str(wrapper)], env=env, capture_output=True, text=True, timeout=15)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(counts.read_text(), '1')
                self.assertNotEqual(report.read_bytes(), original)
                self.assertEqual(json.loads(output.read_text())['sourceSnapshots'][0]['reportSha256'], hashlib.sha256(original).hexdigest())

    def test_both_reject_changed_terminal_audit_even_if_reason_still_matches(self):
        for mode in ['legacy', 'peers']:
            with self.subTest(mode=mode):
                script, report, output, env = self.fixture(mode)
                data = json.loads(report.read_text()); data['rows'][0]['audit']['issuedAt'] = '2026-11-29T13:00:00.000Z'
                report.write_text(json.dumps(data))
                result = self.run_checker(script, env); self.assertEqual(result.returncode, 1)
                checked = json.loads(output.read_text()); self.assertEqual(checked['passed'], 0)
                self.assertFalse(checked['rows'][0]['checks']['audit'])

    def test_both_refuse_to_overwrite_existing_evidence(self):
        for mode in ['legacy', 'peers']:
            with self.subTest(mode=mode):
                script, report, output, env = self.fixture(mode)
                self.assertEqual(self.run_checker(script, env).returncode, 0)
                original = output.read_bytes(); again = self.run_checker(script, env)
                self.assertNotEqual(again.returncode, 0); self.assertEqual(output.read_bytes(), original)


if __name__ == '__main__':
    unittest.main()

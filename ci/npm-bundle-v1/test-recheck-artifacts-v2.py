#!/usr/bin/env python3
"""Temporary benign fixture regressions; never mutate retained runner artifacts."""
import base64
import copy
import hashlib
import importlib.util
import io
import json
import pathlib
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('recheck_artifacts_v2', HERE / 'recheck-artifacts-v2.py')
check = importlib.util.module_from_spec(spec); spec.loader.exec_module(check)
BUILD = 'a' * 64
KEYS = "const c=require('node:crypto');const k=c.generateKeyPairSync('ed25519');console.log(JSON.stringify({private:k.privateKey.export({type:'pkcs8',format:'pem'}),public:k.publicKey.export({type:'spki',format:'pem'})}));"
SIGN = r'''
const fs=require('node:fs'),crypto=require('node:crypto');const file=process.argv[1];const value=JSON.parse(fs.readFileSync(file));
function canonical(v){if(Array.isArray(v))return '['+v.map(canonical).join(',')+']';if(v&&typeof v==='object')return '{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+canonical(v[k])).join(',')+'}';return JSON.stringify(v);}
const {signature,...payload}=value;value.signature=crypto.sign(null,Buffer.from(canonical(payload)),fs.readFileSync(process.argv[2])).toString('base64');fs.writeFileSync(file,JSON.stringify(value));
'''


def tar_bytes(files, unsafe=None):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode='w:gz', format=tarfile.USTAR_FORMAT) as archive:
        root = tarfile.TarInfo('package'); root.type = tarfile.DIRTYPE; archive.addfile(root)
        for name, data in files.items():
            entry = tarfile.TarInfo('package/' + name); entry.size = len(data); archive.addfile(entry, io.BytesIO(data))
        if unsafe:
            name, kind = unsafe; entry = tarfile.TarInfo(name); entry.type = kind
            if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE): entry.linkname = '../../outside'
            archive.addfile(entry, io.BytesIO())
    return output.getvalue()


class CheckerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = json.loads(subprocess.check_output(['node', '-e', KEYS], text=True))

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='pkgxray-artifact-check-test-')
        self.addCleanup(self.temporary.cleanup)
        self.root = pathlib.Path(self.temporary.name)
        (self.root / 'scanner/src').mkdir(parents=True)
        (self.root / 'scanner/src/artifact.js').write_text("module.exports={BUILD_ID:'" + BUILD + "'};\n")
        self.work = self.root / 'positive'; self.project = self.work / 'project'
        (self.work / 'bundle/archives').mkdir(parents=True)
        (self.work / 'operator').mkdir()
        (self.project / 'node_modules').mkdir(parents=True)
        self.files = [
            {'package.json': b'{"name":"fixture-parent","version":"1.0.0"}', 'index.js': b'module.exports=42;\n', '.pkgxray-install.json': b'ordinary archived file, not generated metadata\n'},
            {'package.json': b'{"name":"fixture-child","version":"1.0.0"}', 'index.js': b'module.exports=7;\n'}
        ]
        self.locations = ['node_modules/fixture-parent', 'node_modules/fixture-parent/node_modules/fixture-child']
        self.lock = {'lockfileVersion': 3, 'packages': {'': {'name': 'fixture-root', 'version': '1.0.0'}}}
        self.dependencies = []
        for index, location in enumerate(self.locations):
            name = location.split('/')[-1]
            archive = tar_bytes(self.files[index]); sha = hashlib.sha256(archive).hexdigest()
            sri = 'sha512-' + base64.b64encode(hashlib.sha512(archive).digest()).decode()
            (self.work / 'bundle/archives' / (sha + '.tgz')).write_bytes(archive)
            locked = {'version': '1.0.0', 'resolved': 'https://fixture.invalid/' + name + '.tgz', 'integrity': sri}
            self.lock['packages'][location] = locked
            self.dependencies.append({'location': location, 'name': name, **locked, 'archiveSha256': sha})
            for file, data in self.files[index].items():
                target = self.project / location / file; target.parent.mkdir(parents=True, exist_ok=True); target.write_bytes(data)
        (self.project / 'package.json').write_text('{"name":"fixture-root","version":"1.0.0"}')
        self.write_lock()
        self.manifest = {'format': 'pkgxray-npm-bundle-v1', 'signerId': 'fixture', 'body': {
            'schemaVersion': 1, 'scannerBuildId': BUILD, 'manifestSha256': check.digest((self.project / 'package.json').read_bytes()),
            'lockfileSha256': check.digest((self.project / 'package-lock.json').read_bytes()), 'dependencies': self.dependencies}}
        (self.work / 'operator/trust.json').write_text(json.dumps({'signers': {'fixture': {'status': 'active', 'publicKey': self.keys['public']}}}))
        self.sign()
        (self.project / 'node_modules/.pkgxray-install.json').write_text(json.dumps({'scannerBuildId': BUILD, 'lifecycleScripts': 'disabled', 'skipped': [], 'installed': self.locations}))
        negative = self.root / 'negative/project/node_modules'; negative.mkdir(parents=True)
        (negative / 'PREVIOUS').write_bytes(b'previous install sentinel\n')
        self.report = self.root / 'results.json'
        self.report.write_text(json.dumps({'sourceBuildId': BUILD, 'workRoot': str(self.root), 'rows': [
            {'id': 'positive', 'passed': False, 'installedApprovedTree': False, 'runtimePass': False, 'expected': {'installedTree': 'approved-bytes'}},
            {'id': 'negative', 'passed': True, 'previousUnchanged': True, 'expected': {'installedTree': 'previous-install-unchanged'}}]}))
        self.report_before = self.report.read_bytes()

    def write_lock(self):
        (self.project / 'package-lock.json').write_text(json.dumps(self.lock))

    def sign(self):
        file = self.work / 'bundle/manifest.json'; file.write_text(json.dumps(self.manifest))
        key = self.root / 'temporary-fixture-signing-key.pem'; key.write_text(self.keys['private']); key.chmod(0o600)
        try:
            subprocess.run(['node', '-e', SIGN, str(file), str(key)], check=True, capture_output=True)
        finally:
            key.unlink()

    def changed_archive(self, unsafe):
        archive = tar_bytes(self.files[0], unsafe)
        sha = hashlib.sha256(archive).hexdigest(); sri = 'sha512-' + base64.b64encode(hashlib.sha512(archive).digest()).decode()
        self.dependencies[0]['archiveSha256'] = sha; self.dependencies[0]['integrity'] = sri
        self.lock['packages'][self.locations[0]]['integrity'] = sri; self.write_lock()
        self.manifest['body']['lockfileSha256'] = check.digest((self.project / 'package-lock.json').read_bytes())
        (self.work / 'bundle/archives' / (sha + '.tgz')).write_bytes(archive); self.sign()

    def checked(self):
        result = check.check_reports([self.report])
        self.assertEqual(self.report.read_bytes(), self.report_before, 'checker changed its raw input report')
        return result

    def failed(self, reason, case='positive'):
        result = self.checked(); self.assertFalse(result['ready']); row = next(r for r in result['rows'] if r['id'] == case)
        self.assertFalse(row['passed']); self.assertEqual(row['reason'], reason)

    def test_pristine_nested_tree_passes_without_trusting_report_success_flags(self):
        result = self.checked(); self.assertTrue(result['ready']); self.assertEqual(result['passed'], 2)
        self.assertEqual(result['archivesChecked'], 2); self.assertEqual(result['positiveInstalledCases'], {'passed': 1, 'total': 1})
        self.assertEqual(result['regularFilesChecked'], 6)

    def test_report_binding_hashes_exact_parsed_bytes_and_source_identity(self):
        result = self.checked()
        self.assertEqual(result['sourceSnapshots'], [{'report': str(self.report.absolute()),
            'reportSha256': hashlib.sha256(self.report_before).hexdigest(), 'sourceBuildId': BUILD, 'passed': True}])

    def test_report_hash_uses_same_read_even_if_input_changes_after_read(self):
        original_regular = check.regular
        calls = []
        def changed_after_read(file, maximum=check.MAX_FILE):
            raw = original_regular(file, maximum)
            if file == self.report:
                calls.append(file)
                self.report.write_bytes(raw + b'\n')
            return raw
        with mock.patch.object(check, 'regular', changed_after_read):
            result = check.check_reports([self.report])
        self.assertTrue(result['ready'])
        self.assertEqual(len(calls), 1)
        self.assertNotEqual(self.report.read_bytes(), self.report_before)
        self.assertEqual(result['sourceSnapshots'][0]['reportSha256'], hashlib.sha256(self.report_before).hexdigest())

    def test_altered_installed_bytes_fail(self):
        (self.project / self.locations[1] / 'index.js').write_bytes(b'changed bytes\n'); self.failed('INSTALLED_FILE_DIGEST_MISMATCH')

    def test_missing_installed_file_fails(self):
        (self.project / self.locations[1] / 'index.js').unlink(); self.failed('MISSING_INSTALLED_FILE')

    def test_unexpected_installed_file_fails(self):
        (self.project / self.locations[1] / 'extra.js').write_bytes(b'benign'); self.failed('UNEXPECTED_INSTALLED_FILE')

    def test_expected_nested_receipt_named_file_is_not_ignored(self):
        (self.project / self.locations[0] / '.pkgxray-install.json').write_bytes(b'changed archived bytes'); self.failed('INSTALLED_FILE_DIGEST_MISMATCH')

    def test_missing_nested_receipt_named_file_is_not_ignored(self):
        (self.project / self.locations[0] / '.pkgxray-install.json').unlink(); self.failed('MISSING_INSTALLED_FILE')

    def test_unexpected_nested_receipt_named_file_is_not_ignored(self):
        (self.project / self.locations[1] / '.pkgxray-install.json').write_text('{}'); self.failed('UNEXPECTED_INSTALLED_FILE')

    def test_installed_symlink_is_rejected(self):
        (self.project / self.locations[1] / 'index.js').unlink()
        (self.project / self.locations[1] / 'index.js').symlink_to(self.project / self.locations[0] / 'index.js')
        self.failed('UNSAFE_INSTALLED_ENTRY')

    def test_tar_paths_and_link_special_types_are_rejected(self):
        for name, kind in [('package/../escape', tarfile.REGTYPE), ('/absolute', tarfile.REGTYPE), ('package\\backslash', tarfile.REGTYPE),
                           ('package//empty', tarfile.REGTYPE), ('package/link', tarfile.SYMTYPE), ('package/hard', tarfile.LNKTYPE), ('package/fifo', tarfile.FIFOTYPE)]:
            with self.subTest(name=name): self.changed_archive((name, kind)); self.failed('UNSAFE_ARCHIVE_ENTRY')

    def test_altered_archive_bytes_fail(self):
        dep = self.dependencies[0]; file = self.work / 'bundle/archives' / (dep['archiveSha256'] + '.tgz')
        file.write_bytes(file.read_bytes() + b'altered'); self.failed('ARCHIVE_DIGEST_MISMATCH')

    def test_invalid_signature_fails(self):
        file = self.work / 'bundle/manifest.json'; data = json.loads(file.read_text()); data['signature'] = base64.b64encode(b'0' * 64).decode()
        file.write_text(json.dumps(data)); self.failed('MANIFEST_SIGNATURE_INVALID')

    def test_changed_snapshot_identity_fails_run(self):
        (self.root / 'scanner/src/artifact.js').write_text("module.exports={BUILD_ID:'" + 'b' * 64 + "'};\n")
        result = self.checked(); self.assertFalse(result['ready']); self.assertEqual(result['inputErrors'][0]['reason'], 'SOURCE_SNAPSHOT_MISMATCH')

    def test_changed_previous_sentinel_fails(self):
        (self.root / 'negative/project/node_modules/PREVIOUS').write_bytes(b'changed'); self.failed('PREVIOUS_INSTALL_CHANGED', 'negative')

    def test_unexpected_previous_file_fails(self):
        (self.root / 'negative/project/node_modules/extra').write_bytes(b'benign'); self.failed('PREVIOUS_INSTALL_CHANGED', 'negative')

    def test_cli_rechecks_explicit_report_and_refuses_overwriting_evidence(self):
        output = self.root / 'checked.json'
        command = ['python3', str(HERE / 'recheck-artifacts-v2.py'), '--output', str(output), str(self.report)]
        result = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr); self.assertTrue(json.loads(output.read_text())['ready'])
        again = subprocess.run(command, capture_output=True, text=True)
        self.assertNotEqual(again.returncode, 0); self.assertEqual(self.report.read_bytes(), self.report_before)


if __name__ == '__main__':
    unittest.main()

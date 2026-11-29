#!/usr/bin/env python3
"""Frozen HB003/004 regression; actual alias HB001/002 checked in every job."""
import importlib.util,pathlib,tempfile,hashlib,json
HERE=pathlib.Path(__file__).resolve().parent
contract=HERE/'harness-boundary-v1.json'
assert hashlib.sha256(contract.read_bytes()).hexdigest()==contract.with_suffix('.sha256').read_text().split()[0]
spec=importlib.util.spec_from_file_location('optional_runner',HERE/'run.py');runner=importlib.util.module_from_spec(spec);spec.loader.exec_module(runner)
with tempfile.TemporaryDirectory()as temporary:
 root=pathlib.Path(temporary);(root/'PREVIOUS').write_bytes(b'previous install sentinel\n');assert runner.previous_state(root)['unchanged']is True
 (root/'PREVIOUS').write_bytes(b'altered sentinel content!\n');assert runner.previous_state(root)['unchanged']is False
 (root/'PREVIOUS').write_bytes(b'previous install sentinel\n');(root/'EXTRA').write_text('inert');assert runner.previous_state(root)['unchanged']is False
print(json.dumps({'contract':'optional-harness-boundary-v1','sentinelRegressions':{'passed':3,'total':3},'aliasChecks':'Real UID1000 W_OK/ownership checks retained before and after every job; no mock.'}))

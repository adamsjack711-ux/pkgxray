#!/usr/bin/env python3
"""Inert direct verifier regression. Never installs or executes package code."""
import argparse
import base64
import datetime
import gzip
import hashlib
import io
import json
import os
import pathlib
import subprocess
import tarfile
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
HERE = pathlib.Path(__file__).resolve().parent
ENV = {'PATH': '/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin', 'LANG': 'C.UTF-8', 'NODE_OPTIONS': '', 'NODE_PATH': ''}
PACKAGE = 'inert-tree-bin-fixture'

def sha(data):
    return hashlib.sha256(data).hexdigest()

def build(root):
    names = ['package.json', 'components/compose/package.json', 'components/compose/LICENSE']
    for prefix in ['src', 'bin', 'components/compose/src', 'components/compose/bin']:
        names += [p.relative_to(root).as_posix() for p in (root / prefix).rglob('*') if p.is_file()]
    digest = hashlib.sha256()
    for name in sorted(names):
        file = root / name
        assert file.is_file() and not file.is_symlink()
        raw = file.read_bytes()
        digest.update((name + '\0' + str(len(raw)) + '\0').encode())
        digest.update(raw)
    return digest.hexdigest()

def inventory(root):
    result = {}
    for p in sorted(root.rglob('*')):
        name = p.relative_to(root).as_posix()
        if p.is_symlink():
            result[name] = {'kind': 'link', 'target': os.readlink(p)}
        elif p.is_file():
            result[name] = {'kind': 'file', 'sha256': sha(p.read_bytes())}
        elif p.is_dir():
            result[name] = {'kind': 'directory'}
        else:
            raise ValueError('Unsupported fixture file')
    return result

NODE = r'''
const fs=require('node:fs'),path=require('node:path');
const input=JSON.parse(fs.readFileSync(process.argv[1]));
const {verifyInstalled}=require(path.join(input.sourceRoot,'src/install.js'));
(async()=>{
 const rows=[];
 for(const c of input.cases){
  let outcome='returned',result=null,error=null;
  try{result=await verifyInstalled(c.project,[{...c.package,files:new Map(c.package.files)}],{requireCompleteTree:true});}
  catch(e){outcome='threw';error={code:e.code||null,reason:e.reason||null,message:String(e.message)};}
  rows.push({id:c.id,expectedMethodOutcome:c.expectedMethodOutcome,actualMethodOutcome:outcome,passed:outcome===c.expectedMethodOutcome,result,error,skipped:false});
 }
 console.log(JSON.stringify({rows}));process.exitCode=rows.every(r=>r.passed)?0:1;
})().catch(e=>{console.error(e.stack);process.exitCode=2;});
'''

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source-root', type=pathlib.Path, default=ROOT)
    parser.add_argument('--expected-build')
    parser.add_argument('--output', type=pathlib.Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    assert not output.exists()
    source = args.source_root.resolve()
    contract_raw = (HERE / 'contract-v1.json').read_bytes()
    assert sha(contract_raw) == (HERE / 'contract-v1.sha256').read_text().strip()
    contract = json.loads(contract_raw)
    expected_build = args.expected_build or contract['baselineSourceBuildId']
    before_build = build(source)
    assert before_build == expected_build, 'Source digest must match before importing installer'
    for name, expected in contract['fixtureFiles'].items():
        assert sha((HERE / name).read_bytes()) == expected
    with tempfile.TemporaryDirectory(prefix='pkgxray-bin-identity-') as temporary:
        scratch = pathlib.Path(temporary).resolve()
        cases, before = [], {}
        for case in contract['cases']:
            case_root = scratch / case['id']
            project = case_root / 'project'
            package = project / 'node_modules' / PACKAGE
            package.mkdir(parents=True)
            files = {'package.json': (HERE / 'fixtures' / case['manifestFixture']).read_bytes(), **{n: (HERE / 'fixtures' / n).read_bytes() for n in ['index.js', 'README.md']}}
            stream = io.BytesIO()
            with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as archive:
                for name, raw in sorted(files.items()):
                    member = tarfile.TarInfo('package/' + name)
                    member.size, member.mtime = len(raw), 0
                    member.mode = 0o755 if name == 'index.js' else 0o644
                    archive.addfile(member, io.BytesIO(raw))
                    (package / name).write_bytes(raw)
            compressed = gzip.compress(stream.getvalue(), mtime=0)
            archive_file = case_root / 'fixture.tgz'
            archive_file.write_bytes(compressed)
            with tarfile.open(fileobj=io.BytesIO(compressed), mode='r:gz') as archive:
                assert {m.name.removeprefix('package/'): archive.extractfile(m).read() for m in archive.getmembers()} == files
            outside = case_root / 'outside.js'
            outside.write_bytes(b'module.exports = 0; // inert outside-link target\n')
            bins = project / 'node_modules/.bin'
            for name, target in case['links'].items():
                bins.mkdir(exist_ok=True)
                destination = outside if target == '$OUTSIDE_INERT_FILE' else package / target
                (bins / name).symlink_to(os.path.relpath(destination, bins))
            manifest = json.loads(files['package.json'])
            entry = {'version': '1.0.0', 'resolved': 'https://registry.fixture/inert-tree-bin-fixture.tgz', 'integrity': 'sha512-' + base64.b64encode(hashlib.sha512(compressed).digest()).decode()}
            if 'bin' in manifest:
                entry['bin'] = manifest['bin']
            cases.append({'id': case['id'], 'project': str(project), 'expectedMethodOutcome': case['expectedMethodOutcome'], 'package': {'location': 'node_modules/' + PACKAGE, 'name': PACKAGE, 'version': '1.0.0', 'entry': entry, 'artifactSha256': sha(compressed), 'files': [[n, sha(raw)] for n, raw in files.items()]}})
            before[case['id']] = inventory(case_root)
        source_input = scratch / 'input.json'
        source_input.write_text(json.dumps({'sourceRoot': str(source), 'cases': cases}))
        environment = {**ENV, 'HOME': str(scratch / 'home')}
        started = datetime.datetime.now(datetime.timezone.utc).isoformat()
        run = subprocess.run(['node', '-e', NODE, str(source_input)], capture_output=True, env=environment, timeout=30)
        completed = datetime.datetime.now(datetime.timezone.utc).isoformat()
        assert run.returncode in [0, 1] and not run.stderr, run.stderr.decode()
        result = json.loads(run.stdout)
        assert [r['id'] for r in result['rows']] == [c['id'] for c in contract['cases']]
        for row in result['rows']:
            row['filesystemUnchanged'] = inventory(scratch / row['id']) == before[row['id']]
            assert row['filesystemUnchanged']
        after_build = build(source)
        assert after_build == before_build
        result.update({'schemaVersion': 1, 'scope': contract['scope'], 'startedAt': started, 'completedAt': completed, 'sourceRoot': str(source), 'sourceBuildIdBefore': before_build, 'sourceBuildIdAfter': after_build, 'contractSha256': sha(contract_raw), 'probeSha256': sha(pathlib.Path(__file__).read_bytes()), 'exit': run.returncode, 'stdoutSha256': sha(run.stdout), 'stderrSha256': sha(run.stderr), 'passed': sum(r['passed'] for r in result['rows']), 'total': len(result['rows']), 'skipped': 0, 'actualNpmInstalls': 0, 'packageCodeExecutions': 0, 'readinessGateClaim': False, 'fixtureInventories': before})
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open('x') as target:
            target.write(json.dumps(result, indent=2) + '\n')
        print(json.dumps({k: result[k] for k in ['passed', 'total', 'skipped', 'exit', 'actualNpmInstalls', 'packageCodeExecutions', 'readinessGateClaim']}))
        return run.returncode

if __name__ == '__main__':
    raise SystemExit(main())

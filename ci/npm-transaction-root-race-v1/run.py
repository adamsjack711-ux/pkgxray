"""Trusted helper race controls in disposable owned fixtures only."""
import errno
import hashlib
import json
import os
import pathlib
import platform
import selectors
import subprocess
import sys
import tempfile

REV = '4e65eca03dea01547bae3fcdb50734c5140766c6'
sha = lambda b: hashlib.sha256(b).hexdigest()
out = pathlib.Path(sys.argv[1]).resolve()
out.mkdir(parents=True, exist_ok=False)
original = subprocess.check_output(['git', 'show', REV + ':src/transaction-rename.c'])
assert sha(original) == '9db87d16a3980587aa0fb88823b86fa69f35dc2ef1abcb28c35b4a2b5a811b65'
anchor = b'  int result;\n'
assert original.count(anchor) == 1
barrier = b'  if(write(STDOUT_FILENO,"READY\\n",6)!=6)return reject(EIO);\n  char release; if(read(STDIN_FILENO,&release,1)!=1)return reject(EIO);\n'

def inventory(p):
    try:
        s = p.lstat()
    except FileNotFoundError:
        return None
    return {'device': str(s.st_dev), 'inode': str(s.st_ino),
            'mode': s.st_mode, 'sha256': sha(p.read_bytes())}

rows = []
for number in [1, 2]:
    name = f'RR{number:03}'
    with tempfile.TemporaryDirectory(prefix='pkgxray-owned-rename-race-') as temporary:
        root = pathlib.Path(temporary).resolve()
        root.chmod(0o700)
        source = original.replace(anchor, barrier + anchor)
        if number == 2:
            for flag in [b'RENAME_NOREPLACE', b'RENAME_EXCL']:
                old = b'target,argv[4],' + flag + b')'
                assert source.count(old) == 1
                source = source.replace(old, b'target,argv[4],0)')
        c = root / 'helper.c'
        binary = root / 'helper'
        c.write_bytes(source)
        (out / (name + '-instrumented.c')).write_bytes(source)
        env = {'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C', 'HOME': str(root), 'TMPDIR': str(root)}
        compiler = '/usr/bin/cc'
        version = subprocess.run([compiler, '--version'], env=env, capture_output=True, timeout=30, check=True)
        argv = [compiler, '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2', str(c), '-o', str(binary)]
        compiled = subprocess.run(argv, env=env, capture_output=True, timeout=30)
        (out / (name + '-compile.stderr')).write_bytes(compiled.stderr)
        assert compiled.returncode == 0, compiled.stderr
        binary.chmod(0o700)
        (out / (name + '-helper.bin')).write_bytes(binary.read_bytes())
        source_dir, target_dir = root / 'source', root / 'target'
        source_dir.mkdir(); target_dir.mkdir()
        a, b, sentinel = source_dir / 'artifact', target_dir / 'artifact', root / 'OUTSIDE'
        a.write_bytes(b'EXACT_SOURCE_INERT\n'); sentinel.write_bytes(b'EXACT_OUTSIDE_INERT\n')
        before = {'source': inventory(a), 'target': inventory(b), 'outside': inventory(sentinel)}
        assert before['target'] is None
        cmd = [str(binary), str(source_dir), 'artifact', str(target_dir), 'artifact',
               before['source']['device'], before['source']['inode']]
        p = subprocess.Popen(cmd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(p.stdout, selectors.EVENT_READ)
                assert selector.select(10), 'No bounded READY handshake'
                ready = os.read(p.stdout.fileno(), 6)
            assert ready == b'READY\n', ready
            b.write_bytes(b'EXACT_RACING_TARGET_INERT\n')
            racing_target = inventory(b)
            stdout, stderr = p.communicate(b'X', timeout=10)
        finally:
            if p.poll() is None:
                p.kill(); p.wait(timeout=5)
        assert len(stdout) + len(stderr) < 4096
        (out / (name + '.stdout')).write_bytes(ready + stdout)
        (out / (name + '.stderr')).write_bytes(stderr)
        after = {'source': inventory(a), 'target': inventory(b), 'outside': inventory(sentinel)}
        preservation = after['source'] == before['source'] and after['target'] == racing_target
        outside_ok = after['outside'] == before['outside']
        if number == 1:
            passed = p.returncode == 1 and stderr == f'ERRNO={errno.EEXIST}\n'.encode() and preservation and outside_ok
        else:
            passed = p.returncode == 0 and after['source'] is None and after['target'] == before['source'] and not preservation and outside_ok
        rows.append({'id': name, 'passed': passed, 'skipped': False, 'exit': p.returncode,
                     'preservationExpectationMet': preservation, 'outsidePreserved': outside_ok,
                     'before': before, 'racingTargetBeforeRename': racing_target, 'after': after,
                     'compiler': compiler, 'compilerSha256': sha(pathlib.Path(compiler).read_bytes()),
                     'compilerVersion': version.stdout.decode(), 'compileArgv': argv, 'compileExit': compiled.returncode,
                     'argv': cmd, 'environment': env, 'sourceSha256': sha(source), 'binarySha256': sha(binary.read_bytes())})
result = {'sourceCommit': REV, 'originalSourceSha256': sha(original), 'platform': platform.platform(),
          'scope': 'Actual local owned inert trusted C fixtures, test-only rendezvous; no runtime edits, Linux or powerloss claims',
          'passed': sum(r['passed'] for r in rows), 'total': 2, 'skipped': 0, 'rows': rows}
(out / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
print(json.dumps({'passed': result['passed'], 'total': 2, 'skipped': 0}))
sys.exit(0 if all(r['passed'] for r in rows) else 1)

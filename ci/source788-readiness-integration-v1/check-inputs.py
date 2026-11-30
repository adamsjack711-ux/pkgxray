#!/usr/bin/env python3
"""Read-only byte audit before registering the exact source788 fixture packets."""
import argparse
import datetime
import hashlib
import json
import pathlib
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[2]
BUILD = '04a5fa33fef6f288e7df3c7a21853c4d26038396a53b6055e0b8473b186db747'
SOURCE = '788f360f0c90ce53323c1f0c3e5b6c5eedb5eed7'
ENV = {'PATH': '/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin', 'HOME': '/nonexistent', 'LANG': 'C.UTF-8', 'NODE_OPTIONS': '', 'NODE_PATH': ''}
INDICES = [
    'validation/source-base8-v1/root-proposed-replay-v1/evidence.json',
    'validation/citation-source-proposed-root-replay-v1/evidence.json',
    'validation/finding-citations-v1/root-proposed-replay-v1/evidence.json',
    'validation/qemu-source-refresh-v1/root-proposed-replay-v1/evidence.json',
    'validation/test-attribution-source-refresh-v1/root-proposed-replay-v1/evidence.json',
]
REVIEWS = [
    'validation/source-base8-v1/root-proposed-replay-v1/root-review-v1.json',
    'validation/citation-source-proposed-root-replay-v1/root-review-v1.json',
    'validation/finding-citations-v1/root-review-v1.json',
    'validation/qemu-source-refresh-v1/root-review-v1.json',
    'validation/test-attribution-source-refresh-v1/root-proposed-replay-v1/root-review-v1.json',
]

def need(value, message):
    if not value:
        raise ValueError(message)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=pathlib.Path, required=True)
    args = parser.parse_args()
    need(not args.output.exists(), 'Refuse overwrite')
    started = now()
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, env=ENV, text=True).strip()
    bindings, records, measured = {}, {}, []

    def bind(name, expected):
        file = ROOT / name
        need(file.resolve().is_relative_to(ROOT) and file.is_file() and not file.is_symlink(), 'Missing/unsafe attachment: ' + name)
        need(name not in bindings or bindings[name] == expected, 'Conflicting binding: ' + name)
        bindings[name] = expected

    for name in INDICES:
        index = ROOT / name
        raw = index.read_bytes()
        bind(name, sha(raw))
        for entry in json.loads(raw)['metrics']:
            file = index.parent / entry['artifact']
            raw = file.read_bytes()
            need(sha(raw) == entry['sha256'], 'Record digest mismatch')
            record = json.loads(raw)
            need(record['metricId'] == entry['id'] and record['sourceBuildId'] == BUILD and entry['id'] not in records, 'Wrong source/metric')
            need(all(not row.get('skipped', False) and not row.get('unsupported', False) for row in record['rows']), 'Skipped/unsupported observation')
            records[entry['id']] = record
            relative = str(file.relative_to(ROOT))
            bind(relative, sha(raw))
            for attachment in record['attachments']:
                bind(attachment['file'], attachment['sha256'])
            measured.append({'metricId': entry['id'], 'record': relative, 'sha256': sha(raw), 'rows': len(record['rows']), 'valueSum': sum(row['value'] for row in record['rows']), 'attachments': len(record['attachments'])})
    need(len(records) == 14, 'Expected exactly14 reviewed fixture metrics')
    for name in REVIEWS + [str(pathlib.Path(__file__).relative_to(ROOT))]:
        bind(name, sha((ROOT / name).read_bytes()))
    for metric in ['introduced-risk-facts', 'policy-outcomes', 'jev-enforcement-parity', 'test-attribution']:
        prefix = ROOT / ('ci/v2-readiness-v1/engineering-cases-' + metric)
        original = json.loads(pathlib.Path(str(prefix) + '-v1.json').read_bytes())
        refreshed = json.loads(pathlib.Path(str(prefix) + '-source788-v1.json').read_bytes())
        need(original['cases'] == refreshed['cases'], 'Original expected cases changed')

    git = subprocess.Popen(['git', 'cat-file', '--batch'], cwd=ROOT, env=ENV, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        for name, expected in sorted(bindings.items()):
            need(sha((ROOT / name).read_bytes()) == expected, 'Current bytes changed: ' + name)
            git.stdin.write((commit + ':' + name + '\n').encode())
            git.stdin.flush()
            header = git.stdout.readline().decode().strip().split()
            need(len(header) == 3 and header[1] == 'blob', 'Missing Git blob: ' + name)
            content = git.stdout.read(int(header[2]))
            need(git.stdout.read(1) == b'\n' and sha(content) == expected, 'Git bytes changed: ' + name)
        git.stdin.close()
        need(git.wait() == 0, 'Git byte audit failed')
    finally:
        if git.poll() is None:
            git.terminate()
            git.wait()

    assets = []
    for expected in records['canary-boundaries']['externalAssetsRequired']:
        file = pathlib.Path(expected['file'])
        need(file.is_file() and not file.is_symlink(), 'Missing external canary asset')
        digest, size, asset_start = hashlib.sha256(), 0, now()
        with file.open('rb') as stream:
            while data := stream.read(4 * 1024 * 1024):
                digest.update(data)
                size += len(data)
        need(digest.hexdigest() == expected['sha256'] and size == expected['bytes'], 'External canary asset changed')
        assets.append({'file': str(file), 'sha256': digest.hexdigest(), 'bytes': size, 'startedAt': asset_start, 'completedAt': now()})
    actual = subprocess.check_output(['node', '-e', 'console.log(require("./src/artifact").computeBuildId(process.cwd()))'], cwd=ROOT, env=ENV, text=True).strip()
    need(actual == BUILD, 'Runtime changed')
    review = {'schemaVersion': 1, 'reviewedAt': now(), 'decision': 'Approve registration of these14 bounded internal fixture measurements for exact source788/04a5 only', 'sourceCommit': SOURCE, 'sourceBuildId': BUILD, 'testedCheckoutCommit': commit, 'readinessContractUnchanged': True, 'releaseApproval': False, 'externalIndependenceClaim': False, 'inputIndices': INDICES, 'metrics': measured, 'committedByteVerification': {'commit': commit, 'startedAt': started, 'completedAt': now(), 'passed': len(bindings), 'total': len(bindings), 'mismatches': 0}, 'requiredExternalAssetRevalidation': assets, 'sourceBoundRootReviews': REVIEWS, 'limits': [
        'All original expectations, exclusions, source lineage and historical failed diagnostics retained.',
        'Root/agent-team review is not independent human labels, users or matched Socket validation.',
        'Experimental MacARM64/HVF QEMU evidence needs eight externally retained assets; no native12cell or unknown kernel escape claim.',
        'Known-case citation resolution improves60/77 to77/77; passing source refresh alone does not establish stronger product behavior.',
        'Performance and broader privacy remain pending; mechanics controls do not count timing or complete privacy.',
        'No install, spending, release, push, publication or deployment authority is granted.'
    ]}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('x') as stream:
        stream.write(json.dumps(review, indent=2) + '\n')
    print(json.dumps({'metrics': len(records), 'committedBindings': len(bindings), 'externalAssetsRehashed': len(assets), 'sourceBuildId': actual}))

if __name__ == '__main__':
    main()

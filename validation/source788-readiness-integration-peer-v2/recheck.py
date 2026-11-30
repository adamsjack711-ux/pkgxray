#!/usr/bin/env python3
"""Independent read-only canonical checkpoint binding audit; no fixture execution."""
import datetime, hashlib, json, pathlib, stat, subprocess

ROOT = pathlib.Path(__file__).resolve().parents[2]
OUT = pathlib.Path(__file__).resolve().parent
FIXED = '6a9c7143c1f91e3cc44a72f879262baee03ac000'
SOURCE = '788f360f0c90ce53323c1f0c3e5b6c5eedb5eed7'
BUILD = '04a5fa33fef6f288e7df3c7a21853c4d26038396a53b6055e0b8473b186db747'
BASE = 'validation/v2-engineering-reviewed-release-v6'
sha = lambda b: hashlib.sha256(b).hexdigest()
canonical = lambda v: json.dumps(v, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
started = datetime.datetime.now(datetime.timezone.utc).isoformat()
expected = {}
def bind(name, digest=None):
    p = pathlib.PurePosixPath(name)
    assert not p.is_absolute() and '..' not in p.parts and p.suffix != '.key', name
    f = ROOT / p
    assert all(not x.is_symlink() for x in [f, *f.parents]), name
    assert stat.S_ISREG(f.stat().st_mode), name
    raw = f.read_bytes()
    actual = sha(raw)
    assert digest is None or actual == digest, name
    assert name not in expected or expected[name] == actual, name
    expected[name] = actual
    return raw
def doc(name, digest=None):
    return json.loads(bind(name, digest))
index = doc(BASE + '/evidence.json')
catalog = doc('ci/v2-readiness-v1/approved-datasets.json')
contract = doc('ci/v2-readiness-v1/contract.json')
frozen = doc('ci/v2-readiness-v1/frozen.sha256.json')
for name, digest in frozen.items(): bind('ci/v2-readiness-v1/' + name, digest)
bind('ci/v2-readiness-v1/node-lts-schedule.json')
bind('scripts/v2-readiness.mjs')
bind('scripts/combine-v2-reviewed-evidence.mjs')
assert len(index['metrics']) == len(catalog['datasets']) == 15
assert len(contract['metrics']) == 34
assert {r['id'] for r in index['metrics']} == set(catalog['datasets'])
assert canonical(doc(BASE + '/catalogue-at-review.json')) == canonical(catalog)
metrics = []
for item in index['metrics']:
    record = doc(BASE + '/' + item['artifact'], item['sha256'])
    metric = item['id']; approved = catalog['datasets'][metric]
    assert record['metricId'] == metric and record['sourceBuildId'] == BUILD
    assert record['datasetApproved'] is True and record['readinessGateClaim'] is True
    cases = doc(approved['caseFile'], approved['sha256'])
    assert cases['metricId'] == metric
    rows = record['rows']; byid = {r['id']: r for r in rows}
    assert len(rows) == len(byid) == len(cases['cases'])
    for case in cases['cases']:
        assert case['id'] in byid
        row = byid[case['id']]
        assert all(canonical(row.get(k)) == canonical(v) for k,v in case.items())
        assert row.get('skipped', False) is False and row.get('unsupported', False) is False
        assert type(row['value']) in [int, float] and row['value'] in [0,1]
    for row in record.get('supportingObservations', []):
        assert row['value'] == 1 and row.get('skipped', False) is False
    if isinstance(record.get('support'), dict):
        assert record['support'].get('skipped', 0) == 0
    review = doc(approved['review'])
    assert review['sourceBuildId'] == BUILD and review['sourceCommit'] == SOURCE
    assert review['releaseApproval'] is False and review['externalIndependenceClaim'] is False
    registration = review['registeredCases'] if metric == 'update-graph-deltas' else review['registeredCases'][metric]
    assert registration == {'file': approved['caseFile'], 'sha256': approved['sha256']}
    combined = record['reviewedCombination']
    assert combined['registeredCases'] == approved['caseFile']
    assert combined['registeredCasesSha256'] == approved['sha256']
    assert combined['scope'] == approved['scope']
    origin = doc(combined['sourceRecord'], combined['sourceRecordSha256'])
    assert canonical(origin['rows']) == canonical(rows)
    assert canonical({k:v for k,v in origin.items() if k not in ['attachments','datasetApproved','readinessGateClaim']}) == canonical({k:v for k,v in record.items() if k not in ['attachments','datasetApproved','readinessGateClaim','reviewedCombination']})
    if metric == 'update-graph-deltas':
        assert review['rootReplayRecord'] == combined['sourceRecord'] and review['rootReplaySha256'] == combined['sourceRecordSha256']
        assert review['primary']['passed'] == review['primary']['total'] == len(rows) == 618
        assert review['primary']['skipped'] == 0 and review['mandatorySupport'] == {'passed':51,'total':51,'skipped':0}
        assert len(record['supportingObservations']) == 51
    else:
        audit = next(x for x in review['metrics'] if x['metricId'] == metric)
        assert audit['record'] == combined['sourceRecord'] and audit['sha256'] == combined['sourceRecordSha256']
        assert audit['rows'] == len(rows) and audit['valueSum'] == sum(r['value'] for r in rows)
    def review_refs(value):
        if isinstance(value,dict):
            if isinstance(value.get('file'),str) and isinstance(value.get('sha256'),str) and not pathlib.PurePosixPath(value['file']).is_absolute(): bind(value['file'],value['sha256'])
            for child in value.values(): review_refs(child)
        elif isinstance(value,list):
            for child in value: review_refs(child)
    review_refs(review)
    for name in review.get('inputIndices',[]) + review.get('sourceBoundRootReviews',[]): bind(name)
    for a in record['attachments']: bind(a['file'], a['sha256'])
    for a in combined['authority']:
        authority = doc(a['file'], a['sha256'])
        assert canonical(authority) in [canonical(review), canonical(catalog)]
    # Combining can append an already-bound cases manifest. Identical repeats
    # are deduplicated; bind() rejects any conflicting digest for one path.
    duplicates = len(record['attachments']) - len({a['file'] for a in record['attachments']})
    metrics.append({'id': metric, 'numerator': sum(r['value'] for r in rows), 'denominator': len(rows), 'attachments':len(record['attachments']), 'identicalDuplicateAttachmentEntries':duplicates, 'exactApprovedCases': True, 'noSkippedRows':True})
# Independent complete runtime traversal, not an imported BUILD_ID constant.
source_names = ['package.json', 'components/compose/package.json', 'components/compose/LICENSE']
for prefix in ['src','bin','components/compose/src','components/compose/bin']:
    source_names += [p.relative_to(ROOT).as_posix() for p in (ROOT/prefix).rglob('*') if p.is_file()]
h = hashlib.sha256()
for name in sorted(source_names):
    raw = bind(name); h.update((name+'\0'+str(len(raw))+'\0').encode()); h.update(raw)
assert h.hexdigest() == BUILD
# Every canonical/authority/case/attachment byte against the FIXED checkpoint.
tree = subprocess.check_output(['git','ls-tree','-r','-z',FIXED], cwd=ROOT)
objects = {}
for raw in tree.split(b'\0'):
    if raw:
        head,name = raw.split(b'\t',1); mode,kind,oid = head.split()
        objects[name.decode()] = (mode.decode(), kind.decode(), oid.decode())
protected = lambda name: name in ['package.json','components/compose/package.json','components/compose/LICENSE'] or any(name.startswith(prefix+'/') for prefix in ['src','bin','components/compose/src','components/compose/bin'])
assert set(source_names) == {name for name in objects if protected(name)}
selected_tree = subprocess.check_output(['git','ls-tree','-r','-z',SOURCE],cwd=ROOT)
selected = {}
for item in selected_tree.split(b'\0'):
    if item:
        head,name = item.split(b'\t',1); mode,kind,oid = head.split()
        if protected(name.decode()): selected[name.decode()] = (mode.decode(),kind.decode(),oid.decode())
assert selected == {name:objects[name] for name in objects if protected(name)}
batch = subprocess.Popen(['git','cat-file','--batch'],cwd=ROOT,stdin=subprocess.PIPE,stdout=subprocess.PIPE)
object_hashes = {}; retained = []
for name, want in sorted(expected.items()):
    mode,kind,oid = objects[name]
    assert kind == 'blob' and mode in ['100644','100755'], name
    if oid not in object_hashes:
        batch.stdin.write((oid+'\n').encode()); batch.stdin.flush()
        header = batch.stdout.readline().decode().split(); assert header[1] == 'blob'
        raw = batch.stdout.read(int(header[2])); assert batch.stdout.read(1) == b'\n'
        object_hashes[oid] = sha(raw)
    assert object_hashes[oid] == want == sha((ROOT/name).read_bytes()), name
    retained.append({'file':name,'sha256':want,'gitBlob':oid})
batch.stdin.close(); batch.wait(); assert batch.returncode == 0
# Required external boot/binary bytes remain local prerequisites, not Git bytes.
external = doc(BASE + '/canary-boundaries.json')['externalAssetsRequired']
for a in external:
    f = pathlib.Path(a['file']); assert f.is_file()
    h = hashlib.sha256(); count = 0
    with f.open('rb') as stream:
        for b in iter(lambda:stream.read(1024*1024), b''): h.update(b); count += len(b)
    assert h.hexdigest() == a['sha256'] and count == a['bytes']
# Only the maintained scorecard is run. No measured fixture/tool code is run.
run = subprocess.run(['node','scripts/v2-readiness.mjs',BASE+'/evidence.json'],cwd=ROOT,capture_output=True)
assert run.returncode == 3 and not run.stderr
score = json.loads(run.stdout)
assert score['passed'] == 15 and score['total'] == 34 and score['ready'] is False and score['sourceBuildId'] == BUILD
assert {x['id'] for x in score['metrics'] if x['passed']} == set(catalog['datasets'])
assert all(sha((ROOT/n).read_bytes()) == want for n,want in expected.items())
result = {'schemaVersion':1,'passed':True,'fixedGitCommit':FIXED,'sourceCommit':SOURCE,'sourceBuildId':BUILD,'startedAt':started,'completedAt':datetime.datetime.now(datetime.timezone.utc).isoformat(),'canonicalMetrics':metrics,'exactWorkingAndFixedGitBytes':{'numerator':len(retained),'denominator':len(expected),'uniqueGitObjects':len(object_hashes)},'externalAssets':{'numerator':len(external),'denominator':len(external),'embedded':False},'actualReadiness':{'passed':score['passed'],'total':score['total'],'ready':score['ready'],'exit':run.returncode},'scope':'Independent agent-team read-only current checkpoint closure/authority/case/source/score audit; no new measurement, independent labels, all-surface privacy, release or installation authority. QEMU boot bytes remain externally retained prerequisites.','privateKeysRead':False,'fixturesVmsProvidersExecuted':False}
for name, data in [('readiness.stdout.json',run.stdout),('retained-files.json',(json.dumps(retained,indent=2)+'\n').encode()),('report.json',(json.dumps(result,indent=2)+'\n').encode())]:
    target=OUT/name
    with target.open('xb') as stream: stream.write(data)
print(json.dumps(result,indent=2))

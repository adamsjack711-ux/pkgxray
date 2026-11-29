#!/usr/bin/env python3
"""Report the unchanged v1 regression plus frozen range/CLI increment."""
import hashlib,json,pathlib
root=pathlib.Path(__file__).resolve().parents[2];raw=root/'validation/npm-bundle-pilot-v1';out=root/'validation/npm-bundle-v2';out.mkdir(exist_ok=True)
files=['ci/npm-bundle-v1/matrix-v1.json','ci/npm-bundle-v1/regressions-v1.1.json','ci/npm-bundle-v2/matrix-v2.json']
contracts=[json.loads((root/p).read_text())for p in files];cases=[c for x in contracts for c in x['cases']]
base={r['id']:r for r in json.loads((raw/'final-v2-3/results.json').read_text())['rows']}
base.update({r['id']:r for r in json.loads((raw/'v2-baseline/results.json').read_text())['rows']})
runs=[json.loads((raw/f'v2-final-{i}/results.json').read_text())for i in range(1,4)];maps=[{r['id']:r for r in x['rows']}for x in runs];allrows=[r for x in runs for r in x['rows']]
assert len(cases)==84 and all(len(x['rows'])==84 for x in runs)
assert all(r['passed'] and not r['skipped'] for r in allrows)
assert len({x['sourceBuildId']for x in runs})==1
full=[]
for c in cases:
 cs=[m[c['id']]for m in maps];assert all(r['expected']==c['expected']for r in cs)
 command=('node /scanner/bin/audit.js bundle 'if c.get('entry')=='main' or c['stage']=='build'else 'node /scanner/bin/bundle.js ')+c['command']+' /work/project --bundle /work/bundle --policy /operator/policy.json --trust /operator/trust.json --audit /work/audit.jsonl'
 if c['stage']=='prepare':command+=' --evidence /operator/evidence.json --key /operator/signing.key --signer fixture'
 if c['stage']=='build':command+=' --runner-config /operator/runner.json (fixed protected entrypoint)'
 if c['stage']=='jev':command='node /suite/advice-job.js '+c['jevMode']+' (trusted mock)'
 full.append({**c,'exactCommand':command,'baseline':base[c['id']],'candidate':cs})
positive=[r for r in allrows if r['expected']['exitCode']==0];negative=[r for r in allrows if r['expected']['exitCode']!=0];offline=[r for r in allrows if r['expected']['network']=='none'];jevs=[r for r in allrows if r['id'].startswith('jev-install-parity-')]
criteria={'acceptance':{'pass':sum(r['passed']for r in allrows),'total':len(allrows)},'unauthorizedInstallsOrBuilds':{'count':sum(not r['previousUnchanged'] or r['buildInvoked']for r in negative),'totalNegativeCases':len(negative)},'positives':{'pass':sum(r['passed']for r in positive),'total':len(positive)},'reasons':{'pass':sum(r['reasonPass']for r in allrows),'total':len(allrows)},'noOfflineNetwork':{'pass':sum(r['inetAttempts']==0 for r in offline),'total':len(offline)},'jevParity':{'pass':sum(r['passed']for r in jevs),'total':len(jevs)},'skipped':sum(r['skipped']for r in allrows)}
newids={c['id']for c in contracts[2]['cases']};groups=[]
for name,ids in [('v1 regression',set(c['id']for x in contracts[:2]for c in x['cases'])),('new ranges and CLI',newids)]:
 rs=[r for r in allrows if r['id']in ids];groups.append({'group':name,'baselinePass':sum(base[id]['passed']for id in ids),'baselineTotal':len(ids),'candidatePass':sum(r['passed']for r in rs),'candidateTotal':len(rs),'skips':sum(r['skipped']for r in rs)})
for stage in ['prepare','verify','install','build','jev']:
 ids={c['id']for c in cases if c['stage']==stage};rs=[r for r in allrows if r['id']in ids];groups.append({'group':stage,'baselinePass':sum(base[id]['passed']for id in ids),'baselineTotal':len(ids),'candidatePass':sum(r['passed']for r in rs),'candidateTotal':len(rs),'skips':0})
result={'suiteVersion':'npm-bundle-ranges-cli-v2.0.0','baselineCommit':'b626315','candidateCommits':sorted({x['sourceCommit']for x in runs}),'candidateBuildId':runs[0]['sourceBuildId'],'contracts':{p:hashlib.sha256((root/p).read_bytes()).hexdigest()for p in files},'criteria':criteria,'groups':groups,'cases':full}
(out/'full-matrix.json').write_text(json.dumps(result,indent=2)+'\n')
lines=['# Full bundle CLI/range results matrix','', 'The 59 frozen v1 cases remain unchanged. The 25 new cases use the same fixture setup and expectations on baseline b626315 and the candidate. Baseline setup refusals are explicitly unsupported, not passed or skipped. The old regression baseline is the completed v1 pilot (identical b626315 runtime); new baseline results are in v2-baseline/results.json.','', '| ID / stage | Fixture/setup | Exact command | Expected exit/reason | Expected filesystem/network | Baseline | Final runs |','|---|---|---|---|---|---|---|']
for r in full:
 b=r['baseline'];exp=r['expected'];baseline=('PASS'if b['passed']else 'UNSUPPORTED/FAIL')+': '+str(b.get('actualExit',b.get('setupExit')))+' '+str(b.get('actualReason',b.get('setupReason','')))
 if b.get('status')=='unsupported':baseline+=' (command not run: preparation unsupported)'
 fixture=r['fixture']+'; root '+r.get('rootSpec','exact 1.0.0')+'; '+r.get('setup',r.get('mutation','none'))+'; cache '+r.get('cache','see ID')
 final=' / '.join(('PASS'if c['passed']else 'FAIL')+': '+str(c['actualExit'])+' '+str(c['actualReason'])for c in r['candidate'])
 cells=[r['id']+' / '+r['stage'],fixture,r['exactCommand'],str(exp['exitCode'])+' '+exp['reason'],exp['installedTree']+'; scripts=false; build='+str(exp['buildMarker'])+'; '+exp['network'],baseline,final]
 lines.append('| '+' | '.join(x.replace('|','\\|')for x in cells)+' |')
(out/'FULL-MATRIX.md').write_text('\n'.join(lines)+'\n')
print(json.dumps({'criteria':criteria,'groups':groups},indent=2))

#!/usr/bin/env python3
"""Create the full baseline/candidate matrix from recorded evidence, never guesses."""
import collections,json,math,pathlib,hashlib
root=pathlib.Path(__file__).resolve().parents[2];out=root/'validation/npm-bundle-pilot-v1'
matrix=json.loads((root/'ci/npm-bundle-v1/matrix-v1.json').read_text())
regressions=json.loads((root/'ci/npm-bundle-v1/regressions-v1.1.json').read_text())
matrix={**matrix,'cases':matrix['cases']+regressions['cases']}
base=json.loads((out/'baseline-equivalent/results.json').read_text());b={r['id']:r for r in base['rows'] if r['family']=='bundle'}
b.update({r['id']:r for r in json.loads((out/'baseline-regressions/results.json').read_text())['rows']})
reports=[json.loads((out/f'final-v2-{i}/results.json').read_text()) for i in range(1,4)];maps=[{r['id']:r for r in x['rows']} for x in reports]
rows=[]
for c in matrix['cases']:
 command='node /scanner/bin/bundle.js '+c['command']+' /work/project --bundle /work/bundle --policy /operator/policy.json --trust /operator/trust.json --audit /work/audit.jsonl'
 if c['stage']=='prepare':command+=' --evidence /operator/evidence.json --key /operator/signing.key --signer fixture'
 if c['stage']=='build':command+=' --runner-config /operator/runner.json'
 if c['stage']=='jev':command='node /suite/advice-job.js '+c['jevMode']+' (trusted mock; product bundle-advice API)'
 rows.append({**c,'exactCommand':command,'baseline':b[c['id']],'candidate':[m[c['id']] for m in maps]})
summary=[]
for stage in ['prepare','verify','install','build','jev']:
 cs=[r for r in rows if r['stage']==stage]; candidate=[x for r in cs for x in r['candidate']]
 summary.append({'stage':stage,'casesPerRun':len(cs),'baselineUnsupported':sum(r['baseline']['status']=='unsupported' for r in cs),'baselinePassed':sum(r['baseline']['passed'] for r in cs),'candidatePassed':sum(x['passed'] for x in candidate),'candidateTotal':len(candidate),'candidateSkipped':sum(x['skipped'] for x in candidate)})
allrows=[r for report in reports for r in report['rows']]
negative=[r for r in allrows if r['expected']['exitCode']!=0];positive=[r for r in allrows if r['expected']['exitCode']==0];offline=[r for r in allrows if r['expected']['network']=='none'];enforcement=[r for r in allrows if r['stage']!='jev']
criteria={'unauthorizedInstallsOrBuilds':{'numerator':sum((not r['previousUnchanged']) or r['buildInvoked'] or r['buildRan'] for r in negative),'denominator':len(negative)},'supportedPositiveSuccess':{'numerator':sum(r['passed'] for r in positive),'denominator':len(positive)},'expectedReasons':{'numerator':sum(r['reasonPass'] for r in allrows),'denominator':len(allrows)},'enforcementSummaryDigests':{'numerator':sum(bool(r['audit'].get('artifactSha256')) for r in enforcement),'denominator':len(enforcement)},'offlineNoNetwork':{'numerator':sum(r['inetAttempts']==0 for r in offline),'denominator':len(offline)},'jevInstallParity':{'numerator':sum(r['passed'] for r in allrows if r['id'].startswith('jev-install-parity-')),'denominator':sum(r['id'].startswith('jev-install-parity-') for r in allrows)},'skipped':sum(r['skipped'] for r in allrows)}
result={'baselineCommit':base['baselineCommit'],'contracts':{n:hashlib.sha256((root/'ci/npm-bundle-v1'/n).read_bytes()).hexdigest() for n in ['matrix-v1.json','regressions-v1.1.json','jev-labels-v1.json']},'caseCount':len(rows),'suiteVersion':matrix['suiteVersion'],'sourceCommits':sorted(set(r['sourceCommit'] for r in reports)),'sourceBuildIds':sorted(set(r['sourceBuildId'] for r in reports)),'criteria':criteria,'groups':summary,'rows':rows}
(out/'full-matrix.json').write_text(json.dumps(result,indent=2)+'\n')
lines=['# Full frozen bundle matrix: baseline versus final','', 'Every candidate entry below is measured in three fresh workspaces. `U` means unsupported, never pass or skip. `M` means baseline existing explanation measured, without the new bundle/advice reason API. Full stdout-derived receipts, score details, filesystem and network results are in `full-matrix.json` and run JSON. Baseline uses the same previous-install sentinel in `baseline-equivalent`; earlier raw runs are retained.','', '| ID / stage / fixture | Setup | Command | Expected exit / reason | Expected filesystem / network | Baseline | Final runs 1 / 2 / 3 |','|---|---|---|---|---|---|---|']
for r in rows:
 e=r['expected'];baseline=r['baseline'];actual='U: '+str(baseline['actualExit']) if baseline['status']=='unsupported' else 'M: exit '+str(baseline['actualExit'])+'; existing explanations'
 finals=' / '.join(('PASS' if x['passed'] else 'FAIL')+': '+str(x['actualExit'])+' '+str(x['actualReason']) for x in r['candidate'])
 cells=[r['id']+' / '+r['stage']+' / '+r['fixture'],r['setup'],r['exactCommand'],str(e['exitCode'])+' / '+e['reason'],e['installedTree']+'; lifecycle=false; build='+str(e['buildMarker'])+'; '+e['network'],actual,finals]
 lines.append('| '+' | '.join(c.replace('|','\\|') for c in cells)+' |')
lines+=['','## Group counts across all three runs','', '| Stage | Baseline passed / cases; unsupported | Final passed / executed | Skips |','|---|---|---|---|']
for g in summary:lines.append(f"| {g['stage']} | {g['baselinePassed']}/{g['casesPerRun']}; {g['baselineUnsupported']} unsupported | {g['candidatePassed']}/{g['candidateTotal']} | {g['candidateSkipped']} |")
(out/'FULL-MATRIX.md').write_text('\n'.join(lines)+'\n')
print(json.dumps({'groups':summary,'criteria':criteria},indent=2))

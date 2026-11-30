#!/usr/bin/env python3
"""Compare retained explanations; never execute fixture code or scanner modules."""
import argparse,hashlib,json,pathlib
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
p=argparse.ArgumentParser();p.add_argument('--before',type=pathlib.Path,required=True);p.add_argument('--after',type=pathlib.Path,required=True);p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args()
assert not a.output.exists(),'Refuse overwrite'
b=json.loads((a.before/'results.json').read_bytes());c=json.loads((a.after/'results.json').read_bytes());assert b['populationSha256']==c['populationSha256'] and b['rulesSha256']==c['rulesSha256'];assert len(b['rows'])==len(c['rows'])==343 and len({r['id']for r in b['rows']})==343
rows=[]
def old_view(text):
 return '\n'.join(x.replace('  Evidence (derived view):','  Evidence:')for x in text.split('\n')if not x.startswith(('  Original source:','  Projection:','  Original-source projection unavailable:')))
for left,right in zip(b['rows'],c['rows']):
 assert left['id']==right['id'];case=left['id'];before=a.before/'cases'/case;after=a.after/'cases'/case
 old=json.loads((before/'report.json').read_bytes());new=json.loads((after/'report.json').read_bytes());stripped={**new,'findings':[{k:v for k,v in f.items()if k!='origin'}for f in new['findings']]}
 original=(stripped==old);explanation=(old_view((after/'explanation.md').read_text())==(before/'explanation.md').read_text());assert original and explanation,case
 assert left['highFindings']==right['highFindings'] and left['verdict']==right['verdict']
 rows.append({'id':case,'originalReportFieldsIdentical':original,'existingExplanationPreserved':explanation,'beforeResolved':left['resolved'],'afterResolved':right['resolved'],'highFindings':right['highFindings'],'reportSha256':{'before':sha(before/'report.json'),'after':sha(after/'report.json')},'explanationSha256':{'before':sha(before/'explanation.md'),'after':sha(after/'explanation.md')}})
result={'schemaVersion':1,'scope':'Same frozen343 inert fixture explanations; not detection accuracy or external/provider quality','sourceBuildIds':{'before':b['sourceBuildId'],'after':c['sourceBuildId']},'resultsBindings':[{'path':str(root.resolve()/'results.json'),'sha256':sha(root/'results.json')}for root in [a.before,a.after]],'cases':343,'originalReportsIdentical':343,'existingExplanationsPreserved':343,'highFindings':c['highFindings'],'beforeResolved':b['resolved'],'afterResolved':c['resolved'],'zeroHighControls':c['zeroHighControls'],'skipped':0,'rows':rows}
a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps({k:v for k,v in result.items()if k not in ['rows','resultsBindings']}))

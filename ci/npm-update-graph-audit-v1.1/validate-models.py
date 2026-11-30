#!/usr/bin/env python3
"""Static frozen-model consistency only; never imports a production resolver."""
import argparse,hashlib,json,pathlib,re
ROOT=pathlib.Path(__file__).resolve().parents[2];CI=ROOT/'ci/npm-update-graph-v1';sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest();canon=lambda v:json.dumps(v,sort_keys=True,separators=(',',':'))
def exact_set(a,b):
 aa,bb=sorted(map(canon,a)),sorted(map(canon,b));assert len(set(aa))==len(aa)and len(set(bb))==len(bb)and aa==bb

def main():
 p=argparse.ArgumentParser();p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args();assert not a.output.exists();inputs={}
 for name in ['cases-v1.json','refusals-v1.json','contract-v1.json','compare-controls-v1.1.json']:
  digest=sha(CI/name);assert digest==(CI/(name+'.sha256')).read_text().split()[0];inputs[name]=digest
 cases=json.loads((CI/'cases-v1.json').read_bytes());assert len(cases)==206 and len({c['id']for c in cases})==206;node_count=edge_count=0
 for case in cases:
  observations={}
  for side in ['before','after']:
   model=case[side];nodes=model['nodes'];edges=[];assert set(model['roots'])<=set(['dependencies','devDependencies'])
   for location,node in nodes.items():
    assert location.endswith('node_modules/'+node['name'])and re.fullmatch(r'1\.\d+\.\d+',node['version'])
   for source,field,links in [('',f,v)for f,v in model['roots'].items()]+[(loc,'dependencies',node['dependencies'])for loc,node in nodes.items()]:
    for name,binding in links.items():
     assert binding['target']in nodes and nodes[binding['target']]['name']==name and binding['spec']=='^1.0.0';current=source
     while True:
      candidate=(current+'/'if current else'')+'node_modules/'+name
      if candidate in nodes:break
      assert current,'Declared edge cannot resolve';parts=current.split('/node_modules/');current='/node_modules/'.join(parts[:-1])if len(parts)>1 else''
     assert candidate==binding['target'],'Declared target not nearest';edges.append({'from':source,'field':field,'name':name,'spec':binding['spec'],'target':candidate,'version':nodes[candidate]['version'],'direct':source==''})
   reached={''}
   while True:
    expanded=reached|{edge['target']for edge in edges if edge['from']in reached}
    if expanded==reached:break
    reached=expanded
   assert reached-{''}==set(nodes);exact_set(edges,case['expected']['edges'+side.title()]);assert len(nodes)==case['expected']['nodeCount'+side.title()];observations[side]=edges;node_count+=len(nodes);edge_count+=len(edges)
  changes=[]
  for loc in set(case['before']['nodes'])|set(case['after']['nodes']):
   b=case['before']['nodes'].get(loc);c=case['after']['nodes'].get(loc);kind='added'if b is None else'removed'if c is None else'updated'if b['version']!=c['version']else None
   if kind:changes.append({'type':kind,'location':loc,'before':{k:b[k]for k in ['name','version']}if b else None,'after':{k:c[k]for k in ['name','version']}if c else None})
  exact_set(changes,case['expected']['changes']);key=lambda e:canon([e['from'],e['field'],e['name']]);before={key(e):e for e in observations['before']};after={key(e):e for e in observations['after']};delta=[{'before':before.get(k),'after':after.get(k)}for k in set(before)|set(after)if before.get(k)!=after.get(k)];exact_set(delta,case['expected']['edgeChanges'])
 data={'schemaVersion':1,'scope':'Independent static declarations/expected-delta consistency, no production scanner/resolver or package execution','sourceSha256':sha(pathlib.Path(__file__)),'inputsSha256':inputs,'cases':206,'sides':412,'nodeObservations':node_count,'declaredEdges':edge_count,'changesAndEdgeDeltasVerified':206,'unsupportedOrSkipped':0};a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(data,indent=2)+'\n');print(json.dumps(data))
if __name__=='__main__':main()

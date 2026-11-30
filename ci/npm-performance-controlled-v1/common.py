"""Strict data utilities; no subprocess or telemetry-file admission."""
import base64,hashlib,json,math,pathlib
HERE=pathlib.Path(__file__).resolve().parent
class Refusal(Exception):
 def __init__(self,reason):super().__init__(reason);self.reason=reason
def need(value,reason):
 if not value:raise Refusal(reason)
def sha(data):return hashlib.sha256(data).hexdigest()
def unique(pairs):
 d={}
 for k,v in pairs:need(k not in d,'DUPLICATE_JSON_KEY');d[k]=v
 return d
def parse(data):return json.loads(data,object_pairs_hook=unique,parse_constant=lambda x:(_ for _ in ()).throw(Refusal('NONFINITE_JSON')))
def regular(path,limit=32*1024*1024):
 p=pathlib.Path(path);need(p.is_file()and not p.is_symlink()and p.stat().st_size<=limit,'UNSAFE_INPUT');return p.read_bytes()
def number(value):return type(value)in[int,float]and math.isfinite(value)
def assets():
 a=parse(regular(HERE/'assets-v1.json'));raw=base64.b64decode(a['workloadRawBase64'],validate=True);need(sha(raw)==a['workloadSha256'],'WORKLOAD_CHANGED');w=parse(raw);need([c['samples']for c in w['cohorts']]==[100,100,100],'WORKLOAD_POPULATION_CHANGED');need([w['cohorts'][0]['p95MaximumMs'],w['cohorts'][1]['p95MaximumMs'],w['cohorts'][2]['p95AddedMaximumMs']]==[30000,5000,2000],'WORKLOAD_THRESHOLDS_CHANGED');return a,w

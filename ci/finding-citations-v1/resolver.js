'use strict';
// Citation resolution only. Never changes a finding, verdict or explanation.
const crypto=require('node:crypto'),sha=s=>crypto.createHash('sha256').update(s).digest('hex');
const NS={NPM_METADATA:'npmMetadata',GITHUB_METADATA:'githubMetadata',VULNERABILITY_INTELLIGENCE:'knownVulnerabilities',ATTESTATION:'provenanceAttestation',NPM_VS_GITHUB:'npmVsGithubDiff'};
const esc=s=>s.replace(/~/g,'~0').replace(/\//g,'~1');
function files(e){const v=e.sourceFiles??e.SOURCE_FILES??e.files;if(Array.isArray(v))return v.map((f,i)=>({file:String(f.path||f.name||`source-${i}`),text:String(f.content||f.text||f.source||'')}));if(typeof v==='string')return[{file:'SOURCE_FILES',text:v}];return v&&typeof v==='object'?Object.entries(v).map(([file,text])=>({file,text:typeof text==='string'?text:JSON.stringify(text,null,2)})):[];}
function view(text){let out='',map=[];for(let i=0;i<text.length;i++){let c=text[i];if(/[\x00-\x08\x0b-\x1f\x7f-\x9f]/.test(c))c='�';if(/\s/.test(c)){if(!out.length)continue;if(out.endsWith(' ')){map.at(-1).end=i+1;continue;}c=' ';}out+=c;map.push({start:i,end:i+1});}if(out.endsWith(' ')){out=out.slice(0,-1);map.pop();}return{text:out,map};}
function matches(text,needle){const out=[];for(let i=text.indexOf(needle);i>=0;i=text.indexOf(needle,i+1)){out.push(i);if(out.length>1)break;}return out;}
function line(text,offset){return text.slice(0,offset).split('\n').length;}
function resolve(finding,evidence){
 const fail=(reason,extra={})=>({resolved:false,reason,...extra});const snippet=finding.snippet;if(typeof snippet!=='string'||!snippet.trim())return fail('SNIPPET_MISSING');
 const candidates=files(evidence).filter(f=>f.file===finding.file);if(candidates.length>1)return fail('AMBIGUOUS_ORIGINAL_RANGE');
 if(candidates.length){const{file,text}=candidates[0];let ranges=matches(text,snippet),kind='RESOLVED_ORIGINAL_SOURCE',projection='identity',start,end;
  if(ranges.length>1)return fail('AMBIGUOUS_ORIGINAL_RANGE');
  if(ranges.length){start=ranges[0];end=start+snippet.length;}
  else{const v=view(text);ranges=matches(v.text,snippet);if(ranges.length>1)return fail('AMBIGUOUS_ORIGINAL_RANGE');let visible=snippet;
   if(!ranges.length&&snippet.endsWith('...')&&snippet.length===180){visible=snippet.slice(0,-3);ranges=matches(v.text,visible);if(ranges.length>1)return fail('AMBIGUOUS_ORIGINAL_RANGE');if(ranges.length&&v.text.length-ranges[0]<=180)ranges=[];kind='RESOLVED_CLIPPED_PREFIX';}
   else kind='RESOLVED_PRESENTATION_MAP';
   if(!ranges.length)return fail('SNIPPET_NOT_IN_ORIGINAL',{sourceFile:file,originalTextSha256:sha(text),transformationStatus:'No explicit decoded/normalized/synthesized projection proof was supplied; unsupported rather than guessed.'});
   start=v.map[ranges[0]].start;end=v.map[ranges[0]+visible.length-1].end;projection='C0-scrub-and-whitespace-collapse-with-original-offset-map';
  }
  const startLine=line(text,start),endLine=line(text,Math.max(start,end-1));if(finding.line!==undefined&&(!Number.isInteger(finding.line)||finding.line<startLine||finding.line>endLine))return fail('DECLARED_LINE_MISMATCH',{originalStartLine:startLine,originalEndLine:endLine});
  if(start>0&&/[\uDC00-\uDFFF]/.test(text[start])||end>0&&/[\uD800-\uDBFF]/.test(text[end-1]))return fail('TRANSFORMATION_LINEAGE_UNAVAILABLE');
  return{resolved:true,reason:kind,kind:'original-source',file,originalTextSha256:sha(text),startOffsetUtf16:start,endOffsetUtf16:end,startLine,endLine,projection,matchedOriginalSha256:sha(text.slice(start,end)),scannerSuppliedLine:finding.line??null};
 }
 const key=NS[finding.file];if(!key)return fail('SOURCE_FILE_MISSING');const metadata=evidence[key];if(metadata===undefined||metadata===null)return fail('METADATA_NAMESPACE_MISSING',{namespace:key});
 const leaves=[];function visit(v,p){if(v&&typeof v==='object'){for(const[k,x]of Object.entries(v))visit(x,p+'/'+esc(k));}else if(typeof v==='string'&&v.length>=3&&snippet.includes(v))leaves.push({pointer:p,value:v});}visit(metadata,'/'+key);
 const ids=leaves.filter(x=>/^(?:CVE-\d{4}-\d{4,}|GHSA-[a-z0-9-]+|OSV-[a-z0-9-]+)$/i.test(x.value));const selected=ids.length?ids:leaves;if(!selected.length)return fail('METADATA_ID_NOT_FOUND',{namespace:key});
 if(ids.length>1&&key==='knownVulnerabilities'&&Array.isArray(metadata)){const records=[...new Set(ids.map(x=>x.pointer.match(/^\/knownVulnerabilities\/\d+(?=\/|$)/)?.[0]))];if(records.length===1&&records[0])return{resolved:true,reason:'RESOLVED_TYPED_METADATA',kind:'fixture-metadata',namespace:key,jsonPointer:records[0],referencedIdentifierPointers:ids.map(x=>x.pointer),metadataSha256:sha(JSON.stringify(metadata)),codeLine:null};}
 const unique=new Map(selected.map(x=>[x.pointer,x]));if(unique.size!==1)return fail('METADATA_REFERENCE_AMBIGUOUS',{namespace:key,matchingPointers:[...unique.keys()]});const entry=[...unique.values()][0];
 return{resolved:true,reason:'RESOLVED_TYPED_METADATA',kind:'fixture-metadata',namespace:key,jsonPointer:entry.pointer,valueSha256:sha(JSON.stringify(entry.value)),metadataSha256:sha(JSON.stringify(metadata)),codeLine:null};
}
module.exports={resolve,files,view};

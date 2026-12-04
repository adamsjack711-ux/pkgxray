"use strict";
// Human scan output only. Structured coverage and authorization remain unchanged.
const {isProxy}=require("node:util").types;
const {renderMarkdown}=require("../../src/auditor");
function own(value,key){return value&&typeof value==="object"&&!isProxy(value)?Object.getOwnPropertyDescriptor(value,key)?.value:undefined;}
function fixed(value,keys){return Object.fromEntries(keys.map(key=>[key,own(value,key)]));}
function reasons(rows,truncated=false){
 const selected=rows.filter(([,count])=>Number.isSafeInteger(count)&&count>0).sort(([a,x],[b,y])=>y-x||a.localeCompare(b));
 if(!selected.length)return truncated?"Reasons capped at the diagnostic limit.":"";
 return "Reasons: "+selected.slice(0,3).map(([code,count])=>`${code}=${count}`).join(", ")+(selected.length>3?`; +${selected.length-3} more reason types`:"")+(truncated?"; counts capped":"")+".";
}
function rustCoverage(raw){
 const {publicRustSourceCoverage}=require("../../src/rust-source-signals");
 const counts=fixed(own(raw,"statusCounts"),["matched","analyzed","abstained","excluded","budget"]);
 const safe=publicRustSourceCoverage({...fixed(raw,["filesReadForSignals","filesSupportedSemantically","sourceFacts","reasonCounts","reasonCountsTruncated"]),statusCounts:counts});
 const c=safe.statusCounts,required=[safe.filesReadForSignals,safe.filesSupportedSemantically,safe.sourceFacts,...Object.values(c)];if(required.some(n=>!Number.isSafeInteger(n)))return[];
 const selected=c.matched+c.analyzed+c.abstained+c.budget;
 if(selected>safe.diagnosticLimits.maxReasonFiles||safe.filesSupportedSemantically!==c.matched+c.analyzed||safe.filesReadForSignals<safe.filesSupportedSemantically||safe.filesReadForSignals>selected||safe.sourceFacts<c.matched||!c.matched&&safe.sourceFacts!==0)return[];
 if(!selected)return[];
 const line=`Rust semantic coverage: ${safe.filesSupportedSemantically}/${selected} selected files accepted by the source subset; ${safe.sourceFacts} source facts (${safe.filesReadForSignals} read for signals).`;
 const reason=reasons(Object.entries(safe.reasonCounts||{}),safe.reasonCountsTruncated===true);return reason?[line,reason]:[line];
}
function actionsCoverage(raw){
 const {publicActionInputFlowCoverage}=require("../../src/actions-input-flows");
 const template=publicActionInputFlowCoverage({});
 const safe=publicActionInputFlowCoverage({...fixed(raw,["status","filesParsed","rootsAnalyzed","factCount"]),gapCounts:fixed(own(raw,"gapCounts"),Object.keys(template.gapCounts)),collectionGapCounts:fixed(own(raw,"collectionGapCounts"),Object.keys(template.collectionGapCounts))});
 const status={"context-unavailable":"not attempted (source context unavailable)",busy:"not attempted (analysis busy)",timeout:"unavailable (analysis timed out)",budget:"unavailable (analysis budget reached)","worker-failed":"unavailable (analysis worker failed)","report-limit":"unavailable (analysis report limit reached)"};
 let line;if(safe.status==="completed"){
  if([safe.filesParsed,safe.rootsAnalyzed,safe.factCount].some(n=>!Number.isSafeInteger(n)))return[];
  // filesParsed counts attempted parser inputs, including syntax failures.
  line=`Actions input-flow coverage: ${safe.filesParsed} file${safe.filesParsed===1?"":"s"} reached parser; ${safe.rootsAnalyzed} root${safe.rootsAnalyzed===1?"":"s"} attempted; ${safe.factCount} source facts.`;
 }else if(Object.hasOwn(status,safe.status))line=`Actions input-flow coverage: ${status[safe.status]}.`;else return[];
 const rows=[...Object.entries(safe.collectionGapCounts).map(([key,count])=>[`capture:${key}`,count]),...Object.entries(safe.gapCounts).map(([key,count])=>[`analysis:${key}`,count])],reason=reasons(rows);return reason?[line,reason]:[line];
}
function renderSemanticCoverage(result){
 const surface=own(result,"surface"),coverage=own(result,"sourceCoverage");let lines=[];
 if(surface==="rust-go"&&own(coverage,"rustSourceSignals"))lines=rustCoverage(own(coverage,"rustSourceSignals"));
 else if(surface==="actions"&&own(coverage,"actionInputFlows"))lines=actionsCoverage(own(coverage,"actionInputFlows"));
 return lines.length?[...lines,"Grades describe reported findings; source coverage and installation holds apply separately."].join("\n"):"";
}
function renderSurfaceMarkdown(result){
 const report=renderMarkdown(result.report),coverage=renderSemanticCoverage(result);if(!coverage)return report;
 const at=report.indexOf("\n\n");return at<0?report+"\n"+coverage:report.slice(0,at)+"\n"+coverage+report.slice(at);
}
module.exports={renderSemanticCoverage,renderSurfaceMarkdown};

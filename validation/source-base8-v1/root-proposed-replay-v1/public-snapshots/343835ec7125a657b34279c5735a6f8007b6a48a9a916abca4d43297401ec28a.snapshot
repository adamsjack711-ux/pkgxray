import path from 'node:path';
import {validateSourceBindings} from './v2-evidence-bindings.mjs';

export const REQUIRED_BOUNDARY_CHECKS=Object.freeze(['nativeVolumeRemoved','sourceOutsideWork','publicSnapshotDigests','uidMode','readOnlyMounts','writeAccessDenied','chmodDenied','rawChmodDenials','writeOpenDenied','keyScope','publicHashesUnchanged','statusBound','mountInfoBound']);
export function validateBoundaryEvidence(boundary,reports,build,contractSha256){
 if(typeof contractSha256!=='string'||contractSha256.length!==64||/[^a-f0-9]/.test(contractSha256))throw Error('Frozen boundary contract identity missing');
 if(!boundary||boundary.sourceBuildId!==build||boundary.passed!==342||boundary.total!==342||boundary.skipped!==0||!Array.isArray(boundary.rows)||boundary.rows.length!==342)throw Error('Independent immutable operator boundary proof missing or incomplete');
 if(reports.length!==6)throw Error('Boundary proof requires exactly six raw reports');
 validateSourceBindings(boundary,reports,build);
 const expected=new Set(),operationCounts=new Map();
 for(const report of reports){
  const raw=JSON.parse(report.bytes);
  if(raw.infrastructureAdapter?.version!==2||raw.operatorBoundary?.passed!==true||raw.operatorBoundary?.contractSha256!==contractSha256||!Array.isArray(raw.operatorBoundary.operations)||!raw.operatorBoundary.operations.length)throw Error('Provisional or unsealed raw reports cannot become release evidence');
  const caseIds=new Set(raw.rows.map(row=>row.id)),operationIds=new Set();
  for(const op of raw.operatorBoundary.operations){
   if(!caseIds.has(op.caseId)||typeof op.id!=='string'||operationIds.has(op.id)||op.passed!==true||op.removed!==true||op.sourceOutsideWork!==true||!['before','after'].every(when=>typeof op.proofs?.[when]?.file==='string'&&typeof op.proofs?.[when]?.sha256==='string'&&/^[a-f0-9]{64}$/.test(op.proofs[when].sha256)))throw Error('Raw native operator proof missing or failed');
   operationIds.add(op.id);const key=JSON.stringify([path.resolve(report.file),op.caseId]);operationCounts.set(key,(operationCounts.get(key)||0)+1);
  }
  for(const row of raw.rows)expected.add(JSON.stringify([path.resolve(report.file),row.id]));
 }
 if(expected.size!==342)throw Error('Boundary expected case set incomplete');
 const seen=new Set();
 for(const row of boundary.rows){
  if(typeof row?.report!=='string'||!path.isAbsolute(row.report))throw Error('Boundary report path invalid');
  const key=JSON.stringify([path.resolve(row.report),row.id]);
  if(!expected.has(key)||seen.has(key)||row.passed!==true||row.skipped!==false||!Number.isSafeInteger(row.operations)||row.operations<1||row.operations!==operationCounts.get(key))throw Error('Boundary case omitted, duplicated or failed');
  const checks=row.checks;
  if(!checks||typeof checks!=='object'||Array.isArray(checks)||Object.keys(checks).length!==REQUIRED_BOUNDARY_CHECKS.length||REQUIRED_BOUNDARY_CHECKS.some(name=>!Object.hasOwn(checks,name)||checks[name]!==true))throw Error('Mandatory immutable operator boundary check missing or failed');
  seen.add(key);
 }
 return true;
}

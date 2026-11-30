"use strict";

const acorn = require('./vendor/acorn/acorn');
const { sha256Text } = require('./portable-sha256');
const decodeURIIntrinsic = decodeURI, decodeURIComponentIntrinsic = decodeURIComponent;
const unescapeIntrinsic = typeof unescape === 'function' ? unescape : null;
const HELPERS = new Set(['Array','String','Buffer','atob','decodeURI','decodeURIComponent','unescape']);
const GLOBALS = new Set(['globalThis','global','window','self']);
const LIMITS = Object.freeze({ sourceUnits: 262144, nodes: 20000, depth: 48, valueUnits: 32768, operations: 256, candidates: 512 });
const line = (text, offset) => text.slice(0, offset).split('\n').length;
const operation = (kind, node) => ({ kind, start: node.start, end: node.end, nodeType: node.type });
const canonical = operations => [...new Map(operations.map(o => [o.kind + ':' + o.start + ':' + o.end, o])).values()]
  .sort((a,b) => a.start-b.start || a.end-b.end || a.kind.localeCompare(b.kind));
const unknown = () => ({ segments: [null], operations: [], references: [] });

// Only source positions, AST node types and fixed operation names leave this
// tracker, together with UTF-8 commitments to submitted text/path strings.
// Literal values and decoded payloads remain private working data. These are
// static source projections under standard intrinsics, not runtime-value or
// archive-integrity proofs; observed shadowing/writes invalidate those recipes.
function createCitationOrigins(file, { decodeBase64 } = {}) {
  const text = file.content || '';
  let state, commitments;
  function unsupported(reason) { return { schemaVersion: 1, status: 'unsupported', unit: 'utf16', reason }; }
  function descriptor(root, value, markerKind, kind = 'js-static-expression', markerRule) {
    if (String(file.path || '').length > 4096) return unsupported('path-budget');
    const operations = canonical(value.operations);
    if (!operations.length || operations.length > LIMITS.operations) return unsupported('operation-budget');
    const ranges = [...new Map([{start:root.start,end:root.end}, ...value.references].map(r => [r.start+':'+r.end,r])).values()]
      .sort((a,b) => a.start-b.start || a.end-b.end);
    if (!commitments) commitments = { sourceSha256: sha256Text(text), filePathSha256: sha256Text(file.path || '') };
    return { schemaVersion: 1, status: 'resolved', unit: 'utf16', sourceLengthUtf16: text.length, ...commitments,
      spans: ranges.map(r => ({ ...r, startLine:line(text,r.start), endLine:line(text,Math.max(r.start,r.end-1)) })),
      projection: { kind, markerKind, partial: !!value.segments?.some(v => v === null), ...(markerRule ? { markerRule } : {}), root: { start:root.start, end:root.end, nodeType:root.type }, operations } };
  }
  function parse() {
    if (state) return state;
    state = { nodes: [], arrays: new Map(), declared: new Set(), invalidArrays: new Set(), memo: new Map() };
    if (text.length > LIMITS.sourceUnits || String(file.path || '').length > 4096) { state.reason='source-budget'; return state; }
    let ast;
    try { ast=acorn.parse(text,{ecmaVersion:'latest',sourceType:'module',allowReturnOutsideFunction:true,allowAwaitOutsideFunction:true,allowHashBang:true}); }
    catch { try { ast=acorn.parse(text,{ecmaVersion:'latest',sourceType:'script',allowReturnOutsideFunction:true,allowAwaitOutsideFunction:true,allowHashBang:true}); } catch { state.reason='parse-unsupported'; return state; } }
    const pending=[ast], seen=new Set();
    while(pending.length) {
      const node=pending.pop(); if(!node || typeof node.type!=='string' || seen.has(node)) continue;
      if(state.nodes.length>=LIMITS.nodes) {state.reason='node-budget';return state;}
      seen.add(node);state.nodes.push(node);
      for(const[key,value]of Object.entries(node)) if(!['loc','start','end'].includes(key)) {
        for(const child of Array.isArray(value)?value:[value]) if(child?.type) pending.push(child);
      }
    }
    const count=new Map();
    function binding(node){if(!node)return;if(node.type==='Identifier'){state.declared.add(node.name);count.set(node.name,(count.get(node.name)||0)+1);}else if(node.type==='ObjectPattern')for(const p of node.properties)binding(p.value||p.argument);else if(node.type==='ArrayPattern')node.elements.forEach(binding);else if(node.type==='AssignmentPattern')binding(node.left);else if(node.type==='RestElement')binding(node.argument);}
    for(const node of state.nodes){if(node.type==='VariableDeclarator')binding(node.id);if(/Function/.test(node.type)){if(node.id)binding(node.id);(node.params||[]).forEach(binding);}if(node.type.startsWith('Import')&&node.local)binding(node.local);if(node.type==='CatchClause')binding(node.param);if(node.type==='ClassDeclaration'||node.type==='ClassExpression')binding(node.id);}
    for(const statement of ast.body)if(statement.type==='VariableDeclaration'&&statement.kind==='const')for(const d of statement.declarations)
      if(d.id.type==='Identifier'&&d.init?.type==='ArrayExpression'&&count.get(d.id.name)===1)state.arrays.set(d.id.name,d.init);
    for(const node of state.nodes){
      if(node.type==='AssignmentExpression'||node.type==='UpdateExpression'){const left=node.left||node.argument;const name=left?.type==='Identifier'?left.name:left?.type==='MemberExpression'?left.object?.name:null;if(name)state.invalidArrays.add(name);}
      if(node.type==='CallExpression'){for(const a of node.arguments)if(a.type==='Identifier')state.invalidArrays.add(a.name);if(node.callee.type==='MemberExpression'&&node.callee.object.type==='Identifier'&&node.callee.property.name!=='join')state.invalidArrays.add(node.callee.object.name);}
      if(node.type==='VariableDeclarator'&&node.init?.type==='Identifier')state.invalidArrays.add(node.init.name);
    }
    function written(node) {
      const properties=[];while(node?.type==='MemberExpression'){properties.unshift(node.computed?node.property.value:node.property.name);node=node.object;}
      if(node?.type!=='Identifier')return;
      if(HELPERS.has(node.name))state.declared.add(node.name);
      if(GLOBALS.has(node.name))for(const helper of HELPERS)state.declared.add(helper);
    }
    for(const node of state.nodes){
      if(node.type==='AssignmentExpression'||node.type==='UpdateExpression')written(node.left||node.argument);
      const escaped=node.type==='CallExpression'?node.arguments:node.type==='VariableDeclarator'?[node.init]:[];
      for(const value of escaped)if(value?.type==='Identifier'){if(HELPERS.has(value.name))state.declared.add(value.name);if(GLOBALS.has(value.name))for(const helper of HELPERS)state.declared.add(helper);}
    }
    const parentOf = new Map();
    for (const parent of state.nodes) for (const [key,value] of Object.entries(parent)) if (!['loc','start','end'].includes(key)) for (const child of Array.isArray(value)?value:[value]) if (child?.type) parentOf.set(child,parent);
    for (const node of state.nodes) if (node.type === 'Identifier' && HELPERS.has(node.name)) {
      const parent = parentOf.get(node);
      const called = parent?.type === 'CallExpression' && parent.callee === node;
      const call = parentOf.get(parent);
      const returnedProperty = parentOf.get(call), returnedCall = parentOf.get(returnedProperty);
      const stringCall = node.name === 'String' && ['fromCharCode','fromCodePoint'].includes(parent?.property?.name);
      const bufferString = node.name === 'Buffer' && parent?.property?.name === 'from' && returnedProperty?.type === 'MemberExpression' && returnedProperty.object === call && !returnedProperty.computed && returnedProperty.property.name === 'toString' && returnedCall?.type === 'CallExpression' && returnedCall.callee === returnedProperty;
      const propertyRead = parent?.type === 'MemberExpression' && parent.object === node && !parent.computed && call?.type === 'CallExpression' && call.callee === parent && (stringCall || bufferString);
      const keyOnly = parent?.type === 'Property' && parent.key === node && !parent.computed && !parent.shorthand || parent?.type === 'MemberExpression' && parent.property === node && !parent.computed;
      if (!called && !propertyRead && !keyOnly) state.declared.add(node.name);
    }
    for (const node of state.nodes) if (node.type === 'Identifier' && state.arrays.has(node.name)) {
      const parent = parentOf.get(node);
      const binding = parent?.type === 'VariableDeclarator' && parent.id === node;
      const indexed = parent?.type === 'MemberExpression' && parent.object === node && (parent.computed && parent.property.type === 'Literal' && Number.isSafeInteger(parent.property.value) || !parent.computed && parent.property.name === 'join');
      const keyOnly = parent?.type === 'Property' && parent.key === node && !parent.computed && !parent.shorthand;
      if (!binding && !indexed && !keyOnly) state.invalidArrays.add(node.name);
    }
    return state;
  }
  function evaluate(node, depth=0) {
    const s=parse(); if(!node||depth>LIMITS.depth||s.reason)return unknown();
    if(s.memo.has(node))return s.memo.get(node);
    s.memo.set(node,unknown());let out=unknown();
    const known=(value,operations,references=[])=>({segments:[value],operations,references});
    const str=v=>v?.segments?.length===1&&typeof v.segments[0]==='string'?v.segments[0]:null;
    if(node.type==='Literal'&&typeof node.value==='string')out=known(node.value,[operation('literal-string',node)]);
    else if(node.type==='ArrayExpression'&&node.elements.length<=256&&node.elements.every(e=>e?.type==='Literal'&&typeof e.value==='string')) {
      const values=node.elements.map(e=>evaluate(e,depth+1));out={array:values,operations:[...values.flatMap(v=>v.operations),operation('literal-array',node)],references:[]};
    } else if(node.type==='Identifier'&&s.arrays.has(node.name)&&!s.invalidArrays.has(node.name)) {
      const original=s.arrays.get(node.name),array=evaluate(original,depth+1);if(array.array)out={...array,references:[...array.references,{start:original.start,end:original.end}]};
    } else if(node.type==='MemberExpression'&&node.computed&&node.property.type==='Literal'&&Number.isSafeInteger(node.property.value)) {
      const array=evaluate(node.object,depth+1),value=array.array?.[node.property.value];if(value)out={...value,operations:[...array.operations,...value.operations,operation('literal-array-index',node)],references:[...array.references,...value.references]};
    } else if(node.type==='BinaryExpression'&&node.operator==='+') {
      const a=evaluate(node.left,depth+1),b=evaluate(node.right,depth+1);if(a.segments&&b.segments&&[...a.segments,...b.segments].some(v=>typeof v==='string')){const segments=[];for(const piece of[...a.segments,...b.segments]){if(typeof piece==='string'&&typeof segments.at(-1)==='string')segments[segments.length-1]+=piece;else segments.push(piece);}out={segments,operations:[...a.operations,...b.operations,operation('string-concat',node)],references:[...a.references,...b.references]};}
    } else if(node.type==='CallExpression') {
      const c=node.callee;
      if(!state.declared.has('Array')&&c.type==='MemberExpression'&&!c.computed&&c.property.name==='join'&&node.arguments.length<=1) {
        const array=evaluate(c.object,depth+1),separator=node.arguments.length?evaluate(node.arguments[0],depth+1):known(',',[]);if(array.array&&str(separator)!==null&&array.array.every(v=>str(v)!==null))out=known(array.array.map(str).join(str(separator)),[...array.operations,...separator.operations,operation('array-join',node)],array.references);
      } else if(c.type==='MemberExpression'&&!c.computed&&c.object.type==='Identifier'&&c.object.name==='String'&&!s.declared.has('String')&&['fromCharCode','fromCodePoint'].includes(c.property.name)&&node.arguments.length&&node.arguments.length<=256&&node.arguments.every(a=>a.type==='Literal'&&Number.isInteger(a.value)&&a.value>=0&&a.value<=(c.property.name==='fromCharCode'?65535:0x10ffff))) {
        out=known(String.fromCodePoint(...node.arguments.map(a=>a.value)),[operation(c.property.name==='fromCharCode'?'from-char-code':'from-code-point',node)]);
      } else if(c.type==='Identifier'&&!s.declared.has(c.name)&&['atob','decodeURIComponent','decodeURI','unescape'].includes(c.name)&&node.arguments.length===1&&node.arguments[0].type==='Literal'&&typeof node.arguments[0].value==='string') {
        const a=node.arguments[0];let value=null;try{value=c.name==='atob'?decodeBase64?.(a.value):c.name==='decodeURI'?decodeURIIntrinsic(a.value):c.name==='decodeURIComponent'?decodeURIComponentIntrinsic(a.value):unescapeIntrinsic?.(a.value);if(c.name==='atob'&&typeof value==='string'&&/[^\x00-\x7f]/.test(value))value=null;}catch{}
        if(typeof value==='string')out=known(value,[operation('literal-string',a),operation(c.name==='atob'?'base64-utf8':'percent-decode',node)]);
      } else if(c.type==='MemberExpression'&&!c.computed&&c.property.name==='toString'&&node.arguments.length<=1&&(!node.arguments.length||node.arguments[0].type==='Literal'&&['utf8','utf-8'].includes(node.arguments[0].value))) {
        const inner=c.object,from=inner?.callee;if(inner?.type==='CallExpression'&&from?.type==='MemberExpression'&&!from.computed&&from.object.name==='Buffer'&&!s.declared.has('Buffer')&&from.property.name==='from'&&inner.arguments.length===2&&inner.arguments[0].type==='Literal'&&typeof inner.arguments[0].value==='string'&&inner.arguments[1].value==='base64') {
          let value;try{value=decodeBase64?.(inner.arguments[0].value);}catch{}if(typeof value==='string')out=known(value,[operation('literal-string',inner.arguments[0]),operation('base64-utf8',node)]);
        }
      }
    }
    if(out.segments&&(out.segments.length>64||out.segments.some(v=>typeof v==='string'&&v.length>LIMITS.valueUnits)))out=unknown();
    if(out.operations.length>LIMITS.operations)out=unknown();s.memo.set(node,out);return out;
  }
  function expression(matches,markerKind,markerRule) {
    const s=parse();if(s.reason)return unsupported(s.reason);const found=[];
    for(const node of s.nodes){const value=evaluate(node);if(value.segments?.some(v=>typeof v==='string'&&matches(v)))found.push({node,value});if(found.length>LIMITS.candidates)return unsupported('candidate-budget');}
    // A larger concat containing the same proven smaller expression adds no
    // origin information. Keep the smallest matching AST expressions only.
    const minimal=found.filter(a=>!found.some(b=>b!==a&&b.node.start>=a.node.start&&b.node.end<=a.node.end&&(b.node.start!==a.node.start||b.node.end!==a.node.end)));
    if(minimal.length!==1)return unsupported(minimal.length?'ambiguous-expression':'no-provable-expression');return descriptor(minimal[0].node,minimal[0].value,markerKind,'js-static-expression',markerRule);
  }
  function encodedBase64(decoded) {
    if(text.length>LIMITS.sourceUnits||decoded.length>LIMITS.valueUnits)return unsupported('source-budget');const runs=[];let m;const re=/[A-Za-z0-9+/]{24,}={0,2}/g;while((m=re.exec(text))){if(runs.length>=256)return unsupported('candidate-budget');runs.push({start:m.index,end:m.index+m[0].length});}
    let position=0,group=null;for(const raw of text.split(/(?<=\n)/)){const body=raw.replace(/[\r\n]+$/,''),trimmed=body.trim();if(/^[A-Za-z0-9+/]+={0,2}$/.test(trimmed)){const start=position+body.indexOf(trimmed),end=start+trimmed.length;if(!group)group={start,end};else group.end=end;}else if(group){if(runs.length>=256)return unsupported('candidate-budget');runs.push(group);group=null;}position+=raw.length;}if(group){if(runs.length>=256)return unsupported('candidate-budget');runs.push(group);}
    const candidates=[];for(const r of runs){let value;try{value=decodeBase64?.(text.slice(r.start,r.end));}catch{}if(value===decoded)candidates.push(r);}const unique=[...new Map(candidates.map(r=>[r.start+':'+r.end,r])).values()];if(unique.length!==1)return unsupported(unique.length?'ambiguous-encoded-run':'encoded-run-unmapped');const r=unique[0];return descriptor({...r,type:'EncodedText'},{operations:[{kind:'base64-utf8',...r,nodeType:'EncodedText'}],references:[]},'injected-text','base64-utf8');
  }
  function encodedTags(decoded) {
    if(text.length>LIMITS.sourceUnits||decoded.length>LIMITS.valueUnits)return unsupported('source-budget');const ignored=[...text.matchAll(/\u{1F3F4}[\u{E0020}-\u{E007E}]+\u{E007F}/gu)].map(m=>[m.index,m.index+m[0].length]);let result='',offset=0,flagIndex=0;const ranges=[];
    for(const ch of text){const end=offset+ch.length,cp=ch.codePointAt(0);while(flagIndex<ignored.length&&ignored[flagIndex][1]<=offset)flagIndex++;const inFlag=flagIndex<ignored.length&&offset>=ignored[flagIndex][0]&&end<=ignored[flagIndex][1];if(cp>=0xe0020&&cp<=0xe007e&&!inFlag){result+=String.fromCharCode(cp-0xe0000);const previous=ranges.at(-1);if(previous?.end===offset)previous.end=end;else ranges.push({start:offset,end});}offset=end;}
    if(result!==decoded||!ranges.length||ranges.length>64)return unsupported('tag-stream-unmapped');const value={operations:ranges.map(r=>({kind:'unicode-tag-block',...r,nodeType:'EncodedText'})),references:ranges};return descriptor({...ranges[0],type:'EncodedText'},value,'injected-text','unicode-tag-block');
  }
  return { expression, encodedBase64, encodedTags };
}
module.exports = { createCitationOrigins, LIMITS };

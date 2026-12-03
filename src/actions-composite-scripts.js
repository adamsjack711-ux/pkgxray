"use strict";

// A small reference grammar, not a shell interpreter. GitHub's action-path
// anchors are mapped to the already captured action directory, never expanded
// against the scanner process environment or executed.
const MARKER = "\u0001";
const INTERPRETERS = new Map([
  ["bash", "shell"], ["sh", "shell"], ["/bin/bash", "shell"], ["/bin/sh", "shell"],
  ["/usr/bin/bash", "shell"], ["/usr/bin/sh", "shell"],
  ["python", "python"], ["python3", "python"], ["/usr/bin/python3", "python"],
  ["node", "node"], ["nodejs", "node"], ["/usr/bin/node", "node"]
]);
const anchored = text => /\$GITHUB_ACTION_PATH\b|\$\{GITHUB_ACTION_PATH\}|\$\{\{[ \t]*github\.action_path[ \t]*\}\}/.test(text);
function stripComment(line) {
  let quote=null;
  for(let at=0;at<line.length;at++) {
    const char=line[at];
    if(quote){if(char===quote)quote=null;}
    else if(char==='"'||char==="'")quote=char;
    else if(char==="#"&&(at===0||/[ \t]/.test(line[at-1])))return line.slice(0,at);
  }
  return line;
}
function literalWords(line) {
  const words = []; let word = "", quote = null, active = false;
  for (let at = 0; at < line.length; at++) {
    const char = line[at];
    if (char === "#" && !quote && !active) break;
    if (/[\\`;&|<>(){}*?\[\]~]/.test(char)) return null;
    if (char === "$" && quote !== "'") {
      const match = /^\$(?:GITHUB_ACTION_PATH|\{GITHUB_ACTION_PATH\})(?=[/"' \t]|$)/.exec(line.slice(at));
      if (!match) return null;
      word += MARKER; at += match[0].length - 1; active = true; continue;
    }
    if (quote) { if (char === quote) quote = null; else word += char; active = true; }
    else if (char === '"' || char === "'") { quote = char; active = true; }
    else if (/[ \t]/.test(char)) { if (active) { words.push(word); word = ""; active = false; } }
    else { word += char; active = true; }
    if (words.length > 64) return null;
  }
  if (quote) return null;
  if (active) words.push(word);
  return words.length<=64?words:null;
}
function classifyCompositeScripts(script, shell, context = {}) {
  if (typeof script !== "string") return { status: "not-referenced", references: [] };
  const unresolved = reason => ({ status: "unresolved", reason, references: [] });
  if (script.length > 8192 || /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]|\r(?!\n)/.test(script)) return unresolved("Composite command text exceeds the supported literal subset");
  // GitHub substitutes expressions before shell parsing, including inside
  // comments/quotes. Unknown contexts must not disappear in comment stripping.
  const replaced=script.replace(/\$\{\{[ \t]*github\.action_path[ \t]*\}\}/g,MARKER);
  if(replaced.includes("${{"))return unresolved("Other expression contexts are not resolved in composite commands");
  const lines = replaced.split(/\r?\n/).map(stripComment).filter(line => line.trim());
  if(lines.length>32)return unresolved("Composite command text exceeds the supported literal subset");
  if (!lines.some(line=>line.includes(MARKER)||anchored(line))) return { status: "not-referenced", references: [] };
  if (!["bash", "sh"].includes(shell) || context.mappingComplete === false || context.anchorOverride === true) return unresolved("Composite shell or action-path binding is unsupported or ambiguous");
  const references = [];
  for (const line of lines) {
    const words = literalWords(line);
    if (!words?.length) return unresolved("Composite command syntax or expansion is outside the literal subset");
    if(words[0]==="set") {
      if(references.length||words.length!==2||!/^-(?:e|u|eu|ue)$/.test(words[1]))return unresolved("Composite shell-option prefix is outside the supported literal subset");
      continue;
    }
    let program = words[0], interpreter = INTERPRETERS.get(program), target;
    if (interpreter) {
      let index = words[1] === "--" ? 2 : 1;
      if (!words[index] || words[index].startsWith("-")) return unresolved("Composite interpreter options and inline code are not resolved");
      target = words[index];
    } else { target = program; interpreter = "direct"; }
    if (!target.startsWith(MARKER + "/")) return unresolved("Action-path text is not in a supported executable position");
    const relative = target.slice(2);
    if (!relative || relative.length > 1024 || !/^[A-Za-z0-9._/-]+$/.test(relative) || relative.split("/").some(part => !part || part === "." || part === "..")) return unresolved("Composite script path is not a safe action-relative literal");
    if (/(?:^|\/)(?:\.git|\.aws|\.ssh|\.kube|\.docker|\.gnupg|credentials|\.env(?:\.[^/]*)?)(?:$|\/)/i.test(relative)) return unresolved("Sensitive composite script paths are not inspected");
    if ((interpreter === "node" && !/\.(?:[cm]?js)$/i.test(relative)) ||
        (interpreter === "python" && !/\.py$/i.test(relative)) ||
        (interpreter === "shell" && !/\.(?:sh|bash)$/i.test(relative)) ||
        (interpreter === "direct" && !/\.(?:sh|bash|py|rb)$/i.test(relative))) return unresolved("Composite script language or interpreter/suffix pairing is unsupported");
    references.push({ target: relative, interpreter, runtimeJavaScript: interpreter === "node" });
  }
  return { status: "resolved", references };
}
// This is source discovery under ordinary runner/builtin semantics, not PATH
// evaluation. The stronger route uses only the first two steps. The weaker
// context-only route can retain a syntactic source-directory association across
// opaque bodies, without resolving PATH/shell/filesystem effects. Both require
// a first-step seed and a bounded, unambiguous same-action metadata sequence.
function classifyCompositePathSteps(declarations, headers, context = {}) {
  const contextOnly=context.sourceContextOnly===true;
  const results = new Map(), direct = x => x.ancestors.length === 2 && x.ancestors[0] === "runs" && x.ancestors[1] === "steps";
  const runs = declarations.filter(x => direct(x) && x.key === "run");
  const writers = runs.filter(x => /\bGITHUB_PATH\b/.test(x.value));
  if (!writers.length) return results;
  const reason = "Composite GITHUB_PATH propagation is outside the supported first-step append and immediate next-step literal shell-command subset";
  if (!contextOnly) for (const writer of writers) results.set(writer.line, {status:"unresolved", reason, references:[]});
  if (!context.mappingComplete || !context.safeActionDirectory) return results;
  // Empty mapping containers must also be counted: scalar-only YAML views
  // cannot distinguish duplicate runs/steps/env mappings on their own.
  if (headers.filter(x => x.key === "runs" && !x.ancestors.length).length !== 1 ||
      headers.filter(x => x.key === "steps" && x.ancestors.length === 1 && x.ancestors[0] === "runs").length !== 1 ||
      declarations.some(x => (x.key === "runs" && !x.ancestors.length) || (x.key === "steps" && x.ancestors.length === 1 && x.ancestors[0] === "runs"))) return results;
  const all = [...declarations, ...headers];
  // Unsupported outer env mappings cannot supply trustworthy shell state.
  if (all.some(x => x.key === "env" && (x.ancestors.length === 0 || (x.ancestors.length === 1 && x.ancestors[0] === "runs")))) return results;
  const steps = [...new Set(all.filter(direct).map(x => x.stepLine))].sort((a,b) => a-b);
  if (steps.length < 2 || (contextOnly && steps.length > 32) || steps.some(x => !Number.isSafeInteger(x))) return results;
  const fields = step => all.filter(x => x.stepLine === step && x.ancestors[0] === "runs");
  function clean(step, writer) {
    const rows=fields(step), keys=writer ? ["run","shell","env","name","id"] : ["run","shell","name","id"];
    if (rows.some(x => direct(x) ? !keys.includes(x.key) : !(writer && x.ancestors.length === 3 && x.ancestors[1] === "steps" && x.ancestors[2] === "env"))) return null;
    const own=rows.filter(direct);
    if (new Set(own.map(x=>x.key)).size !== own.length) return null;
    const run=own.find(x=>x.key==="run"), shell=own.find(x=>x.key==="shell");
    if (!run || !shell || shell.multiline || !["bash","sh"].includes(shell.value) || (run.multiline && run.blockStyle!=="|")) return null;
    if (typeof run.value !== "string" || run.value.length>8192 || /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]|\r(?!\n)/.test(run.value)) return null;
    return {rows,own,run};
  }
  const first=clean(steps[0],true), nextSteps=(contextOnly?steps.slice(1):[steps[1]]).map(step=>clean(step,false));
  if (!first || nextSteps.some(x=>!x) || !writers.includes(first.run)) return results;
  const envHeader=first.own.filter(x=>x.key==="env"), env=first.rows.filter(x=>!direct(x));
  if (envHeader.length!==1 || Object.hasOwn(envHeader[0],"value") || env.length!==1) return results;
  const alias=env[0];
  // An env declaration does not override Bash magic parameters such as RANDOM
  // or LINENO. Admit only this custom namespace, excluding shell/platform
  // special/control variables by construction rather than an open-ended denylist.
  if (!/^ACTION_[A-Z][A-Z0-9_]{0,63}$/.test(alias.key) || alias.multiline || !/^\$\{\{[ \t]*github\.action_path[ \t]*\}\}$/.test(alias.value)) return results;
  // Expression substitution precedes comment stripping. In the weaker context
  // route only, a trailing literal comment may accompany the one append line.
  if (contextOnly && first.run.value.includes("${{")) return results;
  const append=contextOnly?first.run.value.split(/\r?\n/).map(stripComment).filter(x=>x.trim()).join("\n").trim():first.run.value.trim();
  const echo=/^echo[ \t]+"\$(?:([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)\})"[ \t]+>>[ \t]+(?:"\$(?:GITHUB_PATH|\{GITHUB_PATH\})"|\$(?:GITHUB_PATH|\{GITHUB_PATH\}))$/.exec(append);
  if (!echo || (echo[1]||echo[2])!==alias.key) return results;
  // No same-step use, function definitions, shell assignments, redirections,
  // interpolation, concatenation, branches or additional commands/lines.
  for (const next of nextSteps) {
    const command=next.run.value.trim();
    if (!/^[A-Za-z0-9_][A-Za-z0-9_.-]*\.sh(?:[ \t]+[A-Za-z0-9_./:-]+)*$/.test(command) || command.length>4096) continue;
    const words=command.split(/[ \t]+/), target=words[0];
    if (words.length>64 || target.length>1024 || /^(?:\.env|credentials)(?:\.|$)/i.test(target)) continue;
    results.set(first.run.line,{status:"resolved",references:[]});
    results.set(next.run.line,{status:"resolved",references:[{target,interpreter:"direct",runtimeJavaScript:false,
      ...(contextOnly?{possibleSourceContext:true}:{conditionalPath:true}),pathSetupLine:first.run.line}]});
  }
  return results;
}
module.exports = { classifyCompositeScripts, classifyCompositePathSteps };

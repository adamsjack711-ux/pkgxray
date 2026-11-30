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
module.exports = { classifyCompositeScripts };

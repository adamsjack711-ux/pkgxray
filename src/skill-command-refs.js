"use strict";

const path = require("node:path").posix;
const INTERPRETERS = new Map([
  ["node", "node"], ["nodejs", "node"], ["python", "python"], ["python3", "python"],
  ["sh", "shell"], ["bash", "shell"], ["zsh", "shell"], ["ruby", "ruby"]
]);
const unknown = reason => ({ status: "dynamic", reason });

// This is a deliberately small command subset, not shell parsing/evaluation.
// Quoting can group literal arguments, but expansions, escapes, operators,
// inline code, interpreter options and environment prefixes stay unresolved.
function literalWords(command) {
  if (typeof command !== "string" || !command.trim() || command.length > 8192) return null;
  if (/[\x00-\x1f\x7f$`\\;&|<>(){}*?\[\]~]/.test(command)) return null;
  const words = [];
  let word = "", quote = null, active = false;
  for (const character of command) {
    if (quote) {
      if (character === quote) quote = null;
      else word += character;
      active = true;
    } else if (character === '"' || character === "'") { quote = character; active = true; }
    else if (/\s/.test(character)) {
      if (active) { words.push(word); word = ""; active = false; }
    } else { word += character; active = true; }
    if (words.length > 256) return null;
  }
  if (quote) return null;
  if (active) words.push(word);
  return words;
}

function classifyCommand(command, args) {
  const words = literalWords(command);
  if (!words?.length) return unknown("Command syntax, expansion or resource bounds are outside the literal subset");
  if (args !== undefined) {
    if (!Array.isArray(args) || args.length > 256 || args.some(a => typeof a !== "string" || a.length > 4096 || /[\x00-\x1f\x7f$`]/.test(a))) return unknown("Manifest args are not a bounded literal string array");
    // An executable-plus-args record and a shell command string are different
    // forms. Mixing them is ambiguous; do not guess at host-specific dispatch.
    if (words.length !== 1) return unknown("Command string with separate args has ambiguous invocation semantics");
    words.push(...args);
  }
  const program = words.shift();
  if (/^[A-Za-z][A-Za-z\d+.-]*:\/\//.test(program)) return { status: "remote", reason: "Remote command source is not fetched" };
  let interpreter = INTERPRETERS.get(program), target;
  if (interpreter) {
    if (words[0] === "--") words.shift();
    if (!words[0] || words[0].startsWith("-")) return unknown("Interpreter options, inline code and module dispatch are not resolved");
    target = words[0];
  } else {
    target = program;
    if (!target.includes("/") && !target.includes("\\") && !/^[A-Za-z]:/.test(target)) return { status: "external", reason: "External program is not resolved through PATH" };
    interpreter = "direct";
  }
  if (/^[A-Za-z][A-Za-z\d+.-]*:\/\//.test(target)) return { status: "remote", reason: "Remote script source is not fetched" };
  if (/^[A-Za-z]:|^[/\\]|\\/.test(target)) return { status: "escaping", reason: "Absolute and platform-specific script paths are outside the snapshot-relative subset" };
  if (target.length > 1024) return unknown("Script path exceeds the reference length limit");
  const normalized = path.normalize(target);
  if (!normalized || normalized === "." || normalized === ".." || normalized.startsWith("../")) return { status: "escaping", reason: "Script reference escapes or does not identify a file in the snapshot" };
  if (normalized.split("/").some(part => /[\x00-\x1f\x7f]/.test(part))) return unknown("Unsupported script path characters");
  return { status: "pending", target: normalized, interpreter,
    reason: "Literal script target resolved relative to the selected snapshot root; host working directory and execution remain unmodeled" };
}

module.exports = { classifyCommand, literalWords };

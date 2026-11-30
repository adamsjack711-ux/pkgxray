"use strict";

const EXEC_REGEX = /\b(?:child_process\.(?:exec|execSync|spawn|spawnSync|fork)|require\(['"]child_process['"]\)|os\.system\(|subprocess\.(?:Popen|run|call|check_output)|Runtime\.getRuntime\(\)\.exec)/;
const DYNAMIC_EVAL_REGEX = /\b(?:eval\s*\(|new\s+Function\s*\(|vm\.runIn[A-Za-z]+Context\b)/;

// `eval` / `new Function` / `vm.runIn*Context` invoked on a COMPUTED argument —
// the genuinely dangerous form. Crucially this EXCLUDES eval/Function on a plain
// string literal, which is what bundlers and feature-detection idioms emit:
// webpack's `devtool:'eval'` wraps every module as `eval("<module source>")`,
// and `new Function("return this")()` is the classic globalThis probe. Those
// pass a literal whose text already ships in the artifact and is scanned as
// code, so flagging them floods the review pile on ordinary minified/bundled
// frontend packages. Malware instead evals a decoded/computed value
// (`eval(atob(x))`, `new Function(decode(blob))`), which is what we keep.
const EVAL_CALL_RE = /\b(?:eval|vm\.runIn[A-Za-z]+Context)\s*\(|\bnew\s+Function\s*\(/g;

// Walk from an opening "(" to its matching ")", respecting string literals, and
// return the inner argument text. Bounded so a huge minified line can't blow up
// scan time; returns null if unbalanced within the bound (treated as dynamic).
function sliceCallArgs(text, openParen, maxLen = 2000) {
  let depth = 0;
  let quote = null;
  const end = Math.min(text.length, openParen + maxLen);
  for (let i = openParen; i < end; i++) {
    const ch = text[i];
    if (quote) {
      if (ch === "\\") i++;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") quote = ch;
    else if (ch === "(") depth++;
    else if (ch === ")") {
      depth--;
      if (depth === 0) return text.slice(openParen + 1, i);
    }
  }
  return null;
}

// True when the call args are only string literals (and `,`/`+`/whitespace
// between them): `"a","b","return a+b"` or `""`. Anything else — an identifier,
// a call like `atob(x)`, `"x"+payload` — is a computed argument.
function argsAreAllStringLiterals(args) {
  // A template literal with `${…}` interpolation is computed, not a literal —
  // `eval(`return ${userInput}`)` must stay dynamic.
  if (args.includes("${")) return false;
  const stripped = args.replace(/(['"`])(?:\\.|(?!\1)[^\\])*\1/g, "");
  return /^[\s,+]*$/.test(stripped);
}

// Index of the first eval/Function/vm call on a computed argument, or -1.
function findDynamicEval(text) {
  EVAL_CALL_RE.lastIndex = 0;
  let m;
  while ((m = EVAL_CALL_RE.exec(text)) !== null) {
    if (/vm\.runIn/.test(m[0])) return m.index; // runs a code variable — dynamic
    const openParen = text.indexOf("(", m.index);
    if (openParen === -1) continue;
    const args = sliceCallArgs(text, openParen);
    if (args === null) return m.index; // unbalanced/too long → be cautious
    if (!argsAreAllStringLiterals(args)) return m.index;
  }
  return -1;
}

const NETWORK_REGEX = /\b(?:fetch\s*\(|axios\.[a-z]+\s*\(|got\s*\(|node-fetch|undici|https?\.(?:request|get|post|put|delete)\s*\(|XMLHttpRequest|new\s+WebSocket|requests\.[a-z]+\s*\(|urllib(?:\.request)?|net\/http|httpx\.[a-z]+\s*\(|sendBeacon\s*\(|EventSource\s*\(|dgram\.createSocket\s*\(|dns\.(?:lookup|resolve|resolve4|resolveTxt)\s*\()/i;

// --- Registry self-publish (worm propagation) ------------------------------
// Publishing to the registry from package code is the primitive that turns one
// compromised maintainer account into Shai-Hulud's 796 packages. It is also
// exactly what every release tool does — `np`, `semantic-release`, `lerna`,
// `changesets` all shell out to `npm publish` — so the primitive alone can
// never be the signal. What separates a worm from a release tool is WHEN it
// runs (install time, unattended) and WHETHER it first asks the registry which
// packages the stolen credentials can reach.
const REGISTRY_PUBLISH_REGEX =
  /\b(?:npm|pnpm|yarn|bun)\s+publish\b|\bnpm\s+dist-tag\s+add\b|["'`]publish["'`]\s*,|registry\.npmjs\.org\/-\/package\/[^"'`\s]*\/dist-tags/i;

// Domains that are almost never legitimate destinations from production code.
// Three buckets: URL shorteners (data hiding), paste/webhook services
// (drop sites), and OAST/tunneling services (Burp Collaborator-style
// out-of-band callbacks used in dependency-confusion PoCs and credential
// staging). A real library would not call any of these.
// URL shorteners are DUAL-USE: malware uses them to hide redirect targets, but
// legit packages also use them for doc/error links (immer ships a bit.ly error
// link). They contribute to the same-file exec/network HIGH below, but are NOT
// enough on their own to flag a package — kept out of the high-confidence list.
const URL_SHORTENERS = [
  "bit.ly",
  "tinyurl.com",
  "t.co/",
  "goo.gl",
  "is.gd",
  "ow.ly"
];

// Domains that have essentially NO legitimate reason to appear in a published
// package: paste/drop sites, webhook catchers, OAST/collaborator services,
// request inspectors, and ad-hoc tunnels. A bare reference to one of these in
// shipped code is suspicious by itself, so these drive the lone-domain MEDIUM
// and the cross-file split-exfil HIGH.
const HIGH_CONFIDENCE_EXFIL_DOMAINS = [
  // Paste / drop sites
  "pastebin.com",
  "hastebin",
  "transfer.sh",
  // Webhooks
  "webhook.site",
  "discord.com/api/webhooks",
  "hooks.slack.com",
  "discordapp.com/api/webhooks",
  // OAST / collaborator services (Burp, Caido, ProjectDiscovery)
  "oast.live",
  "oast.fun",
  "oast.online",
  "oast.pro",
  "oast.me",
  "oast.site",
  "oastify.com",
  "interact.sh",
  "burpcollaborator.net",
  // Pipe / request inspector services
  "requestbin.com",
  "requestbin.net",
  "pipedream.net",
  "pipedream.com",
  "rce.ee",
  // Tunneling / reverse proxies
  "ngrok-free.app",
  "ngrok.io",
  "serveo.net",
  "lhr.life",
  "loca.lt",
  "trycloudflare.com"
];

// Returns a finder for an ordered substring list: finder(...texts) is the first
// pattern IN LIST ORDER contained in any text, exactly
// list.find(p => texts.some(t => t.includes(p))). The common case, no pattern
// present, costs one combined regex pass per text instead of one scan per pattern.
//
// Callers rely on two properties of every listed pattern: it is lowercase (the
// texts searched are lowercased) and it has no whitespace. stripComments blanks
// comments to spaces, so a whitespace-free pattern absent from a text is also
// absent from that text with comments stripped.
function substringFinder(list) {
  if (list.some((p) => p !== p.toLowerCase() || /\s/.test(p))) throw new Error("substring patterns must be lowercase without whitespace");
  const any = new RegExp(list.map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|"));
  return (...texts) => {
    const distinct = texts.filter((t, i) => i === 0 || t !== texts[i - 1]);
    if (!distinct.some((t) => any.test(t))) return undefined;
    return list.find((p) => distinct.some((t) => t.includes(p)));
  };
}
const findExfilDomain = substringFinder(HIGH_CONFIDENCE_EXFIL_DOMAINS);
const findUrlShortener = substringFinder(URL_SHORTENERS);

// Whole-environment SERIALIZATION / iteration. These are the exfil-shaped
// reads (turn the entire env into a string / iterate every key), so they are
// HIGH-eligible: they drive the env+network HIGH and the dynamic-require
// escalation when co-located with a sink.
const BULK_ENV_REGEXES = [
  /JSON\.stringify\s*\(\s*process\.env\b/i,
  // Object.keys/entries/values(process.env) is a whole-env read UNLESS it is
  // immediately narrowed by a key-predicate `.filter(...)` — the ubiquitous
  // `debug` logger idiom `Object.keys(process.env).filter(k => /^debug_/i.test(k))`,
  // which selects a prefix-scoped subset to configure logging, not the whole
  // environment. The negative lookahead requires the filter predicate to call a
  // key-TEST method (`.test`/`.startsWith`/`.includes`/`.match`/`.indexOf`/`.search`),
  // which is what a real prefix filter does. It deliberately does NOT accept a
  // bare `/regex/` (a URL path segment like `//host/path` would match that and
  // wrongly exempt a harvester), so `.filter(()=>true)` followed by a fetch still
  // reads as a bulk harvest and BLOCKs.
  /Object\.(?:entries|keys|values)\s*\(\s*process\.env\s*\)(?!\s*\.filter\s*\([\s\S]{0,60}?\.(?:test|startsWith|includes|match|indexOf|search)\s*\()/i,
  /for\s*\(\s*(?:const|let|var)\s+\w+\s+(?:of|in)\s+(?:Object\.(?:keys|values|entries)\s*\(\s*)?process\.env\b/i,
  /json\.dumps\s*\(\s*(?:dict\s*\(\s*)?os\.environ\b/i,
  /dict\s*\(\s*os\.environ\b/i,
  /for\s+\w+\s+in\s+os\.environ\b/i
];

// Whole-environment CLONE via spread / Object.assign — `{...process.env}`,
// `Object.assign(target, process.env)`, `{**os.environ}`. This shape harvests
// the entire environment too, but it is ALSO the idiomatic way to hand the
// inherited env to a spawned child process (esbuild's installer,
// cross-spawn-style tooling), so it is FP-prone. It is review-ONLY: it raises
// the standalone bulk-env medium but does NOT feed the env+network HIGH or the
// dynamic-require escalation. A genuinely malicious clone that also reaches an
// exfil domain / hardcoded IP is still caught HIGH by those domain/IP rules.
const BULK_ENV_CLONE_REGEXES = [
  /\{\s*\.\.\.\s*process\.env\b/,
  /Object\.assign\s*\([^)]*,\s*process\.env\b/,
  /\{\s*\*\*\s*os\.environ\b/
];

module.exports = { sliceCallArgs, EXEC_REGEX, DYNAMIC_EVAL_REGEX, findDynamicEval, NETWORK_REGEX, REGISTRY_PUBLISH_REGEX, HIGH_CONFIDENCE_EXFIL_DOMAINS, findExfilDomain, findUrlShortener, BULK_ENV_REGEXES, BULK_ENV_CLONE_REGEXES, substringFinder };

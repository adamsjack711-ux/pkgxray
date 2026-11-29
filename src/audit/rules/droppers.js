"use strict";

const { EXEC_REGEX, findDynamicEval, NETWORK_REGEX, REGISTRY_PUBLISH_REGEX } = require("../patterns");
const { stripComments, matchIndexes, clipAround } = require("../text");

// --- Alternate-runtime download+exec (#4) ----------------------------------
// The TeamPCP / "install-time Bun bootstrap" malware family fetches a whole
// second language runtime (Bun or Deno) at install time and runs its stage-2
// payload UNDER that runtime — specifically to slip past static analysis and
// EDR that only understand the Node process. "Downloads an alternate runtime
// and executes a blob under it" is therefore its own high-severity tell, not
// just generic download-then-execute. These match the canonical distribution
// endpoints for the two runtimes; a normal npm package has no reason to pull a
// standalone Bun/Deno binary at install.
const ALT_RUNTIME_DOWNLOAD_REGEX =
  /(?:github\.com\/oven-sh\/bun\/releases|bun\.sh\/install|install\.bun\.sh|registry\.npmjs\.org\/@oven\/bun|github\.com\/denoland\/deno\/releases|deno\.land\/x?\/?install|dl\.deno\.land|x-deno\.land)/i;
// Spawning the freshly-obtained runtime on a script/blob. `bun run <x>`,
// `spawn("bun", …)`, `deno run --allow-all <x>`, `execa('deno', …)`. Requires a
// call/spawn boundary so the plain words "bun"/"deno" in prose don't match.
const ALT_RUNTIME_SPAWN_REGEX =
  /(?:["'`]|spawn\w*\s*\(\s*["'`]|execa?\s*\(\s*["'`]|exec\w*\s*\(\s*["'`][^"'`]*\b)(?:bun|deno)\b[^"'`\n]{0,60}?\b(?:run|eval|-e|--allow|install|x)\b/i;

// --- CI/CD workflow injection ----------------------------------------------
// Writing a CI workflow into the repo being installed into is how Shai-Hulud
// turned one compromised dependency into org-wide credential theft: the
// injected job runs on the next push, in CI, with the org's secrets in scope.
// Persistence in the REPOSITORY rather than in the shell profile — which is
// why PERSISTENCE_REGEXES (rc files, crontab, launchd, systemd, Run keys)
// never saw it.
const CI_WORKFLOW_PATH_REGEX =
  /\.github\/workflows\/|\.gitlab-ci\.yml|\.circleci\/config\.yml|azure-pipelines\.yml|\bJenkinsfile\b|\.github\/actions\//i;
// Filesystem writes, including the shell redirect / heredoc forms an install
// script uses. Deliberately covers mkdir because `.github/workflows` usually
// has to be created before the job file lands in it.
const FS_WRITE_REGEX =
  /\b(?:writeFileSync|writeFile|appendFileSync|appendFile|createWriteStream|mkdirSync|mkdirp|outputFile|copyFileSync|cpSync|renameSync)\s*\(|>\s*["']?[\w./-]{0,64}\.github\/|\bmkdir\s+-p\b|\btee\s+/i;
// Asking "what can these credentials publish to?" — the target-selection step.
// A release tool publishes one package it already knows about; a worm has to
// enumerate, because it does not know whose account it landed in.
const REGISTRY_ENUMERATE_REGEX =
  /\bnpm\s+access\s+(?:list\s+packages|ls-packages)\b|\/-\/user\/[^"'`\s]*\/package\b/i;

// --- Self-deleting dropper (anti-forensics) --------------------------------
// A stage-1 that removes its own file after running leaves the installed tree
// looking clean — the Mastra/easy-day-js dropper did exactly this. Nothing
// legitimate deletes the script it is currently executing.
const SELF_DELETE_REGEX =
  /\b(?:unlinkSync|unlink|rmSync|rm)\s*\(\s*(?:__filename|__dirname\b)|\brm\s+-[rf]{1,2}\s+["']?\$0\b|\bfs\.promises\.unlink\s*\(\s*__filename/i;

// --- Hidden/detached inline-eval subprocess (self-`node -e`) ----------------
// child_process spawning Node ITSELF on an inline `-e`/`--eval` script is
// eval-by-subprocess: the payload runs in a fresh process the parent scan never
// follows. Malware pairs it with windowsHide / detached / stdio:'ignore' to run
// the stage-2 silently and outlive the host process (the second execution path
// in the EtherHiding loader, alongside eval()). The command must be `node` /
// `process.execPath` and an arg must be an inline-eval flag — a call/spawn
// boundary keeps the plain word "node" in prose from matching.
// Two call shapes reach the same place. Array form: the command is a bare
// `node` / execPath literal and the inline-eval flag is its own quoted arg —
// `spawn("node", ["-e", payload])`. String-command form: command and flag live
// in one shell string — `execSync("node -e '…'")`. Both count.
const NODE_EVAL_SPAWN_ARRAY_REGEX =
  /\b(?:spawn|spawnSync|exec|execSync|execFile|execFileSync|fork)\w*\s*\(\s*(?:process\.execPath|["'`]node(?:js)?["'`]|["'`][^"'`]*\/node["'`])[\s\S]{0,160}?(?:["'`]--?e(?:val)?["'`]|["'`]--?p(?:rint)?["'`])/i;
const NODE_EVAL_SPAWN_STRING_REGEX =
  /\b(?:spawn|spawnSync|exec|execSync|execFile|execFileSync|fork)\w*\s*\(\s*["'`][^"'`]{0,60}?\bnode(?:js)?\b[^"'`]{0,20}?\s--?(?:e(?:val)?|p(?:rint)?)\b/i;
const NODE_EVAL_SPAWN_REGEXES = [NODE_EVAL_SPAWN_ARRAY_REGEX, NODE_EVAL_SPAWN_STRING_REGEX];
// Evasion options that turn an inline-eval subprocess into a deliberately silent,
// process-outliving one. Any single one co-located with NODE_EVAL_SPAWN is the
// hidden stage-2 shape.
const HIDDEN_SPAWN_OPTS_REGEX =
  /windowsHide\s*:\s*true|detached\s*:\s*true|stdio\s*:\s*(?:["']ignore["']|\[[^\]]*["']ignore["'])/i;
// The `foreground-child` zombie-reaper idiom (used by npm, node-gyp, tap and many
// CLIs) spawns `node -e <watchdog>` whose inline script does nothing but forward
// a signal / reap the child when the parent dies. Two forms occur:
//   inline:  process.on('SIGHUP', () => process.kill(child.pid, 'SIGHUP'))
//   named:   const bark = () => { ...; process.kill(pid, 'SIGKILL') }
//            process.on('SIGHUP', bark)               // real foreground-child
// The named form registers the handler AFTER defining it, so process.kill sits
// BEFORE process.on — a single proximity regex misses it. We therefore require
// BOTH signals to be present (order-independent): a `process.on('SIG…')` handler
// AND a `process.kill(` reap. The watchdog body carries no attacker input and —
// unlike a stage-2 loader — pulls nothing in and sends nothing out. The exemption
// is gated on the ABSENCE of any payload-delivery primitive (network / eval /
// dynamic require / decode / fs write / download), so a "watchdog" that also
// fetches or evals still BLOCKs.
const NODE_REAPER_SIGNAL_REGEX = /process\.on\s*\(\s*['"`]SIG[A-Z]+['"`]/;
const NODE_REAPER_KILL_REGEX = /process\.kill\s*\(/;
const NODE_EXEC_STAGE2_PAYLOAD_REGEX =
  /\bfetch\s*\(|\baxios\b|\bhttps?\.(?:request|get|post)|\beval\s*\(|new\s+Function\s*\(|\bimport\s*\(\s*[^'"`)]|\brequire\s*\(\s*[^'"`)]|\bbase64\b|\batob\s*\(|\bdecode|writeFileSync?\s*\(|\bfs\.(?:write|append)|\/dev\/tcp\/|\bcurl\b|\bwget\b/i;

// --- On-chain command channel (EtherHiding) --------------------------------
// EtherHiding hides the real payload in blockchain state and ships only a
// loader: it READS an attacker transaction (latest tx from a wallet, or a
// specific tx's calldata) off a public chain, decodes it, and executes it. The
// code channel is the chain itself, so there is no domain/server to seize and
// the committed loader never changes. Signals are the raw read primitives a
// loader uses to pull bytes back OUT of a chain — a specific-tx calldata read
// (`eth_getTransactionByHash`), the TronGrid/Aptos account-tx endpoints used as
// resilient fallbacks, and public EVM seed RPCs. These OVERLAP with legitimate
// web3 libraries, so on their own they are not a signal (see inspectOnChainLoader:
// only co-location with a code executor escalates).
const ONCHAIN_C2_READ_REGEX =
  /\beth_getTransactionByHash\b|\beth_getTransactionReceipt\b|trongrid\.io|tronscan\.[a-z]+|fullnode\.[a-z0-9.-]*aptoslabs\.com|api\.(?:mainnet\.)?aptoslabs\.com|\baptos[a-z]*\.dev\b|bsc-dataseed|\.getTransaction\s*\([^)]*\)/i;
// Pulling the raw bytes out of a fetched transaction: EVM calldata lives in the
// `input` hex field (sliced past the `0x`), Tron carries it in `raw_data.data`.
// This is the "read the payload out of the tx" step that distinguishes a loader
// from a wallet/explorer that only reads balances or statuses.
const ONCHAIN_CALLDATA_EXTRACT_REGEX =
  /\.input\b[\s\S]{0,40}?\.(?:slice|substring|substr|replace)\s*\(|raw_data\s*(?:\.|\[["'])data|\btransaction\.input\b/i;

// --- Staged-payload dropper: decode/unpack -> write to disk -> run the file --
// The keyv "Mini Shai-Hulud" setup.mjs stage-1 (2026-08) and the generic
// "drop-then-require" shape never call eval/Function/vm, so the obfuscation and
// remote-code-load rules miss them. They DECODE or UNPACK a blob (or download
// one), WRITE it to a file, then EXECUTE that file on a COMPUTED path —
// `require(tmpPath)` or `execFileSync(binPath, …)`. Running a freshly-written
// file sidesteps every in-process eval detector. The triad — a decoder, an fs
// write, and a computed require/child_process exec with the write and exec in
// close proximity — is the materialize-then-run dropper. Requiring the exec's
// FIRST ARG to be computed (not a string literal) is what keeps ordinary codegen
// (`writeFileSync(...)` then `execSync("tsc")` on a LITERAL command) from firing.
const STAGED_DECODER_REGEX =
  /Buffer\.from\s*\([^)]*,\s*['"](?:base64|hex)['"]\s*\)|\batob\s*\(|\b(?:gunzipSync|inflateSync|inflateRawSync|brotliDecompressSync|unzipSync)\s*\(/i;
const STAGED_FS_WRITE_G =
  /\b(?:writeFileSync|writeFile|createWriteStream|outputFile|appendFileSync|appendFile|cpSync|copyFileSync)\s*\(/g;
// Computed-target executor: a child_process exec/spawn whose first arg is a
// variable (the just-written path), OR a require/import of a computed module.
const STAGED_COMPUTED_EXEC_G =
  /(?<![.\w$])(?:execFileSync|execFile|execSync|spawnSync|spawn|fork|exec)\s*\(\s*(?!['"`])[A-Za-z_$][\w$.]*|(?<![.\w$])(?:require|import)\s*\(\s*(?!['"`])[A-Za-z_$]/g;
const STAGED_DROPPER_PROXIMITY = 1000;
// Native-addon loaders — node-gyp-build / prebuild-install / node-pre-gyp /
// `bindings` — decompress a prebuilt `.node` binary, write it, then require it:
// the same decode->write->require triad, but entirely legitimate. This is NOT a
// JS-execution path a dropper can hide in — `require("x.node")` dlopens a
// compiled addon, so JS text written to it just fails to load; a genuinely
// malicious compiled addon is a separate threat class static JS analysis can't
// read anyway.
//
// Only a STRUCTURAL signal exempts the file, NOT a bareword: a string-literal
// path to the compiled binary (`"…/addon.node"`, `".node.gz"`) or an import of a
// known native-addon loader package. This closes the trivial bypass where a
// dropper drops the word `napi`/`prebuilds` into an unrelated string literal to
// opt itself out (comments are already stripped; a bare keyword in a string is
// not). Residual: a crafted `"x.node"` literal still exempts — accepted, because
// a real dropper's JS runs via a `.js`/computed path and `require("x.node")`
// dlopens a binary rather than executing JS.
const NATIVE_ADDON_LOAD_REGEX =
  /['"`][^'"`\n]*\.node(?:\.gz)?['"`]|\b(?:require\s*\(\s*|from\s+)['"](?:node-gyp-build|prebuild-install|node-pre-gyp|@mapbox\/node-pre-gyp|bindings|node-addon-api|@napi-rs\/[^'"]+|@node-rs\/[^'"]+)['"]/i;

function inspectStagedDropper(file, content, findings, normalized, normChanged) {
  const codeText = stripComments(content, file.path);
  const codeNorm = normChanged ? stripComments(normalized, file.path) : codeText;
  const scan = (text) => {
    if (!STAGED_DECODER_REGEX.test(text)) return -1;
    if (NATIVE_ADDON_LOAD_REGEX.test(text)) return -1; // prebuilt .node addon loader
    const writes = matchIndexes(STAGED_FS_WRITE_G, text);
    if (!writes.length) return -1;
    const execs = matchIndexes(STAGED_COMPUTED_EXEC_G, text);
    if (!execs.length) return -1;
    for (const w of writes) {
      for (const e of execs) {
        if (Math.abs(e - w) <= STAGED_DROPPER_PROXIMITY) return Math.min(w, e);
      }
    }
    return -1;
  };
  // stripComments is length-preserving, so a codeText offset maps 1:1 onto
  // `content`; a codeNorm (de-obfuscated) offset does NOT, so only use idx for the
  // snippet when the match came from codeText, else fall back to 0.
  const idx = scan(codeText);
  if (idx === -1 && !(normChanged && scan(codeNorm) !== -1)) return;
  findings.push({
    severity: "high",
    category: "remote-code-load",
    file: file.path,
    snippet: clipAround(content, idx === -1 ? 0 : idx),
    rationale:
      "Decodes or unpacks a blob, writes it to a file, then executes that file on a computed path (require(tmpPath) / execFileSync(binPath, …)) within close proximity — the materialize-then-run dropper. The keyv \"Mini Shai-Hulud\" setup.mjs stage-1 works this way; running a freshly-written file sidesteps the in-process eval/Function detectors."
  });
}

// --- Alternate-runtime download+exec (#4) ----------------------------------
// A package that fetches the Bun or Deno runtime and runs a payload under it is
// deliberately escaping the Node process the rest of pkgxray understands. The
// download URL alone is a strong tell (review); co-located with any execution
// primitive — child_process, or spawning the runtime itself — it's the full
// TeamPCP shape and blocks. Runs against the de-obfuscated text too so a
// split/encoded URL still counts.
function inspectAlternateRuntime(file, content, lower, findings, normalized, normChanged) {
  const testBoth = (re) => re.test(content) || (normChanged && re.test(normalized));
  const downloadsRuntime = testBoth(ALT_RUNTIME_DOWNLOAD_REGEX);
  if (!downloadsRuntime) return;

  const runsIt =
    EXEC_REGEX.test(content) ||
    testBoth(ALT_RUNTIME_SPAWN_REGEX) ||
    findDynamicEval(content) !== -1;

  if (runsIt) {
    const idx = (ALT_RUNTIME_DOWNLOAD_REGEX.exec(content) || { index: 0 }).index;
    findings.push({
      severity: "high",
      category: "alternate-runtime-exec",
      file: file.path,
      keepHighInTests: true,
      snippet: clipAround(content, idx),
      rationale:
        "Fetches a standalone Bun / Deno runtime and executes a payload under it — the TeamPCP install-time bootstrap that runs its stage-2 outside the Node process to evade static analysis and EDR."
    });
    return;
  }

  const idx = (ALT_RUNTIME_DOWNLOAD_REGEX.exec(content) || { index: 0 }).index;
  findings.push({
    severity: "medium",
    category: "alternate-runtime-exec",
    file: file.path,
    snippet: clipAround(content, idx),
    rationale:
      "References a download endpoint for a standalone Bun / Deno runtime. Pulling a second language runtime into an npm package is unusual and is the delivery step of the TeamPCP family; flagged for review even without a co-located executor in this file."
  });
}

// --- CI/CD workflow injection ----------------------------------------------
// Requires BOTH a CI config path and a filesystem write in the same file, which
// is what keeps scaffolding tools that merely mention `.github/workflows` in a
// template string out of it. Install-time reach blocks; explicit invocation
// (a project generator writing a workflow because the user asked it to) is
// reviewed — the same distinction PERSISTENCE_REGEXES draws for shell-completion
// installers.
function inspectCiWorkflowInjection(file, content, findings, isLifecycle, normalized, normChanged) {
  // Comment-stripped for the same reason as the metadata check: CI docs and
  // release notes reference `.github/workflows/` constantly.
  const codeText = stripComments(content, file.path);
  const codeNorm = normChanged ? stripComments(normalized, file.path) : codeText;
  const testBoth = (re) => re.test(codeText) || (normChanged && re.test(codeNorm));
  if (!testBoth(CI_WORKFLOW_PATH_REGEX)) return;
  if (!testBoth(FS_WRITE_REGEX)) return;

  const match = CI_WORKFLOW_PATH_REGEX.exec(codeText);
  const idx = match ? match.index : 0;

  findings.push({
    severity: isLifecycle ? "high" : "medium",
    category: "ci-workflow-injection",
    file: file.path,
    keepHighInTests: isLifecycle,
    snippet: clipAround(content, idx),
    rationale: isLifecycle
      ? "Writes a CI/CD workflow file from code that runs at install time. An injected workflow executes on the next push with the repository's secrets in scope — the org-wide propagation step of the Shai-Hulud worm."
      : "Writes a CI/CD workflow file. Legitimate for a project scaffolder invoked on purpose, but it is also how a compromised dependency persists into a repository and reaches its CI secrets — flagged for review."
  });
}

// --- Registry self-publish --------------------------------------------------
// Fires only on the two shapes a release tool never has: publishing from code
// that runs unattended at install time, and enumerating which packages the
// current credentials can publish to before publishing. `semantic-release`
// shelling out to `npm publish` from its CLI trips neither and stays silent.
function inspectRegistrySelfPublish(file, content, findings, isInstallTime, normalized, normChanged) {
  const codeText = stripComments(content, file.path);
  const codeNorm = normChanged ? stripComments(normalized, file.path) : codeText;
  const testBoth = (re) => re.test(codeText) || (normChanged && re.test(codeNorm));
  if (!testBoth(REGISTRY_PUBLISH_REGEX)) return;

  const match = REGISTRY_PUBLISH_REGEX.exec(codeText);
  const idx = match ? match.index : 0;
  const enumerates = testBoth(REGISTRY_ENUMERATE_REGEX);

  if (isInstallTime) {
    findings.push({
      severity: "high",
      category: "registry-self-publish",
      file: file.path,
      keepHighInTests: true,
      snippet: clipAround(content, idx),
      rationale:
        "Publishes to the package registry from code that runs at install time. An install hook that republishes is the self-replication step of a registry worm — this is how one compromised account became hundreds of compromised packages in the Shai-Hulud campaigns."
    });
    return;
  }

  if (enumerates) {
    findings.push({
      severity: "high",
      category: "registry-self-publish",
      file: file.path,
      snippet: clipAround(content, idx),
      rationale:
        "Enumerates which packages the current credentials may publish to, then publishes. A release tool publishes a package it already knows about; enumerating first is target selection by code that does not know whose account it is running in."
    });
  }
}

// --- Self-deleting dropper --------------------------------------------------
// Removing the currently-executing file is anti-forensics: after install the
// tree looks clean and the payload that ran is gone. On its own it is a review
// signal; from an install script it is the Mastra/easy-day-js dropper shape.
function inspectSelfDeletingDropper(file, content, findings, isLifecycle, normalized, normChanged) {
  const codeText = stripComments(content, file.path);
  const codeNorm = normChanged ? stripComments(normalized, file.path) : codeText;
  const testBoth = (re) => re.test(codeText) || (normChanged && re.test(codeNorm));
  if (!testBoth(SELF_DELETE_REGEX)) return;

  const match = SELF_DELETE_REGEX.exec(codeText);
  const idx = match ? match.index : 0;
  const fetchesOrExecs =
    NETWORK_REGEX.test(codeText) || EXEC_REGEX.test(codeText) || findDynamicEval(codeText) !== -1;

  findings.push({
    severity: isLifecycle && fetchesOrExecs ? "high" : "medium",
    category: "self-deleting-dropper",
    file: file.path,
    keepHighInTests: isLifecycle && fetchesOrExecs,
    snippet: clipAround(content, idx),
    rationale:
      isLifecycle && fetchesOrExecs
        ? "Deletes its own file after fetching or executing a payload, from code that runs at install time. Erasing the stage-1 so the installed tree looks clean is the self-removing dropper used in the Mastra / easy-day-js compromise."
        : "Deletes the file that is currently executing. Nothing legitimate removes its own source; this is the anti-forensic cleanup step of a dropper — flagged for review."
  });
}

// Spawning `node -e <inline script>` in a child process is eval-by-subprocess:
// the payload runs in a process the parent scan never follows. On its own that
// is a review-worthy execution primitive; paired with an evasion option
// (windowsHide / detached / stdio:'ignore') it is the deliberately-silent,
// process-outliving stage-2 exec that malware uses (the second execution path in
// the EtherHiding loader, next to a bare eval()), so it blocks. Runs against the
// de-obfuscated text too so a split/encoded spawn still counts.
function inspectHiddenNodeExec(file, content, findings, normalized, normChanged) {
  const testBoth = (re) => re.test(content) || (normChanged && re.test(normalized));
  const spawnRe = NODE_EVAL_SPAWN_REGEXES.find(testBoth);
  if (!spawnRe) return;
  // foreground-child zombie-reaper: the inline `-e` script only forwards a signal
  // / reaps the child (both a process.on('SIG…') handler AND a process.kill reap
  // present, either order), and the file carries no stage-2 payload primitive.
  // That is the ubiquitous watchdog idiom, not an executor — do not flag.
  if (
    testBoth(NODE_REAPER_SIGNAL_REGEX) &&
    testBoth(NODE_REAPER_KILL_REGEX) &&
    !testBoth(NODE_EXEC_STAGE2_PAYLOAD_REGEX)
  ) {
    return;
  }
  const hidden = testBoth(HIDDEN_SPAWN_OPTS_REGEX);
  const idx = (spawnRe.exec(content) || { index: 0 }).index;
  if (hidden) {
    findings.push({
      severity: "high",
      category: "code-execution",
      file: file.path,
      keepHighInTests: true,
      snippet: clipAround(content, idx),
      rationale:
        "Spawns Node on an inline `-e`/`--eval` script AND hides it (windowsHide / detached / stdio:'ignore') — a deliberately-silent, process-outliving stage-2 executor. Running the payload in a detached hidden child process is eval-by-subprocess: it escapes the parent process this scan follows and survives it. Not a build-tool shape."
    });
    return;
  }
  findings.push({
    severity: "medium",
    category: "code-execution",
    file: file.path,
    snippet: clipAround(content, idx),
    rationale:
      "Spawns Node on an inline `-e`/`--eval` script — eval-by-subprocess. The inline code runs in a fresh process a static scan does not follow; flagged for review."
  });
}

// EtherHiding: the committed file is only a LOADER — it reads the real payload
// out of blockchain state (an attacker's latest tx, or a specific tx's calldata),
// decodes it, and executes it. The chain is the command channel, so there is no
// server to seize and the loader never changes. An on-chain READ primitive alone
// overlaps with legitimate web3 libraries, so it is not flagged by itself; the
// tell is a chain-read plus raw calldata extraction co-located with a code
// EXECUTOR (dynamic eval / new Function / vm, or child_process). Mere file-level
// co-location is too broad for bundled web3 libraries, which legitimately ship
// transaction readers and unrelated code-generation helpers together.
function inspectOnChainLoader(file, content, findings, normalized, normChanged) {
  const testBoth = (re) => re.test(content) || (normChanged && re.test(normalized));
  if (!testBoth(ONCHAIN_C2_READ_REGEX)) return;
  const hasExecutor =
    findDynamicEval(content) !== -1 ||
    (normChanged && findDynamicEval(normalized) !== -1) ||
    testBoth(EXEC_REGEX);
  const extractsCalldata = testBoth(ONCHAIN_CALLDATA_EXTRACT_REGEX);
  const idx = (ONCHAIN_C2_READ_REGEX.exec(content) || { index: 0 }).index;
  if (hasExecutor && extractsCalldata) {
    findings.push({
      severity: "high",
      category: "onchain-c2-loader",
      file: file.path,
      keepHighInTests: true,
      snippet: clipAround(content, idx),
      rationale:
        "Reads raw calldata out of public blockchain state (eth_getTransactionByHash / TronGrid / Aptos node) AND has a co-located code executor (eval / new Function / vm / child_process) — the EtherHiding shape: the on-chain transaction is the command channel and the committed loader fetches+runs whatever the attacker last broadcast. There is no domain to seize and the payload is invisible to a static scan of the repo. Blocks."
    });
    return;
  }
  if (extractsCalldata) {
    findings.push({
      severity: "medium",
      category: "onchain-c2-loader",
      file: file.path,
      snippet: clipAround(content, idx),
      rationale:
        "Reads a specific transaction off-chain and extracts its raw calldata bytes (tx `input` / Tron `raw_data.data`) — the payload-retrieval step of an on-chain loader. A wallet or explorer reads balances and statuses, not raw calldata it decodes. Flagged for review even without a visible executor in this file."
    });
  }
}

module.exports = { inspectStagedDropper, inspectAlternateRuntime, inspectCiWorkflowInjection, inspectRegistrySelfPublish, inspectSelfDeletingDropper, inspectHiddenNodeExec, inspectOnChainLoader };

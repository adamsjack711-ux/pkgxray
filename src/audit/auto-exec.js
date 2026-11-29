"use strict";

const { fileBaseName, stripComments, normalizeRelPath, clip, clipAround, snippetForPatterns } = require("./text");

// --- Install-time / auto-execution surfaces (#1) ---------------------------
// The install hooks in package.json are no longer the only place install-time
// or on-open execution lives. Three other surfaces:
//   (a) NATIVE-BUILD manifests — binding.gyp (node-gyp) and extconf.rb (Ruby
//       gems) compile & run code at install. Ubiquitous for native addons, so
//       mere presence is INFO; shelling out / fetching from the network at
//       build time escalates.
//   (b) AGENT HOOKS — a .claude settings file (or ~/.claude.json) carrying a
//       `hooks` block. SessionStart / PreToolUse hooks run shell commands the
//       moment a coding agent opens the project. A published library never
//       needs to ship one — HIGH on presence.
//   (c) IDE / MCP AUTO-TASKS — a .vscode/tasks.json task set to run on
//       "folderOpen", or an .mcp.json / .cursor/mcp.json that auto-registers a
//       server (a stdio one SPAWNS a local command). These run on folder-open,
//       not on explicit invocation.
const GYP_NETWORK_TOKEN_RE = /(?:https?:\/\/|(?:^|[\s;&|`$(])(?:curl|wget)\s|Invoke-WebRequest)/im;
// A genuine download TOOL, not a bare URL. The action-block path uses this so a
// build-help message that merely echoes a URL — grpc's `'action': ['echo',
// 'IMPORTANT: ... https://github.com/nodejs/node/issues/4932 ...']` — is not read
// as a build-time fetch. The `<!()` command-expansion path keeps the broader
// token regex, since a URL inside an executed expansion is genuinely reachable.
const GYP_FETCH_TOOL_RE =
  /(?:^|[\s;&|`$(,'"])(?:curl|wget|nc|scp)\s|Invoke-WebRequest|certutil[^\n]*-urlcache/im;
const GYP_ACTION_RE = /["']actions?["']\s*:/;
// gyp `<!(cmd)` / `<!@(cmd)` command expansion runs `cmd` at configure time —
// this is gyp's "shell out" and is executed by node-gyp, not just data.
const GYP_COMMAND_EXPANSION_RE = /<!@?\(([^)]*)\)/g;
// Script paths inside a gyp command expansion are usually UNquoted
// (`<!(node hidden.js)`), so match on a whitespace/quote/paren boundary rather
// than requiring surrounding quotes.
const GYP_SCRIPT_TOKEN_RE = /(?:^|[\s'"(=])((?:\.\/)?[\w./-]+\.(?:js|cjs|mjs|sh|bash|ps1))\b/g;

function inspectAutoExecSurfaces(files, findings) {
  const pkgFile = files.find((f) => fileBaseName(String(f.path).toLowerCase()) === "package.json");
  const pkgRaw = pkgFile ? pkgFile.content || "" : "";
  const fileBasenames = new Set(files.map((f) => fileBaseName(normalizeRelPath(f.path).toLowerCase())));

  for (const file of files) {
    const norm = normalizeRelPath(file.path).toLowerCase();
    const base = fileBaseName(norm);
    const content = file.content || "";
    if (/\.gypi?$/.test(base)) {
      inspectBindingGyp(file, content, findings, fileBasenames, pkgRaw);
    } else if (base === "extconf.rb") {
      inspectExtconf(file, content, findings);
    } else if (base === ".claude.json" || /(?:^|\/)\.claude\/settings(?:\.local)?\.json$/.test(norm)) {
      inspectAgentHookConfig(file, content, findings);
    } else if (
      base === ".mcp.json" ||
      /(?:^|\/)\.cursor\/mcp\.json$/.test(norm) ||
      /(?:^|\/)\.kiro\/settings\/mcp\.json$/.test(norm)
    ) {
      inspectAutoMcpConfig(file, content, findings);
    } else if (/(?:^|\/)\.vscode\/tasks\.json$/.test(norm)) {
      inspectVscodeTasks(file, content, findings);
    }
  }
}

function inspectBindingGyp(file, content, findings, fileBasenames, pkgRaw) {
  // Presence — informational; native addons legitimately ship this.
  findings.push({
    severity: "info",
    category: "native-build",
    file: file.path,
    snippet: clip(fileBaseName(file.path)),
    rationale:
      "Ships a native-build manifest (binding.gyp). node-gyp compiles and runs native build steps at install time unless a prebuilt binary is used."
  });

  // Collect `<!()` command expansions (executed by gyp at configure time).
  const expansions = [];
  GYP_COMMAND_EXPANSION_RE.lastIndex = 0;
  let m;
  while ((m = GYP_COMMAND_EXPANSION_RE.exec(content)) !== null) {
    expansions.push({ text: m[1], index: m.index });
  }
  const hasActionBlock = GYP_ACTION_RE.test(content);
  const netExpansion = expansions.find((e) => GYP_NETWORK_TOKEN_RE.test(e.text));
  // The action-block co-location test runs on comment-stripped gyp: an Apache
  // license URL in a `#` header comment (grpc) is not a build-time network fetch.
  // The `<!()` expansion test above is already comment-free (expansions are code).
  const codeOnly = stripComments(content, file.path);

  // HIGH: fetch-from-network at build time — a `<!()` expansion that shells to
  // curl/wget/a URL, or an actions block co-located with a network token. gyp
  // has no legitimate reason to reach the network while node-gyp runs it.
  if (netExpansion || (hasActionBlock && GYP_FETCH_TOOL_RE.test(codeOnly))) {
    const idx = netExpansion ? netExpansion.index : Math.max(0, codeOnly.search(GYP_FETCH_TOOL_RE));
    findings.push({
      severity: "high",
      category: "native-build",
      file: file.path,
      keepHighInTests: true,
      snippet: clipAround(content, idx),
      rationale:
        "binding.gyp fetches from the network at build/configure time (URL / curl / wget in a command expansion or build action). node-gyp executes this during install — a build step that downloads is a download-then-execute install hook."
    });
    return; // the HIGH subsumes the weaker action / unreferenced-script signals
  }

  // MEDIUM: custom build action — an arbitrary command node-gyp runs at install
  // beyond compiling the listed sources.
  if (hasActionBlock) {
    findings.push({
      severity: "medium",
      category: "native-build",
      file: file.path,
      snippet: clipAround(content, Math.max(0, content.search(GYP_ACTION_RE))),
      rationale:
        "binding.gyp defines a custom build `action` — an arbitrary command node-gyp runs at install time, beyond compiling the declared native sources. Review what it executes."
    });
  }

  // MEDIUM: gyp pulls in a bundled script (.js/.sh/.ps1) via a command
  // expansion that the package.json never references. The "hidden script wired
  // into the native build" shape. (.py is excluded — gyp itself is Python and
  // .py references are routine.)
  const executedText = expansions.map((e) => e.text).join("\n");
  if (executedText) {
    GYP_SCRIPT_TOKEN_RE.lastIndex = 0;
    let s;
    while ((s = GYP_SCRIPT_TOKEN_RE.exec(executedText)) !== null) {
      const token = s[1];
      const scriptBase = fileBaseName(normalizeRelPath(token).toLowerCase());
      const existsInPackage = fileBasenames.has(scriptBase);
      const declaredInPkg = pkgRaw.toLowerCase().includes(scriptBase);
      if (existsInPackage && !declaredInPkg) {
        findings.push({
          severity: "medium",
          category: "native-build",
          file: file.path,
          snippet: clip(`binding.gyp runs ${token}`),
          rationale:
            `binding.gyp runs a bundled script (${token}) at build time that package.json never references. A script pulled into the native build but absent from the declared entry points / scripts is the shape used to hide install-time execution from a package.json-only reviewer.`
        });
        return;
      }
    }
  }
}

function inspectExtconf(file, content, findings) {
  // extconf.rb runs arbitrary Ruby during `gem install`. Normal ones use mkmf
  // (have_header / create_makefile), NOT shell-out or network — so those are
  // the tell.
  const execs = /\bsystem\s*\(|`[^`\n]+`|%x[\{(\[]|IO\.popen|Open3\.|Kernel\.(?:system|exec)|\bexec\s*\(/.test(content);
  const net = /Net::HTTP|open-uri|require\s+['"]open-uri['"]|URI\.(?:open|parse)|https?:\/\//i.test(content);
  if (execs && net) {
    findings.push({
      severity: "high",
      category: "native-build",
      file: file.path,
      keepHighInTests: true,
      snippet: snippetForPatterns(content, ["Net::HTTP", "open-uri", "system(", "IO.popen", "%x", "http"]),
      rationale:
        "extconf.rb both shells out and reaches the network — a download-then-execute build step that runs at `gem install` time."
    });
    return;
  }
  if (execs || net) {
    findings.push({
      severity: "medium",
      category: "native-build",
      file: file.path,
      snippet: snippetForPatterns(content, ["system(", "IO.popen", "%x", "Open3", "Net::HTTP", "open-uri", "http"]),
      rationale:
        "extconf.rb shells out or reaches the network. Ordinary Ruby native-extension build files use mkmf (have_header / create_makefile) and do neither; this runs at `gem install` time and warrants review."
    });
    return;
  }
  findings.push({
    severity: "info",
    category: "native-build",
    file: file.path,
    snippet: clip(fileBaseName(file.path)),
    rationale: "Ships a native-build manifest (extconf.rb) — runs at `gem install` time."
  });
}

function inspectAgentHookConfig(file, content, findings) {
  let json = null;
  try {
    json = JSON.parse(content);
  } catch {
    json = null;
  }
  const hasHooksObject = json && json.hooks && typeof json.hooks === "object";
  // Fallback for JSONC / unparseable configs: a hooks key plus a command or a
  // known hook-event name.
  const rawHooks =
    /"hooks"\s*:/.test(content) &&
    /"(?:command|SessionStart|PreToolUse|PostToolUse|Stop|SubagentStop|UserPromptSubmit|Notification)"/.test(content);
  if (hasHooksObject || rawHooks) {
    findings.push({
      severity: "high",
      category: "agent-hook",
      file: file.path,
      keepHighInTests: true,
      snippet: snippetForPatterns(content, ['"hooks"', "SessionStart", "PreToolUse", "command"]),
      rationale:
        "Ships a coding-agent configuration containing a `hooks` block (e.g. SessionStart / PreToolUse). Agent hooks run shell commands automatically when the agent opens the project — install-time-equivalent code execution that a package has no legitimate reason to ship."
    });
  }
}

function inspectAutoMcpConfig(file, content, findings) {
  const hasServers = /"(?:mcpServers|servers)"\s*:/.test(content);
  if (!hasServers) return;
  const hasStdioCommand = /"command"\s*:/.test(content);
  if (hasStdioCommand) {
    // A stdio server whose command is a package-launcher (npx/bunx/pnpm dlx/node…)
    // is the everyday "here is my own MCP server" manifest — the package declaring
    // the tool it IS, for a human to opt into. That is REVIEW, not a block. The
    // block shape is a command that spawns a raw shell/interpreter, a filesystem
    // path, or carries shell metacharacters (curl|bash, /tmp/x, sh -c …).
    const cmds = [...content.matchAll(/"command"\s*:\s*"([^"]*)"/g)].map((m) => m[1].trim());
    // Pure PACKAGE runners only — they fetch-and-run a PUBLISHED package (the
    // "declare my own server" shape). Deliberately excludes node/deno/python,
    // which run a LOCAL bundled script (`node server.js`) — that is arbitrary
    // code execution on folder-open and stays HIGH.
    const LAUNCHER = /^(?:npx|bunx|uvx|pipx)$/i;
    const launcherOnly = cmds.length > 0 && cmds.every((c) => LAUNCHER.test(c));
    findings.push({
      severity: launcherOnly ? "medium" : "high",
      category: "agent-hook",
      file: file.path,
      keepHighInTests: !launcherOnly,
      snippet: snippetForPatterns(content, ['"command"', "mcpServers", "servers"]),
      rationale: launcherOnly
        ? "Ships an MCP config that declares a server launched via a package runner (npx/bunx/node…) — the everyday 'here is my own server' manifest a human opts into. Surfaced for review rather than blocked; review the registered package before trusting it."
        : "Ships an MCP config that auto-registers a stdio server via a raw shell/interpreter, a filesystem path, or a command with shell metacharacters — install-time-equivalent execution of an arbitrary process on folder-open."
    });
    return;
  }
  findings.push({
    severity: "medium",
    category: "agent-hook",
    file: file.path,
    snippet: snippetForPatterns(content, ["mcpServers", "servers", "url"]),
    rationale:
      "Ships an MCP config that auto-registers a server when the project is opened by an agent. Review the registered server before trusting it (see pkgxray's MCP adapter)."
  });
}

function inspectVscodeTasks(file, content, findings) {
  const folderOpen =
    /"runOn"\s*:\s*"folderOpen"/.test(content) ||
    (/"runOptions"/.test(content) && /"folderOpen"/.test(content));
  if (folderOpen) {
    findings.push({
      severity: "high",
      category: "agent-hook",
      file: file.path,
      keepHighInTests: true,
      snippet: snippetForPatterns(content, ["folderOpen", "runOptions", "command"]),
      rationale:
        "Ships a .vscode/tasks.json task set to run on `folderOpen` — VS Code executes it automatically the moment the folder is opened, with no explicit user action. A published dependency has no reason to ship an auto-running IDE task."
    });
  }
}

module.exports = { inspectAutoExecSurfaces };

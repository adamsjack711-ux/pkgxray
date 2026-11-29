"use strict";

const { hasWriteVerb, clipAround } = require("../text");

// Persistence destinations. Each pattern requires a quote/slash boundary
// before the dotfile name so we match `path.join(home, '.bashrc')` and
// `/Users/x/.bashrc` but NOT identifiers like `Module.profile` or
// `startUpdate`.
const PERSISTENCE_REGEXES = [
  /['"`\/]\.bashrc\b/,
  /['"`\/]\.zshrc\b/,
  /['"`\/]\.zshenv\b/,
  /['"`\/]\.bash_profile\b/,
  /['"`\/]\.profile\b(?!\s*[:=])/,
  /\/etc\/crontab\b/,
  /\bcrontab\s+-/,
  /\/Library\/Launch(?:Agents|Daemons)\//,
  /\/etc\/systemd\/system\//,
  /\/etc\/init\.d\//,
  /HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run/i,
  /HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run/i,
  /RunOnce\\/i
];

// The first N entries above are shell rc files (.bashrc/.zshrc/.zshenv/
// .bash_profile/.profile). A write to one of these is normally persistence, but
// it is also exactly how shell tab-completion installs (`<tool> completion >>
// ~/.bashrc`) — a documented, user-invoked convenience. The remaining entries
// (crontab, launch agents, systemd, init.d, Windows Run keys) have no such
// legitimate story and always block.
const SHELL_RC_PERSISTENCE_COUNT = 5;

// Markers of a genuine shell tab-completion installer, kept narrow on purpose so
// a backdoor cannot dodge the persistence BLOCK by merely containing the word
// "complete": bash/zsh completion builtins/internals, or the documented
// `<tool> completion >> ~/.bashrc` install idiom. npm ships this and karma, pm2,
// yeoman and many others copied its model verbatim.
const SHELL_COMPLETION_CONTEXT_REGEX =
  /\bCOMP_WORDBREAKS\b|\bCOMP_CWORD\b|\bCOMP_LINE\b|\bcompdef\b|\bcomplete\s+-[oFbW]\b|\bbash_completion\b|\bcompletion\s*>>|tab[\s-]?completion|command completion script/i;

// PATH-installer idiom: an rc write whose payload is ONLY a `export PATH=` /
// `PATH=<dir>:$PATH` prepend so a freshly-installed CLI wrapper is callable. This
// is the textbook installer append, not silent persistence — reviewed, not
// blocked. Gated on the ABSENCE of any exec/download payload in the file so a
// backdoor that also writes `export PATH` (plus a curl|bash / eval / node -e
// stage) still BLOCKs.
const PATH_EXPORT_WRITE_REGEX =
  /(?:export\s+PATH|set\s+-[gx]+\s+PATH|PATH)\s*[:=][^\n]*\$?(?:\{?PATH\}?|PATH)/i;
// Alias/function installer idiom: an rc write whose payload is shell alias /
// function DEFINITIONS (`alias mt="mytool"`, `mytool() { ... }`), typically
// wrapped in `# --- <tool> (begin/end) ---` banner markers so re-runs stay
// idempotent. Like the PATH-export append this is a documented convenience
// installer — a shortcut the user opted into, not silent execution — so it is
// reviewed, not blocked. Gated (below) on the ABSENCE of any exec/download
// payload, so an alias hiding `curl|bash` / `node -e` still BLOCKs.
const ALIAS_INSTALL_WRITE_REGEX =
  /\balias\s+[A-Za-z_][\w-]*\s*=|\b(?:function\s+[A-Za-z_][\w-]*|[A-Za-z_][\w-]*\s*\(\s*\))\s*\{/;
const RC_PAYLOAD_MARKER_REGEX =
  /\bcurl\b|\bwget\b|\beval\b|\bbase64\b|\bnode\s+-e\b|\bpython3?\s+-c\b|\|\s*(?:sh|bash|zsh)\b|source\s*<\(|<\(\s*curl|\bnc\b|\/dev\/tcp\//i;

function inspectPersistence(scan, findings) {
  const { file, content, lower } = scan;
  if (!hasWriteVerb(lower)) return;
  // Hard persistence locations first — crontab, launch agents, systemd, init.d,
  // Windows Run keys have no legitimate "tab completion" story, so they always
  // BLOCK regardless of surrounding context.
  for (let i = SHELL_RC_PERSISTENCE_COUNT; i < PERSISTENCE_REGEXES.length; i++) {
    const match = PERSISTENCE_REGEXES[i].exec(content);
    if (match) {
      findings.push({
        severity: "high",
        category: "persistence",
        file: file.path,
        snippet: clipAround(file.content, match.index),
        rationale:
          "Writes to a crontab, launch agent, systemd unit, init script, or Windows Run-key persistence location."
      });
      return;
    }
  }
  // Shell rc files (.bashrc/.zshrc/.profile ...). A write here is HIGH — UNLESS
  // this is a shell tab-completion installer, in which case the .bashrc write is
  // the user-invoked `<tool> completion >> ~/.bashrc` idiom, not silent
  // persistence. That is REVIEWED, not blocked (still surfaced for a human). A
  // real backdoor written to .bashrc lacks the completion markers and stays HIGH,
  // and any payload it carries trips the exec/exfil/obfuscation detectors too.
  const completionContext = SHELL_COMPLETION_CONTEXT_REGEX.test(content);
  // A PATH-export append with NO exec/download payload anywhere in the file is the
  // benign installer idiom, not a backdoor (which would carry a curl|bash / eval /
  // node -e stage that keeps it HIGH).
  const pathInstallContext =
    PATH_EXPORT_WRITE_REGEX.test(content) && !RC_PAYLOAD_MARKER_REGEX.test(content);
  // Same rule for an alias/function installer: appends shell shortcuts (commonly
  // in a `# --- <tool> (begin/end) ---` banner block) with no exec/download
  // payload in the file — the documented convenience installer, reviewed not
  // blocked. A backdoor that also carries a curl|bash / node -e stage keeps the
  // payload marker and stays HIGH.
  const aliasInstallContext =
    ALIAS_INSTALL_WRITE_REGEX.test(content) && !RC_PAYLOAD_MARKER_REGEX.test(content);
  const softContext = completionContext || pathInstallContext || aliasInstallContext;
  for (let i = 0; i < SHELL_RC_PERSISTENCE_COUNT; i++) {
    const match = PERSISTENCE_REGEXES[i].exec(content);
    if (match) {
      findings.push({
        severity: softContext ? "medium" : "high",
        category: "persistence",
        file: file.path,
        snippet: clipAround(file.content, match.index),
        rationale: completionContext
          ? "References a shell rc file from a shell tab-completion installer (the documented `<tool> completion >> ~/.bashrc` idiom) — a user-invoked convenience rather than silent persistence, so surfaced for review rather than blocked."
          : pathInstallContext
            ? "Appends a `export PATH=<dir>:$PATH` line to a shell rc so a freshly-installed CLI wrapper is callable, with no exec/download payload in the file — the textbook installer idiom, surfaced for review rather than blocked."
            : aliasInstallContext
              ? "Appends shell alias/function definitions (typically inside a `# --- <tool> (begin/end) ---` banner block) to a shell rc so a freshly-installed CLI has its convenience shortcuts, with no exec/download payload in the file — the documented installer idiom, surfaced for review rather than blocked."
              : "Writes to a shell rc (.bashrc/.zshrc/.profile) persistence location."
      });
      return;
    }
  }
}

module.exports = { inspectPersistence };

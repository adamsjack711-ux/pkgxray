"use strict";

const { clipAround } = require("../text");

// --- Logic bombs / protestware (#9) ----------------------------------------
// Destructive behavior gated on geography / locale / timezone is the node-ipc
// "peacenotwar" shape: check the victim's region, then wipe or corrupt files.
// We require BOTH a forceful destructive filesystem op AND a geo/locale/timezone
// gate within a small window. The gate is deliberately NOT plain dates (those
// co-occur benignly with cleanup code) and the action is deliberately NOT plain
// network (region-aware fetch/analytics is common) — only the high-harm,
// low-FP combination is flagged, and only at review.
// Destructive on their own — shell wipes, rimraf, rmtree, recursive dir removal.
const SIMPLE_DESTRUCTIVE_REGEXES = [
  /\brm\s+-[a-z]*r[a-z]*f/i,
  /\brm\s+-[a-z]*f[a-z]*r/i,
  /\brimraf\b/,
  /\bshutil\.rmtree\s*\(/,
  /\b(?:rmdir|del)\s+\/s\b/i,
  /\bformat\s+[a-z]:/i
];
// fs.rm / fs.rmdir (sync or async, however the module is referenced) is only
// dir-destructive with recursive:true — checked in a small window after the call.
const RM_CALL_REGEX = /\.rm(?:dir)?(?:Sync)?\s*\(/g;
const RECURSIVE_FLAG_REGEX = /recursive\s*:\s*true/;
// node-ipc "peacenotwar" CORRUPTED files in place rather than deleting them:
// enumerate a directory and overwrite each entry's contents (a heart emoji, in
// that case). That's the "or corrupt files" half of the block comment above
// that the delete-only patterns miss entirely. To stay low-FP we require a
// directory enumeration within a small window of the write — bulk in-place
// overwrite, not a lone config-file write — which, combined with the geo gate
// below, is essentially only the node-ipc shape.
const DIR_WRITE_REGEX = /\.writeFile(?:Sync)?\s*\(/g;
const DIR_ENUM_REGEX = /\breaddir(?:Sync)?\s*\(/;
const CORRUPTION_WINDOW = 400;
// Non-global companions used for the high-confidence escalation window check
// (DIR_WRITE_REGEX carries /g state, so it must not be reused for a .test()).
const LOGIC_BOMB_WRITE_REGEX = /\.writeFile(?:Sync)?\s*\(/;
// The destruction targets the user's HOME / profile directory rather than a
// package-local cache or os.tmpdir() — the tell that separates node-ipc-style
// protestware (wipe the victim's home) from a benign locale-gated cache reset.
const HOME_DIR_TARGET_REGEX =
  /process\.env\.(?:HOME|USERPROFILE|HOMEPATH)\b|os\.homedir\s*\(|\bhomedir\s*\(|\$HOME\b|%USERPROFILE%/i;
// High-signal region/locale gates only. Broad timezone/date APIs
// (getTimezoneOffset, Intl.DateTimeFormat, resolvedOptions().timeZone) are
// deliberately excluded: they co-occur benignly with cleanup code (a recursive
// rm of a temp dir next to timezone logging is normal). What stays is an
// explicit geo lookup, a LANG/LC_ env read, or a region/timezone value compared
// against a string literal — rare next to a forceful delete.
const LOGIC_BOMB_GATE_REGEXES = [
  /\bgeoip\b/i,
  /\bgeo\.(?:country|countryCode)\b/i,
  /process\.env\.(?:LANG|LANGUAGE|LC_[A-Z]+)\b/,
  /\b(?:countryCode|country_name|country|timezone|locale|lang)\s*(?:===?|!==?)\s*['"]/i
];
const LOGIC_BOMB_WINDOW = 600;

function inspectLogicBomb(scan, findings) {
  const { file, content } = scan;
  const indices = [];
  for (const re of SIMPLE_DESTRUCTIVE_REGEXES) {
    const m = re.exec(content);
    if (m) indices.push(m.index);
  }
  RM_CALL_REGEX.lastIndex = 0;
  let rm;
  while ((rm = RM_CALL_REGEX.exec(content)) !== null) {
    if (RECURSIVE_FLAG_REGEX.test(content.slice(rm.index, rm.index + 200))) {
      indices.push(rm.index);
    }
  }
  // In-place corruption: a writeFile co-located with a directory enumeration
  // (the "overwrite every file under a dir" shape). The geo-gate check below
  // still has to pass, so a benign bulk write without a region gate is ignored.
  DIR_WRITE_REGEX.lastIndex = 0;
  let wr;
  while ((wr = DIR_WRITE_REGEX.exec(content)) !== null) {
    const near = content.slice(
      Math.max(0, wr.index - CORRUPTION_WINDOW),
      wr.index + CORRUPTION_WINDOW
    );
    if (DIR_ENUM_REGEX.test(near)) {
      indices.push(wr.index);
    }
  }
  for (const index of indices) {
    const window = content.slice(
      Math.max(0, index - LOGIC_BOMB_WINDOW),
      Math.min(content.length, index + LOGIC_BOMB_WINDOW)
    );
    if (LOGIC_BOMB_GATE_REGEXES.some((gate) => gate.test(window))) {
      // High-confidence node-ipc "peacenotwar" shape: the destruction is IN-PLACE
      // CORRUPTION of the user's HOME/profile directory (enumerate HOME, overwrite
      // every entry) behind the geo gate. Wiping a package-local cache/temp dir by
      // locale is a plausible benign reset and stays at review; enumerating HOME
      // and overwriting every file in it has essentially no benign form, so that
      // specific combination BLOCKs.
      const homeCorruption =
        HOME_DIR_TARGET_REGEX.test(window) &&
        LOGIC_BOMB_WRITE_REGEX.test(window) &&
        DIR_ENUM_REGEX.test(window);
      findings.push({
        severity: homeCorruption ? "high" : "medium",
        category: "logic-bomb",
        file: file.path,
        keepHighInTests: homeCorruption,
        snippet: clipAround(content, index),
        rationale: homeCorruption
          ? "A geo/locale gate guards IN-PLACE CORRUPTION of the user's home directory — enumerate HOME and overwrite every file behind a country/region check. This is the node-ipc \"peacenotwar\" protestware shape and has essentially no benign form, so it BLOCKs."
          : "A forceful destructive filesystem operation is gated on geography / locale / timezone — the geo/locale-gated logic-bomb shape (node-ipc / protestware). Flagged for review."
      });
      return;
    }
  }
}

module.exports = { inspectLogicBomb };

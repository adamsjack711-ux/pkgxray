"use strict";

const fsp = require("node:fs/promises");
const path = require("node:path");

// Sent on every outbound request so OSV/GitHub can attribute pkgxray traffic to
// a real release. Derived from package.json — hardcoding it meant four modules
// drifted to four different stale versions.
const USER_AGENT = `pkgxray/${require("../package.json").version}`;

// ---------------------------------------------------------------------------
// Lockfile parsers — return Map<name@version, { name, version, paths: [] }>
// `paths` is the dependency chain(s) that led to this dep (useful for "why is
// this here" output). Deduped — one entry per unique name+version.
// ---------------------------------------------------------------------------

function detectFormat(filePath) {
  const base = path.basename(filePath);
  if (base === "package-lock.json" || base === "npm-shrinkwrap.json") return "npm";
  if (base === "yarn.lock") return "yarn";
  if (base === "pnpm-lock.yaml" || base === "pnpm-lock.yml") return "pnpm";
  if (base === "package.json") return "package-json";
  // Python / PyPI manifests. requirements files come in many names
  // (requirements.txt, requirements-dev.txt, dev-requirements.txt) — match any
  // *.txt whose name mentions "requirements".
  if (/requirements[\w.-]*\.txt$/i.test(base) || /[\w.-]*requirements\.txt$/i.test(base)) return "requirements";
  if (base === "poetry.lock") return "poetry";
  if (base === "Pipfile.lock") return "pipfile";
  if (base === "pyproject.toml") return "pyproject";
  return null;
}

// Which registry ecosystem a detected format belongs to. Drives the OSV query
// ecosystem string and the guard reference scheme. Everything defaults to npm
// (the original single-ecosystem behaviour); Python formats map to PyPI.
function formatEcosystem(format) {
  switch (format) {
    case "requirements":
    case "poetry":
    case "pipfile":
    case "pyproject":
      return { osv: "PyPI", scheme: "pypi" };
    default:
      return { osv: "npm", scheme: "npm" };
  }
}

async function parseLockfile(filePath) {
  const format = detectFormat(filePath);
  if (!format) {
    throw new Error(`Unsupported lockfile name: ${path.basename(filePath)}`);
  }
  const text = await fsp.readFile(filePath, "utf8");
  switch (format) {
    case "npm": return { format, deps: parseNpmLockfile(text) };
    case "yarn": return { format, deps: parseYarnLockfile(text) };
    case "pnpm": return { format, deps: parsePnpmLockfile(text) };
    case "package-json": return { format, deps: parsePackageJson(text) };
    case "requirements": return { format, deps: parseRequirementsTxt(text) };
    case "poetry": return { format, deps: parsePoetryLock(text) };
    case "pipfile": return { format, deps: parsePipfileLock(text) };
    case "pyproject": return { format, deps: parsePyproject(text) };
    default: throw new Error(`unreachable`);
  }
}

function parseNpmLockfile(text) {
  const json = JSON.parse(text);
  const deps = new Map();
  // npm v7+ lockfileVersion 2/3 stores everything under `packages`.
  if (json.packages) {
    for (const [key, entry] of Object.entries(json.packages)) {
      if (!key || key === "") continue; // root
      if (!entry || !entry.version) continue;
      // Real registry deps are installed under a `node_modules/` path. A bare
      // key like "packages/foo" or "apps/bar" is one of the project's OWN
      // workspace packages (first-party source, not supply chain) — skip it
      // like the root. This also avoids indexing an empty segment list, which
      // crashed on `.replace` of undefined when such an entry carried no `name`
      // (e.g. a workspace app whose package.json omits "name").
      // key looks like "node_modules/foo" or "node_modules/foo/node_modules/bar"
      const segments = key.split("node_modules/").slice(1);
      if (segments.length === 0) continue; // workspace/local package, not a registry dep
      const name = entry.name || segments[segments.length - 1].replace(/\/$/, "");
      add(deps, name, entry.version, [key], entry);
    }
    return deps;
  }
  // Fallback for v1: `dependencies` tree.
  function walk(obj, chain) {
    if (!obj) return;
    for (const [name, entry] of Object.entries(obj)) {
      if (!entry || !entry.version) continue;
      add(deps, name, entry.version, [chain.concat(name).join(" > ")], entry);
      if (entry.dependencies) walk(entry.dependencies, chain.concat(name));
    }
  }
  if (json.dependencies) walk(json.dependencies, []);
  return deps;
}

function parseYarnLockfile(text) {
  // Both yarn v1 (custom format) and yarn berry (yaml-ish) start each entry
  // with the spec block followed by an indented `version "X.Y.Z"` line.
  const deps = new Map();
  const blocks = text.split(/\n(?=[^\s])/);
  for (const block of blocks) {
    const lines = block.split("\n");
    const header = lines[0];
    if (!header || header.startsWith("#") || header.startsWith("__")) continue;
    const versionMatch = block.match(/^\s+version[:\s]+"?([^"\s]+)"?/m);
    if (!versionMatch) continue;
    const version = versionMatch[1];
    // Header is something like:
    //   "react@^18.0.0", "react@18.0.0":     (v1)
    //   "@scope/x@npm:^1.0.0":                (berry)
    // We extract the package name(s) — the part before the last @ that isn't a scope.
    const specs = header.replace(/:\s*$/, "").split(/\s*,\s*/);
    for (const spec of specs) {
      const cleaned = spec.replace(/^"|"$/g, "").trim();
      const name = extractYarnName(cleaned);
      if (name) add(deps, name, version, [cleaned]);
    }
  }
  return deps;
}

function extractYarnName(spec) {
  // Berry npm-alias: "aliased@npm:realpkg@^1.0.0" — OSV must vet the REAL
  // published package (realpkg), NOT the local alias. The `version "X"` line
  // gives the resolved version, so we only need the true name here.
  const npmAt = spec.indexOf("@npm:");
  if (npmAt !== -1) {
    const target = spec.slice(npmAt + "@npm:".length); // "realpkg@^1.0.0" or "1.2.3"
    // Two shapes: `name@npm:VERSION` (same package, npm protocol) vs
    // `alias@npm:realpkg@RANGE` (an alias to a DIFFERENT published package).
    // A leading digit or range operator means it's a bare version → the true
    // name is the alias part before @npm:. Otherwise the target names the real
    // published package to vet.
    if (/^[\d~^><=v]/.test(target)) {
      return spec.slice(0, npmAt) || null;
    }
    const at = target.startsWith("@") ? target.indexOf("@", 1) : target.indexOf("@");
    const realName = at === -1 ? target : target.slice(0, at);
    return realName || null;
  }
  const at = spec.startsWith("@")
    ? spec.indexOf("@", 1)
    : spec.indexOf("@");
  if (at === -1) return null;
  return spec.slice(0, at);
}

function parsePnpmLockfile(text) {
  // pnpm-lock.yaml is YAML; rather than pull in a yaml parser we scrape the
  // package keys under `packages:` and (v9) `snapshots:`. The key shape drifted
  // across lockfile versions:
  //   v5:  `/lodash/4.17.21:`              (leading slash, name/version)
  //   v6:  `/lodash@4.17.21:`              (leading slash, name@version)
  //   v9:  `lodash@4.17.21:`               (NO slash — pnpm 9 default)
  //        `'@scope/pkg@1.0.0':`           (scoped, single-quoted)
  // Any of these may carry a `(peer@x)` suffix and may be single-quoted. v9
  // lists each dep in both `packages:` and `snapshots:`, so we de-dupe via the
  // shared `add` helper keyed on name@version.
  const deps = new Map();
  // Line-oriented: a package key is an indented line ending in `:` (no value).
  const keyLine = /^\s+(['"]?)([^\s].*?)\1:\s*$/;
  for (const raw of text.split("\n")) {
    const m = raw.match(keyLine);
    if (!m) continue;
    let key = m[2].trim();
    if (!key) continue;
    // Skip the section headers / metadata keys and anything that is clearly not
    // a package spec (contains no version separator once normalised).
    const parsed = parsePnpmKey(key);
    if (!parsed) continue;
    add(deps, parsed.name, parsed.version, [`${parsed.name}@${parsed.version}`]);
  }
  return deps;
}

// Parse a single pnpm package key into { name, version }, or null if it is not
// a package spec. Handles optional leading slash, the v5 `name/version` form,
// the v6/v9 `name@version` form, scoped names, and a trailing `(peer)` suffix.
function parsePnpmKey(key) {
  // Drop a trailing peer-deps suffix: `foo@1.0.0(react@18.0.0)` -> `foo@1.0.0`.
  let s = key.replace(/\(.*\)\s*$/, "").trim();
  // Optional leading slash (v5/v6).
  const hadSlash = s.startsWith("/");
  if (hadSlash) s = s.slice(1);
  if (!s) return null;

  // Scope prefix (@scope/...) is a name component, not a version separator.
  let scope = "";
  if (s.startsWith("@")) {
    const slash = s.indexOf("/");
    if (slash === -1) return null;
    scope = s.slice(0, slash + 1);
    s = s.slice(slash + 1);
  }

  // v6/v9 use `@` between name and version; v5 uses `/`.
  let name;
  let version;
  const at = s.indexOf("@");
  if (at > 0) {
    name = scope + s.slice(0, at);
    version = s.slice(at + 1);
  } else {
    // v5 `name/version` (only meaningful when there was a leading slash form).
    const slash = s.lastIndexOf("/");
    if (slash <= 0) return null;
    name = scope + s.slice(0, slash);
    version = s.slice(slash + 1);
  }
  version = version.trim();
  name = name.trim();
  // A version must look like a version (start with a digit) — this rejects
  // section headers or nested keys that happen to end in `:`.
  if (!name || !/^\d/.test(version)) return null;
  return { name, version };
}

function parsePackageJson(text) {
  const json = JSON.parse(text);
  const deps = new Map();
  for (const section of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]) {
    const entries = json[section] || {};
    for (const [name, rawVersion] of Object.entries(entries)) {
      const resolved = resolvePackageJsonSpec(name, String(rawVersion));
      if (!resolved) continue; // nothing meaningful to record
      if (resolved.unresolved) {
        // A spec OSV can't resolve (workspace/catalog/url/git/file). Surface it
        // so it is NOT silently counted as clean — but never emit a bogus
        // pinned version that would read "safe".
        addUnresolved(deps, resolved.name, resolved.spec, [section], resolved.kind);
        continue;
      }
      add(deps, resolved.name, resolved.version, [section]);
    }
  }
  return deps;
}

// Map a package.json dependency spec to a resolvable { name, version } for OSV,
// or mark it unresolved. Handles npm aliases and non-registry protocols.
function resolvePackageJsonSpec(declaredName, rawVersion) {
  const raw = rawVersion.trim();
  if (!raw) return null;

  // npm alias: `npm:realpkg@^1.2.3` — OSV must vet the REAL published package,
  // not the local alias name. `npm:realpkg` (no version) resolves to the range
  // "latest", which OSV can't pin, so treat that as unresolved.
  if (raw.startsWith("npm:")) {
    const target = raw.slice(4);
    const at = target.startsWith("@") ? target.indexOf("@", 1) : target.indexOf("@");
    if (at > 0) {
      const realName = target.slice(0, at);
      const version = stripRange(target.slice(at + 1));
      if (realName && version) return { name: realName, version };
    }
    // Aliased but unpinnable — surface under the real name if we have one.
    const realName = at > 0 ? target.slice(0, at) : target;
    return { unresolved: true, name: realName || declaredName, spec: raw, kind: "alias" };
  }

  // Non-registry protocols OSV cannot query. Don't emit a bogus pinned version.
  if (
    raw.startsWith("workspace:") || raw.startsWith("catalog:") ||
    raw.startsWith("file:") || raw.startsWith("link:") || raw.startsWith("portal:") ||
    raw.startsWith("github:") || raw.startsWith("git+") || raw.startsWith("git:") ||
    /^https?:\/\//.test(raw) || /^[\w.-]+\/[\w.-]+(#.*)?$/.test(raw)
  ) {
    return { unresolved: true, name: declaredName, spec: raw, kind: "protocol" };
  }

  const version = stripRange(raw);
  if (!version) return { unresolved: true, name: declaredName, spec: raw, kind: "unpinnable" };
  return { name: declaredName, version };
}

// Strip the common range prefixes so OSV gets something resolvable. Returns ""
// when what's left isn't a concrete-enough version (e.g. "*", "latest").
function stripRange(range) {
  const v = String(range).replace(/^[~^>=<\s]+/, "").trim();
  if (!v || v === "*" || v === "latest" || v === "x") return "";
  return v;
}

function add(deps, name, version, paths, artifactEntry) {
  const key = `${name}@${version}`;
  const existing = deps.get(key);
  if (existing) {
    if (paths) existing.paths.push(...paths);
  } else {
    deps.set(key, { name, version, paths: paths || [] });
  }
  if (artifactEntry) {
    const dep = deps.get(key);
    const identity = { resolved: artifactEntry.resolved || null, integrity: artifactEntry.integrity || null };
    dep.artifacts ||= [];
    if (!dep.artifacts.some(a => a.resolved === identity.resolved && a.integrity === identity.integrity)) dep.artifacts.push(identity);
  }
}

// Record a dep that cannot be OSV-queried (npm alias without a pin, workspace,
// catalog, url, git or file spec). It is flagged `unresolved` so the audit
// surfaces it as not-vetted rather than silently counting it clean. Keyed on
// the raw spec so distinct unresolved specs don't collide.
function addUnresolved(deps, name, spec, paths, kind) {
  const key = `${name}@${spec}`;
  const existing = deps.get(key);
  if (existing) {
    if (paths) existing.paths.push(...paths);
    return;
  }
  deps.set(key, {
    name,
    version: spec,
    paths: paths || [],
    unresolved: true,
    unresolvedKind: kind || "unresolved"
  });
}

// ---------------------------------------------------------------------------
// Python (PyPI) manifest parsers — same normalized shape as the npm parsers:
// Map<name@version, { name, version, paths }>. Names are PEP 503-normalized so
// OSV (which keys PyPI advisories on the canonical name) matches regardless of
// how the manifest spelled them (Flask == flask == FLASK). Lockfiles
// (poetry.lock, Pipfile.lock) pin exact versions; requirements.txt is pinned
// when produced by `pip freeze`; pyproject.toml usually carries ranges and so
// mostly lands as `unresolved` (same philosophy as parsePackageJson).
// ---------------------------------------------------------------------------

// PEP 503 name normalization: lowercase, collapse runs of -, _, . into one -.
function normalizePypiName(name) {
  return String(name).trim().replace(/[-_.]+/g, "-").toLowerCase();
}

function parseRequirementsTxt(text) {
  const deps = new Map();
  // Join backslash line-continuations so a wrapped requirement parses as one.
  const merged = [];
  let buffer = "";
  for (const raw of text.split(/\r?\n/)) {
    if (/\\\s*$/.test(raw)) {
      buffer += raw.replace(/\\\s*$/, "");
      continue;
    }
    merged.push(buffer + raw);
    buffer = "";
  }
  if (buffer) merged.push(buffer);

  for (const rawLine of merged) {
    const parsed = parseRequirementLine(rawLine);
    if (!parsed) continue;
    if (parsed.unresolved) {
      addUnresolved(deps, parsed.name, parsed.spec, ["requirements.txt"], parsed.kind);
    } else {
      add(deps, parsed.name, parsed.version, ["requirements.txt"]);
    }
  }
  return deps;
}

// Parse ONE requirements/PEP 508 line into { name, version } (exact pin only),
// an unresolved marker (range/url/vcs/editable/unpinnable), or null (blank,
// comment, or an option line carrying no package). Mirrors
// resolvePackageJsonSpec: never emit a bogus pinned version that reads "safe".
function parseRequirementLine(rawLine) {
  // Strip a leading or whitespace-preceded `#` comment (pip's comment rule).
  let line = rawLine.replace(/(^|\s)#.*$/, "$1").trim();
  if (!line) return null;

  if (line.startsWith("-")) {
    // -e / --editable installs a VCS or local checkout we can't OSV-query.
    // Surface those; skip other option lines (-r/-c/--index-url carry nothing).
    if (!/^(-e|--editable)\b/.test(line)) return null;
    const target = line.replace(/^(-e|--editable)\s+/, "").trim();
    // A `#egg=NAME` fragment names the package; otherwise keep the raw target
    // (a URL/path) as the label — it's unresolved either way.
    const egg = target.match(/#egg=([A-Za-z0-9._-]+)/);
    return { unresolved: true, name: egg ? normalizePypiName(egg[1]) : target, spec: rawLine.trim(), kind: "editable" };
  }

  // Drop inline options (--hash=..., --global-option ...) and env markers.
  line = line.replace(/\s--[\w-]+[=\s]\S+/g, "").trim();
  const semi = line.indexOf(";");
  if (semi !== -1) line = line.slice(0, semi).trim();
  if (!line) return null;

  // PEP 508 direct reference `name @ url`, or a bare VCS/URL/local-path install.
  if (/\s@\s/.test(line)) {
    const name = normalizePypiName(line.split(/\s@\s/)[0].trim().replace(/\[[^\]]*\]$/, ""));
    return { unresolved: true, name, spec: rawLine.trim(), kind: "url" };
  }
  if (/^(git\+|hg\+|svn\+|bzr\+|https?:\/\/|file:|\.|\/)/.test(line)) {
    return { unresolved: true, name: line, spec: rawLine.trim(), kind: "url" };
  }

  const m = line.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(===|==|~=|!=|<=|>=|<|>)?\s*(.*)$/);
  if (!m) return null;
  const name = normalizePypiName(m[1]);
  const op = m[2];
  let version = (m[3] || "").trim();
  if ((op === "==" || op === "===") && version) {
    // A pin can still hide a wildcard (==2.1.*) or comma range (==2,<3).
    version = version.split(",")[0].trim();
    if (!version || version.includes("*")) {
      return { unresolved: true, name, spec: rawLine.trim(), kind: "unpinnable" };
    }
    return { name, version };
  }
  return { unresolved: true, name, spec: rawLine.trim(), kind: op ? "range" : "unpinnable" };
}

function parsePoetryLock(text) {
  const deps = new Map();
  // poetry.lock is TOML: a series of [[package]] tables. Scrape name/version
  // rather than pull in a TOML parser (matches the pnpm YAML-scrape approach).
  const blocks = text.split(/^\[\[package\]\]\s*$/m).slice(1);
  for (const block of blocks) {
    const nameM = block.match(/^\s*name\s*=\s*"([^"]+)"/m);
    const verM = block.match(/^\s*version\s*=\s*"([^"]+)"/m);
    if (!nameM || !verM) continue;
    const name = normalizePypiName(nameM[1]);
    const version = verM[1].trim();
    // A [package.source] with a non-registry type is a git/url/local install,
    // not a PyPI release we can vet. "legacy" is a private index — still real.
    const typeM = block.match(/^\s*type\s*=\s*"([^"]+)"/m);
    if (typeM && ["git", "url", "directory", "file"].includes(typeM[1])) {
      addUnresolved(deps, name, version, ["poetry.lock"], "source");
      continue;
    }
    add(deps, name, version, ["poetry.lock"]);
  }
  return deps;
}

function parsePipfileLock(text) {
  const json = JSON.parse(text);
  const deps = new Map();
  for (const section of ["default", "develop"]) {
    const entries = json[section] || {};
    for (const [rawName, spec] of Object.entries(entries)) {
      const name = normalizePypiName(rawName);
      if (!spec || typeof spec !== "object") continue;
      if (spec.git || spec.path || spec.file || spec.url) {
        addUnresolved(deps, name, spec.version || spec.git || spec.path || spec.url || "*", [section], "source");
        continue;
      }
      let version = typeof spec.version === "string" ? spec.version.trim() : "";
      if (version.startsWith("==")) version = version.slice(2).trim();
      if (!version || /[<>=~!*]/.test(version)) {
        addUnresolved(deps, name, spec.version || "*", [section], "unpinnable");
        continue;
      }
      add(deps, name, version, [section]);
    }
  }
  return deps;
}

function parsePyproject(text) {
  const deps = new Map();
  // pyproject.toml expresses deps two common ways; scrape both without a TOML
  // parser. Versions are usually ranges, so most land as unresolved.
  // (1) PEP 621: [project] dependencies = [ "requests>=2", ... ].
  const projDeps = matchTomlArray(text, /(^|\n)\s*dependencies\s*=\s*\[/);
  for (const item of projDeps) {
    const parsed = parseRequirementLine(item);
    if (!parsed) continue;
    if (parsed.unresolved) addUnresolved(deps, parsed.name, parsed.spec, ["pyproject.toml"], parsed.kind);
    else add(deps, parsed.name, parsed.version, ["pyproject.toml"]);
  }
  // (2) Poetry: [tool.poetry.dependencies] name = "^1.2.3" table entries.
  parsePoetryTomlTable(text, deps);
  return deps;
}

// Return the quoted string items of the first TOML array whose assignment
// matches `re` (e.g. `dependencies = [ ... ]`). Bracket-matched so nested
// arrays don't end it early. Empty if not found.
function matchTomlArray(text, re) {
  const m = re.exec(text);
  if (!m) return [];
  const open = text.indexOf("[", m.index + m[0].length - 1);
  if (open === -1) return [];
  let depth = 0;
  let end = open;
  for (; end < text.length; end++) {
    const c = text[end];
    if (c === "[") depth++;
    else if (c === "]" && --depth === 0) { end++; break; }
  }
  const inner = text.slice(open + 1, end - 1);
  const items = [];
  const strRe = /"([^"]*)"|'([^']*)'/g;
  let s;
  while ((s = strRe.exec(inner))) items.push(s[1] !== undefined ? s[1] : s[2]);
  return items;
}

// Scrape `[tool.poetry.dependencies]` (and group sub-tables) `name = "spec"`
// entries. Only exact pins ("1.2.3", no caret/tilde/range) resolve.
function parsePoetryTomlTable(text, deps) {
  const lines = text.split(/\r?\n/);
  let inTable = false;
  for (const raw of lines) {
    const line = raw.trim();
    if (line.startsWith("[")) {
      inTable = /^\[tool\.poetry(\.group\.[\w.-]+)?\.dependencies\]$/.test(line);
      continue;
    }
    if (!inTable || !line || line.startsWith("#")) continue;
    const m = line.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)\s*=\s*(.+)$/);
    if (!m) continue;
    const name = normalizePypiName(m[1]);
    if (name === "python") continue; // the interpreter constraint, not a package
    const rhs = m[2].trim();
    // Table/inline forms ({ version = ..., git = ... }) → unresolved.
    const strM = rhs.match(/^["']([^"']+)["']$/);
    if (!strM) { addUnresolved(deps, name, rhs, ["pyproject.toml"], "complex"); continue; }
    const spec = strM[1].trim();
    if (/^\d[\w.+-]*$/.test(spec)) add(deps, name, spec, ["pyproject.toml"]);
    else addUnresolved(deps, name, spec, ["pyproject.toml"], "range");
  }
}

// ---------------------------------------------------------------------------
// Batch OSV
// ---------------------------------------------------------------------------

const https = require("node:https");

// Lockfiles >1000 deps fan out into multiple OSV chunks; keep-alive lets the
// second + third chunks reuse the first chunk's TLS session.
const OSV_AGENT = new https.Agent({ keepAlive: true, maxSockets: 10 });

function batchOsvQuery(deps, ecosystem = "npm", { signal } = {}) {
  signal?.throwIfAborted();
  // Unresolved specs (workspace/catalog/url/git/alias-without-pin) carry a raw
  // spec in `version` that OSV cannot resolve — querying them would come back
  // empty and read "safe". Skip them here; the audit surfaces them separately.
  // `ecosystem` is OSV's registry token ("npm", "PyPI", ...); it comes from the
  // lockfile format so every dep in one file shares it.
  const queries = Array.from(deps.values())
    .filter((d) => !d.unresolved)
    .map((d) => ({
      package: { name: d.name, ecosystem },
      version: d.version
    }));
  if (queries.length === 0) return Promise.resolve([]);
  // OSV /v1/querybatch accepts up to 1000 per call. Split if larger.
  const chunks = [];
  for (let i = 0; i < queries.length; i += 1000) {
    chunks.push(queries.slice(i, i + 1000));
  }
  return Promise.all(chunks.map(queries => postBatch(queries, signal))).then((results) => results.flat());
}

async function postBatch(queries, signal) {
  const body = JSON.stringify({ queries });
  const parsed = await require("./http-client").requestJson("https://api.osv.dev/v1/querybatch", {
    body, agent: OSV_AGENT, signal,
    headers: { "content-type": "application/json", "content-length": Buffer.byteLength(body), "user-agent": USER_AGENT }
  });
  if (!Array.isArray(parsed.results) || parsed.results.length !== queries.length ||
      parsed.results.some(r => !r || typeof r !== "object" || Array.isArray(r) || (r.vulns !== undefined && !Array.isArray(r.vulns)))) {
    throw new Error("OSV returned incomplete or invalid batch results");
  }
  return parsed.results;
}

// ---------------------------------------------------------------------------
// Main audit
// ---------------------------------------------------------------------------

const DEEP_CONCURRENCY = 4;

async function auditLockfile(filePath, options = {}) {
  const jev = require("./jev-integration").reviewOptions(options);
  if (jev.mode && !options.deepAll) throw new Error("Jev lockfile review requires deepAll");
  options.signal?.throwIfAborted();
  const { format, deps } = await parseLockfile(filePath);
  options.signal?.throwIfAborted();
  const ecosystem = formatEcosystem(format);
  const start = Date.now();
  const queries = Array.from(deps.values());

  let osvResults = [];
  // How many resolved dependencies received a vulnerability answer.
  let vulnerabilityAnswers = 0;
  if (Array.isArray(options.osvResults)) {
    // Test/injection hook: pre-computed OSV results, index-aligned with the
    // RESOLVED (non-unresolved) deps, in dep-map order. Lets callers exercise
    // the vuln/triage decision logic without hitting the network.
    osvResults = options.osvResults;
    vulnerabilityAnswers = osvResults.length;
  } else if (options.vulnerabilityCheck !== false) {
    osvResults = await batchOsvQuery(deps, ecosystem.osv, { signal: options.signal });
    vulnerabilityAnswers = osvResults.length;
  }
  options.signal?.throwIfAborted();
  const osvMs = Date.now() - start;

  // Triage decisions can be passed in explicitly or implicitly loaded from
  // <lockfile-dir>/.pkgxray.lock. Explicit takes precedence; pass false to
  // disable lookup entirely (used internally to avoid recursion).
  let triageDecisions = options.triageDecisions;
  if (triageDecisions === undefined) {
    try {
      const { loadDecisionsSync, lockPathForLockfile } = require("./triage");
      triageDecisions = loadDecisionsSync(lockPathForLockfile(filePath));
    } catch {
      triageDecisions = new Map();
    }
  } else if (triageDecisions === false || triageDecisions === null) {
    triageDecisions = new Map();
  }

  const results = [];
  // osvResults are index-aligned with the RESOLVED deps only (batchOsvQuery
  // skips unresolved specs), so walk a separate cursor for OSV lookups.
  let osvIndex = 0;
  for (let i = 0; i < queries.length; i += 1) {
    const dep = queries[i];

    if (dep.unresolved) {
      // Not OSV-queryable (workspace/catalog/url/git/alias-without-pin). Do NOT
      // count it clean — surface it as review/not-vetted so it is visible.
      results.push({
        name: dep.name,
        version: dep.version,
        paths: dep.paths.slice(0, 3),
        decision: "review",
        vulnerabilities: [],
        unresolved: true,
        unresolvedKind: dep.unresolvedKind || "unresolved",
        deep: null,
        triaged: false
      });
      continue;
    }

    // No vulnerability answer for this dependency — the check was disabled,
    // or a supplied result set does not cover it — is not a clean answer.
    const vulnerabilityChecked = vulnerabilityAnswers > osvIndex;
    const osv = vulnerabilityChecked ? osvResults[osvIndex] || {} : {};
    osvIndex += 1;
    const vulns = Array.isArray(osv.vulns) ? osv.vulns : [];
    const osvBlocked = vulns.length > 0;
    let decision = osvBlocked ? "block" : vulnerabilityChecked ? "safe" : "review";
    let triaged = false;
    const triageKey = `${dep.name}@${dep.version}`;
    const triageEntry = triageDecisions && triageDecisions.get
      ? triageDecisions.get(triageKey)
      : undefined;
    if (triageEntry) {
      triaged = true;
      if (triageEntry.decision === "allow") {
        // A stored `allow` may quiet static/deep heuristics, but it must NEVER
        // suppress a FRESH known-vulnerability finding from OSV. Otherwise
        // anyone who can commit .pkgxray.lock could drop an `allow` and neuter
        // the scan. OSV block wins; only when OSV is clean does the allow hold.
        // An explicit human allow is an operator decision; it still never
        // outweighs a published vulnerability.
        decision = osvBlocked ? "block" : "safe";
      } else if (triageEntry.decision === "block") {
        // Block stays block; if OSV said safe, still surface as block.
        decision = "block";
      }
    }
    results.push({
      name: dep.name,
      version: dep.version,
      artifacts: dep.artifacts || [],
      paths: dep.paths.slice(0, 3),
      decision,
      vulnerabilities: vulns.map((v) => ({ id: v.id, aliases: v.aliases || [] })),
      ...(vulnerabilityChecked ? {} : { vulnerabilityChecked: false }),
      deep: null,
      triaged
    });
  }

  // --deep: for any package OSV blocked (or, configurably, every package),
  // run full guardExtension to surface richer bands. Bounded concurrency
  // keeps it fast on large lockfiles.
  let deepMs = 0;
  if (options.deep || options.deepAll) {
    const deepStart = Date.now();
    const targets = options.deepAll
      ? results
      : results.filter((r) => r.decision === "block");
    await runDeep(targets, options, ecosystem.scheme);
    options.signal?.throwIfAborted();
    deepMs = Date.now() - deepStart;
  }

  // Re-tally after possible upgrades from deep mode (e.g. OSV missed it but
  // static heuristics fired).
  let blocked = 0;
  let reviewed = 0;
  let safe = 0;
  for (const r of results) {
    if (r.decision === "block") blocked += 1;
    else if (r.decision === "review") reviewed += 1;
    else safe += 1;
  }

  return {
    schemaVersion: 1,
    file: filePath,
    format,
    totalDeps: queries.length,
    uniqueDeps: queries.length,
    timings: { osvMs, deepMs, totalMs: Date.now() - start },
    summary: { safe, reviewed, blocked },
    coverage: { vulnerabilityCheck: options.vulnerabilityCheck !== false,
      vulnerabilities: { enabled: options.vulnerabilityCheck !== false,
        completed: options.vulnerabilityCheck !== false && !Array.isArray(options.osvResults),
        evidenceOrigin: Array.isArray(options.osvResults) ? "caller-supplied" : options.vulnerabilityCheck === false ? "none" : "OSV" },
      uncheckedDependencies: results.filter(r => r.vulnerabilityChecked === false).length,
      sourceScan: options.deepAll ? "all-resolved" : options.deep ? "blocked-only" : "none", deepFailures: results.filter(r => r.deep && r.deep.error).length },
    worstDecision: blocked > 0 ? "block" : reviewed > 0 ? "review" : "safe",
    results
  };
}

async function runDeep(results, options, scheme = "npm") {
  if (results.length === 0) return;
  // Lazy-require to avoid a cycle (lockfile -> quarantine -> lockfile).
  const guardExtension = options.deepGuard || require("./quarantine").guardExtension;
  const { mapPool } = require("./pool");
  const concurrency = require("./jev-integration").reviewOptions(options).mode ? 2 : DEEP_CONCURRENCY;
  await mapPool(results, Math.min(concurrency, results.length), async (r) => {
    options.signal?.throwIfAborted();
    try {
      const identities = r.artifacts || [];
      if (scheme === "npm" && (identities.length !== 1 || !identities[0].resolved || !identities[0].integrity)) {
        throw new Error("Exact artifact identity unavailable or conflicting; cannot bind deep approval to lockfile bytes");
      }
      const result = await guardExtension(`${scheme}:${r.name}@${r.version}`, {
        artifact: scheme === "npm" ? identities[0] : undefined,
        vulnerabilityCheck: false, // already done by the lockfile pass
        githubMetadata: options.githubMetadata !== false,
        githubDiff: false, // diff is the slow path; skip in deep-mode aggregate
        quarantineRoot: options.quarantineRoot,
        jevReview: options.jevReview, jevReviewDryRun: options.jevReviewDryRun,
        jevGate: options.jevGate, jevOptions: options.jevOptions,
        typosquat: options.typosquat,
        // The project policy (mutes, pinned allows, scan-error handling)
        // applies to each dependency exactly as it does to `pkgxray guard`.
        ...(options.config ? { config: options.config, scanErrorPolicy: options.config.scanErrorPolicy } : {}),
        ...(options.policy ? { policy: options.policy } : {}),
        signal: options.signal
      });
      // The guard's decision, not its raw report verdict, carries mandatory
      // holds (incomplete coverage, unverified provenance, Jev gate) and the
      // policy outcome. Map its allow/review/block onto lockfile vocabulary.
      const deepDecision = { allow: "safe", review: "review", block: "block" }[result.decision] || "review";
      r.deep = {
        verdict: result.report.verdict,
        decision: deepDecision,
        ...(result.jevReview ? { jevReview: result.jevReview } : {}),
        ...(result.report.jevGate ? { jevGate: result.report.jevGate } : {}),
        approval: result.approval || null,
        artifactVerified: Boolean(result.approval),
        grade: result.report.grade,
        riskBands: result.report.riskBands || []
      };
      // Upgrade the decision if deep found something worse than OSV did.
      if (deepDecision === "block" && r.decision !== "block") {
        r.decision = "block";
      } else if (deepDecision !== "safe" && r.decision === "safe") {
        r.decision = "review";
      }
    } catch (error) {
      options.signal?.throwIfAborted();
      r.deep = { error: error.message };
      if (r.decision !== "block") r.decision = "review";
    }
  });
}

// ---------------------------------------------------------------------------
// Markdown renderer — extracted so both the CLI and the MCP server can render
// the same `auditLockfile` result without duplicating the implementation.
// ---------------------------------------------------------------------------

// SECURITY: attacker-controlled strings (package names from a hostile
// lockfile, OSV vulnerability summaries, deep-scan band labels) reach this
// renderer's stdout. Without scrubbing, a name like "foo\x1b[2K\x1b[Aevil"
// rewrites the previous line of output. Strip every C0 control (0x00-0x1f),
// DEL (0x7f), and the C1 range (0x80-0x9f) — leaving newlines/tabs alone
// breaks lockfile names across rows so we drop those too. U+FFFD as the
// placeholder.
function sanitizeForTerminal(value) {
  if (value === null || value === undefined) return "";
  return String(value).replace(
    /[\x00-\x1f\x7f-\x9f]/g,
    "�"
  );
}

function renderLockfileMarkdown(result) {
  const lines = [];
  lines.push(`Lockfile: \`${sanitizeForTerminal(result.file)}\` (${result.format})`);
  lines.push(`Total deps: ${result.totalDeps}  ·  scan time: ${result.timings.totalMs} ms`);
  lines.push("");
  if (result.coverage) lines.push(`Source scan: ${result.coverage.sourceScan}; failed deep scans: ${result.coverage.deepFailures}`);
  if (result.coverage?.uncheckedDependencies) {
    const n = result.coverage.uncheckedDependencies;
    lines.push(`Vulnerability check: not run for ${n} ${n === 1 ? "dependency; it remains" : "dependencies; they remain"} REVIEW, not SAFE.`);
  }
  lines.push(`Decision: **${result.worstDecision.toUpperCase()}**`);
  lines.push(`  safe: ${result.summary.safe}  ·  review: ${result.summary.reviewed}  ·  block: ${result.summary.blocked}`);
  lines.push("");
  const blocked = result.results.filter((r) => r.decision === "block");
  if (blocked.length > 0) {
    lines.push("Blocked packages:");
    for (const r of blocked.slice(0, 25)) {
      const vulnIds = r.vulnerabilities.map((v) => sanitizeForTerminal(v.id)).join(", ");
      const triagedTag = r.triaged ? " _(triaged)_" : "";
      const name = sanitizeForTerminal(r.name);
      const version = sanitizeForTerminal(r.version);
      lines.push(`- **${name}@${version}**${triagedTag} — ${vulnIds || "OSV vulnerabilities"}`);
      if (r.paths.length > 0) {
        lines.push(`  pulled in by: ${sanitizeForTerminal(r.paths[0])}`);
      }
      if (r.deep && r.deep.riskBands && r.deep.riskBands.length > 0) {
        const bands = r.deep.riskBands
          .filter((b) => b.severity === "high" || b.severity === "medium")
          .map((b) => `${sanitizeForTerminal(b.severity)[0].toUpperCase()}:${sanitizeForTerminal(b.label)}`)
          .join(", ");
        if (bands) lines.push(`  deep scan: ${bands}`);
      }
    }
    if (blocked.length > 25) {
      lines.push(`  ...and ${blocked.length - 25} more`);
    }
  } else {
    lines.push("No blocked packages.");
  }
  for (const r of result.results.filter(r => r.deep && r.deep.error)) {
    lines.push(`- REVIEW ${sanitizeForTerminal(r.name)}@${sanitizeForTerminal(r.version)}: deep scan failed — ${sanitizeForTerminal(r.deep.error)}`);
  }
  for (const r of result.results.filter(r => r.deep?.jevReview)) {
    lines.push(`Jev: ${sanitizeForTerminal(r.name)}@${sanitizeForTerminal(r.version)}`, require("./jev-review").renderJevReview(r.deep.jevReview));
    if (r.deep.jevGate) lines.push(`Jev gate: ${r.deep.jevGate.status}.`);
  }
  if (result.timings.deepMs > 0) {
    lines.push("");
    lines.push(`Deep-scan added ${result.timings.deepMs} ms`);
  }
  return lines.join("\n");
}

module.exports = {
  auditLockfile,
  parseLockfile,
  detectFormat,
  formatEcosystem,
  batchOsvQuery,
  renderLockfileMarkdown,
  sanitizeForTerminal,
  // Exposed for unit tests of the Python manifest parsers.
  parseRequirementsTxt,
  parseRequirementLine,
  parsePoetryLock,
  parsePipfileLock,
  parsePyproject,
  normalizePypiName
};

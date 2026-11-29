"use strict";

const { findPackageJson } = require("./files");
const { normalizeRelPath } = require("./text");

// Extract the local files referenced by package.json lifecycle/run scripts so
// they can be treated as runtime even when they live in a test/example dir.
const SCRIPT_PATH_TOKEN_REGEX = /(?:^|[\s'"=(])((?:\.\/)?[\w./-]+\.(?:js|cjs|mjs|ts|cts|mts|sh|py))\b/g;

// Local module specifiers in a code file: `require("./x")`, `import "./x"`,
// `import x from "./x"`, and dynamic `import("./x")`. Only RELATIVE specifiers
// (`.` / `..`) are followed — a bare specifier is an external dependency, not a
// file in this package. The `.js/.cjs/.mjs/.json/.node` extension is optional in
// the source (Node resolves it), so we try candidate extensions at resolve time.
const LOCAL_REQUIRE_SPEC_REGEX =
  /(?:\brequire\s*\(|\bimport\s*\(|\bimport\b[^;'"]*?\bfrom\b|\bimport\s*)(['"])(\.[^'"\r\n]*)\1/g;
const REQUIRE_RESOLVE_EXTENSIONS = ["", ".js", ".cjs", ".mjs", ".json", ".ts", "/index.js", "/index.cjs", "/index.mjs"];
// Bound how far we walk the require graph and how many files we visit, so a
// densely cross-referencing bundle can't turn this into an O(n^2) crawl.
const REQUIRE_GRAPH_MAX_DEPTH = 2;
const REQUIRE_GRAPH_MAX_VISITS = 400;

// Resolve a relative specifier (`./util`, `../lib/x.js`) referenced FROM a given
// source path against the known file set, returning the normalized path of the
// matching file, or null. Mirrors Node's extension/index resolution loosely —
// this is a static reachability check, not the real resolver.
function resolveRelativeSpec(fromPath, spec, fileIndex) {
  const norm = normalizeRelPath(fromPath);
  // Directory of the referencing file: drop the final path segment. A bare
  // filename (`index.js`) or the "./" root sentinel resolves against the root.
  const slash = norm.lastIndexOf("/");
  const segments = slash === -1 ? [] : norm.slice(0, slash).split("/");
  for (const part of spec.split("/")) {
    if (part === "" || part === ".") continue;
    if (part === "..") segments.pop();
    else segments.push(part);
  }
  const joined = segments.join("/");
  for (const ext of REQUIRE_RESOLVE_EXTENSIONS) {
    const candidate = normalizeRelPath(joined + ext);
    if (fileIndex.has(candidate)) return candidate;
  }
  return null;
}

// Pull the string values that name entry files out of a package.json field
// (`main`, `bin`, `exports`) — exports/bin can be nested objects or a string.
function collectEntryStrings(value, out, condition = '') {
  if (typeof value === "string") {
    if (!/^(?:types|typings)$/i.test(condition)) out.push(value);
  } else if (Array.isArray(value)) {
    for (const v of value) collectEntryStrings(v, out, condition);
  } else if (value && typeof value === "object") {
    for (const [key, v] of Object.entries(value)) collectEntryStrings(v, out, key);
  }
}

// Every file that is reachable from the package's real runtime surface — the
// lifecycle scripts AND the require/import graph rooted at the declared
// entrypoints (main/bin/exports) and lifecycle-script files. A payload that
// `index.js` (the `main`) `require()`s is RUNTIME even if it hides under
// examples/ or test/, and must NOT get the test-file downgrade. Bounded in
// depth and visit count so it stays cheap on large packages.
function collectLifecycleReferencedPaths(files) {
  const fileIndex = new Map();
  for (const file of files) fileIndex.set(normalizeRelPath(file.path), file);

  // Two seed sets, kept separate because they carry different authority:
  //  • lifecycleSeeds — files an install/run SCRIPT executes. Reachability from
  //    here means the file runs at install time — the real supply-chain threat
  //    surface — so it stays HIGH everywhere, including under dist/.
  //  • entrySeeds — files reachable from the declared entrypoints (main/bin/
  //    exports). These are normal runtime code. They still elevate a payload out
  //    of the test-file downgrade, but for BUILD OUTPUT they must NOT block on
  //    their own (a dist bundle is reachable from main by definition — see the
  //    build-output downgrade), so they're tracked separately.
  //  • installSeeds — the strict subset of lifecycleSeeds reachable from a hook
  //    npm runs AUTOMATICALLY on install. `npm test` / `npm run build` only run
  //    when someone types them, so detectors whose rationale is specifically
  //    "this executed just because I installed the package" must key off this
  //    set, not the broader script list.
  const lifecycleSeeds = [];
  const installSeeds = [];
  const entrySeeds = [];
  const pkg = findPackageJson(files);
  if (pkg && pkg.json) {
    if (pkg.json.scripts && typeof pkg.json.scripts === "object") {
      for (const [hook, command] of Object.entries(pkg.json.scripts)) {
        if (typeof command !== "string") continue;
        let m;
        SCRIPT_PATH_TOKEN_REGEX.lastIndex = 0;
        while ((m = SCRIPT_PATH_TOKEN_REGEX.exec(command)) !== null) {
          const seed = normalizeRelPath(m[1]);
          const resolved = resolveRelativeSpec("./", seed, fileIndex);
          const install = AUTO_RUN_INSTALL_HOOKS.has(hook);
          // Manual build/test scripts often point at files deliberately omitted
          // from the published tarball. An absent file cannot execute there;
          // retain missing targets only for npm's automatic install hooks.
          if (resolved || install) lifecycleSeeds.push(resolved || seed);
          if (install) installSeeds.push(resolved || seed);
        }
      }
    }
    const entryStrings = [];
    collectEntryStrings(pkg.json.main, entryStrings);
    collectEntryStrings(pkg.json.module, entryStrings);
    collectEntryStrings(pkg.json.bin, entryStrings);
    collectEntryStrings(pkg.json.exports, entryStrings);
    if (!pkg.json.main && !pkg.json.exports && fileIndex.has('index.js')) entrySeeds.push('index.js');
    for (const raw of entryStrings) {
      const resolved = resolveRelativeSpec("./", raw.replace(/^\.?\//, "./"), fileIndex);
      if (resolved) entrySeeds.push(resolved);
    }
  }

  // Walk the require/import graph from a seed set, bounded in depth/visits, so
  // files one or two levels below a seed are also treated as reachable.
  const walk = (seeds) => {
    const paths = new Set(seeds);
    let frontier = [...new Set(seeds)];
    let visits = 0;
    for (let depth = 0; depth < REQUIRE_GRAPH_MAX_DEPTH && frontier.length > 0; depth += 1) {
      const next = [];
      for (const filePath of frontier) {
        if (visits >= REQUIRE_GRAPH_MAX_VISITS) break;
        const file = fileIndex.get(filePath);
        if (!file || typeof file.content !== "string") continue;
        visits += 1;
        let m;
        LOCAL_REQUIRE_SPEC_REGEX.lastIndex = 0;
        while ((m = LOCAL_REQUIRE_SPEC_REGEX.exec(file.content)) !== null) {
          const resolved = resolveRelativeSpec(filePath, m[2], fileIndex);
          if (resolved && !paths.has(resolved)) {
            paths.add(resolved);
            next.push(resolved);
          }
        }
      }
      frontier = next;
    }
    return paths;
  };

  const lifecycle = walk(lifecycleSeeds);
  const installTime = walk(installSeeds);
  const all = walk([...lifecycleSeeds, ...entrySeeds]);
  return { all, lifecycle, installTime };
}

// The package.json hooks npm executes on its own during `npm install`. Kept in
// sync with the hook list inspectPackageJson reports as install-hook findings.
const AUTO_RUN_INSTALL_HOOKS = new Set([
  "preinstall",
  "install",
  "postinstall",
  "prepack",
  "prepare"
]);

module.exports = { collectLifecycleReferencedPaths };

"use strict";

const { fileBaseName, normalizeRelPath } = require("./text");

const SKIP_FILE_EXTENSIONS = [".d.ts", ".map", ".min.css", ".lock"];
// Minified JS/MJS is executable code, not inert data — it ships to the runtime
// and is exactly where bundled/obfuscated malware hides. It used to sit in the
// blanket skip list, which made a payload in `bundle.min.js` invisible (it
// scored `safe` while the identical payload in `bundle.js` blocked). We no
// longer skip it; instead we scan it for the high-confidence behavioral sinks
// and suppress only the obfuscation heuristics (see auditFiles), since
// minification itself reads as obfuscation and would false-positive on
// legitimately-bundled vendor code.
const MINIFIED_CODE_EXTENSIONS = [".min.js", ".min.mjs"];
const DOCUMENTATION_EXTENSIONS = [".md", ".markdown", ".rst", ".txt", ".xml", ".xsd"];

// Source files in a language the behavioral (JS-primitive) engine does NOT
// model. The co-location detectors (env-harvest+network, dynamic-require,
// persistence, credential-access, …) are shaped around JavaScript idioms, so
// running them over Python source false-fires on ordinary Python: a bulk
// `os.environ` read reads as a JS token-harvest, `importlib`/`__import__` as a
// computed require, a lexer's `.bashrc` filename string as an rc-file write. A
// top-1000 PyPI scan measured a 7.9% heuristic false-block rate driven entirely
// by these three detectors on `.py`. For a Python sdist the install-time exec
// surface is covered separately (inspectSetupPy / inspectPyprojectBuild + OSV),
// and the language-neutral checks (prompt-injection, hidden-unicode) still run
// on every file — only the JS-primitive behavioral suite is skipped here.
// Deep per-`.py` behavioral parity is tracked for a later release. A `.py` file
// a lifecycle script actually executes is NOT skipped (see auditFiles).
const UNMODELED_BEHAVIOR_SOURCE_EXTENSIONS = [".py", ".pyi", ".pyx", ".pxd", ".pxi"];

function isUnmodeledBehaviorLanguage(path) {
  const lower = path.toLowerCase();
  return UNMODELED_BEHAVIOR_SOURCE_EXTENSIONS.some((ext) => lower.endsWith(ext));
}

function shouldSkipFile(path) {
  const lower = path.toLowerCase();
  return SKIP_FILE_EXTENSIONS.some((ext) => lower.endsWith(ext));
}

function isMinifiedExecutable(path) {
  const lower = path.toLowerCase();
  return MINIFIED_CODE_EXTENSIONS.some((ext) => lower.endsWith(ext));
}

function isDocumentationFile(path) {
  const lower = path.toLowerCase();
  const base = fileBaseName(lower);
  if (base.startsWith("readme")) return true;
  if (base === "license" || base === "license.txt") return true;
  if (base === "security.md") return true;
  return DOCUMENTATION_EXTENSIONS.some((ext) => lower.endsWith(ext));
}

// Test suites, fixtures, example snippets, and benchmarks routinely contain the
// exact shapes our heuristics hunt for — hardcoded IPs (proxy/socket tests),
// eval (parser tests), bulk env reads (config tests) — but they are NOT in the
// package's runtime path: they aren't loaded by main/exports and don't run on
// install. A behavioral HIGH from one of these shouldn't hard-BLOCK an
// otherwise-clean package; it's downgraded to MEDIUM so the signal survives for
// human review without crying wolf on every well-tested library.
// Non-runtime directories: tests, fixtures, examples, and documentation/website
// bundles. A behavioral HIGH in one of these downgrades to review UNLESS the file
// is actually reachable from the package entrypoint (the runtimePaths guard) or
// is flagged keepHighInTests. `docs`/`website` cover shipped doc-site bundles
// (datafire ships a compiled Angular docs bundle under docs/ that a scanner reads
// as a stage-2 loader) — non-runtime assets that must not auto-block the package.
// `public`/`assets`/`vendor` cover shipped, compiled front-end / vendored bundles
// (minified app code that legitimately contains fetch()+template-eval, e.g.
// Alpine/htmx) — non-runtime for a server package. The runtimePaths guard at the
// downgrade site keeps a HIGH if such a file is actually a package entry point,
// so this never lets a real loader that main/bin references slip to review.
const TEST_DIR_REGEX =
  /(?:^|[\\/])(?:tests?|__tests__|__mocks__|spec|specs|fixtures?|examples?|benchmarks?|bench|evals?|docs?|website|public|assets|vendor)(?:[\\/])/i;
const TEST_FILE_NAME_REGEX = /\.(?:test|spec|bench)\.[cm]?[jt]sx?$/i;

function isTestOrFixtureFile(path) {
  return TEST_DIR_REGEX.test(path) || TEST_FILE_NAME_REGEX.test(path);
}

function findPackageJson(files) {
  for (const file of files) {
    if (file.path.endsWith("package.json")) {
      try {
        return { path: file.path, json: JSON.parse(file.content) };
      } catch (error) {
        return {
          path: file.path,
          json: null,
          parseError: error
        };
      }
    }
  }
  return null;
}

// A file under a `dist/` or `build/` path segment — compiled build output.
const BUILD_OUTPUT_SEGMENT_RE = /(?:^|\/)(?:dist|build)\//i;
function isBuildOutputFile(filePath) {
  return BUILD_OUTPUT_SEGMENT_RE.test(normalizeRelPath(filePath));
}

module.exports = { isUnmodeledBehaviorLanguage, shouldSkipFile, isMinifiedExecutable, isDocumentationFile, isTestOrFixtureFile, findPackageJson, isBuildOutputFile };

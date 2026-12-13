"use strict";

// Command-line parsing for bin/audit.js. A subcommand table maps the first
// argument to the command it selects and the positional values it takes; flag
// tables map each option to the field it sets. Anything not listed is refused.

const { exactVmReference } = require("../../src/vm-scan");

const FORMATS = ["json", "markdown"];
const RUNTIME_POLICIES = ["strict", "balanced", "permissive"];
const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const HTTP_TARGET = /^https?:\/\//i;

function positiveTimeout(value) {
  const timeoutMs = Number(value);
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new Error("--timeout must be a positive number of milliseconds");
  }
  return timeoutMs;
}

// A flag handler receives the options object and `take()`, which consumes the
// next argument (undefined when none is left). Shared-flag handlers also get
// `peek()`, which reads the next argument without consuming it.
const set = (key, value) => (options) => { options[key] = value; };
const value = (key) => (options, take) => { options[key] = take(); };
const artifactField = (key) => (options, take) => { options.artifact = { ...options.artifact, [key]: take() }; };

function sandboxPath(flag) {
  const key = flag === "--sandbox-read" ? "sandboxRead" : "sandboxWrite";
  return (options, take) => {
    const path = take();
    if (!path || path.startsWith("--")) throw new Error(`${flag} requires a path`);
    (options[key] ||= []).push(path);
  };
}

// OS sandbox grants accepted by both MCP commands.
const SANDBOX_FLAGS = [
  ["--sandbox", set("sandbox", true)],
  ["--sandbox-network", set("sandboxNetwork", true)],
  ["--sandbox-read", sandboxPath("--sandbox-read")],
  ["--sandbox-write", sandboxPath("--sandbox-write")]
];

const MCP_FLAGS = new Map([
  ["--package", value("packageRef")],
  ["--no-package-scan", set("packageScan", false)],
  ["--no-audit", set("audit", false)],
  ["--pin", set("pin", true)],
  ["--recheck", set("recheck", true)],
  ["--lock", value("lockPath")],
  ["--no-write", set("write", false)],
  ["--force", set("force", true)],
  ...SANDBOX_FLAGS,
  ["--timeout", (options, take) => { options.timeoutMs = positiveTimeout(take()); }],
  ["--format", value("format")],
  ["--help", set("help", true)]
]);

const MCP_PROXY_FLAGS = new Map([
  ["--policy", (options, take) => {
    options.policy = take();
    if (!RUNTIME_POLICIES.includes(options.policy)) throw new Error("--policy must be strict, balanced or permissive");
  }],
  ...SANDBOX_FLAGS,
  ["--env", (options, take) => {
    const name = take();
    if (!name || !ENV_NAME.test(name)) throw new Error("--env requires a variable NAME (not a value)");
    (options.envNames ||= []).push(name);
  }],
  ["--pin", set("pin", true)],
  ["--lock", value("lockPath")],
  ["--no-recheck", set("recheck", false)],
  ["--guard-secrets", set("guardSecrets", true)],
  ["--no-scan-results", set("scanResults", false)],
  ["--timing", set("timing", true)],
  ["--help", set("help", true)]
]);

// Flags accepted after every subcommand except install, mcp and mcp-proxy,
// which parse their own. Commands ignore flags that do not apply to them.
const SHARED_FLAGS = new Map([
  ["--help", set("help", true)],
  ["-h", set("help", true)],
  ["--format", value("format")],
  ["--file", value("file")],
  ["--jev-gate", (options) => { options.jevGate = true; options.jevReview = true; }],
  ["--jev-review", set("jevReview", true)],
  ["--no-jev", set("jev", false)],
  ["--jev-review-dry-run", (options) => { options.jevReview = true; options.jevReviewDryRun = true; }],
  ["--pypi-artifact", (options, take) => {
    options.pypiArtifact = take();
    if (options.command !== "guard" || !String(options.reference).startsWith("pypi:") || !["auto", "sdist", "wheel"].includes(options.pypiArtifact)) throw new Error("--pypi-artifact requires guard pypi:... and auto, sdist or wheel");
  }],
  ["--quarantine-root", value("quarantineRoot")],
  ["--promote-to", value("promoteTo")],
  // Match installProject evidence so its action-bound review ID is reusable.
  ["--review-for-install", (options) => { options.reviewAction = "install"; options.githubDiff = false; }],
  ["--review-id", value("reviewId")],
  ["--review-choice", value("reviewChoice")],
  ["--policy", value("policy")],
  ["--force", set("force", true)],
  ["--no-source-scan", set("sourceScan", false)],
  ["--typosquat", set("typosquat", true)],
  ["--deps", set("scanDependencies", true)],
  ["--yes-run-untrusted-code", set("allowExecution", true)],
  ["--vm-profile", (options, take, peek) => {
    if (options.command !== "vm-scan" || !["developer", "ci"].includes(peek())) throw new Error("--vm-profile requires vm-scan and developer or ci");
    options.vmProfile = take();
  }],
  ["--keep-sandbox", set("keepSandbox", true)],
  ["--require-sandbox", set("requireSandbox", true)],
  ["--tls-mitm", set("tlsMitm", true)],
  ["--no-import-phase", set("importPhase", false)],
  ["--timeout", (options, take) => { options.timeoutMs = positiveTimeout(take()); }],
  ["--no-vulnerability-check", set("vulnerabilityCheck", false)],
  ["--no-github", (options) => { options.githubMetadata = false; options.githubDiff = false; }],
  ["--no-github-diff", set("githubDiff", false)],
  ["--receipt-only", set("receiptOnly", true)],
  ["--archive", artifactField("archivePath")],
  ["--integrity", artifactField("integrity")],
  ["--artifact-url", artifactField("resolved")],
  ["--deep", set("deep", true)],
  ["--deep-all", (options) => { options.deep = true; options.deepAll = true; }],
  ["--include-safe", set("includeSafe", true)],
  ["--resume", set("resume", true)],
  ["--auto", value("auto")],
  ["--verbose", set("verbose", true)],
  ["--no-write", set("write", false)],
  ["--no-version-drift", set("versionDrift", false)],
  ["--fail-on-available-updates", set("failOnAvailableUpdates", true)]
]);

// An MCP command's own flags come first; the first other token starts the
// server target, whose remaining arguments (flags included) belong to the
// server. `isOwnFlag` decides where that boundary is.
function parseLeadingFlags(argv, options, flags, isOwnFlag, label) {
  while (argv.length > 0 && isOwnFlag(argv[0])) {
    const arg = argv.shift();
    const handler = flags.get(arg);
    if (!handler) throw new Error(`Unknown ${label} argument: ${arg}`);
    handler(options, () => argv.shift());
  }
  if ((options.sandboxRead || options.sandboxWrite || options.sandboxNetwork) && !options.sandbox) {
    throw new Error("Sandbox grants require --sandbox");
  }
}

function parseMcp(options, argv) {
  options.command = "mcp";
  argv = argv.slice(1);
  parseLeadingFlags(argv, options, MCP_FLAGS, (arg) => arg.startsWith("--"), "mcp");
  if (argv.length > 0) {
    if (HTTP_TARGET.test(argv[0])) {
      if (options.sandbox) throw new Error("MCP OS sandbox applies to stdio targets only");
      options.mcpTarget = { url: argv[0] };
      if (argv.length > 1) throw new Error("an HTTP MCP target takes no further arguments");
    } else {
      options.mcpTarget = { command: argv[0], args: argv.slice(1) };
    }
  }
  return [];
}

function parseMcpProxy(options, argv) {
  options.command = "mcpProxy";
  argv = argv.slice(1);
  // Everything after `--` is the real server's command line, untouched.
  parseLeadingFlags(argv, options, MCP_PROXY_FLAGS, (arg) => arg.startsWith("--") && arg !== "--", "mcp-proxy");
  if (argv[0] === "--") argv = argv.slice(1);
  if (argv.length > 0) {
    if (HTTP_TARGET.test(argv[0])) {
      throw new Error(
        "mcp-proxy wraps stdio servers only (the host must launch the proxy in the server's place); for HTTP servers use the connect-time `pkgxray mcp <url>`"
      );
    }
    options.mcpTarget = { command: argv[0], args: argv.slice(1) };
  }
  return [];
}

// `<subcommand> <positional>`: select the command, take one positional value.
const withPositional = (command, key) => (options, argv) => {
  options.command = command;
  options[key] = argv[1];
  return argv.slice(2);
};

// Each entry selects a command and returns the arguments left for SHARED_FLAGS.
const SUBCOMMANDS = new Map([
  // Everything after the version flag is ignored.
  ["--version", (options) => { options.command = "version"; return []; }],
  ["-V", (options) => { options.command = "version"; return []; }],
  ["serve-mcp", (options, argv) => { options.command = "serveMcp"; return argv.slice(1); }],
  ["guard", withPositional("guard", "reference")],
  ["vm-setup", (options, argv) => {
    if (argv.length !== 1) throw new Error("vm-setup takes no arguments");
    options.command = "vm-setup";
    return [];
  }],
  ["vm-scan", withPositional("vm-scan", "reference")],
  ["canary", withPositional("canary", "reference")],
  ["audit", withPositional("auditLockfile", "lockfilePath")],
  ["recheck", withPositional("recheck", "lockfilePath")],
  ["mcp", parseMcp],
  ["mcp-proxy", parseMcpProxy],
  // `triage --resume` may omit the lockfile; it is resolved from the working
  // directory's .pkgxray.lock at run time.
  ["triage", (options, argv) => {
    options.command = "triage";
    if (argv[1] && !argv[1].startsWith("--")) {
      options.lockfilePath = argv[1];
      return argv.slice(2);
    }
    return argv.slice(1);
  }]
]);

// `install [project-dir]` accepts only --help and a valid --format.
function parseInstall(options, argv) {
  options.command = "install";
  argv = argv.slice(1);
  options.project = argv[0] && !argv[0].startsWith("-") ? argv.shift() : ".";
  while (argv.length) {
    const arg = argv.shift();
    if (arg === "--help" || arg === "-h") options.help = true;
    else if (arg === "--format" && FORMATS.includes(argv[0])) options.format = argv.shift();
    else throw new Error(`Unsupported install option: ${arg}`);
  }
  return options;
}

function parseSharedFlags(options, argv) {
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const handler = SHARED_FLAGS.get(arg);
    if (!handler) throw new Error(`Unknown argument: ${arg}`);
    handler(options, () => argv[++i], () => argv[i + 1]);
  }
}

function validate(options) {
  if (!FORMATS.includes(options.format)) throw new Error("--format must be json or markdown");
  if (options.command === "vm-scan") {
    exactVmReference(options.reference);
    if (options.keepSandbox || options.tlsMitm || options.promoteTo || options.importPhase === false || options.policy || options.force) {
      throw new Error("vm-scan uses a fixed disposable scenario and cannot promote packages or accept policy overrides");
    }
  }
  if (options.jevReview && !["audit", "guard", "auditLockfile"].includes(options.command)) {
    throw new Error("--jev-review is supported only for guard and evidence scans, or deep lockfile audits");
  }
  require("../../src/jev-integration").reviewOptions(options);
  if (options.command === "auditLockfile" && options.jevReview && !options.deepAll) throw new Error("Jev lockfile review requires --deep-all to inspect every dependency");
}

function parseArgs(argv) {
  const options = { command: "audit", format: "markdown", file: null };
  if (argv[0] === "install") return parseInstall(options, argv);
  const subcommand = SUBCOMMANDS.get(argv[0]);
  parseSharedFlags(options, subcommand ? subcommand(options, argv) : argv);
  validate(options);
  return options;
}

module.exports = { parseArgs };

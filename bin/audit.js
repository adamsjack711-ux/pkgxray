#!/usr/bin/env node
"use strict";

const cfg = require("../src/config");
const { parseArgs } = require("./cli/args");
const { UNCONFIGURED_COMMANDS, CONFIGURED_COMMANDS } = require("./cli/commands");
const { version: PACKAGE_VERSION } = require("../package.json");

// Preserve REVIEW as a pending decision regardless of legacy policy settings.
function promoteVerdict(verdict, policy) {
  if (verdict === "block") return "block";
  if (verdict === "review") return "review";
  return verdict; // safe / allow pass through
}

function printUsage() {
  process.stderr.write(
    [
      "Usage: pkgxray <command> [options]",
      "",
      "Common commands — vet before you install or connect:",
      "  pkgxray scan <actions|skills|rust-go|vsix> <local-path> [--jev-review-dry-run] # experimental",
      "  pkgxray guard npm:<name>@<version> --archive <file.tgz> --integrity <SRI> [--receipt-only]",
      "  pkgxray guard <npm-package|npm:name@version|github:owner/repo[#ref]|./path> [--promote-to dir] [--no-source-scan] [--deps] [--typosquat]",
      "                     # vet a package before install (static; no package code runs).",
      "                     # --deps also OSV-scans the package's DIRECT dependencies (transitive worm entry point)",
      "                     # --no-vulnerability-check skips the OSV lookup entirely (offline / air-gapped use).",
      "                     #   If OSV is merely unreachable you don't need this: the static scan still runs and",
      "                     #   the report cites the missing CVE check.",
      "  pkgxray bundle <prepare|verify|install|build> [project-dir] [options]  # signed dependency bundles; see bundle --help",
      "  pkgxray install [project-dir] [--format json]  # install approved npm lockfile archives offline; lifecycle scripts disabled",
      "  pkgxray audit <package-lock.json|yarn.lock|pnpm-lock.yaml|package.json> [--deep|--deep-all]  # OSV; --deep scans blocked deps, --deep-all scans all resolved deps",
      "  pkgxray mcp [flags] <https-url | command [args...]>                       # enumerate an MCP server's tool manifest (read-only handshake)",
      "                     [--package <ref>] [--no-package-scan] [--force]        #   package-scan-first: guard the ref BEFORE connecting; block halts",
      "                     [--timeout <ms>]                                       #   NOTE: enumerating a stdio server SPAWNS it — scan first",
      "                     [--sandbox] [--sandbox-read PATH] [--sandbox-write PATH] [--sandbox-network] # stdio only; explicit OS grants",
      "                     [--pin] [--recheck] [--lock <path>]                     #   pin the approved manifest / diff live manifest vs. the pin (rug-pull)",
      "  pkgxray recheck <lockfile> [--verbose] [--no-write]                      # re-evaluate pinned deps; diff verdict vs. stored baseline",
      "                     [--no-version-drift] [--fail-on-available-updates]     #   + pre-vet newer versions (informational unless --fail-on-...)",
      "",
      "  REVIEW: inspect evidence, then --review-id <id> --review-choice Proceed|Decline.",
      "  Exit codes: 0 safe/allow · 2 block · 3 review.",
      "  Bundle commands: 0 completed · 3 refused; see bundle --help.",
      "",
      "Evidence in / out (no acquisition, just render a verdict):",
      "  pkgxray < evidence.json",
      "  pkgxray --format json < evidence.json",
      "  pkgxray --file evidence.json --format markdown",
      "  guard runs Jev on signal by default: excerpts go to TypeSafe only when a local instruction hint is found",
      "  and a key (~/.config/pkgxray/typesafe.key or TYPESAFE_API_KEY) is configured. --no-jev turns it off.",
      "  Add --jev-review to guard or evidence scans to classify sampled excerpts without the gate.",
      "  --jev-gate opts into live Jev review before approval: high scores or failures require REVIEW.",
      "  Lockfile audits require --deep-all with Jev flags.",
      "  guard pypi:name@version --pypi-artifact wheel selects one wheel (auto prefers the sdist).",
      "  --jev-review-dry-run previews the upload without sending it; live requests use TYPESAFE_API_KEY.",
      "",
      "Advanced:",
      "  pkgxray compose <source-root> [--entry index.js] [--json]                # experimental cross-package dataflow + bundled package checks",
      "  pkgxray vm-setup                       # experimental: build trusted VM assets locally; requires Docker and QEMU",
      "  pkgxray vm-scan npm:<name>@<exact-version> --yes-run-untrusted-code [--vm-profile developer|ci] [--format json]",
      "                     # disposable hardware-accelerated VM; no network device or host mounts; never installation approval.",
      "  pkgxray canary <ref> --yes-run-untrusted-code [--timeout ms] [--keep-sandbox] [--require-sandbox] [--tls-mitm] [--no-import-phase]",
      "                     # OPT-IN: EXECUTES untrusted package code (install + import) inside the sandbox.",
      "                     # Decoy-credential HOME behind a capture proxy that never forwards egress; confirms",
      "                     # exfil behaviorally (cannot clear a pkg). Requires --yes-run-untrusted-code (or PKGXRAY_ALLOW_EXECUTION=1).",
      "                     # OS filesystem and network confinement is required; --require-sandbox remains accepted.",
      "                     # --tls-mitm: terminate HTTPS with an ephemeral per-host CA (node:crypto, no openssl) to scan decrypted",
      "                     #   request bodies; off by default (default records the CONNECT host only). See docs/canary-threat-model.md",
      "  pkgxray mcp-proxy [flags] [--] <command [args...]>                         # run a stdio MCP server behind a per-call runtime gate: every tools/call",
      "                     [--policy strict|balanced|permissive]                   #   is checked in-memory (µs), the manifest is re-audited on every",
      "                     [--pin] [--lock <path>] [--no-recheck]                  #   tools/list_changed, drifted tools are denied until re-pinned,",
      "                     [--sandbox] [--sandbox-read PATH] [--sandbox-write PATH] [--sandbox-network] # explicit OS grants",
      "                     [--env NAME]                                         #   explicitly pass a required environment variable (repeatable)",
      "                     [--no-scan-results] [--timing]                          #   and tool RESULTS are scanned for injection (use in host config)",
      "                     [--guard-secrets]                                     #   block reuse of labelled credentials from prior responses in this session",
      "  pkgxray triage <lockfile> [--include-safe] [--auto allow|block]          # interactive allow/block walkthrough",
      "  pkgxray triage --resume                                                  #   resume interrupted triage",
      "  pkgxray mcp-server                                                        # run pkgxray ITSELF as a stdio MCP server (for MCP hosts /",
      "                     # the MCP Registry entry: `npx -y pkgxray mcp-server`)  #   exposes audit/guard/lockfile tools. cf. `mcp` above, which audits.",
      "  pkgxray serve-mcp                                                        # alias for mcp-server (run the local stdio MCP server)",
      "  pkgxray --version",
      "",
      "Evidence JSON fields:",
      "  packageName, npmMetadata, githubMetadata, webPresence, sourceFiles",
      ""
    ].join("\n")
  );
}

async function main() {
  // Subcommands with their own CLIs, and the stdio MCP server, are dispatched
  // before parseArgs so none of the audit machinery runs for them.
  if (process.argv[2] === "scan") {
    await require("./scan-surface").main(process.argv.slice(3));
    return;
  }
  if (process.argv[2] === "bundle") {
    await require("./bundle").main(process.argv.slice(3));
    return;
  }
  if (process.argv[2] === "compose") {
    await require("./compose").main(process.argv.slice(3));
    return;
  }
  // `pkgxray mcp-server` runs THIS package as a stdio MCP server — the same
  // server the `pkgxray-mcp` bin exposes — so MCP hosts can launch it with
  // `npx -y pkgxray mcp-server` (the registry entry) without a separate
  // package. Distinct from `pkgxray mcp <target>`, which AUDITS another server.
  if (process.argv[2] === "mcp-server") {
    if (process.argv.includes("--help") || process.argv.includes("-h")) {
      process.stderr.write(
        "Usage: pkgxray mcp-server   # run pkgxray as a stdio MCP server (for MCP hosts)\n"
      );
      return;
    }
    require("./mcp-server.js").startStdioServer();
    return;
  }

  const options = parseArgs(process.argv.slice(2));
  // These two answer before --help is considered.
  if (options.command === "version") {
    process.stdout.write(`${PACKAGE_VERSION}\n`);
    return;
  }
  if (options.command === "serveMcp") {
    require("./mcp-server").attachStdin();
    return;
  }
  if (options.help) {
    printUsage();
    return;
  }
  const unconfigured = UNCONFIGURED_COMMANDS.get(options.command);
  if (unconfigured) {
    await unconfigured(options);
    return;
  }

  if (require("../src/jev-integration").reviewOptions(options).mode === "live") process.stderr.write("pkgxray: Jev sends sampled source excerpts and file names to TypeSafe.\n");

  // Load the shared policy once, at startup, for every surface. A CLI
  // `--policy` flag is the highest-precedence override (it wins over the file
  // and env). Every warning is printed LOUD to stderr — a loosening or a
  // misconfig must never be silent.
  // Runtime proxy modes (strict/balanced/permissive) are a separate policy
  // vocabulary from package approval (safe-only/allow-review). Do not validate
  // a runtime mode as a package policy or overwrite it with the package default.
  const runtimeProxy = options.command === "mcpProxy";
  const { config, warnings } = cfg.loadConfig({
    cwd: options.command === "install" ? require("node:path").resolve(options.project) : process.cwd(),
    overrides: options.policy && !runtimeProxy ? { policy: options.policy } : {}
  });
  for (const warning of warnings) {
    process.stderr.write(`pkgxray: ${warning}\n`);
  }
  // Keep the existing --policy semantics working downstream (guardExtension,
  // decisionForReport) by carrying the effective policy back onto options.
  if (!runtimeProxy) options.policy = config.policy;
  // Config supplies enablement AND tuning ({maxDistance,minLen}) for the opt-in
  // typosquat heuristic; it wins over the bare --typosquat flag so file-configured
  // tuning is always honored. The flag alone (config disabled) still enables with
  // defaults via options.typosquat = true set during arg parsing.
  if (config.typosquat) options.typosquat = config.typosquat;

  await (CONFIGURED_COMMANDS.get(options.command) || CONFIGURED_COMMANDS.get("audit"))(options, config);
}

// Only auto-run when invoked as the CLI. When required by a test, the exported
// functions are used instead so behavior can be driven in-process.
if (require.main === module) {
  try {
    main().catch((error) => {
      process.stderr.write(`pkgxray: ${error.message}\n`);
      process.exitCode = 1;
    });
  } catch (error) {
    process.stderr.write(`pkgxray: ${error.message}\n`);
    process.exitCode = 1;
  }
}

module.exports = { main, parseArgs, promoteVerdict };

"use strict";
const { SURFACES, scanLocalSurface } = require("../src/surface-scans");
const { renderSurfaceMarkdown } = require("./cli/semantic-coverage");
const { renderJevReview } = require("../src/jev-review");
async function main(argv = process.argv.slice(2)) {
  if (argv.includes("--help") || argv.includes("-h")) {
    process.stdout.write("Usage: pkgxray scan <actions|skills|rust-go|vsix> <local-path> [--format json|markdown] [--no-vulnerability-check] [--verify-artifacts] [--inspect-large-entrypoints] [--inspect-large-input-flows] [--baseline before.vsix] [--jev-review-dry-run|--jev-review]\nExperimental static scans; incomplete behavior remains REVIEW. Jev is optional and advisory.\n");
    return;
  }
  const [surface, targetPath, ...args] = argv;
  if (!SURFACES.includes(surface) || !targetPath || targetPath.startsWith("--")) throw new Error("scan requires actions, skills, rust-go or vsix and a local path");
  let format = "markdown";
  const options = {};
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--format") { format = args[++i]; if (!["json", "markdown"].includes(format)) throw new Error("--format requires json or markdown"); }
    else if (args[i] === "--jev-review") { if (options.jevReview !== "preview") options.jevReview = "live"; }
    else if (args[i] === "--jev-review-dry-run") options.jevReview = "preview";
    else if (args[i] === "--no-vulnerability-check") options.vulnerabilityCheck = false;
    else if (args[i] === "--verify-artifacts") {
      if (surface !== "rust-go") throw new Error("--verify-artifacts requires rust-go");
      options.verifyArtifacts = true;
    } else if (args[i] === "--inspect-large-entrypoints") {
      if (surface !== "actions") throw new Error("--inspect-large-entrypoints requires actions");
      options.inspectLargeEntrypoints = true;
    } else if (args[i] === "--inspect-large-input-flows") {
      if (surface !== "actions") throw new Error("--inspect-large-input-flows requires actions");
      options.inspectLargeInputFlows = true;
    } else if (args[i] === "--baseline") {
      options.baselinePath = args[++i];
      if (surface !== "vsix" || !options.baselinePath || options.baselinePath.startsWith("--")) throw new Error("--baseline requires vsix and a baseline archive path");
    }
    else throw new Error(`Unknown scan argument: ${args[i]}`);
  }
  if (surface === "vsix" && !options.baselinePath) throw new Error("vsix requires --baseline before.vsix");
  if (options.jevReview === "live") process.stderr.write("pkgxray: Jev review sends sampled source excerpts and file names to TypeSafe; advisory only.\n");
  let result;
  try { result = await scanLocalSurface(surface, targetPath, options); }
  catch (error) {
    result = { schemaVersion: 1, surface, scanError: error.message, decision: "review",
      report: { verdict: "review", findings: [], bands: [] },
      assessment: { authorization: { allowed: false, reason: "scan-incomplete" } } };
  }
  if (format === "json") process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  else if (result.scanError) process.stderr.write(`Scan requires REVIEW: ${result.scanError}\n`);
  else process.stdout.write(renderSurfaceMarkdown(result) + (result.jevReview ? renderJevReview(result.jevReview) : "") + "\n");
  process.exitCode = result.report.verdict === "block" ? 2 : 3;
}
if (require.main === module) main().catch(error => { process.stderr.write(`${error.message}\n`); process.exitCode = 1; });
module.exports = { main };

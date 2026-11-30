"use strict";

const SURFACES = Object.freeze(["actions", "skills", "rust-go", "vsix"]);
async function scanLocalSurface(surface, targetPath, options = {}) {
  options.signal?.throwIfAborted();
  if (!SURFACES.includes(surface)) throw new Error("surface must be actions, skills, rust-go or vsix");
  if (options.verifyArtifacts !== undefined && typeof options.verifyArtifacts !== "boolean") throw new Error("verifyArtifacts must be a boolean");
  if (options.verifyArtifacts === true && surface !== "rust-go") throw new Error("verifyArtifacts is supported only for rust-go");
  if (options.inspectLargeEntrypoints !== undefined && typeof options.inspectLargeEntrypoints !== "boolean") throw new Error("inspectLargeEntrypoints must be a boolean");
  if (options.inspectLargeEntrypoints === true && surface !== "actions") throw new Error("inspectLargeEntrypoints is supported only for actions");
  if (options.baselinePath !== undefined && surface !== "vsix") throw new Error("baselinePath is supported only for vsix");
  targetPath = await require("node:fs/promises").realpath(require("node:path").resolve(targetPath));
  if (surface === "vsix") {
    if (typeof options.baselinePath !== "string" || !options.baselinePath) throw new Error("vsix requires a baselinePath");
    options = { ...options, baselinePath: await require("node:fs/promises").realpath(require("node:path").resolve(options.baselinePath)) };
  }
  let result;
  // Lazy loading keeps unrelated startup paths and the browser bundle intact.
  if (surface === "actions") result = await require("./actions-scan").scanGithubActions(targetPath, options);
  else if (surface === "skills") result = await require("./skills-scan").scanAgentSkills(targetPath, options);
  else if (surface === "rust-go") result = await require("./rust-go-scan").scanRustGo(targetPath, options);
  else if (surface === "vsix") result = await require("./vsix-scan").scanVsixUpdate(options.baselinePath, targetPath, options);
  else throw new Error("surface must be actions, skills, rust-go or vsix");
  options.signal?.throwIfAborted();
  return { ...result, surface, decision: result.report.verdict === "block" ? "block" : "review",
    allowed: false, installationApproval: false, assessment: { ...result.assessment,
      installationAuthorized: false, authorization: require("./approval-policy").authorizationFor(result.report, { sourceCoverage: result.sourceCoverage }) } };
}

function publicSurfaceResult(result) {
  const { sourceFiles, jevReview, ...safe } = result;
  return require("./source-redaction").redactSourceExcerpts({ ...safe, sourceEvidence: { contentReturned: false, fileCount: Object.keys(sourceFiles || {}).length },
    ...(jevReview ? { jevReview: require("./jev-review").publicJevReview(jevReview) } : {}) });
}
module.exports = { SURFACES, scanLocalSurface, publicSurfaceResult };

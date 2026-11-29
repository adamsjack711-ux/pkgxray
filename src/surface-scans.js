"use strict";

const SURFACES = Object.freeze(["actions", "skills", "rust-go"]);
async function scanLocalSurface(surface, targetPath, options = {}) {
  options.signal?.throwIfAborted();
  if (!SURFACES.includes(surface)) throw new Error("surface must be actions, skills or rust-go");
  targetPath = await require("node:fs/promises").realpath(require("node:path").resolve(targetPath));
  let result;
  // Lazy loading keeps unrelated startup paths and the browser bundle intact.
  if (surface === "actions") result = await require("./actions-scan").scanGithubActions(targetPath, options);
  else if (surface === "skills") result = await require("./skills-scan").scanAgentSkills(targetPath, options);
  else if (surface === "rust-go") result = await require("./rust-go-scan").scanRustGo(targetPath, options);
  else throw new Error("surface must be actions, skills or rust-go");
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

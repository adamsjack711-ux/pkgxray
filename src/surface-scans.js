"use strict";

const fs = require("node:fs/promises");
const path = require("node:path");
const SURFACES = Object.freeze(["actions", "skills", "rust-go", "vsix"]);
async function canonicalInput(value, expected) {
  if (expected !== undefined && (typeof expected !== "string" || !path.isAbsolute(expected) || path.resolve(expected) !== expected)) throw new Error("Invalid canonical source constraint");
  const canonical = await fs.realpath(path.resolve(value));
  if (expected !== undefined && canonical !== expected) throw new Error("Authorized source path changed before collection");
  return canonical;
}
async function scanLocalSurface(surface, targetPath, options = {}) {
  options.signal?.throwIfAborted();
  if (!SURFACES.includes(surface)) throw new Error("surface must be actions, skills, rust-go or vsix");
  if(options.sourceContext!==undefined&&surface!=="actions")throw new Error("sourceContext is supported only for actions");
  if(options.sourceContext!==undefined&&!["workspace","action-repository"].includes(options.sourceContext))throw new Error("Actions sourceContext must be workspace or action-repository");
  if ((options.expectedGitRevision !== undefined || options.gitObjectProof !== undefined || options.expectedActionGitRevision !== undefined || options.actionGitObjectProof !== undefined) && surface !== "actions") throw new Error("Git object source verification is supported only for actions");
  if (options.verifyArtifacts !== undefined && typeof options.verifyArtifacts !== "boolean") throw new Error("verifyArtifacts must be a boolean");
  if (options.verifyArtifacts === true && surface !== "rust-go") throw new Error("verifyArtifacts is supported only for rust-go");
  if (options.inspectLargeInputFlows !== undefined && typeof options.inspectLargeInputFlows !== "boolean") throw new Error("inspectLargeInputFlows must be a boolean");
  if (options.inspectLargeInputFlows === true && surface !== "actions") throw new Error("inspectLargeInputFlows is supported only for actions");
  if (options.inspectLargeEntrypoints !== undefined && typeof options.inspectLargeEntrypoints !== "boolean") throw new Error("inspectLargeEntrypoints must be a boolean");
  if (options.inspectLargeEntrypoints === true && surface !== "actions") throw new Error("inspectLargeEntrypoints is supported only for actions");
  if (options.baselinePath !== undefined && surface !== "vsix") throw new Error("baselinePath is supported only for vsix");
  targetPath = await canonicalInput(targetPath, options.expectedTargetPath);
  const stat = await fs.lstat(targetPath);
  if (!stat.isFile() && !stat.isDirectory()) throw new Error("Source target changed or is not a regular file or directory");
  options = { ...options, expectedTargetPath: targetPath, expectedRootPath: stat.isDirectory() ? targetPath : path.dirname(targetPath) };
  if (surface === "vsix") {
    if (typeof options.baselinePath !== "string" || !options.baselinePath) throw new Error("vsix requires a baselinePath");
    const baselinePath = await canonicalInput(options.baselinePath, options.expectedBaselinePath);
    options = { ...options, baselinePath, expectedBaselinePath: baselinePath };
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
  const projectCargo=coverage=>{
    if(!coverage||typeof coverage!=="object"||!Object.hasOwn(coverage,"cargoBuildReferences")&&!Object.hasOwn(coverage,"cargoSourceRoles")&&!Object.hasOwn(coverage,"sensitivePathsExcluded"))return coverage;
    const {cargoBuildReferences,cargoSourceRoles,...rest}=coverage;
    const projected=require("./cargo-source-references").publicCargoBuildReferences(cargoBuildReferences);
    const roles=require("./cargo-source-roles").publicCargoSourceRoles(cargoSourceRoles);
    return {...rest,...(Object.hasOwn(coverage,"sensitivePathsExcluded")?{sensitivePathsExcluded:Number.isSafeInteger(coverage.sensitivePathsExcluded)&&coverage.sensitivePathsExcluded>=0?coverage.sensitivePathsExcluded:null}:{}),...(projected?{cargoBuildReferences:projected}:{}),...(roles?{cargoSourceRoles:roles}:{})};
  };
  safe.sourceCoverage=projectCargo(safe.sourceCoverage);
  if(safe.sourceCoverage&&typeof safe.sourceCoverage==="object"&&Object.hasOwn(safe.sourceCoverage,"pinnedActionArtifact")) {
    const {pinnedActionArtifact,...coverage}=safe.sourceCoverage;
    const projected=require("./actions-artifact").publicPinnedActionArtifact(pinnedActionArtifact);
    safe.sourceCoverage={...coverage,...(projected?{pinnedActionArtifact:projected}:{})};
  }
  if(safe.sourceCoverage&&typeof safe.sourceCoverage==="object"&&Object.hasOwn(safe.sourceCoverage,"workflowSecretFlows")) {
    const {workflowSecretFlows,...coverage}=safe.sourceCoverage;
    const projected=require("./actions-workflow-secret-flows").publicWorkflowSecretFlowCoverage(workflowSecretFlows);
    safe.sourceCoverage={...coverage,...(projected?{workflowSecretFlows:projected}:{})};
  }
  if(safe.sourceCoverage&&typeof safe.sourceCoverage==="object"&&Object.hasOwn(safe.sourceCoverage,"workflowFlows")) {
    const {workflowFlows,...coverage}=safe.sourceCoverage;
    const projected=require("./actions-workflow-flows").publicWorkflowFlowCoverage(workflowFlows);
    safe.sourceCoverage={...coverage,...(projected?{workflowFlows:projected}:{})};
  }
  if(safe.sourceCoverage&&typeof safe.sourceCoverage==="object"&&Object.hasOwn(safe.sourceCoverage,"actionInputIntegrity")) {
    const {actionInputIntegrity,...coverage}=safe.sourceCoverage;
    const projected=require("./actions-input-bindings").publicActionInputIntegrity(actionInputIntegrity);
    safe.sourceCoverage={...coverage,...(projected?{actionInputIntegrity:projected}:{})};
  }
  if(safe.sourceCoverage&&typeof safe.sourceCoverage==="object"&&Object.hasOwn(safe.sourceCoverage,"actionInputFlows")) {
    const {actionInputFlows,...coverage}=safe.sourceCoverage;
    const projected=require("./actions-input-flows").publicActionInputFlowCoverage(actionInputFlows);
    safe.sourceCoverage={...coverage,...(projected?{actionInputFlows:projected}:{})};
  }
  if(safe.sourceCoverage&&typeof safe.sourceCoverage==="object"&&Object.hasOwn(safe.sourceCoverage,"largeInputFlows")) {
    const {largeInputFlows,...coverage}=safe.sourceCoverage;
    const projected=require("./actions-large-input-flows").publicLargeInputFlowCoverage(largeInputFlows);
    safe.sourceCoverage={...coverage,...(projected?{largeInputFlows:projected}:{})};
  }
  if(Array.isArray(safe.sourceCoverage?.localReferences)) {
    const allowedAnalysis=new Set(["pending-large-worker","large-static-heuristics","collected-for-large-input-analysis"]);
    safe.sourceCoverage={...safe.sourceCoverage,localReferences:safe.sourceCoverage.localReferences.filter(ref=>ref&&typeof ref==="object"&&!Array.isArray(ref)).map(ref=>{
      const {analysis,...rest}=ref;return {...rest,...(allowedAnalysis.has(analysis)?{analysis}:{})};
    })};
  }
  const actionsContext=safe.sourceCoverage&&typeof safe.sourceCoverage==="object"&&["sourceContext","workspaceRelativeReferencesUnresolved","sourceLimits"].some(key=>Object.hasOwn(safe.sourceCoverage,key))?require("./actions-scan").publicActionsContextCoverage(safe.sourceCoverage):undefined;
  if(actionsContext)safe.sourceCoverage={...safe.sourceCoverage,...actionsContext};
  if(safe.sourceCoverage&&typeof safe.sourceCoverage==="object"&&Object.hasOwn(safe.sourceCoverage,"gitObjectIntegrity")) {
    const {gitObjectIntegrity,...coverage}=safe.sourceCoverage;
    const projected=require("./git-object-proof").publicGitObjectIntegrity(gitObjectIntegrity);
    safe.sourceCoverage={...coverage,...(projected?{gitObjectIntegrity:projected}:{})};
  }
  if(safe.sourceCoverage&&typeof safe.sourceCoverage==="object"&&Object.hasOwn(safe.sourceCoverage,"shellStages")) {
    const {shellStages,...coverage}=safe.sourceCoverage;
    const projected=require("./shell-stage-signals").publicShellStageCoverage(shellStages);
    safe.sourceCoverage={...coverage,...(projected?{shellStages:projected}:{})};
  }
  if(Array.isArray(safe.artifacts))safe.artifacts=safe.artifacts.map(artifact=>({...artifact,sourceCoverage:projectCargo(artifact.sourceCoverage)}));
  if(safe.sourceCoverage&&typeof safe.sourceCoverage==="object"&&Object.hasOwn(safe.sourceCoverage,"goSourceSignals")) {
    const {goSourceSignals,...coverage}=safe.sourceCoverage;
    const projected=require("./go-source-signals").publicGoSourceCoverage(goSourceSignals);
    safe.sourceCoverage={...coverage,...(projected?{goSourceSignals:projected}:{})};
  }
  if(safe.sourceCoverage&&typeof safe.sourceCoverage==="object"&&Object.hasOwn(safe.sourceCoverage,"rustSourceSignals")) {
    const {rustSourceSignals,...coverage}=safe.sourceCoverage;
    const projected=require("./rust-source-signals").publicRustSourceCoverage(rustSourceSignals);
    safe.sourceCoverage={...coverage,...(projected?{rustSourceSignals:projected}:{})};
  }
  return require("./source-redaction").redactSourceExcerpts({ ...safe, sourceEvidence: { contentReturned: false, fileCount: Object.keys(sourceFiles || {}).length },
    ...(jevReview ? { jevReview: require("./jev-review").publicJevReview(jevReview) } : {}) });
}
module.exports = { SURFACES, scanLocalSurface, publicSurfaceResult };

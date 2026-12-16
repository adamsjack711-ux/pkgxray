'use strict';
// Metadata consistency only. The published pin requires separate reviewed
// publication evidence; this pure checker never contacts a registry.
const PUBLISHED_PIN_FILES = Object.freeze([
  'README.md', 'docs/reference.md', 'website/index.html',
  '.github/workflows/pkgxray-audit.yml', 'docs/integrations/coding-agents.md',
  'docs/integrations/github-actions.md', 'docs/mcp.md', 'examples/hookshot/README.md'
]);
const PUBLISHED_TEMPLATE_FILES = Object.freeze(['.github/ISSUE_TEMPLATE/bug_report.yml', '.github/ISSUE_TEMPLATE/incorrect_verdict.yml']);
function exactVersion(value) { return typeof value === 'string' && /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/.test(value) && value.split('.').every(n => Number.isSafeInteger(Number(n))); }
function compare(a,b) { const x=a.split('.').map(Number),y=b.split('.').map(Number); for(let i=0;i<3;i++)if(x[i]!==y[i])return x[i]-y[i];return 0; }
function validateReleaseVersions({ pkg, server, service, serviceLock, texts }) {
  const failures=[];
  if(pkg?.name!=='pkgxray'||!exactVersion(pkg?.version))return ['package candidate version must be an exact numeric semver'];
  const candidate=pkg.version,published=service?.publishedCliVersion;
  if(service?.name!=='@pkgxray/public-mcp'||service.private!==true||service.type!=='module'||service.version!==candidate||!exactVersion(published)||compare(published,candidate)>0)failures.push('public MCP candidate version/published CLI pin schema is inconsistent');
  if(serviceLock?.name!==service?.name||serviceLock.version!==candidate||serviceLock.packages?.['']?.version!==candidate)failures.push('public MCP lockfile candidate version is inconsistent');
  const parts=candidate.split('.').map(Number),nextPatch=`${parts[0]}.${parts[1]}.${parts[2]+1}`;
  const registryRevision=new RegExp(`^${nextPatch.replaceAll('.','\\.')}-registry\\.[1-9]\\d*$`);
  if(server?.name!=='io.github.adamsjack711-ux/pkgxray'||(server.version!==candidate&&!registryRevision.test(server.version))||!Array.isArray(server.packages)||server.packages.length!==1||server.packages[0].registryType!=='npm'||server.packages[0].identifier!=='pkgxray'||server.packages[0].version!==candidate)failures.push('package and Registry candidate versions/schema are inconsistent');
  if(!exactVersion(published))return failures;
  for(const file of [...PUBLISHED_PIN_FILES,...PUBLISHED_TEMPLATE_FILES]){
    const text=texts?.[file];if(typeof text!=='string'){failures.push(`${file} is missing from published-version checks`);continue;}
    const versions=[...text.matchAll(/pkgxray@(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)/g)].map(m=>m[1]);
    versions.push(...[...text.matchAll(/(?:PKGXRAY_VERSION|pkgxray-version):\s*["']?(\d+\.\d+\.\d+)/g)].map(m=>m[1]));
    if(PUBLISHED_TEMPLATE_FILES.includes(file))versions.push(...[...text.matchAll(/placeholder:\s*(\d+\.\d+\.\d+)/g)].map(m=>m[1]));
    if(file==='.github/workflows/pkgxray-audit.yml'){
      versions.push(...[...text.matchAll(/default:\s*["']?(\d+\.\d+\.\d+)/g)].map(m=>m[1]));
      versions.push(...[...text.matchAll(/inputs\.pkgxray-version\s*\|\|\s*['"](\d+\.\d+\.\d+)['"]/g)].map(m=>m[1]));
    }
    if(versions.some(v=>v!==published))failures.push(`${file} must pin the verified published CLI, independently of the candidate version`);
  }
  return failures;
}
module.exports={validateReleaseVersions,exactVersion,PUBLISHED_PIN_FILES,PUBLISHED_TEMPLATE_FILES};

Verdict: **SAFE**
Grade: **A+** (98/100)

No high- or medium-risk indicators were found in the provided evidence.

Package: `registry-url-min`

Notes:
- **INFO credential-access** — Reads a path to a credential / wallet / key store near a filesystem read. (`index.js`)
- **INFO missing-metadata** — Provenance metadata (npm registry / GitHub) absent or weak; cross-checks skipped. (`NPM_METADATA`, `GITHUB_METADATA`)

Parameter grades:
- `installHooks`: A+ (100/100, weight 10%)
- `codeExecution`: A+ (100/100, weight 15%)
- `dataAccess`: A (95/100, weight 15%)
- `networkExposure`: A+ (100/100, weight 15%)
- `persistence`: A+ (100/100, weight 10%)
- `obfuscation`: A+ (100/100, weight 10%)
- `knownVulnerabilities`: A+ (100/100, weight 15%)
- `provenance`: A- (90/100, weight 10%)
- `injectionResistance`: A+ (100/100, weight 10%)
- `evidenceCompleteness`: A- (90/100, weight 5%)

Findings:
- **INFO - missing-metadata** in `GITHUB_METADATA`: Supply-chain reputation and repository consistency could not be checked.
  Evidence: `GITHUB_METADATA was not provided.`
- **INFO - credential-access** in `index.js`: Reads .npmrc but only references the registry URL — no auth token/password field and no network sink in the file, so this is a registry-resolver read, surfaced for awareness rather than blocked.
  Evidence: `mport {parse} from 'ini'; export default function registryUrl(scope){ const p=findUpSync('.npmrc'); if(!p) return 'https://registry.npmjs.org/'; const r=parse(readFileSync(p,'ut`
- **INFO - missing-metadata** in `NPM_METADATA`: Supply-chain reputation and repository consistency could not be checked.
  Evidence: `NPM_METADATA was not provided.`

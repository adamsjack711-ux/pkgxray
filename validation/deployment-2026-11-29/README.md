# Website and public MCP deployment — 2026-11-29

User-authorized production deployment of the website and hosted MCP after npm 1.5.0 publication.

## Production identities

- Scanner/service code: main `bc1e16ac3b2cbbf012cc0439ed02adb8c251510b`; deployed Worker **`c9944ed7-19ce-4306-9295-fbdc32523ac3`**. Previous Worker: `a98a1389-8eaa-4a44-9c9c-c30ff09e5d52` (1.3.0). Current health and initialization report **1.5.0**, recommend verified npm **1.5.0**, and expose only the existing two static tools. Execution remains disabled.
- Website runtime/content from the same main, with deployment-only HTML protection and hero script cache invalidation through **`032a9ea6920435bca94cbd7e39769d8e2e788ec7`**. Deploy mirror main **`2da5d1dbd561f6548a1312ed5213fb60de6236c4`**, synchronized from canonical `website/`.
- Production Pages deployment **`f2973da9-c6a1-4032-9828-d44fe26463fb`**: <https://f2973da9.pkgxray.pages.dev>. Custom domains: <https://pkgxray.ca/> and <https://www.pkgxray.ca/>.
- Pages automatic Git build now runs `node prepare-deploy.mjs _site`, output `_site`. The manual path uses the same staging helper. No automatic deployment was disabled.
- npm remains **1.5.0**, archive/release evidence in [RELEASE-1.5.md](../npm-bundle-v2/RELEASE-1.5.md). The deployed scanner source includes subsequent reviewed main fixes; its version alone is not a claim that its exact source equals the immutable npm archive.
- Live MCP Registry lookup confirmed listing **1.3.0** (published 2026-11-24). `server.json` is prepared for 1.5.0; no Registry submission was performed. Documentation now distinguishes that actual listing from npm and hosted versions.

## Checks and observed results

| Check | Passed / total | Failures | Skips |
| --- | --- | --- | --- |
| General test suite at deployment base | 1223 / 1228 | 0 | 5 existing optional/platform tests |
| Website, scanner, frozen stats, deployment staging | 33 / 33 | 0 | 0 |
| Hosted service unit tests | 23 / 23 | 0 | 0 |
| Local real HTTP integration | 12 / 12 | 0 | 0; external metadata deliberately outside this local suite |
| Production live MCP + website smoke, metadata enabled | 15 / 15 | 0 | 0 |
| Served file checks on deployment URL and both custom domains | 30 / 30 | 0 | 0 |

Lint, website validation (8 pages, four calibration runs), engine/browser parity, Worker types and dry-run build passed. [Raw live MCP checks](mcp-live.json), [health](mcp-health.json), [Pages build/deployment state](pages.json), and [per-file results](website-live-final.json) are retained. The file verifier permits only exact bytes or removal/addition of the documented `email_off` comments for HTML; all other differences fail. It rejects injected email-decoder scripts.

## Failures found and corrected

The initial custom-domain file check found Cloudflare email obfuscation changing npm `package@version` text in calibration HTML and injecting a decoder script. [Initial raw results](website-live-initial.json) are retained. Deployment URLs had exact source bytes; custom-domain transforms and an older cached hero script accounted for the differences. Adding exclusion comments to a staged copy fixed the transform without editing frozen historical pages or data. The new staging regression verifies unchanged historical source, only the intended HTML comments, exclusion of Git/dependency state and refusal to overwrite a nonempty release directory.

A first manual corrected upload was superseded by the mirror's automatic unprocessed Git deployment. The Pages build configuration now uses the same helper; the final **automatic** deployment above passed all 30 live file checks. The homepage references the hero script using its current digest query so cached prior renderers are not reused.

Existing edits in the original pkgxray worktrees and original website mirror were preserved. The work was isolated in `pkgxray-web-mcp-deploy` and `pkgxray-site-deploy`. No real submitted secrets or live Jev requests were used. Jev remains opt-in advisory; offline bundles remain local and no account/proxy requirement was introduced.

## Reproduction and operations

From the canonical repository root:

```sh
npm test
npm run lint
npm run validate:website
node --test website/check-home.mjs website/test/*.test.mjs
node validation/deployment-2026-11-29/verify-website.mjs
cd services/public-mcp
npm ci --ignore-scripts
npm test
npm run types
npm run dry-run
npm run test:integration
npm run test:live
```

Manual deployment uses an empty staging directory:

```sh
node website/prepare-deploy.mjs /tmp/pkgxray-site-next-release
# From that directory, using the operator's authenticated Wrangler:
# wrangler pages deploy . --project-name=pkgxray --branch=main
# Hosted Worker (from services/public-mcp): npm run deploy
```

Future mirror pushes build the staged output automatically. Roll back the Worker with `wrangler rollback a98a1389-8eaa-4a44-9c9c-c30ff09e5d52` only if the older scanner is intentionally desired; Pages previous versions remain available in the dashboard. Do not infer package harmlessness, install approval, host-wide enforcement or Socket parity from availability checks.

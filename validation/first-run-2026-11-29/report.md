# 100-package first-run snapshot — 2026-11-29

**11 SAFE · 87 REVIEW · 2 BLOCK · 0 errors**, out of 100 attempted scans.

This is the first 100 names from the committed 2019 most-depended-upon ranking, resolved to current npm versions during the scan. It is not today’s top 100 by downloads, and popular packages are not assumed harmless. Scoring is from the 1.4.0 local engine; the coverage-summary wording was updated during the run without changing verdict logic. Dependencies were not requested.

The legacy runner did not retain resolved artifact hashes or complete coverage citations. Treat this as a first-impression snapshot, not reproducible exact-artifact evidence or an accuracy estimate. All results, including timeouts and BLOCKs, remain visible.

| Package | Verdict | Main reasons |
| --- | --- | --- |
| `@angular/common` | REVIEW | unresolved-runtime-execution, flow-analysis-gap, incomplete-source-scan |
| `@angular/compiler` | REVIEW | flow-analysis-gap, code-execution, unresolved-runtime-execution, incomplete-source-scan |
| `@angular/core` | REVIEW | flow-analysis-gap, incomplete-source-scan |
| `@angular/forms` | REVIEW | flow-analysis-gap |
| `@angular/http` | REVIEW | flow-analysis-gap |
| `@angular/platform-browser` | REVIEW | flow-analysis-gap |
| `@angular/platform-browser-dynamic` | REVIEW | flow-analysis-gap |
| `@angular/router` | REVIEW | flow-analysis-gap |
| `@babel/core` | REVIEW | flow-analysis-gap, unresolved-runtime-execution, incomplete-source-scan |
| `@babel/runtime` | REVIEW | flow-analysis-gap |
| `@types/node` | REVIEW | lonely-maintainer |
| `async` | REVIEW | flow-analysis-gap |
| `autoprefixer` | REVIEW | flow-analysis-gap, lonely-maintainer, incomplete-source-scan |
| `aws-sdk` | BLOCK | known-vulnerability, github-archived, incomplete-source-scan |
| `axios` | REVIEW | flow-analysis-gap, lonely-maintainer, install-hook, incomplete-source-scan |
| `babel-core` | REVIEW | flow-analysis-gap, code-execution, unresolved-runtime-execution, incomplete-source-scan |
| `babel-eslint` | REVIEW | github-archived, flow-analysis-gap, unresolved-runtime-execution, incomplete-source-scan |
| `babel-loader` | REVIEW | flow-analysis-gap, unresolved-runtime-execution, incomplete-source-scan |
| `babel-polyfill` | REVIEW | flow-analysis-gap, code-execution, npm-vs-github-divergence |
| `babel-preset-es2015` | REVIEW | npm-vs-github-divergence |
| `babel-runtime` | SAFE | No medium/high findings |
| `bluebird` | REVIEW | code-execution, flow-analysis-gap, network-exfil-or-loader, unresolved-runtime-execution, lonely-maintainer, incomplete-source-scan |
| `body-parser` | SAFE | No medium/high findings |
| `bootstrap` | REVIEW | flow-analysis-gap |
| `chai` | REVIEW | flow-analysis-gap, lonely-maintainer, npm-vs-github-divergence |
| `chalk` | REVIEW | lonely-maintainer, incomplete-source-scan, flow-analysis-gap |
| `cheerio` | REVIEW | flow-analysis-gap, install-hook |
| `classnames` | SAFE | No medium/high findings |
| `coffee-script` | REVIEW | unresolved-runtime-execution, code-execution, flow-analysis-gap, credential-export, incomplete-source-scan |
| `colors` | SAFE | No medium/high findings |
| `commander` | REVIEW | flow-analysis-gap, unresolved-runtime-execution, incomplete-source-scan |
| `core-js` | REVIEW | flow-analysis-gap, unresolved-runtime-execution, network-exfil-or-loader, lonely-maintainer, npm-vs-github-divergence, install-hook |
| `css-loader` | REVIEW | flow-analysis-gap, github-archived, install-hook |
| `debug` | SAFE | No medium/high findings |
| `dotenv` | REVIEW | flow-analysis-gap, install-hook, incomplete-source-scan |
| `ejs` | REVIEW | flow-analysis-gap, npm-vs-github-divergence, incomplete-source-scan |
| `ember-cli-babel` | REVIEW | flow-analysis-gap, unresolved-runtime-execution, incomplete-source-scan |
| `eslint` | REVIEW | flow-analysis-gap, unresolved-runtime-execution, code-execution, incomplete-source-scan |
| `eslint-plugin-import` | REVIEW | flow-analysis-gap, incomplete-source-scan |
| `eslint-plugin-react` | REVIEW | flow-analysis-gap, unresolved-runtime-execution, install-hook, incomplete-source-scan |
| `express` | REVIEW | unresolved-runtime-execution, incomplete-source-scan |
| `file-loader` | REVIEW | flow-analysis-gap, github-archived, install-hook |
| `fs-extra` | SAFE | No medium/high findings |
| `glob` | REVIEW | flow-analysis-gap, lonely-maintainer, install-hook, unresolved-runtime-execution, incomplete-source-scan |
| `gulp` | SAFE | No medium/high findings |
| `gulp-util` | REVIEW | github-archived |
| `handlebars` | REVIEW | flow-analysis-gap, npm-vs-github-divergence |
| `html-webpack-plugin` | REVIEW | flow-analysis-gap, unresolved-runtime-execution, install-hook, incomplete-source-scan |
| `inquirer` | REVIEW | flow-analysis-gap |
| `jest` | SAFE | No medium/high findings |
| `jquery` | REVIEW | flow-analysis-gap, npm-vs-github-divergence |
| `js-yaml` | REVIEW | flow-analysis-gap, lonely-maintainer, install-hook, incomplete-source-scan |
| `lodash` | REVIEW | flow-analysis-gap, incomplete-source-scan |
| `minimist` | REVIEW | flow-analysis-gap, install-hook, incomplete-source-scan |
| `mkdirp` | REVIEW | flow-analysis-gap, lonely-maintainer, install-hook |
| `mocha` | REVIEW | flow-analysis-gap, unresolved-runtime-execution, environment-access, code-execution, npm-vs-github-divergence, incomplete-source-scan |
| `moment` | REVIEW | flow-analysis-gap, hidden-unicode, structural-obfuscation, unresolved-runtime-execution, incomplete-source-scan |
| `mongodb` | REVIEW | flow-analysis-gap, cloud-metadata-access, install-hook, incomplete-source-scan |
| `mongoose` | REVIEW | flow-analysis-gap, unresolved-runtime-execution, incomplete-source-scan |
| `node-fetch` | REVIEW | flow-analysis-gap |
| `node-sass` | REVIEW | flow-analysis-gap, unresolved-runtime-execution, github-archived, install-hook, incomplete-source-scan, environment-access |
| `object-assign` | SAFE | No medium/high findings |
| `ora` | REVIEW | flow-analysis-gap, lonely-maintainer |
| `path` | REVIEW | npm-vs-github-divergence |
| `postcss-loader` | REVIEW | flow-analysis-gap, unresolved-runtime-execution, install-hook, incomplete-source-scan |
| `prop-types` | REVIEW | github-archived, npm-vs-github-divergence, unresolved-runtime-execution, incomplete-source-scan |
| `q` | REVIEW | github-archived, flow-analysis-gap |
| `ramda` | REVIEW | unresolved-runtime-execution, flow-analysis-gap, install-hook, incomplete-source-scan |
| `react` | REVIEW | flow-analysis-gap |
| `react-dom` | REVIEW | flow-analysis-gap, unresolved-runtime-execution, incomplete-source-scan |
| `react-redux` | REVIEW | flow-analysis-gap, install-hook |
| `redis` | REVIEW | flow-analysis-gap |
| `redux` | REVIEW | flow-analysis-gap, install-hook |
| `request` | BLOCK | known-vulnerability, incomplete-source-scan |
| `request-promise` | SAFE | No medium/high findings |
| `rimraf` | REVIEW | flow-analysis-gap, lonely-maintainer, install-hook |
| `rxjs` | REVIEW | unresolved-runtime-execution, flow-analysis-gap, incomplete-source-scan |
| `sass-loader` | REVIEW | flow-analysis-gap, unresolved-runtime-execution, install-hook, incomplete-source-scan |
| `semver` | REVIEW | flow-analysis-gap |
| `shelljs` | REVIEW | flow-analysis-gap |
| `socket.io` | REVIEW | flow-analysis-gap, npm-vs-github-divergence, install-hook |
| `style-loader` | REVIEW | flow-analysis-gap, github-archived, install-hook |
| `superagent` | REVIEW | flow-analysis-gap, unresolved-runtime-execution, install-hook, incomplete-source-scan |
| `through2` | REVIEW | flow-analysis-gap |
| `tslib` | REVIEW | flow-analysis-gap, incomplete-source-scan |
| `typescript` | REVIEW | flow-analysis-gap |
| `underscore` | REVIEW | flow-analysis-gap, code-execution, unresolved-runtime-execution, incomplete-source-scan |
| `url-loader` | REVIEW | flow-analysis-gap, unresolved-runtime-execution, github-archived, install-hook, incomplete-source-scan |
| `uuid` | REVIEW | install-hook, flow-analysis-gap, incomplete-source-scan |
| `vue` | REVIEW | flow-analysis-gap, code-execution, unresolved-runtime-execution, incomplete-source-scan |
| `vue-router` | REVIEW | flow-analysis-gap, npm-vs-github-divergence, incomplete-source-scan |
| `webpack` | REVIEW | flow-analysis-gap, unresolved-runtime-execution, environment-access, code-execution, install-hook, incomplete-source-scan |
| `webpack-dev-server` | REVIEW | flow-analysis-gap, unresolved-runtime-execution, code-execution, install-hook, incomplete-source-scan |
| `winston` | REVIEW | flow-analysis-gap |
| `ws` | REVIEW | flow-analysis-gap, lonely-maintainer |
| `xml2js` | REVIEW | flow-analysis-gap, code-execution, lonely-maintainer, npm-vs-github-divergence |
| `yargs` | REVIEW | flow-analysis-gap, persistence, unresolved-runtime-execution, install-hook, incomplete-source-scan |
| `yeoman-generator` | REVIEW | flow-analysis-gap, unresolved-runtime-execution, install-hook, incomplete-source-scan |
| `yosay` | SAFE | No medium/high findings |
| `zone.js` | REVIEW | flow-analysis-gap, unresolved-runtime-execution, incomplete-source-scan |

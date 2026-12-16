# GitHub Actions advisory-query feasibility

**No runtime feature was added.** Read-only checks did not establish a reliable
mapping from a workflow's declared `owner/repo@fullSHA` to current vulnerability
or compromise applicability. A successful empty API response must not clear that
reference or remove the existing REVIEW hold.

The [OSV query contract](https://google.github.io/osv.dev/post-v1-query/) supports
package/version queries and a distinct `commit` field; a commit is not a package
version. It also documents repository-URL plus `GIT` ecosystem tag queries.
[GitHub Actions package names](https://ossf.github.io/osv-schema/) identify
`owner/repo`. Those documented routes do not by themselves establish a
workflow-SHA-to-version mapping or verify fetched artifact bytes.

The two requested [reviewdog](https://api.osv.dev/v1/vulns/GHSA-qmg3-hpqr-gqvc)
and [tj-actions](https://api.osv.dev/v1/vulns/GHSA-mrrh-fwg8-r2c3) records were
available. Their GitHub Actions metadata expresses an explicit version list and
an ECOSYSTEM version range respectively, without structured GIT commit ranges.
Commit identities mentioned in advisory prose/references were not converted into
runtime rules or inferred package versions.

Bounded checks made two record GETs and 22 query POSTs. All returned HTTP 200,
with no pagination, unavailable requests or discarded cases. Eight probes across
the two reported incident commits returned no matches, including commit queries
and exploratory SHA-as-version requests. Some package/version inputs matched;
others did not return the record suggested by its range metadata. A package-only
query found catalog records without establishing exact-ref applicability.

Repository-tag queries through `GIT` returned a converted CVE alias, including
for a tag described as fixed by the corresponding GHSA. Structured GIT boundary
commit probes showed that commit matching can work for indexed GIT data. These
observations neither validate the incident-SHA mapping nor establish an API bug,
false positive or a safe current artifact. They show why substituting data
representations or merging aliases must not create stronger attribution than
the underlying record supplies.

[summary.json](summary.json) retains aggregate outcomes, selected advisory
metadata, bounds and hashes of private requests/responses. Exact probe inputs,
response bodies and any advisory payload examples remain private. No tag or Git
resolution was performed locally; no GitHub token, target execution, package
source acquisition or Jev call was used. No external issue or message was sent.

Any future integration should distinguish a successful query with no known
match from an unavailable service, and keep dataset coverage unknown. A matched
record is published-advisory attribution, not static malware detection. Mutable
tags can be retargeted, historical compromise windows do not identify today's
bytes, local/expression references have no established external identity, and a
declared full SHA is not independent repository/artifact verification. Without
verified mapping, repository-level catalog associations are at most contextual
information and cannot label the current referenced artifact malicious or safe.

# Three public Go module artifact controls

The fixed cohort acquired and inspected three exact public modules:
github.com/google/uuid v1.6.0, github.com/gorilla/mux v1.8.1, and
github.com/go-chi/chi/v5 v5.2.1. These reuse the project/version choices from the
earlier public source cohort; they are a convenience sample, not independent
benign or malicious ground truth. No failed selection was replaced.

**All three archive h1 checks, all three separate embedded go.mod h1 checks, and
all three root module identities matched.** All three decisions remained REVIEW,
with zero scan errors. Archives totaled 200,820 bytes. Bounded source inspection
read 128 files / 612,493 bytes; ten members remained outside source inspection.
All three collections are partial: unsupported member types remain, with a
sensitive-path exclusion category also present in one module. No source limit
was increased to obtain these results. [Summary](summary.json) and
[results](results.json) retain the exact identities, digests, coverage and findings.

The [offline plan](plan.json) was saved before artifact acquisition. Its working
tree was dirty because integration tests/packaging checks were being prepared;
it was not a scanner execution. The selected name/version list stayed fixed.
The actual run used clean source `959eed467edb28e9b95f379adcf86d35966014ac`,
runtime build `afcd843f6b5e5348e9a4735bd7198514241ac1f0f7e585ecda45fdb4f3ccd0f0`.

Each selected exact archive and metadata checksum was observed from
`https://sum.golang.org/lookup/<module>@<version>` before any archive scan.
Lookup response hashes are retained. These are HTTPS observations of checksum
database records: signed tree heads, signatures and database consistency were
**not verified**. This is not checksum-database or publisher authentication.
Those assertions were written into synthetic private go.sum files, and the
scanner fetched only the exact public proxy.golang.org module zip URLs. No Go
command, ambient proxy/private-registry configuration, compiler or build ran.

Module content hashing follows [Go's Hash1/HashZip definition](https://raw.githubusercontent.com/golang/mod/master/sumdb/dirhash/hash.go).
The supported subset and URL/path restrictions are described in
[Rust/Go scans](../../docs/experimental/rust-go-scans.md). ZIP safety, CRC,
namespace/root identity and bounded inflation are checked. Explicit ZIP directory
records, non-ASCII member paths and proxy redirects remain unsupported. Source
text is admitted to static analysis only after checksum and manifest checks.
These conservative restrictions are not a general Go toolchain implementation.

The supplied checksums are an inventory, not a resolved, reachable or selected
module graph. Every result retains native/runtime and full-graph limitations.
No package was installed, imported or executed; no Jev request/upload was made.
No accuracy, false-positive rate, malware recall or installation safety is inferred.

```sh
node scripts/validate-go-public.js --output new-plan.json
node scripts/validate-go-public.js --run-network --output new-results.json
```

Default mode is offline. Network mode uses only the three committed controls,
bounded requests and existing scanner limits. Errors and incomplete checks remain
in the denominator; existing output is refused. Reports exclude raw source,
unverified signature bodies, original temporary paths and raw error text.

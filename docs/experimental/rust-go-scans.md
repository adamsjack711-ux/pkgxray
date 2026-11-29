# Experimental Rust and Go inventory scans

`src/rust-go-scan.js` exports `scanRustGo(projectPathOrManifest, options)` for
local projects, `Cargo.lock`, `go.mod`, and `go.sum`. It does not run Cargo, Go, a shell,
project commands, or dependency build scripts. CLI and opt-in local MCP routing
are described in [experimental scan surfaces](../scan-surfaces.md).

```js
const { scanRustGo } = require("../../src/rust-go-scan");
const result = await scanRustGo("/absolute/project/path", {
  jevReview: "preview" // optional; no Jev request is sent
});
console.log(result.report.verdict);
```

The default vulnerability check sends parsed package names, exact versions, and
ecosystem identifiers to OSV. `vulnerabilityCheck: false` disables those
requests and reports that missing coverage. Ordinary Cargo v3/v4 package records
from crates.io are queried with ecosystem `crates.io`; workspace, Git and private
registry identities are retained as unresolved. No artifact is downloaded and
Cargo checksums are not verified.

Go records are queried with ecosystem `Go`. For a project with a root `go.mod`,
or an explicitly selected `go.mod`, the scanner reads single-line and block
`require` declarations, including `// indirect` labels and ordinary quoted
identities. These are **minimum-version candidates**, not the selected module
build list. OSV findings cite that scope and do not establish symbol reachability.
The parser rejects malformed/noncanonical versions and incompatible major-path
suffixes; it does not implement all Go module grammar. Unknown syntax, malformed
identity modifiers, truncated manifests, or an uninspected local `go.work` suppress
queries of those declarations and retain mandatory coverage holds.

Literal `replace` and `exclude` directives are recorded. Replaced or excluded
requirements are not queried as though their original source/version were the
build dependency. Neither local nor remote replacement targets are fetched or
resolved. A replacement alone does not add a dependency. The process does not
consult Go's environment, invoke `go list`, perform minimal version selection,
read parent workspaces, or model ambient `GOWORK`/toolchain effects.

When a complete sibling `go.sum` is available, exact path/version matches add
`checksumRecordPresent` and `archiveChecksumPresent` metadata to requirements.
The `goInventory` ledger separates requirements, checksum candidates and unmatched
checksum entries. Presence is an association only; neither hash values nor actual
artifacts are verified. Unmatched/stale checksum records are not queried when
`go.mod` is the selected dependency source.

Explicit `go.sum` scans, and project roots without a discovered `go.mod`, retain
checksum-inventory mode. Matching archive and `/go.mod` records are de-duplicated,
while distinct versions remain separate candidates. A `go.sum` can contain old
versions or only module-metadata checksums. Its contents do not establish selected
versions, replacements, target platforms, or vulnerable-symbol reachability.
A vulnerability finding names the inventory candidate and this limitation; it is
not evidence that the program imports the affected symbol.

The `go.mod` parser accepts at most 256 KiB, 2,000 requirement/replacement/exclusion
records and 64 detailed syntax diagnostics. Reaching a parser boundary suppresses
partial declaration queries. The scan's separate dependency-query count ceiling
still applies. Added manifest text reaches the same Jev selector; defaults never
upload it.

The scanner reads bounded local Rust/Go, manifest, build and documentation text.
It adds review findings for `build.rs`, explicit Cargo build scripts, selected
Cargo execution customizations, `go:generate`, and cgo. A generation directive
is an explicitly invoked command, not a claim that `go build` executes it.
Generated `target`, vendored dependencies, VCS data and Node modules are not
source-scanned. Symlinks are not followed, and binary, oversized, malformed or
unreadable input is reported as incomplete. Directory enumeration, file reads,
dependency counts, OSV response sizes, pagination and query elapsed time are
bounded. Defaults may be lowered through the exported API, never increased
past its hard ceilings.

Rust and Go semantics, native code and third-party source are not modeled.
The result always includes an `unsupported-behavior` finding and never grants
installation approval. A clean inventory remains REVIEW. Published advisory
findings and the existing engine's blocking text findings remain BLOCK.

## Jev review

`jevReview: "preview"` uses the existing bounded excerpt selector without a
network request. `jevReview: "live"` explicitly requests the existing TypeSafe
Jev integration using its pinned endpoint/model and operator API-key lookup.
The existing secret exclusions, upload limits, timeout, request isolation and
error redaction apply. See [the Jev integration contract](../integrations/jev.md)
before sending source. `jevOptions` is a trusted in-process test/integration
hook, not an MCP argument or a field read from project content.

Jev classifies prompt-injection attempts in sampled text. It does not analyze
Rust/Go execution or resolve dependencies. Its results, failures and probability
values cannot change static findings, the decision, or installation authority.
Default scans do not call Jev. The library returns source text and raw Jev
preview payloads for its trusted caller; remote surfaces must omit `sourceFiles`
and use `publicJevReview(result.jevReview)` before returning responses.

## Validation

```sh
node --test test/rust-go-scan.test.js
```

These tests use inert local fixtures and mocked OSV/Jev transports. They cover
parser identity, unresolved sources, vulnerable inventory candidates, build
surfaces, links and resource limits, pagination failure with a preserved BLOCK,
no-network preview, secret exclusions, cancellation, and unchanged decisions
for extreme Jev probabilities. They do not establish malware detection accuracy.

Primary format references:

- [Cargo.toml versus Cargo.lock](https://doc.rust-lang.org/cargo/guide/cargo-toml-vs-cargo-lock.html)
- [Go module directives and minimum version selection](https://go.dev/ref/mod#go-mod-file)
- [Go module reference: go.sum files](https://go.dev/ref/mod#go-sum-files)
- [OSV package/version queries](https://google.github.io/osv.dev/post-v1-query/)
- [OSV ecosystem identifiers](https://ossf.github.io/osv-schema/#affectedpackage-field)

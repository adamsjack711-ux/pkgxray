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
registry identities are retained as unresolved. By default no artifact is downloaded
and Cargo checksums are not verified. The opt-in Cargo artifact path below checks
selected public registry archives against exact lockfile SHA-256 values.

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
checksum entries. Exact archive and `/go.mod` h1 assertions are retained separately;
conflicting assertions for one artifact kind remove that module/version candidate.
Presence is an association only; default scans do not verify hash values or actual
artifacts. The opt-in Go artifact path below verifies a selected subset.
Unmatched/stale checksum records are not queried when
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

Rust source coverage separately reports `filesReadForSignals` and
`bytesReadForSignals` (attempted subset reads), `filesSupportedSemantically`
(files accepted by the legacy or CFG subset), and `sourceFacts` (emitted match
facts, not risk findings). Sparse `reasonCounts` explain terminal abstentions,
budget limits and exclusions using fixed codes such as `unsupported-attribute`,
`unsupported-syntax`, `truncated-source` and `signal-byte-budget`. One terminal
reason is counted per unsupported file, at most 5,000 total; additional reasons
set `reasonCountsTruncated`. These aggregates contain no paths or error messages.
Public projection drops unknown codes and invalid counts; unavailable historical
diagnostics are `null`. CLI, MCP and cohort reports share these diagnostics, and
Jev preview preserves the static coverage and authorization. Accepted subset
syntax, collected bytes, and REVIEW holds do not establish behavioral coverage,
compilation, execution or installation permission.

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

General Rust and Go semantics, native code and the full third-party dependency graph are not modeled.
The result always includes an `unsupported-behavior` finding and never grants
installation approval. A clean inventory remains REVIEW. Published advisory
findings and the existing engine's blocking text findings remain BLOCK.

### Narrow Go environment-to-HTTP source linkage

The bounded Go reader can add a high-severity `go-environment-http-post` source
finding for an exact standard-library linkage: all of `os.Environ()` flows
through `strings.Join` and `strings.NewReader` into the body of `net/http.Post`
with a literal HTTP(S) destination and an ASCII header value. It reads source
bytes; it does not read the environment or make an HTTP request. The fact is
conditional on ordinary standard-library bindings, rather than proof of build
selection, execution, network delivery, or malicious intent. Other files can
affect a Go program, including the default HTTP client. All native and graph
holds remain, and installation is never approved.

The supported grammar is deliberately small: exactly those three standard
imports, optional distinct ASCII aliases, and one argument-free/result-free
`init` or `main` function (`main` requires `package main`). Statements must be
straight-line single-name declarations followed by one terminal POST call or
blank-pair assignment. Literal string constants and typed local dataflow are
supported. All local bindings must be used. Other declarations, extra imports
or calls, shadowing, mutation, control flow, directives and unsupported lexical
forms abstain for the whole file. There is no cross-file inference. The reader
does not constitute a Go parser or type checker; it supports only the declared
subset and never invokes a compiler.

Comments and string examples do not create calls. Test, documentation, example
and vendored paths are excluded. Basenames beginning with a dot/underscore or
containing any underscore are excluded conservatively, including platform and
test suffixes, rather than interpreting filename build selection. Compiler and
build directives abstain. Source coverage is separate from collection at
`sourceCoverage.goSourceSignals`: per-file ceilings are 256 KiB, 20,000 tokens,
32 nested expressions and 128 statements, with shared ceilings of 128 files and
4 MiB across local and verified-artifact source. Coverage remains explicitly
incomplete, with matched, abstained, excluded and budget counts. An unsupported
or uninspected file cannot be treated as cleared. A match may produce BLOCK;
absence of this narrow match cannot produce installation approval.
Retained prefixes of locally truncated files are excluded from this whole-file
reader, including when a caller lowers collection limits. They remain available
to existing text review; the signal's budget count and numeric
`truncatedFilesExcluded` counter record the exclusion without returning its
internal filename ledger.
The internal helper consumes the collector's already bounded source map;
these signal ceilings bound selected text reads, rather than admission or
enumeration of arbitrary caller-provided maps.
MCP and offline cohort reports project only fixed Go signal counters and
ceilings, with native/graph/complete flags fixed false. Unknown text fields and
invalid counters are not forwarded. Local CLI JSON retains its existing trusted
source-bearing library-result contract. Signal counters describe this bounded
grammar inspection, not executed behavior, safety or detection accuracy.

The inert regressions exercise linkage and nearby abstentions. They do not
establish detection accuracy or label whole-environment transmission malicious.
Primary semantics: [os.Environ](https://pkg.go.dev/os#Environ),
[strings.Join](https://pkg.go.dev/strings#Join),
[strings.NewReader](https://pkg.go.dev/strings#NewReader),
[http.Post](https://pkg.go.dev/net/http#Post), and the Go specification's
[declarations and scope](https://go.dev/ref/spec#Declarations_and_scope) and
[initialization and execution](https://go.dev/ref/spec#Program_initialization_and_execution).

## Cargo build-source collection

Local collection recognizes the bounded root `Cargo.toml` package build field,
using the same lexical reader as exact artifact identity checks. A supported
literal `[package].build` path can admit a regular UTF-8 source file even with a
custom suffix. It consumes the existing inventory, file and byte ceilings and
receives priority after its manifest. Only conservative ASCII root-relative
paths without dot/parent components are supported. Generated/dependency paths,
sensitive paths, symlinks, hardlinks, special files and paths outside the
approved root are refused. No script, shell, compiler or Cargo command runs.

`build = false` disables the reference; the string `"false"` denotes a filename.
An absent field inventories an existing default `build.rs`. A literal `true`
is treated conservatively as a default-source candidate, without certifying
Cargo execution semantics. Quoted/dotted/inherited build aliases, conflicting
tables, unsupported syntax and truncated manifests remain unresolved. Strings,
comments and `package.metadata` cannot create build declarations or findings.
Workspace/member target resolution is outside this root-package slice.
Explicit Go manifest scans and roots containing `go.mod` do not grant incidental
Cargo metadata local admission or native-context authority: those references
remain `scope-ambiguous`. An explicit Cargo manifest retains Cargo scope.
Local context binds only to already captured local paths before dependency
sources are merged; a missing target cannot suppress a later virtual Go source.

`sourceCoverage.cargoBuildReferences` separates declaration and collection:
references record collected, partial, missing, linked, excluded, unsupported,
unreadable or budget outcomes. Captured SHA-256 and byte counts bind retained
bytes; a partial hash binds a prefix, not the complete source. Native targets
do not become JavaScript runtimes or Go source proofs merely through their
suffix. Existing native/build/graph holds remain, and a collected source is
never installation approval. The scanner's local library/CLI result retains
the detailed ledger; MCP and cohort reports expose only fixed source-free
counters and scope flags.
Known native targets use a trusted in-process text-only context, preserving
neutral prompt-injection and Unicode checks while skipping Python/JavaScript
and package lifecycle interpretations. This context is not read from raw
evidence, source coverage, configuration or CLI/MCP arguments. Context-only
normalized/case-folded declaration hashes may conservatively suppress a wrong
language proof for already captured files. They never authorize a read, change
reference admission or certify platform-specific path resolution.

Verified Cargo artifacts admit supported literal custom build-source targets
from their fully read, checksum-bound, identity-verified root manifest. Targets
must already appear as regular files in the bounded extracted inventory and
meet the same conservative path and sensitive-file policy as local references.
They receive priority after `Cargo.toml`, are deduplicated against ordinary text
files and consume the same shared source-file, total-byte and per-file ceilings.
No budget is raised. Oversized targets are withheld rather than represented by
prefixes; binary, malformed UTF-8, missing, linked or unsupported targets remain
explicit partial coverage. Canonical path, inode and single-link descriptor
checks run before and after reads; these checks do not provide an atomic
sandbox against concurrent same-user filesystem mutation.
Permission normalization keeps the existing owner `u+rX` behavior using the
fixed POSIX `/bin/chmod` executable and a minimal trusted environment. It never
resolves a project-provided tool from inherited `PATH`; unsupported platforms
fail closed. Cargo's remaining artifact deadline and cancellation signal cover
this stage. Cancellation hard-kills the trusted child and waits for close
before settling, so rejected work does not leave a live normalization process.
Failure closes the local output readers so inherited pipe descriptors cannot
delay direct-child settlement. This does not provide descendant containment or
an operating-system sandbox.

Custom suffixes identify source bytes, not an interpreter. Native Python-, Go-
or executable-looking target names retain the trusted native text context and
mandatory behavior/graph holds. Collection does not compile, execute or approve
the source, authenticate a publisher, expand workspace/alias configuration or
establish detection accuracy. Remote reference coverage remains fixed counters
without raw target declarations or captured source.

Default local and artifact inventory also excludes credential paths such as
`.env*`, `.npmrc`, `.pypirc`, `.cargo/credentials{,.toml}`, private-key files and
`.aws`, `.ssh`, `.kube`, `.docker`, `.gnupg` directories. Useful `.cargo/config`
and `.cargo/config.toml` remain inspectable. Exclusions produce visible coverage
limitations without reading the sensitive bytes.

Primary semantics: [Cargo's build field](https://doc.rust-lang.org/cargo/reference/manifest.html#the-build-field)
documents a custom build-source path and disabling default auto-detection with
`false`. Collection does not establish that a native source compiles or runs.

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


## Opt-in Cargo artifact verification

```js
const result = await scanRustGo("/absolute/project/Cargo.lock", {
  verifyArtifacts: true,
  jevReview: "preview" // optional; no source upload
});
```

Default scans remain inventory/text/advisory scans. `verifyArtifacts: true` adds
bounded acquisition of supported exact crates.io registry candidates. The
library requires a valid Cargo.lock SHA-256 for each selected artifact; a missing
checksum, unsupported registry identity or conflicting lock record is an explicit
review gap and is not downloaded. Malformed/unsupported Cargo.lock syntax does
not feed the artifact acquisition path. Git/private registries, source replacement
configuration and effective Cargo build selection are not resolved.

Downloads use the pinned crates.io API endpoint and permit only corresponding
crates.io/static.crates.io HTTPS identity paths. Credentials, extra ports, query
strings, alternate origins and private/reserved socket DNS addresses are refused.
Every redirect re-applies that policy; no project-controlled registry URL or
insecure-download environment setting can broaden it. No Cargo executable,
compiler, package manager, interpreter, lifecycle hook or target source is run.
The existing bounded trusted tar subprocess inspects/extracts package data only.

The archive's SHA-256 must match before extraction. A mismatch adds a blocking
`artifact-integrity-mismatch` finding and supplies no crate source to Jev. Tar
links, special files, unsafe/nonportable paths (including backslashes, colons,
control characters, Windows device names, dot/empty components and trailing dots
or spaces), duplicate/case-colliding members, unexpected
root directories and missing Cargo.toml are refused. The archive root and the
normalized generated Cargo.toml package name/version must match the pin. The
manifest check supports one explicit bare `[package]` table and ordinary
single-line double-quoted identity fields. A bounded lexical reader skips
unrelated basic/literal multiline metadata, comments, arrays and inline tables
without interpreting identity-like lines inside them. It rejects ambiguous,
duplicate, quoted/dotted or inherited identity declarations, repeated package tables, malformed strings
and unsupported syntax. The reader independently limits input to 256 KiB and
container nesting to 32. It is not a full TOML validator: unrelated scalar ranges,
all table/key semantic conflicts, Cargo configuration, workspace inheritance and
build semantics are not evaluated.
Unsupported declarations stay REVIEW. See the
[TOML 1.0 string/key syntax](https://toml.io/en/v1.0.0#string) for lexical rules.

After validation, supported UTF-8 text is collected in virtual provenance paths
such as `cargo/itoa@1.0.14/src/lib.rs`. A different virtual namespace is allocated
if a local file would collide, preserving both bodies. Oversized, binary,
unreadable or budget-omitted source remains visible as a gap. The text reaches
the existing static source auditor and, only when requested, the existing Jev
selector. No source text is placed in the artifact metadata ledger. MCP callers
must retain the shared source/snippet/Jev redaction.

Defaults and hard ceilings (trusted library callers may lower them):

| Bound | Limit |
| --- | --- |
| Artifacts | First five supported candidates; no substitution on error |
| Compressed archive | 8 MiB each |
| Expanded Cargo archive | 32 MiB; at most 2,000 explicit listing entries and 2,000 materialized files/directories including implicit parents; paths at most 32 components beneath the stripped package root (`maxPathDepth`) |
| Collected artifact source | 200 files and 8 MiB total across the artifact phase |
| Source file | 256 KiB; oversized files are omitted with a coverage gap |
| Artifact phase | Shared 15-second deadline; maximum two redirects per download |

`artifactCoverage` and `artifacts` expose per-crate checksum, manifest identity,
source collection and omission status. `sourceCoverage.scannedFiles/scannedBytes`
include returned artifact text; separate local/artifact counts remain available.
A `verified` checksum establishes consistency with package-controlled lock data,
not publisher authentication or harmless behavior. The overall dependency
coverage retains `graphResolved: false`, `checksumsVerified: false` and
`sourceArtifactsScanned: false`; selected crate outcomes do not establish those
claims for the complete project. Replacement/workspace graphs, private sources,
native behavior, dependency execution and publisher attestations
remain unverified. All semantic REVIEW holds remain mandatory and existing BLOCK
findings cannot be cleared by Jev.

`artifactOptions` is a trusted in-process integration/test seam for lowering
limits and substituting the download transport. It must never be populated from
project evidence or forwarded from arbitrary MCP arguments. There is no target
filesystem/staging-root or registry override option.

Offline validation:

```sh
node --test test/cargo-artifacts.test.js test/rust-go-scan.test.js test/jev-review.test.js
```

## Opt-in Go module artifact verification

The same `verifyArtifacts: true` option now inspects supported exact public Go
module candidates. An explicit `go.sum` target retains **checksum-inventory**
scope, not selected-graph scope. A `go.mod` target uses only exact matching
checksum records for its supported minimum-requirement candidates; stale/unmatched
records, replaced and excluded requirements are not downloaded. Malformed or
conflicting checksum inventories, unsupported `go.mod` grammar and local
`go.work` prevent the affected artifact acquisition. Metadata-only `/go.mod`
records without an archive h1 are visible holds and never trigger a zip download.

Only exact HTTPS `proxy.golang.org/<escaped module>/@v/<escaped version>.zip`
paths are requested. Uppercase path/version characters use Go's `!lowercase`
escaping. Credentials, queries, alternate proxies, ports, URL variants,
private/reserved DNS addresses and redirects are rejected. Ambient GOPROXY,
GOPRIVATE, Go caches, VCS credentials and toolchain settings are not consulted.
A module using an unsupported redirect remains incomplete; there is no fallback
to source control or a different proxy. No Go tool, compiler or target program runs.

The existing strict ZIP32 decoder checks CRC, bounds, unsafe/nonportable paths,
links/special modes, collisions, overlapping members and inconsistent headers.
This adapter additionally requires the exact unescaped module/version archive
prefix and a conservative ASCII member-path subset. Nested or case-aliased
`go.mod` is rejected. Explicit directory entries are unsupported: the reused
decoder omits them, while Go HashZip includes their names in its hash. They are
therefore rejected before accepting a computed checksum instead of silently
hashing a different representation. ZIP64, unsupported ZIP metadata and formats
stay REVIEW.

The h1 checksum follows the official
[Go Hash1/HashZip algorithm](https://github.com/golang/mod/blob/master/sumdb/dirhash/hash.go):
full archive paths are sorted by UTF-8 bytes, each file contributes its SHA-256
hex digest, two spaces, full path and newline; SHA-256 of the concatenated summary
is base64 encoded with the `h1:` prefix. This is a **content hash**, distinct from
the separately recorded zip-byte SHA-256. Member order and compression do not
affect h1. See the official [module zip restrictions](https://go.dev/ref/mod#zip-files).

No source is accepted until the archive h1 matches. A supported root `go.mod`
must then declare the exact module identity. Its conservative parser is not full
Go configuration evaluation; absent manifests, legacy synthesized manifests,
unsupported directives or ambiguous identity remain holds. If a separate
`/go.mod` assertion is present, Hash1 of embedded `go.mod` is checked too;
`expectedGoModH1`, `goModH1` and `goModChecksumStatus` distinguish that result from
archive `expectedH1`, `h1` and `checksumStatus`. Either checksum mismatch adds a
blocking integrity finding and withholds all that module's source. No checksum
database signature or publisher identity is authenticated.

Accepted bounded text uses `go/<module>@<version>/<relative path>` provenance
keys, with a collision-free alternate namespace when needed. Credential paths,
binary/non-UTF-8 files, unsupported members and source limits remain omissions.
Native Go execution, cgo, build flags and the resolved dependency graph are not
modeled. All installation holds persist; optional Jev sampling cannot clear
static BLOCK or authorize installation.

Go defaults/hard ceilings are five artifact candidates, 8 MiB compressed each,
64 MiB expanded/2,000 members each, the reused decoder's 4-MiB member cap and
200:1 expansion ratio, 256 KiB per collected source file, and 200 source files /
8 MiB collected text. Cargo and Go share the five-candidate, collected-text and
15-second phase budgets; Cargo candidates precede Go in a mixed project.
Decoder CPU work is bounded by archive limits; this is not an OS-level CPU or
RSS sandbox. Trusted callers may lower limits through `artifactOptions`.

Per-module records expose archive/metadata checksum, identity and source statuses.
`artifactCoverage.goChecksumsVerified` requires all eligible candidates' archive
assertions and any supplied metadata assertions to verify; partial checks remain
explicit. Full graph checks in `dependencyCoverage` remain false. Real public
control testing and independent/adjudicated malicious labels are separate work.

```sh
node --test test/go-artifacts.test.js test/rust-go-scan.test.js test/cargo-artifacts.test.js
```

Primary format reference: [Cargo registry index/download/checksum format](https://doc.rust-lang.org/cargo/reference/registry-index.html).

### Bounded typed Rust source-to-stdout linkage

The Rust source reader models a small typed, straight-line subset of one
argument-free `fn main()`. It tracks up to 32 statements including a single
terminal absolute `::std::println!` call. Immutable local bindings can carry
literal `&str`, environment iterators/vectors, file-read results and file text.
Owned values move between bindings; literal string references are copied.
Reassignment, shadowing and use after a supported move abstain for the whole
file. Formatting the final value borrows it. This is source inspection; no Rust
compiler, macro evaluation, target program or real file/environment read occurs.

Two source facts produce **medium-severity REVIEW findings**:

- `rust-environment-stdout`: `::std::env::vars_os()` collected through the exact
  `.collect::<::std::vec::Vec<_>>()` type flows into `println!("{:?}", value)`.
  The iterator, collection and output may be linked through immutable moves.
- `rust-file-stdout`: `::std::fs::read_to_string(literal_path)` produces the
  supported `Result<String>` value; exact `.unwrap()` or `.expect(literal)`
  yields a `String` that reaches `println!("{}", value)` or its `"{:?}"` form.
  Literal path aliases, result aliases and string aliases are supported. Source
  origin metadata retains only the fixed kind `stdlib-file-text` and the literal
  pathname SHA-256, never the pathname value. Paths are not normalized or
  resolved, and the referenced file is never opened by the analyzer.

Types must agree: a vector is not accepted with Display formatting, an iterator
is not treated as its collected data, and an unwrapped result is required for
the file-text fact. Unknown methods such as cloning, filtering, replacement or
arbitrary conversion abstain. Multiple independent source values do not become
linked merely by co-location: only the origin of the actual output argument is
reported. Replacing the output with a literal such as `[redacted]` yields a
supported **no-link** result rather than an exposure finding. This does not
certify arbitrary redaction functions or all possible outputs.

File output is a generic dataflow fact. A public file diagnostic legitimately
matches the same shape as a credential-shaped filename. No credential contents
or malicious intent are inferred from a filename; neither source fact alone can
produce BLOCK. The linkage is conditional on ordinary standard-library bindings
and successful relevant operations. File existence, UTF-8 validity, permissions,
physical path identity, read/panic outcomes, valid compilation, selected builds,
reachability, execution, successful output and secret presence remain unverified.
All native/full-graph holds and installation restrictions remain.

The following paragraph describes the retained immutable recognizer. The broader
[typed control/call flow](rust-cfg-flow.md) and its
[common build-script syntax slice](rust-common-build-script-subset.md) are separate
additive supported subsets, with their own explicit gaps.

The complete file must contain only the supported `main` and comments. Imports,
attributes, modules, other functions, mutation, references/borrowing syntax,
control flow, unknown calls/macros, other types and format strings abstain.
Raw strings, Unicode/extended string escapes and documentation comments remain
outside the subset. Only `.rs` filenames are considered; documentation, examples,
tests, hidden and dependency directories are excluded. A filename does not
certify build selection. Other native custom Cargo suffixes remain unmodeled.

Separate `sourceCoverage.rustSourceSignals` counters distinguish source-fact
inspection from collection. Existing `matched`, `abstained`, `excluded` and
`budget` counters retain their meanings. The additive `analyzed` counter means
supported whole-file analysis produced no source-to-stdout link; missing
historical values remain unknown (`null`), and the earlier fixed legacy scope
can still be projected. A no-link result is not a complete/safe Rust analysis.
Limits remain 128 selected files, 4 MiB selected text, 128 KiB per file, 12,000
tokens and 32 nested block comments; typed parsing adds 32 statements and an
expression depth of 16. Collector limits still apply and retained truncated
local prefixes are excluded. Artifact files already obey complete-file bounds.
Source-map enumeration relies on the bounded collector; these extra ceilings
bound selected signal reads. Public MCP/cohort coverage returns only fixed
scope, numeric counters and fixed limits, never source-valued diagnostics.

Optional Jev review still selects ordinary original source only. Inert local
and verified-archive fixtures confirm full static report and actual
installation-authorization policy remain unchanged in preview; no live requests
are made. No real-source corpus or held-out outcome was used to design this
subset, and implementation/tests alone do not establish accuracy or a score
increase.

Primary references: Rust's [environment snapshot iterator](https://doc.rust-lang.org/std/env/fn.vars_os.html),
[iterator collection](https://doc.rust-lang.org/std/iter/trait.Iterator.html#method.collect),
[file text reader](https://doc.rust-lang.org/std/fs/fn.read_to_string.html),
[Result unwrapping](https://doc.rust-lang.org/std/result/enum.Result.html#method.expect),
[ownership and moves](https://doc.rust-lang.org/book/ch04-01-what-is-ownership.html),
[formatting](https://doc.rust-lang.org/std/fmt/) and
[stdout macro](https://doc.rust-lang.org/std/macro.println.html).

```sh
node --test test/rust-source-signals.test.js test/rust-typed-flow.test.js test/rust-go-scan.test.js
```

Local source snapshots preserve an initial UTF-8 BOM and require an exact UTF-8
roundtrip. Captured manifest/source hashes and original-only Jev slices therefore
refer to the bytes read, including the BOM. This source-fidelity guarantee does
not expand semantic support: the existing strict Cargo identity and Rust flow
parsers still abstain on unsupported BOM-bearing input. Registry artifact and
other payload decoder policies are unchanged. Authored codec fixtures establish
no detection, accuracy or maturity credit.

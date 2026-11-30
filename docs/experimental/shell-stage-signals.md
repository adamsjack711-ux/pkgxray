# Literal encoded stages in collected Actions shell

The experimental Actions scanner reports a medium REVIEW finding when an
explicitly collected composite shell reference contains one complete supported
literal pipeline: `printf` with a single-quoted `%s` format and base64 literal,
`base64 --decode` or `base64 -d`, and a bare `sh`, `bash` or `python3` interpreter.
Only blank lines, comments, a supported shell shebang and one initial `set -e`,
`set -u` or combined option are otherwise allowed. Direct script references also
require the supported shell shebang. Conflicting interpreter roles abstain.

This is an encoded-source envelope, not a malicious behavior finding. The
canonical base64 literal is decoded as bounded UTF-8 data and reported by byte
count and SHA-256 only. No decoded source is returned, recursively scanned,
executed, added to source inventory or sent to Jev. A requested Jev review still
sees only its ordinary selected original source. Finding text includes no source
literal or decoded program. Public coverage uses a fixed counter projection.

The source must fit the full-file limit; no accepted prefix earns this finding.
The pass admits at most 200 reference entries and reads at most 100 files,
128 KiB per file and 2 MiB total. Each decoded stage is at most 64 KiB.
Reference-ledger overflow abstains for the whole pass so later conflicting roles
cannot disappear behind an admission prefix. Invalid
UTF-8, NUL, noncanonical encoding, dynamic values, file staging, redirections,
other commands, aliases/functions, control flow and unsupported syntax abstain.
Only collector-resolved composite shell candidates are considered, not arbitrary
shell files, docs/examples/tests, workflow inline scalars or remote bytes.

Command bindings, inherited shell configuration, pipeline success, decoded
language semantics, reachability, execution and malicious intent remain
unverified. Ordinary encoded installers can match and still require human
assessment; encoding alone does not justify BLOCK. Existing source/authorization
holds remain. This deliberately does not close the previously recorded
conditional, file-staged Shell/Python behavior gap or justify a recall estimate.

Tests use inert synthetic stages as data, including an ordinary encoded
no-operation program, quoted examples, data-only decoding, alias/control-flow
neighbors, whole-file/aggregate bounds, conflicting roles, collector omission,
public redaction and Jev preview. No test executes a decoded stage or sends a
live model request.

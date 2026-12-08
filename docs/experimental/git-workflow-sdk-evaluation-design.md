# Prospective private frozen Git workflow SDK evaluation

This design is committed before implementation, against `6179fa532`. It adds
infrastructure for a separately authorized evaluation. It authorizes no actual
case opening/scanning, label interpretation, acquisition, model request, target
execution, accuracy result or maturity score. Implementation/tests use only inert
fixtures. A code-aware implementer is not a blinded source adjudicator.

## Separate pinned inputs

Add `scripts/evaluate-git-workflow-input.js`, tests and a usage/scope guide.
Reuse the existing `prepare-git-workflow-input.js` byte/proof preparation schema
and bounded private-read/JSON helpers. Do not modify the Cargo evaluator, scanner
runtime, package harness or preparation behavior. No archive or Cargo route is
accepted. Existing original-source receipts remain untouched.

The API/CLI has exactly five primitive, snapshotted options: `contractPath`,
`contractSha256`, `candidateFreezePath`, `candidateFreezeSha256`, `candidateRoot`.
There are no callbacks, transport/module choices, model keys, source replacements,
scanner options or raised limits.

The execution contract has exactly schemaVersion 1, kind
`approved-frozen-git-workflow-sdk-evaluation-only`, candidateFreezeSha256,
selectionReceiptSha256, candidateRoot, candidateRevision, candidateBuildId,
preparedPayloadPath, preparedPayloadSha256, labelFilePath, labelFileSha256,
workspaceParent, receiptPath and ordered cases. Each case has exactly caseId,
expectedRevision, proofPath, proofSha256, selectedFiles and resultPath. Each
selectedFiles entry has exactly path, blobOid, rawSha256 and bytes.

The frozen kind must be `frozen-git-workflow-source-evaluation-candidate`, never
Cargo. Candidate revision/build/selection and every ordered case ID, full Git
revision, proof SHA and selected workflow path/blob OID must match. Candidate
root is pinned by the execution contract and explicit option; if also present
in the preparation freeze it must agree. The existing preparation freeze does
not require that optional location field and is not rewritten. Prepared payload
SHA, provenance freeze/candidate/selection pins, ordered case lineage and exact
original source SHA/bytes/blob OIDs must match the contract. No substitution,
mirror, reconstruction or missing-case replacement occurs.

Proofs remain separately pinned raw JSON files. Only portable direct
`.github/workflows/*.yml`/`*.yaml` files selected by preparation may be
materialized. No action source, generated workflow, wrapper workflow, lockfile,
archive, executable, package manifest or incidental directory is synthesized.

## Ordering and candidate authority

Validate pinned execution/freeze metadata and exclusive output availability.
Hash sealed labels as opaque raw bytes before opening prepared source or invoking
any source parser/scanner. Labels may intentionally be invalid JSON or invalid
UTF-8: never decode/parse them, including after all cases finish. Hash the same
sealed file again after case terminals. Pin failure leaves all selected cases
not run; later change invalidates the run without rewriting returned reports.

Before/after evaluation verify canonical candidateRoot, clean exact HEAD/status
using fixed `/usr/bin/git` commands with hooks/fsmonitor disabled and minimal Git
environment. Compute the runtime build ID with the evaluator's trusted build-ID
implementation over candidate files, rather than importing arbitrary candidate
code into the parent. The only candidate SDK entry is the fixed
`src/surface-scans.js` below that verified root, loaded inside the guarded child.
The fixed candidate approval-policy module is used there for fresh actual policy
comparison. The preparation helper continues to pin metadata without loading or
verifying candidate code. Neither a freeze nor this helper proves temporal
blinding, independent adjudication or operator approval beyond pinned metadata.

## Case execution and exact bytes

Use stable canonical regular single-link 0600 input files with immediate 0700
parents. Retain and recheck input identities/bytes (dev/inode/link/size/times),
including payload/proof/labels and materialized original sources. UTF-8 decoding
is fatal and BOM-preserving; re-encoding text must exactly reproduce raw SHA-256,
byte count and Git blob OID. Recheck the raw Git commit/tree proof against those
exact selected bytes with the trusted verifier before SDK invocation.

Create one fresh private 0700 case root and exact 0700 workflow directories;
write selected original source bytes with exclusive 0600 descriptors. Never
normalize BOM/newlines/whitespace, execute target code or follow source links.
Call the actual frozen `scanLocalSurface('actions', root,
{expectedGitRevision, gitObjectProof})`. Supply no Jev options at all. Any
requested-proof failure remains an error with its categorical Git proof code;
no unpinned/source-free scan fallback is attempted.

Serialize each complete returned SDK object to an exclusive private 0600 result,
with byte cap and SHA/size seal, before later validation. Preserve it even if
source comparison, policy, boundary or post-run integrity fails. No truncated or
fabricated report substitutes. Require all returned source keys/text/raw SHA/blob
OIDs to match the selected original inventory exactly; missing, extra and changed
sources remain explicit private comparison/error data. BOM normalization cannot
be accepted as original byte capture. Require actual SDK Git integrity metadata
for the requested revision/selected set as well as byte comparisons.

Compare the full actual returned authorization to a fresh candidate
`authorizationFor(report,{sourceCoverage})` calculation. Require false allowed,
installationApproval and assessment.installationAuthorized flags and no Jev
result. REVIEW/BLOCK/SAFE are observed verdicts, not labels or permission.

## Guard, processes and bounds

The evaluator is POSIX-only. Each SDK case runs in its own newly detached trusted
Node process group with an absolute deadline, capped stdout/stderr and direct-child
close/reap settlement. On failure kill only that owned group and destroy local
pipe readers so inherited pipes cannot indefinitely delay settlement. No general
OS sandbox or containment of independently escaped processes is claimed.

Use explicit private HOME/TMP/XDG and fixed PATH/LANG/LC_ALL, with no inherited
loader, proxy or model-key environment. A trusted nonce preload denies network,
fetch, sockets, DNS and all subprocess creation, logging attempts even if the
SDK catches exceptions. Worker threads are allowed for trusted scanner parsing,
with the guard forcibly inherited; source strings never become worker code.
There are no permitted tar/chmod/archive commands in SDK children. Parent Git
provenance commands remain separate trusted metadata operations.

Hard bounds: 8 cases, 32 selected files total, 256 KiB/source, 8 MiB total source,
6 MiB/raw proof, 256 KiB execution/freeze metadata, 64 MiB/prepared payload and
full SDK result, 16 MiB/private comparison, 16 KiB child pipes and boundary log,
and 15 seconds/case plus bounded pre/post phases. Existing raw Git proof limits
and preparation JSON depth/key limits remain in force. Lowering a trusted test
boundary cannot raise these limits. Synchronous filesystem/hash/JSON operations
are bounded/cooperatively checked, not individually preemptible or an RSS sandbox.

## Denominators and outputs

Initialize every frozen case as notrun. Preserve per-case source/proof/input/SDK/
validation errors; do not skip a selected case or relabel an error SAFE. Record
sdkInvoked/sdkReturned, actual Git proof verification, exact selected source
capture, coverage counts and report verdict independently. Unrecoverable child
state/counts remain null, not guessed false/zero. Returned reports and validated
results are separate aggregates. Global candidate/label integrity failure marks
all evaluations invalid without altering observed reports/verdicts.

Private receipt contains complete ordered case IDs, provenance hashes, actual
result hashes, comparison details, errors and validity fields. Outputs are
exclusive; input/output aliases are rejected and failed output cleanup is
identity-bound. Public stdout contains only fixed counters/enums/hashes/booleans,
runIntegrityVerified and separate returned/valid verdict counts. No source, paths,
case IDs, proof bodies, labels, accuracy metrics or scores appear there.

Required inert regressions include actual frozen SDK invocation, exact source/
proof identity, BOM holds, invalid opaque JSON labels never decoded, changed
labels/candidate/source, malformed contracts and aliases, no clobber/link/race,
retained requested-proof errors and full reports after later errors, lower bounds,
pipe/deadline/group reap, caught denied operations, independent unknown counts,
and deterministic source-free aggregate projection. Actual use requires a new
separate execution contract after fresh independently sealed labels.

## Implemented infrastructure contract

`scripts/evaluate-git-workflow-input.js` exports `evaluateGitWorkflowInput`.
It accepts exactly the five primitive string options above and snapshots own data
properties before any asynchronous work. The CLI accepts exactly the same five
flag/value pairs. No SDK override, model option, scanner option, transport,
archive path, alternate label reader or adjustable production limit is accepted.

The implementation reuses the preparation tool's private stable byte reader,
strict duplicate-key JSON reader and workflow-path subset. It does not invoke
preparation again, fetch blobs, use an archive route or change that tool's
protocol. Prepared source strings must reconstruct the raw SHA-256 and Git blob
OID, including a BOM, and agree with the ordered freeze and contract selections.
Each case's raw proof is separately pinned and verified. Only those selected
workflow files are materialized; absent local actions/scripts stay absent.

A requested SDK proof failure is a recorded case error, including a BOM-induced
mismatch when the current collector strips a BOM. No normalized retry is made.
The private report is retained whenever the SDK returned and its raw-result seal
can be verified, even if later source comparison, fresh policy, boundary or
materialized-file checks fail. Missing/extra/mismatching source counts are not a
replacement for exact selected-byte equality. `runIntegrityVerified` describes
candidate/label/input stability; it does not mean every selected case succeeded.
`validResults` additionally requires a successful case, verified requested proof,
exact capture, retained raw report and zero observed boundary attempts.

The guard permits inert HTTP agent/socket construction needed to import the SDK,
but denies network connection/request/listen/DNS methods and every child-process
entry point. Only the fixed candidate `src/actions-input-flows.js` worker module
is admitted; its preload and minimal environment are forced even if its caller
requests different options. Workers inherit the same deny guard. Denied attempts
are logged even when caught. The log is serialized and capped; overflow,
contention or interrupted logging makes the boundary count unknown and prevents
a valid result. No tar, chmod, compiler, interpreter or target program is allowed
by this guard. Parent Git metadata uses separate fixed trusted commands and a
sanitized environment.

The child is a detached POSIX process group. Timeout, pipe overflow and child
errors hard-stop its group, destroy local pipe readers, and settle after the
direct child closes. A final group-stop is attempted even after ordinary close.
These controls are not a hostile-code OS sandbox or proof of containment of a
process that escaped the group. Synchronous bounded reads/hashes/JSON parsing and
build hashing remain cooperative rather than preemptible operations.

Stdout is a source-free aggregate: selected/results/errors/not-run, invocation
and return unknowns, selected/captured workflow counts, proof/capture unknowns,
boundary unknowns, returned versus valid verdict histograms, integrity/error
enums and the private receipt digest. Case IDs, paths, proof bodies, input text,
labels and private comparison details stay in 0600 output files. Opaque labels
are raw-hashed before source parsing and after terminal cases and are never
text-decoded, including when they contain invalid UTF-8 or invalid JSON.

The implementation and inert regressions are infrastructure validation only.
No real frozen case has been evaluated by this change. The code author is not a
blinded adjudicator; actual use still needs independent fresh label sealing and
a separate approved, pinned execution contract. This change grants no execution
approval, empirical accuracy result, maturity point or installation authority.

Protected network/process hooks use nonconfigurable getters and harmless setters:
the SDK worker's own offline initializer can install its restrictions without
replacing the outer logging deny functions. The allowed worker still logs caught
attempts after calling the actual SDK offline initializer. This is a cooperative
trusted-SDK boundary, not protection against arbitrary native code.

Opaque label paths cannot alias any parsed prepared/proof/contract/freeze input.
Private inputs, outputs and workspace parents must be outside the candidate
checkout. Output release rereads retained descriptor bytes after sync and then
checks stable bytes/identity after close. A close error is categorical; uncertain
or failed owned-output removal is `GIT_EVAL_CLEANUP`. A foreign replacement is
preserved. Case writes use the inherited phase deadline; terminal private
receipt release has a separate bounded 15-second cooperative deadline.

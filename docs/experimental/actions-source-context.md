# Actions source context in the trusted SDK

`scanGithubActions(directory, options)` and the Actions branch of
`scanLocalSurface` accept a trusted in-process `sourceContext` option:

- `workspace` is the default and preserves existing behavior: inspect bounded
  `.github/workflows` files, selected root action metadata, workspace-relative
  local action/reusable-workflow references and supported entrypoints.
- `action-repository` inspects a captured action repository rather than its
  caller's workspace. Initial admission requires one safely captured root
  `action.yml` or `action.yaml`. Missing, ambiguous or unsafe root metadata stays
  an explicit REVIEW coverage gap; there is no workflow fallback. The scanner
  does not enumerate or probe `.github/workflows` as a workflow directory.

In repository context, executable composite `uses: ./...` declarations remain
**caller-workspace-relative and unresolved**. A same-spelled directory inside
this action repository is not the caller workspace. The scanner records a
bounded unresolved reference with a hash of the spelling before normalizing,
checking filesystem metadata, opening or reading that local target. No repository decoy is admitted.
Dynamic, malformed and budget-omitted declarations retain existing parser gaps.

Root action Node `main`, `pre` and `post` fields remain action-relative.
Supported `GITHUB_ACTION_PATH` / `github.action_path` anchored composite scripts
retain their existing exact-path, role, no-link, stable-read and shared-budget
checks. Explicitly declared runtime paths are still evaluated under those
checks; repository mode does not grant filesystem authority or resolve unknown
imports, shell semantics, runtime bindings or the dependency graph.

```js
const result = await scanGithubActions(capturedActionDirectory, {
  sourceContext: "action-repository",
  expectedGitRevision: externallyPinnedRevision,
  gitObjectProof: capturedRawObjectProof,
  jevReview: "preview",
  jevOptions: { apiKey: "" }
});
```

Only the files actually collected in this context enter the optional Git object
selection proof, static analysis and ordinary Jev source selection. A proof can
therefore verify the selected action sources while maintenance files and
workspace targets remain uninspected. This does not authenticate repository
origin, verify omitted blobs, select the caller's build, complete source coverage
or approve installation. Proof failure still occurs before worker/classification
or Jev handoff. Preview preserves the entire static report and actual
installation-authorization policy.

`sourceCoverage.sourceContext` reports the fixed enum.
`workspaceRelativeReferencesUnresolved` counts the unresolved local-use references
actually recorded within the traversal ceiling, not an unbounded total of all
possible workspace dependencies. Reaching a reference ceiling retains its gap.
`sourceLimits` reports the existing lowered file, byte, reference and depth
limits; no ceiling is increased. Public MCP/cohort projection permits only the
fixed context enum and validated numeric fields, with malformed or historical
missing values unknown (`null`). Raw unresolved spellings are not copied into
these fields.

Unsupported contexts and use of this option for other local surfaces are
rejected. This change introduces no CLI/MCP parameter, acquisition callback,
remote request, target execution or live Jev request. A future pinned archive
adapter can explicitly request repository context, but must separately verify
its archive, identity and source handoff. REVIEW/native/source holds remain.
No new empirical accuracy, score increase or release is established here.

Workspace scans can also capture a **possible workflow script context** from a
supported workflow step using `actions/github-script@<literal-ref>`. The bounded
`with.script` AST must contain an unshadowed CommonJS `require` with exactly one
literal string argument, for example:

```yaml
jobs:
  example:
    steps:
      - uses: actions/github-script@v7
        with:
          script: |
            require('${{ github.workspace }}/sample-tools/inert-unit.cjs')
```

Only the exact `${{ github.workspace }}/` prefix anchors this source candidate
to the scan workspace. A template literal with no JavaScript substitutions is
also supported. The remainder must be a portable relative `.js`, `.cjs` or
`.mjs` path; sensitive paths, `node_modules`, traversal, links, hardlinks,
unsafe reads and shared file/byte/reference limits prevent collection. Duplicate
or otherwise unsupported YAML, unknown expressions, dynamic arguments, package imports,
other adapters/fields and shadowed or reassigned `require` do not establish this
context. Shadow checks conservatively reject bindings anywhere in the inline
script, including unrelated nested scopes. Comments and ordinary string data
cannot invent `require` calls. These are authored grammar boundaries, not a
complete adapter interpreter or import graph.

The `workflow-context-script` collection edge admits original text for bounded
static text inspection and ordinary original-source Jev selection. It does not
add `runtimeFiles`, typed-input authority, shell-stage guarantees, maliciousness
or execution proof. An independent supported explicit edge preserves its
stronger existing role regardless of discovery order. No helper is executed,
remote adapter code is fetched, or workspace reference inside an action
repository resolved. Preview keeps the static report and installation holds
unchanged and makes no live model request. Inert fixtures establish grammar and
safety behavior only; they establish no family accuracy, maturity credit or
improvement on a frozen evaluation case. Frozen SDK evaluation remains unchanged.

If normal supported action-runtime import discovery independently resolves a
previously captured context helper, its original snapshot also becomes a module
source for the contextual input model. This role comes from that import, not the
adapter context edge. Cached bytes are not reread or charged twice against the
shared source budget; the expanded selected-action source set must still pass
any requested original-byte Git proof before parser or contextual use. Runtime
roots and imported paths remain deduplicated in source selection.

Only the weak workflow helper reader has a context-only YAML entrypoint that
admits single-line simple flow sequences such as an unrelated
`marker: [sample_flag]` under an unrelated `envelope` mapping as **opaque** nodes. It discards their elements
and scalar values. Such nodes cannot own `jobs`, a job, `steps`, `with`, `script`
or `uses`, and cannot supply event, binding, runtime or typed-input authority.
The ordinary workflow, secret-flow and typed-input readers still use the strict
mapping subset and reject these sequences; their default grammar is unchanged.
This exception does not add general flow-style YAML support.

The opaque grammar permits an empty sequence or comma-separated plain atoms
(`A-Z`, `a-z`, digits, `_`, `.`, `/`, `-`) and valid single/double-quoted scalar
atoms, followed only by whitespace or a separated comment. Nested collections,
unquoted colons, tags, anchors, document markers, empty/trailing elements,
malformed quotes, multiline sequences and duplicate mappings remain unsupported.
Each sequence is limited to 2,048 source characters, 64 atoms and 256 source
characters per atom; atom counts also consume the existing 2,000-node mapping
budget. Existing depth and file-byte ceilings apply, with no caller override.
Original source bytes alone enter ordinary Jev selection. Authored fixtures for
this exception provide no detection, family, score or evaluation credit.

Local Actions workflow, metadata, helper and imported-module snapshots retain an
initial UTF-8 BOM as part of the original source text. Fatal decoding and exact
UTF-8 re-encoding keep source hashes, Git selections and Jev excerpt offsets
bound to the bytes read. This does not relax semantic parsers: BOM-bearing YAML
remains outside the strict mapping subset, while JavaScript follows its existing
parser whitespace rules. Source capture alone adds no runtime or input role.

The context-only mapping reader also accepts literal block headers `|-` and
`|+` alongside bare `|`, with an optional separated header comment. It removes
inferred YAML indentation, normalizes CRLF to LF, and applies strip, clip or keep
chomping to the semantic scalar. `github-script` discovery parses that cooked
JavaScript text, including accurate multiline string and line-continuation
contents. The original workflow bytes remain the captured source and Jev input;
the cooked scalar is never substituted into source evidence.

Folded blocks, explicit indentation indicators, tags, anchors, malformed header
suffixes, invalid indentation and duplicate mappings remain unsupported. Block
scalars cannot provide structural mapping/step ownership, and comments or quoted
examples cannot invent helper calls. Both the original block representation and
its cooked script retain the existing 16 KiB inline-script ceiling; source files,
ASTs and helper reads keep their existing shared budgets. Strict workflow,
secret-flow and typed-input readers retain their previous grammar and bare-`|`
representation; `|-` and `|+` do not gain authority in those readers. Authored
fixtures for this context exception establish no accuracy, family or score credit.

Context discovery accepts single-line scalar items in block sequences as opaque
data, such as an unrelated list of branch names or dependencies. Each item uses
the existing supported scalar syntax, has a 256-character ceiling, and counts
against the shared node and depth limits. Its value is discarded: it cannot
establish a job, step, script or binding. Indented continuation content, aliases,
tags and complex sequence items remain unsupported. Strict workflow, secret and
typed-input readers keep their previous grammar. Captured workflow/helper bytes,
Jev parity and collector budgets remain unchanged.

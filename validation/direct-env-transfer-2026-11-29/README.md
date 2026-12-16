# Known runtime/dist transfer regression

An Actions routing test exposed a path-sensitive detector gap. The identical
direct whole-environment request body produced BLOCK in ordinary runtime code
but REVIEW under `dist`, despite literal Node action metadata selecting the
file. This was the existing generated-output co-location downgrade, rather than
an inline-versus-alias distinction. The original result is retained here.

The exact 307,333-byte synthetic source, including its 300-KiB comment padding,
was replayed using the actual `scanGithubActions` API with large-entrypoint mode.
The source SHA-256 stayed
`aa37d85eb97146335a7945d417cbb74cd4c952787841f752e3cced305b9ee719`
in all eight observations. No target source was executed.

| Literal runtime target | Before | After linked-evidence fix |
| --- | --- | --- |
| `local/main.js` | BLOCK | BLOCK |
| `local/dist/main.js` | REVIEW | BLOCK |
| `local/vendor/main.js` | BLOCK | BLOCK |
| `local/examples/dist/main.js` | REVIEW | BLOCK |

[replay.json](replay.json) retains exact clean source revisions, scanner build
identities, input hash/size, observed finding counts and mandatory refusal of
execution. The before source was `62d2565`; the tested correction was `f6bf582`.
Full-source acquisition completed in every observation, and all result hashes
matched the known fixture. The fixture construction remains in the committed
regression test; source payloads and raw snippets are absent from this evidence.

The new finding links whole-environment serialization to the supported `fetch`
request body under ordinary unmodified global-builtin assumptions. Only this
supported AST relationship bypasses the generated-path downgrade. Existing
same-file co-location findings, unreferenced generated/docs behavior, unsupported
languages and resource boundaries are retained. This conditional relationship
does not prove completed transfer, actual execution, malicious intent or complete
runtime analysis. Older action runtimes and mutable host globals remain
limitations; semantic holds and installation refusal are unchanged.

Independent read-only review found invalid extra Request options and non-ASCII
method folding accepted by an initial uncommitted proof. Those cases were
restricted before this candidate: only `method` and `body` options, supported
ASCII methods and default-port HTTP(S) targets earn the proof. Static imports/
source re-exports, including those after the request in textual order, also
abstain because dependency effects can precede module execution. Negative tests
preserve these boundaries. No threshold, marker list or expected verdict was
changed to conceal the original failure.

This is targeted same-input verification of a known synthetic regression, not a
new independent malicious/benign corpus or an accuracy denominator.
[summary.json](summary.json) records this distinction and result/log digests.
Validation: 144 focused tests passed, repository lint passed, and the 88-case
calibration gate passed. Browser/site bundles were regenerated. No network
request, Jev upload/call, package installation or target build was part of the
replay. The existing 1,048,576-UTF-16-code-unit AST boundary remains intact.

See [supported proof and limitations](../../docs/experimental/direct-environment-export.md).

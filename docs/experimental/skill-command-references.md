# Local skill and plugin command references

The development skill scanner records command references from recognized
`plugin.json`, `hooks.json`, `mcp.json`, `.mcp.json`, `settings.json` and
`settings.local.json` manifests. It inspects JSON object properties named
`command`, optionally paired with a literal string-array `args` on the same
object. This is bounded text inspection across host configuration shapes, not
validation that a specific agent will accept or execute the manifest.

`scanAgentSkills(root, options)` now returns `commandReferences`. Each entry
contains its manifest path, numeric command index, a source line when uniquely identified,
a bounded relative target when resolved, status and reason. Raw commands remain
only in finding snippets, which MCP redacts. Uninspected target text is replaced
by a SHA-256 identity because arbitrary command data can resemble a missing path. Statuses distinguish inspected
local text, missing targets, uninspected/excluded targets, escaping paths,
remote sources, external programs and dynamic/unsupported dispatch.

The literal subset covers direct relative script paths and immediate script
arguments to `node`, `nodejs`, `python`, `python3`, `sh`, `bash`, `zsh` and `ruby`.
Quoted literal arguments and an interpreter's `--` separator are accepted.
Interpreter options, `-c`/`-e`/`-m`, shell operators, expansions, escape syntax,
PATH resolution and command strings mixed with separate `args` remain unresolved.
Absolute and platform-specific script paths are refused. No program, shell,
interpreter or package manager is started, and no remote content is fetched.

Resolution uses the selected snapshot root, not an assumed manifest directory
or host working directory. A script under the snapshot can be inspected even
if its extension is unusual. Instructions and manifests get the first source
budget slots; referenced script text gets priority over other optional source.
Links, excluded credential/dependency directories, binary/non-UTF-8 content,
missing files and exhausted budgets remain coverage limitations. The command
ledger is capped at 500 entries across the scan, with explicit omissions.
Other existing file, entry, byte and manifest traversal limits still apply.

Bundled `.xml` templates and `.xsd` schemas are candidates for the same bounded
UTF-8 text collection. Their whole text, including XML comments, reaches the
neutral prompt-injection checks. They are not treated as JavaScript unless a
runtime reference explicitly selects the file. This does not parse XML, expand
entities, validate schemas, resolve imports, fetch external content or model
embedded scripts/XSLT. Binary/invalid-UTF-8 files, credentials, links and exhausted
budgets remain excluded. Full collection of XML text does not clear the skill's
mandatory behavioral REVIEW hold.

Inspected Node script targets are marked as runtime source, so a `.txt` suffix
does not suppress JavaScript behavioral checks. The scanner does not claim
Python/shell/Ruby behavioral parity or resolve transitive imports and external
command dependencies. Existing blocking evidence remains BLOCK; every skill scan
retains its mandatory semantic REVIEW hold regardless of command-reference status.

Collected script text reaches the existing Jev excerpt selector when requested.
Preview makes no Jev request; explicitly requested live review follows the same
operator key lookup, secret exclusions, pinned model, budgets and advisory-only
contract. Jev probabilities and failures cannot change static findings or grant
execution/installation authority. MCP must retain source redaction, including
command snippets. See [scan surfaces](../scan-surfaces.md) and
[the Jev contract](../integrations/jev.md).

Validation uses inert local fixtures and mocked Jev responses:

```sh
node --test test/skills-scan.test.js test/jev-review.test.js test/jev-selection.test.js
```

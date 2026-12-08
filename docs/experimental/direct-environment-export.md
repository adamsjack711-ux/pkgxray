# Direct whole-environment transfer evidence

Generated `dist`/`build` paths normally downgrade co-location-based behavioral
findings to REVIEW: bundlers concatenate unrelated modules, and a file containing
an environment read and a separate network call does not prove a transfer.
That safeguard remains. A new, narrow source-to-sink fact can retain HIGH when a
supported runtime JavaScript entrypoint directly sends the whole environment.

The motivating Actions routing fixture was not an inline-versus-alias problem.
The same bytes were BLOCK outside `dist` and REVIEW inside `dist`, even when the
literal action metadata selected that file as a Node runtime entrypoint. Both
the direct `JSON.stringify(process.env)` body and a `const` environment alias
were affected by the build-path downgrade. The exact direct-call shape remains
a padded regression fixture rather than being renamed to avoid the condition.

The new fact reuses the bounded Acorn AST already parsed by sensitive-flow
analysis. It requires a trusted runtime-path observation and a JavaScript
`.js`/`.cjs`/`.mjs` source path. The supported proof is deliberately straight-line:

- Unshadowed, unmodified global `process.env` supplies the whole environment.
- Global `JSON.stringify` receives exactly that value, without a replacer.
- The resulting serialization reaches the `body` of a global `fetch` call with
  a literal/constant valid default-port HTTP(S) target and an explicit
  body-bearing method. The options object contains only `method` and `body`;
  unmodeled Request options or custom ports do not earn this narrow proof.
- Supported `const` aliases and ordinary data-only options objects can connect
  these expressions. No target code or function is executed during analysis.

Only this linked evidence bypasses the generated-path co-location downgrade.
It creates a HIGH `network-exfil-or-loader` finding with its own source citation;
existing weaker same-file findings can remain REVIEW. Internal proof-routing
flags are removed before returning reports. This does not promote the general
medium `credential-export` hint, which can describe legitimate authentication or
dormant/unresolved control flow. No severity threshold or destination marker
list was tuned.

This is a conditional source relationship under ordinary, unmodified global
builtins, not proof of completed transfer or certified execution. Hosts can
replace globals; older Node action runtimes such as Node 12/16 do not provide
native global `fetch`. The scanner does not resolve that ambient runtime here.
Existing runtime/semantic holds therefore remain and no execution is authorized.

The reader abstains on unknown calls/import effects before the request, branches,
loops, dormant function bodies, malformed syntax and unsupported expression
forms. A conservative whole-AST prepass also abstains if global names are bound
or their roots are mutated anywhere, even in an otherwise unrelated nested
scope. Selective environment objects, JSON replacers, strings/comments containing
sample code, ordinary logging and unreferenced generated sources do not earn
this fact. Existing co-location rules are unchanged and can still report their
own findings. Unsupported/native-language semantics remain unsupported.

The existing flow parser's per-file 1,048,576 UTF-16-code-unit ceiling applies;
larger files retain their prior flow-budget gap and cannot earn this AST proof.
The new reader independently limits traversal/value work to 50,000 operations
and nesting depth 128. This is a conservative static subset, not a complete
JavaScript interpreter, proof of execution, proof of malicious intent or a
general whole-environment flow solver. Ambient runtime replacement of globals,
transitive imports and unsupported control flow remain outside the model.

Validation includes the same bytes across real Actions `main`, `dist`, `vendor`
and example paths; npm `main` metadata; const aliases; direct request options;
shadowed/mutated globals; dead and dormant bodies; strings/comments/docs;
selective environment logging; unsupported languages and resource boundaries.
Browser/site bundles are regenerated from the same source. The original
REVIEW outcome is retained as the known pre-fix regression result, not erased
from the testing history. No target execution, public package upload or live
Jev call was used to obtain the change.

```sh
node --test test/direct-environment-export.test.js test/flow-analysis.test.js test/auditor.test.js test/browser-parity.test.js
```

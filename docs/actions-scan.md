# Experimental GitHub Actions scan

`scanGithubActions(projectPath, options)` in `src/actions-scan.js` inspects the
project's immediate `.github/workflows/*.yml` and `*.yaml` files as data. It never
runs a workflow, clones an action, downloads a container, or executes package code.
This is an experimental local scan, not a workflow execution approval.

The first slice identifies:

- Action and reusable-workflow references using mutable tags, branches, or short
  commit references instead of full 40-character commit SHAs.
- Docker action references without a SHA-256 image digest.
- Workflow or job `permissions: write-all` declarations.
- Known attacker-controlled event fields interpolated directly into `run` source.
- Run commands that pipe downloaded content straight into an interpreter.
- Language-neutral prompt-injection and concealed-text findings from the shared engine.

These checks follow GitHub's [secure use guidance](https://docs.github.com/en/actions/reference/security/secure-use)
and [workflow syntax](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax).
A commit pin identifies immutable source; it does not prove that source is safe.
A mutable reference or broad permission is a REVIEW signal, not a malware claim.
Direct attacker-controlled event interpolation into run source is a BLOCK finding.
Passing the same event data through an environment variable avoids that particular
finding; safe handling still depends on the command that consumes it.

The scanner handles a bounded subset of block-mapping YAML with single-line
plain/quoted scalars and run block scalars. Flow collections, anchors, aliases,
multiline action references, complex quoted escapes, and other unsupported syntax
produce visible coverage reasons. It is not a general YAML parser. The workflow's
referenced actions, local actions, reusable workflows, downloaded scripts,
containers, repository settings, secret policy, and runtime behavior are not
transitively audited. Names are not checked against a trusted catalog, so this
slice makes no typosquat or publisher-identity claims.

Limits are 100 workflow files, 256 KiB per file, 4 MiB total source, and 1,000
workflow-directory entries. Callers can lower these limits. Oversized files,
invalid UTF-8, missing workflows, links, unreadable files, and exhausted budgets
remain visible as source gaps. The scanner refuses a symlink project root or
workflow directory. It only reads regular workflow files with no-follow and
bounded reads where supported by Node and the OS.

Every result has `allowed: false`, an incomplete source-coverage ledger, and a
mandatory authorization hold. A quiet or entirely pinned workflow remains REVIEW;
these limited checks cannot approve its execution. Source bytes and names are
returned for local integrations and should be treated as potentially sensitive.
MCP callers must apply operator-approved root enforcement and public response
redaction before exposing this API.

## Jev advisory review

Use `options.jevReview: "preview"` for the existing no-network excerpt preview,
or `"live"` for explicit hosted classification through the existing Jev adapter.
Credentials and the model remain controlled by the adapter; no target file can
configure them. `jevOptions` is an internal trusted-caller/testing seam and must
not be forwarded from an MCP tool argument.

Selected workflow text and filenames can leave the machine in live mode. The
existing bounded selector and sensitive-material exclusions apply. Jev only
classifies prompt-injection attempts in sampled text. It does not evaluate YAML
semantics, runtime safety, or publisher trust. Jev probabilities, failures, and
unavailability never change the static verdict or clear a mandatory hold. MCP
integrations must retain the existing operator opt-in and redact excerpt content
using `publicJevReview`.

Validation: `node --test test/actions-scan.test.js`. The tests use synthetic local
workflows and mocked API replies, including extreme Jev probabilities. No live
source upload or accuracy claim is part of these tests.

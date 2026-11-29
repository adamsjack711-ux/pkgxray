# Trusted local preparation v1

This separate frozen acceptance matrix automates trusted preparation of local signed dependency observations, followed by the existing keyless protected Linux review job. It is a local fixture pilot, not hosted GitHub enforcement or a registry acquisition service. Operator-selected immutable base/head Git commits and public repository identity determine the two root package manifest/lockfile inputs; no checkout, hooks or submitted code run.

The producer receives a protected private plan, local archive indices, a fresh local vulnerability feed, scanner/review policies, independently provisioned public-key trust, a private signing key and explicit expected scanner/controller/preparer identities. It signs complete observations using the existing producer and verifies both outputs before atomically publishing a public verification kit. BLOCK/WARN observations may be prepared; the verifier must still deny required review success. Signing observations never authorizes installation.

The public kit contains only operator selection/trust/policies, two observation envelopes and a preparation receipt. A public key is not automatically trusted merely because it appears in a kit: this pilot assumes the trusted operator provisions the private plan and protects the producer-to-verifier handoff. Private keys, the private plan, archive paths, raw submitted source and vulnerability feed contents must never be published or logged. A failed preparation leaves no partially published kit; an existing output remains intact.

Both phases use harmless local fixtures and network-disabled unprivileged Linux containers with no capabilities and no-new-privileges. The producer has only its explicitly protected key volume; the separate verifier has no private key or producer volume. No lifecycle/package scripts run, no registry/model/network request occurs and existing inputs/node_modules remain unchanged. Current locally provisioned policy/trust is required; unseen offline revocations cannot be discovered.

The baseline lacks the preparation command. Such cases are unsupported rather than passed or skipped. Existing authenticated observation, protected review, raw comparison and bundle contracts remain unchanged. Native OS/host compatibility, hosted workflow rollout, online registry acquisition, malicious trusted operator/host resistance and package-harmlessness claims remain outside this v1 pilot.

Reproduce the actual two-container matrix after explicit online image preparation:

```sh
docker build --network host -t pkgxray-trusted-preparation:local ci/trusted-preparation-v1
docker build --network host -t pkgxray-protected-pr:local ci/protected-pr-v1
node benchmark/trusted-preparation-v1/run.js --output validation/trusted-preparation-v1/repro-cases-1
node --test test/trusted-preparation-acceptance.test.js
node benchmark/trusted-preparation-v1/demo.js
```

Repeat the matrix three times with distinct output directories. `--case TP-001` is a diagnostic subset rather than full acceptance. An alternate checkout is the first positional argument. The baseline was actually rerun against the clean protected-pr worktree at exact commit `1c5c6e68714674083f2c11a6e976fc90f5f5bf6a`; baseline.json records that commit and20 unsupported,0 passed,0 skipped. The earlier exported-archive baseline with null Git identity is retained separately with explicit provenance rather than relabelled.

The producer image uses its installed entrypoint, a clean three-variable environment, host-matching nonzero uid/gid, readonly scanner/preparer/input mounts, private tmpfs, a readonly root filesystem, no capabilities, no-new-privileges and network none. This lets the actor read its mode0600 key without loosening permissions. The separate verifier receives only the public operator/envelope subdirectories, bare repository, trusted scanner/controller and writable audit output. The entire private input root and producer volume are absent there. Existing-output expectations apply to the two preexisting-output cases; no fresh output is expected to preserve a nonexistent prior directory.

Controlled producer execve calls include the existing quarantine's bounded tar listing/extraction, gzip decompression and chmod of private `/tmp/pkgxray-change-snapshot-*` staging, plus fixed Node/Git commands. The keyless verifier permits only its fixed Node job and controlled Git data operations. Neither role runs npm, lifecycle scripts or submitted code. Raw trace and public kit capture never copy the private input directory; refusal fixtures intentionally contain private material that must remain private.

The first Linux diagnostic refused incomplete flow analysis because macOS tar had added AppleDouble `._` JavaScript metadata entries. Linux extraction exposed six files instead of the intended three, and the scanner correctly held those binary-looking JS files. This new fixture now builds plain deterministic USTAR/gzip bytes and recalculates lockfile SRI before committing selected Git inputs. Scanner completeness checks and old fixture contracts were not relaxed. The two ordinary tests cover the frozen contract and portable/private fixture construction; actual Linux role coverage comes from the explicit matrix command.

The developer demo uses the host API with observed network guards, then passes its public kit to a separate network-disabled Linux verifier. It demonstrates local preparation and handoff; it does not establish native macOS enforcement or a native Linux host compatibility matrix. Final Linux matrix results and root's independently authored stability regressions are separate evidence populations.

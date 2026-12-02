# Guided setup (development checkout)

The setup wizard and doctor are implemented in this checkout. They are not yet
included in the published npm 1.2.1 package. From the repository, run:

```sh
node bin/audit.js setup
```

Choose CLI, MCP, or both. For MCP, choose a client and a local or hosted
connection. Local setup asks which project folder the server may read. Review
the destination and pkgxray entry, then answer `y` to save. The wizard runs
three inert examples through the actual static scanner and checks the local
MCP initialize/tools-list exchange. Hosted setup also checks the public server
before saving, without submitting any source or invoking scanning tools.

The wizard supports:

| Client | Destination | Connection |
| --- | --- | --- |
| Cursor | `~/.cursor/mcp.json` | Local or hosted |
| VS Code | `<project>/.vscode/mcp.json` | Local or hosted |
| Claude Desktop | Its standard macOS or Windows configuration file | Local |
| Claude Code | User-level `~/.claude.json`, pkgxray entry only | Local or hosted |
| Claude hosted connector | Instructions to add `https://mcp.pkgxray.ca/mcp` in the app | Hosted; subject to account availability |
| Manual | Prints the pkgxray entry | Local or hosted |

VS Code configuration is project-scoped. Cursor and Claude Desktop configuration
is user-scoped, as is Claude Code configuration; the local pkgxray entry still restricts file access to the chosen
project. The client must reload, approve, and connect to the server. A successful
self-test does not prove the client has connected.

## Preview and automate

```sh
node bin/audit.js setup --mode both --client vscode --connection local --project /absolute/path/to/project --dry-run
node bin/audit.js setup --mode both --client vscode --connection local --project /absolute/path/to/project --yes
node bin/audit.js doctor --project /absolute/path/to/project
node bin/audit.js doctor --format json
```

`--dry-run` writes nothing and makes no hosted network request. Without a terminal,
setup does not save unless `--yes` and explicit mode, client, connection, and
(for local MCP) project are supplied. `--format json` produces machine-readable
results without interactive prompts. CLI-only setup writes no configuration.

Local MCP uses the absolute Node executable and server file from this installation;
it needs no download to start. Rerun setup if either installation moves. A temporary
`npx` cache is refused for local configuration: use a stable installation or the
hosted connection. Paths containing the platform's root-list separator are refused.

## Undo

```sh
node bin/audit.js setup --undo --client vscode --project /absolute/path/to/project
```

Undo restores the previous pkgxray entry. If the configuration is unchanged, it
restores the original bytes or removes a file created by setup. If other entries
have changed, it preserves those edits. If the pkgxray entry itself has changed,
undo stops for manual review. For a different client, supply its original
`--client`; for automation, add `--yes`.

Backups are kept privately in `~/.config/pkgxray/setup` with directory mode 0700
and file mode 0600 on POSIX systems. Windows permissions follow the user's
profile ACLs. Backups can contain credentials from the original client config;
they are removed after successful undo. Setup only previews its own entry.
Existing servers and other settings are preserved. Comments/JSONC, malformed
configuration, symlinks, special files, or files larger than 1 MiB cause setup to
stop without overwriting the configuration; choose manual integration instead.

If interrupted, rerun undo with the same client/project. If an `active.lock`
remains, first confirm no setup process is running, then remove only that lock
and retry. Keep the backup receipt until recovery is complete.

## Scope

Standard scanning requires Node.js 18 or newer. Setup does not install dependencies,
change billing, enable VM execution, or install Docker/QEMU. The VM remains optional
and experimental, with a separate explicit execution consent flow. Local MCP
configuration explicitly disables its VM tool. Hosted MCP receives any source
submitted to it and supports static analysis and npm metadata checks, not VM scans.

The demo illustrates SAFE, REVIEW, and BLOCK; it is not evidence that a real package
is harmless. Doctor verifies the bundled scanner and local MCP transport, not
VM isolation, hosted service availability, or every client integration.

## Local VM verification (maintainers)

The experimental VM is available in this development checkout. It is not enabled
on the public MCP endpoint or website. Run the host-side regression checks with:

```sh
npm run test:vm:unit
```

To exercise the actual guest, install QEMU with native hardware virtualization
and provide a local Docker engine for building trusted boot assets. Then run:

```sh
npm run build:vm
npm run test:vm
```

The build sends only the five trusted VM source files to the local builder.
Sample code runs in QEMU, with no external network adapter, shared host folders,
or host credentials. The guest has 512 MiB RAM and one CPU; its disks are
read-only and writable workspaces are disposable. Asset digests are checked on
each run, and changing guest sources requires a rebuild.

The suite uses synthetic fixtures for all eleven credential honeypots, aliases,
TCP/UDP/IPv6 denial, isolated DNS, CI and MCP configuration tampering, forged
results, runtime command replacement, detached children, process/memory/file
limits, output/trace floods, and deadlines. It also rejects an unsafe archive
and checks the host watchdog. Each run checks cleanup and prints timings.
For a single fixture, use `npm run test:vm -- udp-egress`.

Failed or interrupted execution requires review. The host rejects contradictory
"not-observed" reports when execution or monitoring is incomplete. A completed
run without findings never approves installation or clears static risk.

Actual guest verification has been performed on macOS ARM64 using HVF. Linux KVM
and Windows WHPX launch arguments have unit coverage, but still need guest runs
on those platforms. These tests do not establish resistance to unknown guest
kernel or QEMU vulnerabilities, and compromised guest kernels can falsify the
guest monitor. Dependencies are not downloaded; delayed, interactive, and
environment-dependent behavior may remain dormant. Keep public execution
disabled while those release requirements are assessed.

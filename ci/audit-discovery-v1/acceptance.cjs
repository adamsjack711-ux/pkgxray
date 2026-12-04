"use strict";
// Executes the workflow's actual Bash control flow with an inert scanner shim.
// Only its temporary target-list location is moved into our disposable fixture.
const fs = require("node:fs"), os = require("node:os"), path = require("node:path");
const crypto = require("node:crypto"), { spawnSync } = require("node:child_process");
const workflow = process.argv[2] || path.resolve(__dirname, "../../.github/workflows/pkgxray-audit.yml");
const bytes = fs.readFileSync(workflow), text = bytes.toString();
const section = text.slice(text.indexOf("      - name: Audit dependencies or package"));
const marker = "        run: |\n", start = section.indexOf(marker);
if (start < 0) throw new Error("Audit workflow step missing");
const script = section.slice(start + marker.length).split("\n").map(line => {
  if (line && !line.startsWith("          ")) throw new Error("Unexpected workflow step boundary");
  return line.slice(10);
}).join("\n").replaceAll("/tmp/pkgxray-targets", '"$RUNNER_TEMP/pkgxray-targets"');
const fixtureLocks = ["ci/fixture/package-lock.json", "validation/fixture/package-lock.json", "benchmark/fixture/package-lock.json", "test/fixture/package-lock.json"];
const cases = [
  { id: "CF01", repo: "adamsjack711-ux/pkgxray", files: ["services/public-mcp/package-lock.json", ...fixtureLocks], calls: ["services/public-mcp/package-lock.json"], exit: 0 },
  { id: "CF02", repo: "example/consumer", files: ["services/public-mcp/package-lock.json", ...fixtureLocks], calls: ["services/public-mcp/package-lock.json", ...fixtureLocks], exit: 0 },
  { id: "CF03", repo: "adamsjack711-ux/pkgxray", files: ["ci/blocked/package-lock.json"], explicit: "ci/blocked/package-lock.json", calls: ["ci/blocked/package-lock.json"], exit: 1 },
  { id: "CF04", repo: "adamsjack711-ux/pkgxray", files: ["services/blocked/package-lock.json"], calls: ["services/blocked/package-lock.json"], exit: 1 },
  { id: "CF05", repo: "example/consumer", files: ["package.json", "ci/fixture/package.json"], calls: ["package.json", "ci/fixture/package.json"], exit: 0 },
  { id: "CF06", repo: "adamsjack711-ux/pkgxray", files: ["package.json", "validation/fixture/package.json"], calls: ["package.json"], exit: 0 },
  { id: "CF07", repo: "adamsjack711-ux/pkgxray", files: ["my app/package-lock.json"], explicit: "my app/package-lock.json", calls: ["my app/package-lock.json"], exit: 0 },
  { id: "CF08", repo: "adamsjack711-ux/pkgxray", files: ["package-lock.json"], failOn: "never", calls: [], exit: 1 }
];
const results = [];
for (const c of cases) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "pkgxray-ci-discovery-"));
  try {
    fs.chmodSync(root, 0o700);
    for (const file of c.files) {
      const target = path.join(root, file);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, "{}\n");
    }
    const callsFile = path.join(root, "scanner-calls.txt"), shim = path.join(root, "scanner.sh");
    fs.writeFileSync(shim, '#!/bin/sh\nprintf "%s\\n" "$2" >> "$CASE_CALLS"\ncase "$2" in *blocked*) exit 2;; *) exit 0;; esac\n', { mode: 0o700 });
    const r = spawnSync("/bin/bash", ["-e", "-c", script], { cwd: root, encoding: "utf8", timeout: 10000, maxBuffer: 1024 * 1024,
      env: { PATH: "/usr/bin:/bin", HOME: root, TMPDIR: root, LANG: "C", RUNNER_TEMP: root, GITHUB_REPOSITORY: c.repo,
        PKGXRAY_BIN: shim, CASE_CALLS: callsFile, LOCKFILE: c.explicit || "", PACKAGE_REFERENCE: "", FAIL_ON: c.failOn || "block", OUTPUT_FORMAT: "markdown" } });
    const calls = fs.existsSync(callsFile) ? fs.readFileSync(callsFile, "utf8").trim().split("\n").filter(Boolean).map(p => p.replace(/^\.\//, "")).sort() : [];
    const expected = [...c.calls].sort();
    results.push({ id: c.id, expectedExit: c.exit, actualExit: r.status, expectedTargets: expected, actualTargets: calls,
      pass: r.status === c.exit && r.signal === null && !r.error && JSON.stringify(calls) === JSON.stringify(expected),
      stdout: r.stdout, stderr: r.stderr, error: r.error?.message || null });
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
}
const passed = results.filter(r => r.pass).length;
console.log(JSON.stringify({ schemaVersion: 1, scope: "WORKFLOW_DISCOVERY_AND_VERDICT_CONTROL_WITH_INERT_SCANNER_ONLY", workflowSha256: crypto.createHash("sha256").update(bytes).digest("hex"),
  temporaryListLocationSubstituted: true, passed, failed: results.length - passed, total: results.length, skipped: 0, cases: results }, null, 2));
if (passed !== results.length) process.exitCode = 1;

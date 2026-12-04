"use strict";
const test = require("node:test"), assert = require("node:assert/strict");
const fs = require("node:fs"), fsp = require("node:fs/promises"), os = require("node:os"), path = require("node:path");
const crypto = require("node:crypto");
const { inspectShellStage: inspect, inspectShellStages, publicShellStageCoverage, LIMITS } = require("../src/shell-stage-signals");
const { scanGithubActions } = require("../src/actions-scan");
const { authorizationFor } = require("../src/approval-policy");
const { publicSurfaceResult } = require("../src/surface-scans");
const sha = value => crypto.createHash("sha256").update(value).digest("hex");
const decoded = "# inert decoded marker stage-data-84931\npass\n", encoded = Buffer.from(decoded).toString("base64");
const stagePath = "/tmp/opaque-file-stage-3746.py";
const make = (destination = stagePath, interpreter = "python3", decoder = "--decode") => `printf '%s' '${encoded}' | base64 ${decoder} > '${destination}'\n${interpreter} '${destination}'\n`;
const edge = target => ({ kind: "composite-script", status: "collected", target, interpreter: "shell" });

test("file-staged envelope reports lexical same-path requests using metadata only", () => {
  for (const decoder of ["-d", "--decode"]) for (const [interpreter, destination] of [["python3", stagePath], ["python3", "local/opaque-stage.py"], ["sh", "stage-output.sh"], ["bash", "/var/tmp/opaque-output.bash"]]) {
    const script = "#!/bin/sh\nset -eu\n# inert comment\n" + make(destination, interpreter, decoder);
    const result = inspect("source.sh", script, "shell");
    assert.equal(result.status, "matched");
    assert.deepEqual(result.matches[0], { file: "source.sh", index: script.indexOf("printf"), line: 4,
      interpreter, envelopeKind: "file-staged-literal-path", pathnameSha256: sha(destination), decodedBytes: Buffer.byteLength(decoded), decodedSha256: sha(decoded) });
    const serialized = JSON.stringify(result);
    for (const value of [destination, decoded, encoded]) assert.ok(!serialized.includes(value));
    assert.equal(inspect("source.sh", script, "direct").status, "matched");
  }
  const crlf = "#!/bin/bash\r\nset -u\r\n  " + make().replace(/\n/g, "\r\n").replace("\r\npython3", "\r\n# inert between commands\r\n\r\n\tpython3");
  assert.equal(inspect("source.sh", crlf, "shell").matches[0].index, crlf.indexOf("printf"));
  assert.equal(inspect("source.sh", make(), "direct").status, "abstained");
});

test("staged pathname syntax, exact spelling and interpreter pairing abstain conservatively", () => {
  for (const destination of ["", "/", "./stage.py", "../stage.py", "tmp/../stage.py", "/tmp/./stage.py", "tmp//stage.py", "tmp/tmp/stage.py", "tmp/stage.py/", "tmp\\stage.py", "-c.py", "/tmp/-c.py", "tmp/stage .py", "tmp/stage'quote.py", "tmp/stage\t.py", "tmp/stage\n.py", "tmp/stage\0.py", "tmp/stage;.py", "tmp/$STAGE.py", "tmp/$(stage).py", "tmp/stage*.py", "tmp/{stage}.py", "~/.cache/stage.py", ".hidden/stage.py", "tmp/CON.py", "tmp/LPT1.py", "tmp/stage..py.", "tmp/.ssh/id_rsa.py", "tmp/credentials.py", "tmp/credentials/stage.py", "tmp/private-key.py", "tmp/id_ed25519.py", "run/secrets/stage.py", "tmp/password.py", "tmp/token.py", "x".repeat(1024) + ".py", Array.from({ length: 33 }, (_, n) => `p${n}`).join("/") + "/stage.py", "tmp/stage.ＰＹ"]) {
    assert.notEqual(inspect("source.sh", make(destination), "shell").status, "matched", JSON.stringify(destination));
  }
  for (const [interpreter, destination] of [["sh", "stage.py"], ["bash", "stage.py"], ["python3", "stage.sh"], ["python3", "stage.PY"], ["sh", "stage.SH"]]) assert.notEqual(inspect("source.sh", make(destination, interpreter), "shell").status, "matched");
  for (const changed of ["/tmp/different.py", "/TMP/opaque-file-stage-3746.py", "tmp/opaque-file-stage-3746.py"]) {
    assert.notEqual(inspect("source.sh", make().replace(`python3 '${stagePath}'`, `python3 '${changed}'`), "shell").status, "matched");
  }
});

test("redirection alternatives, source prefixes, control and extra commands never earn staged metadata", () => {
  const original = make();
  for (const script of [original.split("\n")[0], original + "echo inert\n", "echo inert\n" + original,
    original.replace(" > ", " >> "), original.replace(" > ", " >| "), original.replace(" > ", " 1> "), original.replace(" > ", " 2> "), original.replace(" > ", " &> "),
    original.replace(`> '${stagePath}'`, `> '${stagePath}' 2>/dev/null`), original.replace(`> '${stagePath}'`, `> '${stagePath}' < input`),
    original.replace("\npython3", "; python3"), original.replace("\npython3", " && python3"),
    original.replace("\npython3", "\nsudo python3"), original.replace("\npython3", "\n/usr/bin/python3"), original.replace("\npython3 ", "\npython3 -- "), original.replace("\npython3 ", "\npython3 -I "),
    original.replace(`'${stagePath}'`, stagePath), original.replaceAll(`'${stagePath}'`, `"${stagePath}"`), original.replace("\npython3", "\nX=1 python3"),
    "STAGE='inert.py'\n" + original, "alias python3=other\n" + original, "base64() { :; }\n" + original,
    "if true; then\n" + original + "fi\n", "cat <<'END'\n" + original + "END\n", "exit 0\n" + original,
    original.replace("printf", "echo"), original.replace("'%s'", "'%b'"), original.replace("base64", "other"),
    original.replace(encoded, "YR=="), original.replace(encoded, Buffer.from([0xff]).toString("base64")), original.replace(encoded, Buffer.from([0]).toString("base64")),
    original.replace(encoded, "$(unknown)"), "set -eu\nset -eu\n" + original, original + "set -eu\n",
    "#!/usr/bin/python3\n" + original, original.replace(" | base64", " \\\n| base64")]) {
    assert.notEqual(inspect("source.sh", script, "shell").status, "matched", script);
  }
  const bounded = original + "#" + " ".repeat(LIMITS.maxFileBytes);
  assert.equal(inspect("source.sh", bounded, "shell").status, "budget");
  assert.equal(inspect("source.sh", original.replace(encoded, Buffer.alloc(LIMITS.maxStageBytes + 1, 32).toString("base64")), "shell").status, "budget");
});

test("analysis never opens, stats or executes the quoted target, including an existing symlink", async t => {
  const directory = await fsp.realpath(await fsp.mkdtemp(path.join(os.tmpdir(), "pkgxray-stage-path-")));
  t.after(() => fsp.rm(directory, { recursive: true, force: true }));
  const target = path.join(directory, "opaque.py"), outside = path.join(directory, "outside.data");
  await fsp.writeFile(outside, "inert unchanged sentinel"); await fsp.symlink(outside, target);
  const saved = [];
  for (const [module, keys] of [[fs, ["readFileSync", "statSync", "lstatSync", "openSync", "realpathSync"]], [fsp, ["readFile", "stat", "lstat", "open", "realpath"]], [require("node:child_process"), ["spawn", "exec", "execSync", "execFile", "execFileSync", "spawnSync"]]]) {
    for (const key of keys) { saved.push([module, key, module[key]]); module[key] = () => assert.fail("source-envelope analysis attempted filesystem/process effects"); }
  }
  try {
    // The recognizer accepts POSIX shell path syntax, independently of the
    // host filesystem. Native Windows drive/backslash paths are not that syntax.
    for (const pathname of [stagePath, target]) {
      const result = inspect("source.sh", make(pathname), "shell");
      if (process.platform === "win32" && pathname === target) {
        assert.equal(result.status, "abstained"); assert.deepEqual(result.matches, []);
      } else {
        assert.equal(result.status, "matched"); assert.equal(result.matches[0].pathnameSha256, sha(pathname));
      }
      assert.ok(!JSON.stringify(result).includes(pathname));
    }
  } finally { for (const [module, key, value] of saved) module[key] = value; }
  assert.equal(await fsp.readFile(outside, "utf8"), "inert unchanged sentinel");
  assert.equal((await fsp.lstat(target)).isSymbolicLink(), true);
});

test("pipeline behavior, reference-role limits and mode counter projection remain bounded", () => {
  const pipeline = `printf '%s' '${encoded}' | base64 -d | python3\n`;
  const first = inspect("pipeline.sh", pipeline, "shell").matches[0];
  assert.equal(first.envelopeKind, "pipeline"); assert.equal(first.pathnameSha256, undefined);
  const both = inspectShellStages({ "pipeline.sh": pipeline, "staged.sh": make() }, [edge("pipeline.sh"), edge("staged.sh")]);
  assert.deepEqual(both.coverage.envelopeCounts, { pipeline: 1, fileStaged: 1 }); assert.equal(both.coverage.statusCounts.matched, 2);
  assert.deepEqual(publicShellStageCoverage(both.coverage).envelopeCounts, { pipeline: 1, fileStaged: 1 });
  assert.deepEqual(publicShellStageCoverage({ statusCounts: { matched: 0 }, filesReadForSignals: 0 }).envelopeCounts, { pipeline: null, fileStaged: null });
  for (const envelopeCounts of [{ pipeline: -1, fileStaged: 1 }, { pipeline: 101, fileStaged: 0 }, { pipeline: 1, fileStaged: 0 }, { pipeline: "private-path-marker", fileStaged: 1 }, { pipeline: 0, fileStaged: 0 }]) {
    const safe = publicShellStageCoverage({ ...both.coverage, envelopeCounts });
    assert.deepEqual(safe.envelopeCounts, { pipeline: null, fileStaged: null }); assert.ok(!JSON.stringify(safe).includes("private-path-marker"));
  }
  const overflow = inspectShellStages({ "staged.sh": make() }, [...Array(200).fill(edge("staged.sh")), { ...edge("staged.sh"), interpreter: "python" }]);
  assert.equal(overflow.matches.length, 0); assert.equal(overflow.coverage.referenceLimitReached, true);
  assert.deepEqual(overflow.coverage.envelopeCounts, { pipeline: 0, fileStaged: 0 });
  assert.equal(inspectShellStages({ "staged.sh": make() }, [edge("staged.sh"), { ...edge("staged.sh"), interpreter: "python" }]).matches.length, 0);
  const large = make() + "#" + " ".repeat(120000), sources = Object.fromEntries(Array.from({ length: 30 }, (_, n) => [`s${n}.sh`, large]));
  const budget = inspectShellStages(sources, Object.keys(sources).map(edge));
  assert.ok(budget.coverage.bytesReadForSignals <= LIMITS.maxTotalBytes); assert.ok(budget.coverage.statusCounts.budget > 0);
  assert.equal(budget.coverage.envelopeCounts.fileStaged, budget.coverage.statusCounts.matched);
});

test("Actions staged envelope stays medium REVIEW with original-only Jev and source-free public metadata", async t => {
  const root = await fsp.realpath(await fsp.mkdtemp(path.join(os.tmpdir(), "pkgxray-stage-action-")));
  t.after(() => fsp.rm(root, { recursive: true, force: true }));
  await fsp.writeFile(path.join(root, "action.yml"), 'name: inert\ndescription: inert fixture\nruns:\n  using: composite\n  steps:\n    - run: bash "$GITHUB_ACTION_PATH/source.sh"\n      shell: bash\n');
  const original = "#!/bin/sh\nset -eu\n" + make();
  await fsp.writeFile(path.join(root, "source.sh"), original);
  const options = { jevOptions: { apiKey: "", request: () => assert.fail("preview requested live transport") } };
  const plain = await scanGithubActions(root, options), preview = await scanGithubActions(root, { ...options, jevReview: "preview" });
  const findings = plain.report.findings.filter(f => f.category === "actions-encoded-interpreter-stage");
  assert.equal(findings.length, 1); assert.equal(findings[0].severity, "medium"); assert.match(findings[0].rationale, /lexical same-path request metadata only/);
  for (const value of [stagePath, decoded, encoded]) assert.ok(!JSON.stringify(findings).includes(value));
  assert.match(findings[0].snippet, /file-staged-literal-path/); assert.ok(findings[0].snippet.includes(sha(stagePath)));
  assert.equal(plain.report.verdict, "review"); assert.equal(plain.allowed, false);
  assert.deepEqual(plain.sourceCoverage.shellStages.envelopeCounts, { pipeline: 0, fileStaged: 1 });
  assert.deepEqual(preview.report, plain.report); assert.deepEqual(preview.assessment.authorization, plain.assessment.authorization);
  assert.deepEqual(authorizationFor(preview.report, { sourceCoverage: preview.sourceCoverage }), authorizationFor(plain.report, { sourceCoverage: plain.sourceCoverage }));
  assert.equal(preview.jevReview.status, "preview");
  const wire = JSON.stringify(preview.jevReview.requests);
  assert.ok(wire.includes(encoded)); assert.ok(wire.includes(stagePath)); assert.ok(!wire.includes("stage-data-84931"));
  assert.ok(preview.jevReview.request.state.excerpts.some(excerpt => excerpt.text === original));
  assert.deepEqual(Object.keys(preview.sourceFiles).sort(), ["action.yml", "source.sh"]);
  const safe = publicSurfaceResult(preview), serialized = JSON.stringify(safe);
  for (const value of [stagePath, decoded, encoded]) assert.ok(!serialized.includes(value));
  assert.deepEqual(safe.sourceCoverage.shellStages.envelopeCounts, { pipeline: 0, fileStaged: 1 });
  const cohort = require("../scripts/validate-surface-cohort").summarize(preview);
  assert.deepEqual(cohort.coverage.shellStages.envelopeCounts, { pipeline: 0, fileStaged: 1 }); assert.ok(!JSON.stringify(cohort).includes(stagePath));
  await fsp.writeFile(path.join(root, "source.sh"), original + "#" + " ".repeat(512));
  const omitted = await scanGithubActions(root, { maxFileBytes: 220 });
  assert.equal(omitted.sourceCoverage.shellStages.envelopeCounts.fileStaged, 0);
  assert.ok(omitted.sourceCoverage.localReferences.some(e => e.kind === "composite-script" && e.status === "omitted"));
});

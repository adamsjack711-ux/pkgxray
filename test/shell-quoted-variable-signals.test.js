"use strict";
const test = require("node:test"), assert = require("node:assert/strict");
const fs = require("node:fs"), fsp = require("node:fs/promises"), os = require("node:os"), path = require("node:path");
const crypto = require("node:crypto");
const { inspectShellStage: inspect, inspectShellStages, publicShellStageCoverage, LIMITS } = require("../src/shell-stage-signals");
const { scanGithubActions } = require("../src/actions-scan");
const { authorizationFor } = require("../src/approval-policy");
const { publicSurfaceResult } = require("../src/surface-scans");
const sha = text => crypto.createHash("sha256").update(text).digest("hex");
const decoded = "# inert quoted-stage marker data-572916\npass\n", encoded = Buffer.from(decoded).toString("base64");
const destination = "/tmp/quoted-envelope-output-5729.py";
const expansion = (name, braces) => braces ? `"\u0024{${name}}"` : `"\u0024${name}"`;
function make({ name = "stage_output", target = destination, interpreter = "python3", redirectBraces = false, operandBraces = true, decoder = "--decode" } = {}) {
  return `${name}='${target}'\nprintf '%s' '${encoded}' | base64 ${decoder} > ${expansion(name, redirectBraces)}\n${interpreter} ${expansion(name, operandBraces)}\n`;
}
const edge = target => ({ kind: "composite-script", status: "collected", target, interpreter: "shell" });

test("one prefixed assignment and exact quoted parameter operands produce only source-envelope metadata", () => {
  for (const name of ["stage_output", "script_payload", "stage_A1_b", "stage_" + "x".repeat(58)]) {
    for (const redirectBraces of [false, true]) for (const operandBraces of [false, true]) for (const [interpreter, target] of [["python3", destination], ["sh", "local/output.sh"], ["bash", "/var/tmp/opaque-output.bash"]]) {
      const script = "#!/bin/sh\nset -eu\n# inert prefix\n" + make({ name, interpreter, target, redirectBraces, operandBraces });
      const result = inspect("source.sh", script, "shell");
      assert.equal(result.status, "matched");
      assert.deepEqual(result.matches[0], { file: "source.sh", index: script.indexOf(name + "="), line: 4,
        interpreter, envelopeKind: "file-staged-quoted-variable", pathnameSha256: sha(target), decodedBytes: Buffer.byteLength(decoded), decodedSha256: sha(decoded) });
      for (const value of [name, target, decoded, encoded]) assert.ok(!JSON.stringify(result).includes(value));
      assert.equal(inspect("source.sh", script, "direct").status, "matched");
    }
  }
  const crlf = "#!/bin/bash\r\n" + make({ decoder: "-d" }).replace(/\n/g, "\r\n").replace("\r\nprintf", "\r\n# inert between\r\n\tprintf");
  assert.equal(inspect("source.sh", crlf, "shell").matches[0].index, crlf.indexOf("stage_output="));
  assert.equal(inspect("source.sh", make(), "direct").status, "abstained");
});

test("only the positive stage_/script_ namespace is accepted, including rejection of runtime variables", () => {
  for (const name of ["PATH", "path", "IFS", "ENV", "BASH_ENV", "SHELLOPTS", "BASHOPTS", "CDPATH", "FPATH", "GLOBIGNORE", "PROMPT_COMMAND", "PS4", "RANDOM", "SRANDOM", "SECONDS", "LINENO", "PIPESTATUS", "GROUPS", "UID", "EUID", "PPID", "BASHPID", "BASH_VERSION", "PYTHONPATH", "LD_PRELOAD", "LC_ALL", "HOME", "PWD", "TMPDIR", "GITHUB_ACTION_PATH", "ordinary_name", "Stage_output", "STAGE_FILE", "SCRIPT_PATH", "stage_", "script_", "_stage_output", "1stage_output", "stage-name", "stage_" + "x".repeat(59)]) {
    assert.notEqual(inspect("source.sh", make({ name }), "shell").status, "matched", name);
  }
});

test("assignments, parameter grammar and full-file order cannot be widened into mutable or dynamic binding claims", () => {
  const source = make();
  for (const script of [
    source.replace("stage_output=", "stage_output ="), source.replace("stage_output=", "stage_output= "), source.replace("stage_output=", "stage_output+="),
    ...["export ", "readonly ", "local ", "declare ", "typeset ", "command "].map(prefix => prefix + source),
    "stage_other='inert.py'\n" + source, source + "stage_output='other.py'\n", source.replace("\nprintf", "\nstage_output='other.py'\nprintf"),
    source.replace("\npython3", "\nexport stage_output\npython3"), source.replace("\nprintf", "\ntrap 'true' DEBUG\nprintf"),
    source.replace("\npython3", "\npython3 -I"), source.replace("\npython3", "\nsudo python3"), source.replace("\npython3", "\n/usr/bin/python3"),
    source.replace(" > ", " >> "), source.replace(" > ", " >| "), source.replace(" > ", " 1> "), source.replace(" > ", " &> "), source.replace("\npython3", " 2>/dev/null\npython3"),
    "if true; then\n" + source + "fi\n", "cat <<'END'\n" + source + "END\n", "exit 0\n" + source, source + "echo inert\n",
    source.replace(`'${destination}'`, `"${destination}"`), source.replace(`'${destination}'`, "'$OTHER'"), source.replace(`'${destination}'`, "'$(unknown)'"),
    source.replace("printf", "echo"), source.replace("'%s'", "'%b'"), source.replace(encoded, "YR=="), source.replace(encoded, Buffer.from([0xff]).toString("base64")),
    source.replace("\npython3", "; python3"), source.replace("\npython3", " && python3"), source.replace("\npython3", " \\\npython3"),
    "set -eu\nset -eu\n" + source, source + "set -eu\n", "#!/usr/bin/python3\n" + source
  ]) assert.notEqual(inspect("source.sh", script, "shell").status, "matched", script);
  for (const value of ['$stage_other', '${stage_other}', '${Stage_output}', '${stage_output:-inert.py}', '${stage_output:=inert.py}', '${stage_output:+inert.py}', '${!stage_output}', '${#stage_output}', '${stage_output[0]}', '$((stage_output))', '${stage_output%.py}', '${stage_output}/suffix', '$stage_output.py', '${stage_output}extra', '\\$stage_output', '$1', '$?', '$@']) {
    for (const literal of ['"$stage_output"', '"${stage_output}"']) {
      assert.notEqual(inspect("source.sh", source.replace(literal, `"${value}"`), "shell").status, "matched", value);
    }
  }
  for (const literal of ['"$stage_output"', '"${stage_output}"']) {
    assert.notEqual(inspect("source.sh", source.replace(literal, literal.slice(1, -1)), "shell").status, "matched");
    assert.notEqual(inspect("source.sh", source.replace(literal, literal + '""'), "shell").status, "matched");
  }
});

test("path, source, decoded-byte and aggregate/reference bounds apply unchanged to quoted-variable stages", () => {
  for (const target of ["../out.py", "./out.py", "dir//out.py", "dir/dir/out.py", "dir\\out.py", "-c.py", "dir/out py", "dir/out'py", "dir/out\n.py", "dir/.env.py", "secrets/out.py", "credentials.py", "dir/CON.py", "${HOME}/out.py", "out.sh"]) {
    assert.notEqual(inspect("source.sh", make({ target }), "shell").status, "matched", target);
  }
  const source = make();
  assert.notEqual(inspect("source.sh", source.split("\n").slice(0, 2).join("\n"), "shell").status, "matched");
  assert.equal(inspect("source.sh", source + "#" + " ".repeat(LIMITS.maxFileBytes), "shell").status, "budget");
  assert.equal(inspect("source.sh", source.replace(encoded, Buffer.alloc(LIMITS.maxStageBytes + 1, 32).toString("base64")), "shell").status, "budget");
  const sources = Object.fromEntries(Array.from({ length: 110 }, (_, n) => [`s${n}.sh`, source]));
  const limited = inspectShellStages(sources, Object.keys(sources).map(edge));
  assert.equal(limited.coverage.quotedVariableStages, LIMITS.maxFiles); assert.equal(limited.coverage.statusCounts.budget, 10);
  const padded = source + "#" + " ".repeat(120000);
  const aggregate = inspectShellStages(Object.fromEntries(Object.keys(sources).map(file => [file, padded])), Object.keys(sources).map(edge));
  assert.ok(aggregate.coverage.bytesReadForSignals <= LIMITS.maxTotalBytes); assert.ok(aggregate.coverage.statusCounts.budget > 0);
  const overflow = inspectShellStages({ "source.sh": source }, [...Array(200).fill(edge("source.sh")), { ...edge("source.sh"), interpreter: "python" }]);
  assert.equal(overflow.matches.length, 0); assert.equal(overflow.coverage.quotedVariableStages, 0); assert.equal(overflow.coverage.referenceLimitReached, true);
  assert.equal(inspectShellStages({ "source.sh": source }, [edge("source.sh"), { ...edge("source.sh"), interpreter: "python" }]).matches.length, 0);
});

test("quoted-variable path metadata never uses host expansion, target I/O or process execution", async t => {
  const root = await fsp.realpath(await fsp.mkdtemp(path.join(os.tmpdir(), "pkgxray-stage-variable-")));
  t.after(() => fsp.rm(root, { recursive: true, force: true }));
  const target = path.join(root, "opaque.py"), sentinel = path.join(root, "outside.data");
  await fsp.writeFile(sentinel, "inert unchanged sentinel"); await fsp.symlink(sentinel, target);
  const name = "stage_no_env_49317", oldEnv = process.env;
  const saved = [];
  for (const [module, keys] of [[fs, ["openSync", "readFileSync", "statSync", "lstatSync", "realpathSync"]], [fsp, ["open", "readFile", "stat", "lstat", "realpath"]], [require("node:child_process"), ["spawn", "spawnSync", "exec", "execSync", "execFile", "execFileSync"]]]) {
    for (const key of keys) { saved.push([module, key, module[key]]); module[key] = () => assert.fail("source-envelope analysis attempted target/process effects"); }
  }
  process.env = new Proxy(oldEnv, { get(object, key) { if (key === name) assert.fail("host variable was expanded"); return Reflect.get(object, key); } });
  try {
    // A native Windows pathname is outside the declared POSIX shell subset;
    // both supported lexical paths and refused host paths must remain inert.
    for (const pathname of [destination, target]) {
      const result = inspect("source.sh", make({ target: pathname, name }), "shell");
      if (process.platform === "win32" && pathname === target) {
        assert.equal(result.status, "abstained"); assert.deepEqual(result.matches, []);
      } else {
        assert.equal(result.status, "matched"); assert.equal(result.matches[0].pathnameSha256, sha(pathname));
      }
      for (const value of [name, pathname, encoded, decoded]) assert.ok(!JSON.stringify(result).includes(value));
    }
  } finally { process.env = oldEnv; for (const [module, key, value] of saved) module[key] = value; }
  assert.equal(await fsp.readFile(sentinel, "utf8"), "inert unchanged sentinel"); assert.equal((await fsp.lstat(target)).isSymbolicLink(), true);
});

test("quotedVariableStages is an optional bounded subset while old known envelope groups remain intact", () => {
  const pipeline = `printf '%s' '${encoded}' | base64 -d | python3\n`;
  const literal = `printf '%s' '${encoded}' | base64 -d > '${destination}'\npython3 '${destination}'\n`;
  const r = inspectShellStages({ "a.sh": pipeline, "b.sh": literal, "c.sh": make() }, [edge("a.sh"), edge("b.sh"), edge("c.sh")]);
  assert.deepEqual(r.coverage.envelopeCounts, { pipeline: 1, fileStaged: 2 }); assert.equal(r.coverage.quotedVariableStages, 1);
  assert.equal(publicShellStageCoverage(r.coverage).quotedVariableStages, 1);
  const { quotedVariableStages, ...historical } = r.coverage;
  const old = publicShellStageCoverage(historical); assert.equal(old.quotedVariableStages, null); assert.deepEqual(old.envelopeCounts, historical.envelopeCounts);
  for (const value of [-1, 3, 101, "variable-name-marker", {}, null]) {
    const safe = publicShellStageCoverage({ ...r.coverage, quotedVariableStages: value });
    assert.equal(safe.quotedVariableStages, null); assert.deepEqual(safe.envelopeCounts, r.coverage.envelopeCounts); assert.ok(!JSON.stringify(safe).includes("variable-name-marker"));
  }
  assert.equal(publicShellStageCoverage({ ...r.coverage, envelopeCounts: { pipeline: 1, fileStaged: 0 } }).quotedVariableStages, null);
  const previous = inspectShellStages({ "a.sh": pipeline, "b.sh": literal }, [edge("a.sh"), edge("b.sh")]);
  assert.equal(previous.coverage.quotedVariableStages, 0);
  assert.deepEqual(previous.matches.map(match => match.envelopeKind), ["pipeline", "file-staged-literal-path"]);
});

test("Actions quoted-variable stage remains medium REVIEW with original-only Jev and static-policy invariance", async t => {
  const root = await fsp.realpath(await fsp.mkdtemp(path.join(os.tmpdir(), "pkgxray-stage-variable-action-")));
  t.after(() => fsp.rm(root, { recursive: true, force: true }));
  await fsp.writeFile(path.join(root, "action.yml"), 'name: inert\ndescription: inert fixture\nruns:\n  using: composite\n  steps:\n    - run: bash "$GITHUB_ACTION_PATH/source.sh"\n      shell: bash\n');
  const original = "#!/bin/sh\nset -eu\n" + make(); await fsp.writeFile(path.join(root, "source.sh"), original);
  const options = { jevOptions: { apiKey: "", request: () => assert.fail("preview attempted live transport") } };
  const plain = await scanGithubActions(root, options), preview = await scanGithubActions(root, { ...options, jevReview: "preview" });
  const findings = plain.report.findings.filter(f => f.category === "actions-encoded-interpreter-stage");
  assert.equal(findings.length, 1); assert.equal(findings[0].severity, "medium"); assert.match(findings[0].rationale, /lexical binding\/request metadata only/);
  assert.ok(findings[0].snippet.includes("file-staged-quoted-variable"));
  for (const value of ["stage_output", destination, encoded, decoded]) assert.ok(!JSON.stringify(findings).includes(value));
  assert.equal(plain.report.verdict, "review"); assert.equal(plain.allowed, false);
  assert.deepEqual(plain.sourceCoverage.shellStages.envelopeCounts, { pipeline: 0, fileStaged: 1 }); assert.equal(plain.sourceCoverage.shellStages.quotedVariableStages, 1);
  assert.deepEqual(preview.report, plain.report); assert.deepEqual(preview.assessment.authorization, plain.assessment.authorization);
  assert.deepEqual(authorizationFor(preview.report, { sourceCoverage: preview.sourceCoverage }), authorizationFor(plain.report, { sourceCoverage: plain.sourceCoverage }));
  assert.equal(preview.jevReview.status, "preview");
  assert.ok(preview.jevReview.request.state.excerpts.some(excerpt => excerpt.text === original));
  const wire = JSON.stringify(preview.jevReview.requests); assert.ok(wire.includes(encoded)); assert.ok(wire.includes("stage_output")); assert.ok(wire.includes(destination)); assert.ok(!wire.includes("data-572916"));
  assert.deepEqual(Object.keys(preview.sourceFiles).sort(), ["action.yml", "source.sh"]);
  const safe = publicSurfaceResult(preview); for (const value of ["stage_output", destination, encoded, decoded]) assert.ok(!JSON.stringify(safe).includes(value));
  assert.equal(safe.sourceCoverage.shellStages.quotedVariableStages, 1);
  const cohort = require("../scripts/validate-surface-cohort").summarize(preview); assert.equal(cohort.coverage.shellStages.quotedVariableStages, 1); assert.ok(!JSON.stringify(cohort).includes(destination));
  await fsp.writeFile(path.join(root, "source.sh"), original + "#" + " ".repeat(512));
  const omitted = await scanGithubActions(root, { maxFileBytes: 220 }); assert.equal(omitted.sourceCoverage.shellStages.quotedVariableStages, 0);
  assert.ok(omitted.sourceCoverage.localReferences.some(ref => ref.kind === "composite-script" && ref.status === "omitted"));
});

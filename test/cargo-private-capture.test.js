"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const { crate } = require("./helpers/cargo-fixture");
const { CONTROLS, indexPin, runValidation, parseArgs } = require("../scripts/validate-cargo-public");
const { createCapture, openReplay, readStable, INDEX_LIMIT, ARCHIVE_LIMIT, archiveUrl } = require("../scripts/cargo-private-capture");
const fixturePins = data => Object.fromEntries([...data].map(([name, fixture]) => [name, fixture.pin.expectedArchiveSha256]));
const dummyPins = Object.fromEntries(CONTROLS.map(pin => [pin.name, "a".repeat(64)]));
const sha = bytes => crypto.createHash("sha256").update(bytes).digest("hex");
async function workspace(t) {
  const root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-private-test-")));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  return root;
}
async function assets(t) {
  const files = new Map();
  for (const control of CONTROLS) {
    const fixture = await crate(t, { name: control.name, version: control.version });
    const body = JSON.stringify({ name: control.name, vers: control.version, cksum: sha(fixture.bytes), yanked: false });
    files.set(control.name, { ...fixture, body, pin: indexPin(control, body) });
  }
  return files;
}
async function captureFixture(t, directory, data) {
  const capture = await createCapture(directory, CONTROLS, fixturePins(data));
  for (const control of CONTROLS) {
    const fixture = data.get(control.name);
    await capture.index(fixture.pin, fixture.body);
    await capture.archive(fixture.pin, fixture.archive);
  }
  return capture.finish();
}
test("private capture and real scanner offline replay preserve all five exact byte inputs without DNS or network", async t => {
  if (process.platform === "win32") return t.skip("Private capture profile requires POSIX ownership and exact permission modes");
  const directory = path.join(await workspace(t), "capture"), data = await assets(t);
  const captured = await runValidation({ runNetwork: true, captureDir: directory }, {
    fixtureArchivePins: fixturePins(data),
    getIndex: async pin => data.get(pin.name).body,
    downloadFile: async (url, destination) => {
      const control = CONTROLS.find(pin => archiveUrl(pin) === String(url));
      assert.ok(control); await fs.writeFile(destination, data.get(control.name).bytes, { flag: "wx", mode: 0o600 });
    }
  });
  assert.equal(captured.mode, "network-static-capture");
  assert.equal(captured.capture.complete, true);
  assert.equal(captured.summary.verified, 5);
  assert.equal((await fs.stat(directory)).mode & 0o777, 0o700);
  for (const name of await fs.readdir(directory)) assert.equal((await fs.stat(path.join(directory, name))).mode & 0o777, 0o600);
  const changed = [];
  for (const [module, keys] of [[require("node:https"), ["get", "request"]], [require("node:http"), ["get", "request"]], [require("node:dns"), ["lookup"]], [require("node:dns/promises"), ["lookup"]]]) {
    for (const key of keys) { changed.push([module, key, module[key]]); module[key] = () => assert.fail("offline network or DNS requested"); }
  }
  let replay;
  try {
    replay = await runValidation({ replayDir: directory, manifestSha256: captured.capture.manifestSha256 }, {
      fixtureArchivePins: fixturePins(data),
      getIndex: () => assert.fail("offline index requested"), downloadFile: () => assert.fail("offline transport requested")
    });
  } finally { for (const [module, key, value] of changed) module[key] = value; }
  assert.equal(replay.mode, "offline-capture-replay");
  assert.equal(replay.summary.verified, 5);
  assert.deepEqual(replay.rows.map(row => row.result), captured.rows.map(row => row.result));
  assert.equal(replay.capture.manifestSha256, captured.capture.manifestSha256);
  assert.equal(replay.jevRequested, false); assert.equal(replay.targetCodeExecuted, false);
});
test("capture and replay modes reject ambiguous or missing external pins before any work", async () => {
  for (const args of [["--capture-dir", "new"], ["--replay-dir", "old"], ["--run-network", "--replay-dir", "old"], ["--manifest-sha256", "a".repeat(64)], ["--replay-dir", "old", "--manifest-sha256", "INVALID"], ["--run-network", "--capture-dir", "a", "--capture-dir", "b"]]) assert.throws(() => parseArgs(args));
  assert.equal(parseArgs(["--replay-dir", "old", "--manifest-sha256", "a".repeat(64)]).manifestSha256, "a".repeat(64));
  await assert.rejects(runValidation({ captureDir: "new" }));
  await assert.rejects(runValidation({ captureDir: "new", runNetwork: "true" }));
  await assert.rejects(runValidation({ replayDir: "old" }));
});
test("capture rejects existing, linked and noncanonical directory roots without clobber", async t => {
  const parent = await workspace(t), existing = path.join(parent, "existing");
  await fs.mkdir(existing, { mode: 0o700 });
  await fs.writeFile(path.join(existing, "sentinel"), "unchanged");
  await assert.rejects(createCapture(existing, CONTROLS));
  await fs.symlink(existing, path.join(parent, "alias"));
  await assert.rejects(createCapture(path.join(parent, "alias", "new"), CONTROLS));
  await assert.rejects(openReplay(path.join(parent, "alias"), CONTROLS, indexPin, "a".repeat(64)));
  assert.equal(await fs.readFile(path.join(existing, "sentinel"), "utf8"), "unchanged");
});
test("capture rejects checksum mismatches, oversized receipts/archives and incomplete manifests", async t => {
  if (process.platform === "win32") return t.skip("Private capture profile requires POSIX ownership and exact permission modes");
  const parent = await workspace(t), capture = await createCapture(path.join(parent, "capture"), CONTROLS, dummyPins);
  const pin = indexPin(CONTROLS[0], JSON.stringify({ name: "itoa", vers: "1.0.14", cksum: "a".repeat(64) }));
  await assert.rejects(capture.index(pin, "x".repeat(INDEX_LIMIT + 1)));
  const body = JSON.stringify({ name: "itoa", vers: "1.0.14", cksum: "a".repeat(64) });
  await capture.index(pin, body);
  const bad = path.join(parent, "bad"); await fs.writeFile(bad, "inert");
  await assert.rejects(capture.archive(pin, bad));
  const fd = await fs.open(bad, "w"); await fd.truncate(ARCHIVE_LIMIT + 1); await fd.close();
  await assert.rejects(capture.archive(pin, bad));
  assert.deepEqual(await capture.finish(), { complete: false, manifestSha256: null });
  assert.deepEqual(await fs.readdir(path.join(parent, "capture")), ["itoa-1.0.14.index"]);
});
test("capture file creation is no-clobber and directory replacement is detected", async t => {
  if (process.platform === "win32") return t.skip("Private capture profile requires POSIX ownership and exact permission modes");
  const parent = await workspace(t), directory = path.join(parent, "capture");
  const capture = await createCapture(directory, CONTROLS, dummyPins);
  const body = JSON.stringify({ name: "itoa", vers: "1.0.14", cksum: "a".repeat(64) }), pin = indexPin(CONTROLS[0], body);
  await fs.writeFile(path.join(directory, "itoa-1.0.14.index"), "sentinel", { mode: 0o600 });
  await assert.rejects(capture.index(pin, body));
  assert.equal(await fs.readFile(path.join(directory, "itoa-1.0.14.index"), "utf8"), "sentinel");
  await fs.rename(directory, path.join(parent, "saved")); await fs.mkdir(directory, { mode: 0o700 });
  await assert.rejects(capture.index(pin, body));
});
test("replay refuses manifest/index/archive tampering, missing controls, links and public permissions", async t => {
  if (process.platform === "win32") return t.skip("Private capture profile requires POSIX ownership and exact permission modes");
  const parent = await workspace(t), data = await assets(t), directory = path.join(parent, "capture");
  const receipt = await captureFixture(t, directory, data);
  const replay = () => openReplay(directory, CONTROLS, indexPin, receipt.manifestSha256, fixturePins(data));
  const manifestPath = path.join(directory, "manifest.json"), originalManifest = await fs.readFile(manifestPath);
  await fs.writeFile(manifestPath, originalManifest.toString().replace('"cargo-public-five-v1"', '"different"'));
  await assert.rejects(replay()); await fs.writeFile(manifestPath, originalManifest);
  for (const extension of ["index", "crate"]) {
    const file = path.join(directory, `itoa-1.0.14.${extension}`), original = await fs.readFile(file);
    await fs.writeFile(file, "tampered"); await assert.rejects(replay()); await fs.writeFile(file, original);
    await fs.rename(file, `${file}.saved`); await assert.rejects(replay());
    await fs.symlink(`${file}.saved`, file); await assert.rejects(replay()); await fs.unlink(file);
    await fs.link(`${file}.saved`, file); await assert.rejects(replay()); await fs.unlink(file); await fs.rename(`${file}.saved`, file);
    await fs.chmod(file, 0o644); await assert.rejects(replay()); await fs.chmod(file, 0o600);
  }
  const opened = await replay();
  // Once verified, replacement capture bytes cannot change replay's retained buffers.
  await fs.writeFile(path.join(directory, "itoa-1.0.14.crate"), "changed after verification");
  const destination = path.join(parent, "download");
  await opened.downloadFile(archiveUrl(CONTROLS[0]), destination, { maxBytes: ARCHIVE_LIMIT });
  assert.equal(sha(await fs.readFile(destination)), data.get("itoa").pin.expectedArchiveSha256);
  await assert.rejects(opened.downloadFile("https://example.test/unpinned", path.join(parent, "other"), { maxBytes: ARCHIVE_LIMIT }));
  await assert.rejects(opened.downloadFile(archiveUrl(CONTROLS[0]), destination, { maxBytes: ARCHIVE_LIMIT }));
});
test("stable read rejects hardlinks, special files, canonical aliases and growth during descriptor read", async t => {
  const parent = await workspace(t), file = path.join(parent, "file");
  await fs.writeFile(file, "abc", { mode: 0o600 });
  await fs.link(file, path.join(parent, "hardlink")); await assert.rejects(readStable(file, 10)); await fs.unlink(path.join(parent, "hardlink"));
  await fs.symlink(file, path.join(parent, "link")); await assert.rejects(readStable(path.join(parent, "link"), 10));
  await assert.rejects(readStable(parent, 10));
  // Windows rejects the private mode before descriptor reads; race injection is POSIX-only.
  if (process.platform === "win32") {
    await assert.rejects(readStable(file, 10), /Nonprivate capture path/);
    return;
  }
  const originalOpen = fs.open;
  fs.open = async (...args) => {
    const fd = await originalOpen(...args);
    if (args[0] === file) {
      const read = fd.read.bind(fd); let first = true;
      fd.read = async (...readArgs) => { const result = await read(...readArgs); if (first) { first = false; await fs.appendFile(file, "d"); } return result; };
    }
    return fd;
  };
  try { await assert.rejects(readStable(file, 10)); } finally { fs.open = originalOpen; }
});
test("valid replay mode preserves five not-run errors on preflight failure and never falls back to network", async t => {
  const parent = await workspace(t);
  const forbidden = { getIndex: () => assert.fail("network fallback"), scan: () => assert.fail("scan before preflight"), downloadFile: () => assert.fail("transport fallback") };
  const report = await runValidation({ replayDir: path.join(parent, "missing"), manifestSha256: "a".repeat(64) }, forbidden);
  assert.equal(report.mode, "offline-capture-replay");
  assert.deepEqual(report.summary, { selected: 5, attempted: 0, scanned: 0, errors: 5, metrics: null });
  assert.equal(report.rows.length, 5); assert.ok(report.rows.every(row => row.status === "not-run"));
  assert.equal(report.capture.complete, false);
  const existing = await runValidation({ runNetwork: true, captureDir: parent }, forbidden);
  assert.equal(existing.summary.errors, 5); assert.equal(existing.summary.attempted, 0);
});
test("production capture pins remain the original exact archive checksums despite coherent replacement receipts", async t => {
  if (process.platform === "win32") return t.skip("Private capture profile requires POSIX ownership and exact permission modes");
  const parent = await workspace(t), data = await assets(t), directory = path.join(parent, "capture");
  const receipt = await captureFixture(t, directory, data);
  // Even an explicitly supplied hash of a coherent replacement fixture manifest
  // cannot change production's immutable original archive pins.
  await assert.rejects(openReplay(directory, CONTROLS, indexPin, receipt.manifestSha256));
  const report = await runValidation({ replayDir: directory, manifestSha256: receipt.manifestSha256 }, { scan: () => assert.fail("replacement scanned") });
  assert.equal(report.summary.errors, 5);
  const capture = await createCapture(path.join(parent, "production"), CONTROLS);
  await assert.rejects(capture.index(data.get("itoa").pin, data.get("itoa").body));
  assert.deepEqual(await fs.readdir(path.join(parent, "production")), []);
});
test("replay rejects reordered/missing controls and malformed oversized manifests even when externally repinned", async t => {
  if (process.platform === "win32") return t.skip("Private capture profile requires POSIX ownership and exact permission modes");
  const parent = await workspace(t), data = await assets(t), directory = path.join(parent, "capture");
  await captureFixture(t, directory, data);
  const file = path.join(directory, "manifest.json"), original = JSON.parse(await fs.readFile(file, "utf8"));
  for (const transform of [value => ({ ...value, rows: value.rows.slice(1) }), value => ({ ...value, rows: [...value.rows].reverse() }), value => ({ ...value, extra: "unsupported" }), () => " ".repeat(32769)]) {
    const value = transform(original), bytes = Buffer.from(typeof value === "string" ? value : JSON.stringify(value));
    await fs.writeFile(file, bytes);
    await assert.rejects(openReplay(directory, CONTROLS, indexPin, sha(bytes), fixturePins(data)));
  }
});
test("capture production constants match the historical five archive pins", async () => {
  const historical = require("../validation/cargo-public-2026-11-29/results.json");
  const { ORIGINAL_ARCHIVE_PINS } = require("../scripts/cargo-private-capture");
  assert.deepEqual(ORIGINAL_ARCHIVE_PINS, Object.fromEntries(historical.rows.map(row => [row.name, row.expectedArchiveSha256])));
});
test("capture finalization refuses archives changed after initial verified retention", async t => {
  if (process.platform === "win32") return t.skip("Private capture profile requires POSIX ownership and exact permission modes");
  const parent = await workspace(t), data = await assets(t), directory = path.join(parent, "capture");
  const capture = await createCapture(directory, CONTROLS, fixturePins(data));
  for (const control of CONTROLS) {
    const fixture = data.get(control.name);
    await capture.index(fixture.pin, fixture.body); await capture.archive(fixture.pin, fixture.archive);
  }
  await fs.writeFile(path.join(directory, "itoa-1.0.14.crate"), "changed");
  await assert.rejects(capture.finish());
  await assert.rejects(fs.access(path.join(directory, "manifest.json")));
});

test("Windows private capture refuses unsupported permission semantics before retention", { skip: process.platform !== "win32" }, async t => {
  const parent = await workspace(t), directory = path.join(parent, "capture"), file = path.join(parent, "inert.json");
  await fs.writeFile(file, "{}", { mode: 0o600 });
  await assert.rejects(readStable(file, 10), /Nonprivate capture path/);
  await assert.rejects(createCapture(directory, CONTROLS, dummyPins), /Nonprivate capture path/);
  await assert.rejects(openReplay(directory, CONTROLS, indexPin, "a".repeat(64), dummyPins), /Nonprivate capture path/);
});

"use strict";
const assert = require("node:assert/strict");
const test = require("node:test");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { extractWheel, crc32 } = require("../src/wheel");
const { zip } = require("./helpers/wheel-fixture");
async function fixture(t, bytes) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "pkgxray-wheel-"));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const archive = path.join(root, "fixture.whl"), dest = path.join(root, "unpacked");
  await fs.writeFile(archive, bytes); return { root, archive, dest };
}
test("wheel reads stored, deflated and data-descriptor members without stripping roots", async t => {
  assert.equal(crc32(Buffer.from("123456789")), 0xcbf43926);
  const { archive, dest } = await fixture(t, zip([
    { name: "demo/a.py", content: "VALUE = 1\n", method: 0 },
    { name: "demo/b.py", content: "VALUE = 2\n" },
    { name: "demo/c.py", content: "VALUE = 3\n", flags: 0x808 }
  ]));
  await extractWheel(archive, dest);
  assert.equal(await fs.readFile(path.join(dest, "demo/c.py"), "utf8"), "VALUE = 3\n");
});
test("wheel rejects unsafe paths, links, special files, encryption and ambiguous entries", async t => {
  const cases = [
    [{ name: "../escape.py" }], [{ name: "/absolute.py" }], [{ name: "C:/drive.py" }],
    [{ name: "demo\\escape.py" }], [{ name: "demo/./x.py" }], [{ name: "x\n.py" }],
    [{ name: "\ufeffdemo.py" }], [{ name: "NUL.py" }], [{ name: "foo./x.py" }], [{ name: "x.py", mode: 0o120777 }],
    [{ name: "x.py", mode: 0o010600 }], [{ name: "x.py", flags: 0x801 }],
    [{ name: "x.py", method: 12 }], [{ name: "x.py" }, { name: "x.py" }],
    [{ name: "demo/a.py" }, { name: "Demo/A.py" }], [{ name: "demo" }, { name: "demo/a.py" }]
  ];
  for (const entries of cases) {
    const { archive, dest } = await fixture(t, zip(entries));
    await assert.rejects(extractWheel(archive, dest), /Wheel rejected/);
  }
});
test("wheel bounds archive, entry counts, individual and total expansion", async t => {
  const { archive, dest } = await fixture(t, zip([{ name: "a.py", content: "a".repeat(10000) }, { name: "b.py", content: "x" }]));
  for (const options of [{ maxArchiveBytes: 10 }, { maxEntries: 1 }, { maxFileBytes: 100 }, { maxBytes: 10000 }]) {
    await assert.rejects(extractWheel(archive, dest, options), /limit exceeded/);
  }
});
test("wheel rejects corrupt CRC, sizes, local names, directory offsets and missing EOCD", async t => {
  const valid = zip([{ name: "a.py", content: "inert" }]);
  const badName = Buffer.from(valid); badName[30] = 98;
  const badDirectory = Buffer.from(valid); badDirectory.writeUInt32LE(1, valid.length - 6);
  const zip64 = Buffer.from(valid); zip64.writeUInt16LE(0xffff, valid.length - 12);
  for (const bytes of [zip([{ name: "a.py", content: "inert", crc: 1 }]), zip([{ name: "a.py", content: "a".repeat(1000), size: 1 }]), badName, badDirectory, zip64, valid.subarray(0, -1)]) {
    const { archive, dest } = await fixture(t, bytes);
    await assert.rejects(extractWheel(archive, dest));
  }
});
test("wheel refuses a pre-existing destination, preserving its symlink target", async t => {
  const { root, archive, dest } = await fixture(t, zip([{ name: "x.py", content: "inert" }]));
  const outside = path.join(root, "outside"); await fs.mkdir(outside); await fs.symlink(outside, dest);
  await assert.rejects(extractWheel(archive, dest));
  assert.deepEqual(await fs.readdir(outside), []);
});

"use strict";

const fs = require("node:fs/promises");
const crypto = require("node:crypto");

function reviewedDigest(eventName, { dryRun, inputDigest, releaseBody } = {}) {
  let expected;
  if (eventName === "release") {
    const lines = String(releaseBody || "").replaceAll("\r\n", "\n").split("\n");
    const matches = lines.filter(line => line.startsWith("Archive-SHA256:"));
    if (matches.length !== 1) throw new Error("GitHub Release must contain one Archive-SHA256 line");
    expected = matches[0].slice("Archive-SHA256:".length).trim();
  } else if (eventName === "workflow_dispatch") {
    expected = inputDigest || null;
    if (!expected && dryRun !== "true") throw new Error("Publication requires a reviewed archive SHA-256 input");
  } else if (eventName === "pull_request") {
    return null;
  } else {
    throw new Error("Unknown release workflow event");
  }
  if (expected && !/^[a-f0-9]{64}$/.test(expected)) throw new Error("Reviewed archive SHA-256 must be 64 lowercase hex characters");
  return expected;
}

async function verifyReviewedArchive(archivePath, eventName, options) {
  const expected = reviewedDigest(eventName, options);
  if (!expected) return { checked: false };
  const actual = crypto.createHash("sha256").update(await fs.readFile(archivePath)).digest("hex");
  if (actual !== expected) throw new Error("Packed archive differs from the reviewed SHA-256; publication refused");
  return { checked: true, sha256: actual };
}

async function main() {
  const archivePath = process.argv[2];
  if (!archivePath) throw new Error("Usage: verify-reviewed-archive.js <archive.tgz>");
  const eventName = process.env.GITHUB_EVENT_NAME;
  let releaseBody;
  if (eventName === "release") {
    const event = JSON.parse(await fs.readFile(process.env.GITHUB_EVENT_PATH, "utf8"));
    releaseBody = event.release?.body;
  }
  const result = await verifyReviewedArchive(archivePath, eventName, {
    dryRun: process.env.RELEASE_DRY_RUN,
    inputDigest: process.env.REVIEWED_SHA256,
    releaseBody
  });
  process.stdout.write(`${JSON.stringify(result)}\n`);
}

if (require.main === module) main().catch(error => { process.stderr.write(`${error.message}\n`); process.exitCode = 1; });
module.exports = { reviewedDigest, verifyReviewedArchive };

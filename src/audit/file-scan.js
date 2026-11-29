"use strict";

const { stripComments } = require("./text");
const { normalizeForDetection } = require("./normalize");
const { findExfilDomain, BULK_ENV_REGEXES, BULK_ENV_CLONE_REGEXES } = require("./patterns");

// The per-file context every file rule receives as `scan`. Each derived view is
// computed at most once and only on first use: comment stripping and
// lowercasing used to be repeated by up to eight rules per file, and a
// documentation file that only gets the text checks never pays for
// de-obfuscation.
//
//   content / lower        the file text as shipped, and lowercased
//   normalized / nlower    the de-obfuscated text (split strings folded,
//                          escapes and literal decodes resolved); identical to
//                          content when normChanged is false
//   code / codeNorm        comment-stripped content / normalized. Stripping is
//                          length-preserving, so a `code` offset indexes content
//   codeLower / codeNlower code and codeNorm, lowercased
//   testRaw(re)            re matches content, or the normalized text
//   testCode(re)           re matches code, or the comment-stripped normalized text
//   exfilDomain            first known paste/webhook/OAST domain in either text
function createFileScan(file, context) {
  const content = file.content || "";
  const scan = { file, content, ...context };
  const lazy = (name, compute) => Object.defineProperty(scan, name, {
    configurable: true,
    enumerable: true,
    get() {
      const value = compute();
      Object.defineProperty(scan, name, { value, enumerable: true });
      return value;
    }
  });
  lazy("lower", () => content.toLowerCase());
  lazy("normalization", () => normalizeForDetection(content));
  lazy("normalized", () => scan.normalization.normalized);
  lazy("normChanged", () => scan.normalization.changed);
  lazy("nlower", () => (scan.normChanged ? scan.normalized.toLowerCase() : scan.lower));
  lazy("code", () => stripComments(content, file.path));
  lazy("codeNorm", () => (scan.normChanged ? stripComments(scan.normalized, file.path) : scan.code));
  lazy("codeLower", () => scan.code.toLowerCase());
  lazy("codeNlower", () => (scan.normChanged ? scan.codeNorm.toLowerCase() : scan.codeLower));
  lazy("hasBulkEnv", () => BULK_ENV_REGEXES.some((re) => re.test(content)));
  lazy("hasBulkEnvClone", () => BULK_ENV_CLONE_REGEXES.some((re) => re.test(content)));
  lazy("exfilDomain", () => findExfilDomain(scan.lower, scan.nlower));
  scan.testRaw = (re) => re.test(content) || (scan.normChanged && re.test(scan.normalized));
  scan.testCode = (re) => re.test(scan.code) || (scan.normChanged && re.test(scan.codeNorm));
  return scan;
}

module.exports = { createFileScan };

"use strict";

const acorn = require("./vendor/acorn/acorn");

// The one Acorn configuration every analyser uses. Acorn parses syntax only;
// no dynamic imports or source callbacks run. Permissive about script/module
// differences so CommonJS, ESM and hashbang files all parse.
const PARSE_OPTIONS = {
  ecmaVersion: "latest",
  sourceType: "module",
  allowReturnOutsideFunction: true,
  allowAwaitOutsideFunction: true,
  allowHashBang: true
};

function parseModule(source) {
  return acorn.parse(source, PARSE_OPTIONS);
}

// A parser that remembers each result, failures included, for as long as the
// returned function is referenced, so the execution graph and flow analysis of
// one audit share a single parse per file. Consumers treat ASTs as read-only.
function createParseCache() {
  const results = new Map();
  return (source) => {
    let result = results.get(source);
    if (!result) {
      try {
        result = { ast: parseModule(source) };
      } catch (error) {
        result = { error };
      }
      results.set(source, result);
    }
    if (result.error) throw result.error;
    return result.ast;
  };
}

module.exports = { parseModule, createParseCache };

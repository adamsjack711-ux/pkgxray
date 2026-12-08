"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { inspectPythonBehavior } = require("../src/python-behavior");
const inspect = content => inspectPythonBehavior("package/module.py", content);
const high = source => inspect(source).findings.filter(f => f.severity === "high");
const BLOB = "cHJpbnQoJ2luZXJ0IGZpeHR1cmUnKQ==";

test("canonical literal decoders directly nested in exec/eval produce cited source patterns", () => {
  for (const [imports, expression] of [
    ["import base64", `base64.b64decode('${BLOB}')`],
    ["from base64 import b64decode", `b64decode(b'${BLOB}')`],
    ["import marshal", "marshal.loads(b'inert encoded fixture')"],
    ["import zlib", "zlib.decompress(b'inert encoded fixture')"],
    ["import base64, zlib", `zlib.decompress(base64.b64decode('${BLOB}'))`],
    ["", "bytes.fromhex('70617373')"],
    ["import base64", `base64.b64decode('${BLOB}').decode()`],
    ["import base64", `compile(base64.b64decode('${BLOB}'), '<fixture>', 'exec')`]
  ]) {
    for (const sink of ["exec", "eval"]) {
      const findings = high(`${imports}\n${sink}(${expression})\n`);
      assert.equal(findings.length, 1, expression);
      assert.equal(findings[0].file, "package/module.py");
      assert.equal(findings[0].line, 2);
      assert.equal(findings[0].category, "code-execution");
      assert.match(findings[0].rationale, /reachability.*remain unresolved/);
    }
  }
});
test("literal fetched bytes require a recognized imported fetcher and direct response field/read", () => {
  for (const [imports, expression] of [
    ["import urllib.request", "urllib.request.urlopen('https://example.invalid/inert').read()"],
    ["from urllib.request import urlopen", "urlopen('https://example.invalid/inert').read().decode()"],
    ["import requests", "requests.get('https://example.invalid/inert').text"],
    ["from requests import get", "get('https://example.invalid/inert').content"],
    ["import requests", "requests.post('https://example.invalid/inert').text"]
  ]) {
    const findings = high(`${imports}\nexec(${expression})`);
    assert.equal(findings.length, 1, expression);
    assert.match(findings[0].rationale, /network-fetched/);
  }
});
test("comments, quoted examples, raw/bytes/triple strings and hash characters stay opaque", () => {
  for (const source of [
    `import base64\n# exec(base64.b64decode('${BLOB}'))`,
    `import base64\nexample = "exec(base64.b64decode('${BLOB}'))"`,
    `import base64\nexample = '''\nexec(base64.b64decode('${BLOB}'))\n'''`,
    `import base64\nexample = r'''exec(base64.b64decode('${BLOB}'))'''`,
    `import base64\nexample = b"exec(base64.b64decode('${BLOB}'))"`,
    `import base64\nexample = "escaped quote \\\" exec(base64.b64decode('${BLOB}'))"`,
    `import base64\nexample = RF'''\nexec(base64.b64decode('${BLOB}'))\n'''`,
    `import base64\nurl = 'https://example.invalid/#exec(base64.b64decode(foo))'`
  ]) assert.deepEqual(high(source), [], source);
  const actual = high(`import base64\nlabel = '# ordinary data'\nexec(base64.b64decode('${BLOB}'))`);
  assert.equal(actual.length, 1);
  assert.equal(actual[0].line, 3);
});
test("unrelated decoder, network clients and ordinary code generation never create co-occurrence BLOCK", () => {
  for (const source of [
    `import base64\nvalue=base64.b64decode('${BLOB}')\nexec('VALUE = 1')`,
    `import requests\nresponse=requests.get('https://example.invalid')\nexec('VALUE = 1')`,
    `import base64\nvalue=base64.b64decode('${BLOB}')\nexec(value)`,
    `import base64\ntext = base64.b64decode('${BLOB}')\nprint(text)`,
    "import requests\nprint(requests.get('https://example.invalid').text)",
    "exec(compile('VALUE = 1', '<generated>', 'exec'))",
    `import base64\nexec('base64.b64decode(\\\"${BLOB}\\\")')`,
    `import base64\nexec(base64.b64decode('${BLOB}') if enabled else 'pass')`,
    `import base64\nexec(base64.b64decode(payload))`,
    "import requests\nexec(requests.get(url).text)",
    "import requests\nexec(requests.get('file:///not-a-network-url').text)",
    `import base64\nexec\n(base64.b64decode('${BLOB}'))`,
    `import base64\nobject.exec(base64.b64decode('${BLOB}'))`
  ]) assert.deepEqual(high(source), [], source);
});
test("aliases, reassignment and shadowed parameters abstain rather than misidentify runtime functions", () => {
  for (const setup of [
    "exec = helper", "eval = helper", "base64 = helper", "base64.b64decode = helper", "del base64",
    "def exec(source):\n    return source", "def f(exec):\n    pass", "def f(x: int, base64):\n    pass",
    "def f(x: int, exec):\n    pass", "class exec:\n    pass", "for base64 in values:\n    pass",
    "handler = lambda exec: exec", "with context as exec:\n    pass", "from anything import exec",
    "from anything import *", "globals()['exec'] = helper", "setattr(base64, 'b64decode', helper)",
    "(base64, other) = values", "items = [exec for exec in values]", "case = 'not a match'\nbase64 := helper"
  ]) {
    const source = `import base64\n${setup}\nexec(base64.b64decode('${BLOB}'))\neval(base64.b64decode('${BLOB}'))`;
    const result = high(source);
    if (setup === "exec = helper" || setup.startsWith("def exec") || setup === "def f(exec):\n    pass" || setup === "def f(x: int, exec):\n    pass" || setup === "class exec:\n    pass" || setup.startsWith("handler") || setup.startsWith("with") || setup === "from anything import exec" || setup.startsWith("items")) {
      assert.equal(result.length, 1, setup); // eval remains an unshadowed builtin.
      assert.match(result[0].snippet, /^eval/);
    } else if (setup === "eval = helper") { assert.equal(result.length, 1); assert.match(result[0].snippet, /^exec/); }
    else assert.deepEqual(result, [], setup);
  }
  assert.deepEqual(high(`import base64 as b\nexec(b.b64decode('${BLOB}'))`), []);
  assert.deepEqual(high(`exec(base64.b64decode('${BLOB}'))\nimport base64`), []);
  assert.deepEqual(high(`import urllib\nexec(urllib.request.urlopen('https://example.invalid').read())`), []);
});
test("unsupported imports and annotation-only locals cannot preserve a false builtin binding", () => {
  for (const setup of [
    "from harmless import (exec)", "from harmless import (base64)", "from harmless import [exec]",
    "if enabled: from harmless import exec", "if enabled: import harmless as base64"
  ]) {
    const result = inspect(`import base64\n${setup}\nexec(base64.b64decode('${BLOB}'))`);
    assert.deepEqual(result.findings, [], setup);
    assert.ok(result.limitations.length);
  }
  for (const local of ["exec", "base64"]) {
    assert.deepEqual(high(`import base64\ndef run():\n    ${local}: object\n    exec(base64.b64decode('${BLOB}'))`), []);
    assert.deepEqual(high(`import base64\ndef run(x=make(), *, ${local}):\n    exec(base64.b64decode('${BLOB}'))`), []);
  }
});
test("explicit builtins dictionary writes and namespace aliases retain unresolved bindings", () => {
  for (const setup of [
    '__builtins__.__dict__["exec"] = harmless',
    'import builtins\nbuiltins.__dict__["exec"] = harmless',
    'import builtins as b\nb.__dict__["exec"] = harmless',
    'namespace = globals\nnamespace()["exec"] = harmless',
    'from builtins import __dict__ as namespace\nnamespace["exec"] = harmless'
  ]) {
    const result = inspect(`import base64\n${setup}\nexec(base64.b64decode('${BLOB}'))`);
    assert.deepEqual(result.findings, [], setup);
    assert.ok(result.limitations.some(l=>l.includes("bindings unresolved")));
  }
});
test("whitespace, grouping, implicit/explicit line joining and original source lines are retained", () => {
  const source = `import base64\r\n\r\nexec(\r\n  (base64.\\\r\n    b64decode(\r\n      '${BLOB}' # comment\r\n    ))\r\n)\r\n`;
  const findings = high(source);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 3);
  assert.ok(findings[0].snippet.startsWith("exec("));
});
test("Unicode identifier boundaries and formatted strings cannot invent builtin calls", () => {
  assert.deepEqual(high(`import base64\néexec(base64.b64decode('${BLOB}'))`), []);
  assert.deepEqual(high(`import base64\nlabel = f'{(exec := helper)}'\nexec(base64.b64decode('${BLOB}'))`), []);
});
test("malformed input and expression/token/source limits fail visibly without exceptions", () => {
  for (const source of [
    "exec('unterminated", "exec((", "import base64\nexec(base64.b64decode('x')", "x ".repeat(50001),
    "x".repeat(1024*1024+1), `import base64\nexec(base64${'.x'.repeat(10000)}('inert'))`,
    `import base64\nexec(${"(".repeat(1000)}base64.b64decode('inert')${")".repeat(1000)})`,
    "for ".repeat(10000), "global exec ".repeat(10000), "def ".repeat(10000), "exec = ".repeat(20000)+"0"
  ]) {
    const result = inspect(source);
    assert.deepEqual(result.findings, []);
    assert.ok(result.limitations.length, source.slice(0, 80));
  }
  const many = inspect(`import base64\n${`exec(base64.b64decode('${BLOB}'))\n`.repeat(30)}`);
  assert.equal(many.findings.length, 20); assert.ok(many.limitations.some(l=>l.includes("finding limit")));
});
test("startup REVIEW findings qualify location, interpreter and installation uncertainty", () => {
  for (const path of ["startup.pth", "demo-1.0.data/purelib/startup.pth", "demo-1.0.data/platlib/startup.pth"]) {
    const result = inspectPythonBehavior(path, "# comment\nplain-path\nimport demo\n import ignored\n");
    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0].line, 3);
    assert.equal(result.findings[0].severity, "medium");
    assert.match(result.findings[0].rationale, /installation location/);
  }
  assert.deepEqual(inspectPythonBehavior("package/nested.pth", "import demo").findings, []);
  const start = inspectPythonBehavior("startup.start", "# comment\ndemo.module:main\nnot a valid callable\n");
  assert.equal(start.findings.length, 1); assert.match(start.findings[0].rationale, /supporting Python versions/);
  assert.deepEqual(inspectPythonBehavior("package/nested.start", "demo:main").findings, []);
});
test("unsupported paths and non-text inputs never claim behavioral coverage", () => {
  assert.deepEqual(inspectPythonBehavior("README.md", "exec(base64.b64decode('fixture'))").findings, []);
  assert.deepEqual(inspectPythonBehavior("extension.pyx", "exec(base64.b64decode('fixture'))").findings, []);
  assert.ok(inspectPythonBehavior("module.py", null).limitations.length);
});

test("the pure inspector runs in a browser-like context without Node APIs", () => {
  const vm = require("node:vm"), fs = require("node:fs"), path = require("node:path");
  const context = { module: { exports: {} } };
  vm.runInNewContext(fs.readFileSync(path.join(__dirname,"../src/python-behavior.js"),"utf8"),context);
  const result = context.module.exports.inspectPythonBehavior("module.py",`import base64\nexec(base64.b64decode('${BLOB}'))`);
  assert.equal(result.findings.length,1);
  assert.equal(result.findings[0].category,"code-execution");
});

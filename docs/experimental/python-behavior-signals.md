# Narrow Python source-expression signals

`inspectPythonBehavior(filePath, content)` in `src/python-behavior.js` is a pure,
dependency-free source inspector. It returns `{ findings, limitations }` and does
not read files, import Python modules, run an interpreter, decode a payload,
contact a service or execute target code. The caller retains the existing
mandatory Python behavioral REVIEW hold. Empty findings do not establish safety
or complete Python coverage.

## Recognized expressions

The inspector identifies a deliberately small directly nested `exec`/`eval`
source-expression subset:

- Canonically imported base64/marshal/zlib/lzma/codecs/binascii decoder calls over
  literal string/bytes arguments, or another recognized nested source expression.
- `bytes.fromhex` over a literal, when its builtin name is not visibly rebound.
- Literal HTTP(S) URL fetches through imported `urllib.request.urlopen(...).read()`
  or imported `requests.get/post(...).text/content`.
- A no-argument `.decode()` wrapper or a simple three-argument builtin `compile`
  wrapper whose mode is a supported literal.

A high-severity `code-execution` finding describes the directly spelled source
pattern, not a proven runtime value or malicious act. Binding provenance,
reachability, execution and payload effects remain unresolved. A package can
shadow a standard-library module with local code; a visible import alone does
not authenticate which implementation Python would load.

The lexer keeps original UTF-16 offsets/line locations while making comments,
ordinary strings, bytes strings and triple-quoted examples opaque. Strings are
recognized as argument tokens, not scanned as executable Python. It does not
block because a decoder or network client merely appears elsewhere in a file.

The inspector conservatively abstains when it encounters relevant name rebinding,
parameter/annotation/comprehension shadowing, import aliases, wildcard or
unsupported parenthesized imports, explicit namespace access, or formatted/template
strings. Imports must visibly precede a recognized candidate. File-wide rebinding
abstention can miss code in unrelated scopes; it avoids claiming scope resolution
that this inspector does not provide. Ordinary code generation, dynamic variable
inputs, arbitrary expressions, keyword-call arguments, transitive imports,
reflection and other Python features are not modeled. These omissions remain
subject to the caller's unsupported-behavior hold.

## Potential startup configuration

`.pth` import lines and `.start` callable entries receive medium-severity
`python-startup-hook` findings only at a potential top-level site-packages
placement: the artifact root, or directly below a wheel's `.data/purelib` or
`.data/platlib` directory. Arbitrary nested package configuration files are not
called automatic startup hooks. Findings explicitly qualify installation
location, interpreter support, paired `.start` suppression and imported/callable
behavior as unresolved. They do not assert that a file was installed or ran.

## Bounds and integration

Input is limited to 1,048,576 UTF-16 code units, 50,000 lexical tokens, 20
findings, bounded binding-target windows, expression nesting and attribute chains,
and 200,000 expression parse steps per file. Malformed or exhausted lexical
analysis does not classify patterns from a partial token view. Limitations are
returned separately; they must not be interpreted as behavioral completion.

The module itself never calls Jev. Collected Python source and its static
findings can feed the existing optional excerpt selector. Jev remains a sampled
prompt-injection advisory, with no power to change these findings, static
verdicts, or installation authority. Existing `setup.py` calibration can remain
with its separate detector; callers should avoid duplicate findings when wiring
this narrow module into other Python source files.

Validation:

```sh
node --test test/python-behavior.test.js
```

The inert tests cover direct nesting, benign source examples/client code,
shadowing, malformed/resource-bound inputs, location-qualified startup references
and a browser-like context with no Node APIs. They do not measure held-out
package detection accuracy or establish Python semantic parity.

Primary references: [Python lexical rules](https://docs.python.org/3/reference/lexical_analysis.html),
[dynamic execution builtins](https://docs.python.org/3/library/functions.html#exec),
and [site startup configuration](https://docs.python.org/3/library/site.html).

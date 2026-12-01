// Contract checks for evidence, copying, and integration of the unchanged hero.
// Run with: node --test website/check-home.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import vm from 'node:vm';
const root = new URL('./', import.meta.url);
const read = path => readFileSync(new URL(path, root), 'utf8');
const html = read('index.html');
const report = JSON.parse(read('assets/evidence/ms-2.1.3-1.5.1.json'));
const publishedVersion = JSON.parse(read('../services/public-mcp/package.json')).publishedCliVersion;
const publishedCommand = `npx --yes pkgxray@${publishedVersion} guard ${report.reference}`;

test('homepage keeps historical evidence distinct from the current published command', () => {
  assert.equal(report.reference, 'npm:ms@2.1.3');
  assert.equal(report.assessment.engine.version, '1.5.1');
  assert.equal(report.report.verdict, 'safe');
  assert.equal(report.sourceCoverage.scannedFiles, 4);
  assert.equal(report.assessment.checks.directDependencies, 'not-requested');
  assert.equal(report.assessment.checks.provenance, 'absent');
  assert.ok(html.includes(report.approval.artifactSha256));
  assert.match(publishedVersion, /^\d+\.\d+\.\d+$/);
  assert.ok(html.includes(publishedCommand));
  assert.ok(html.includes(`Captured with published pkgxray ${report.assessment.engine.version}.`));
  assert.ok(html.includes('https://github.com/adamsjack711-ux/pkgxray/blob/main/docs/README.md'));
  assert.ok(html.includes('Dependencies were not scanned'));
  assert.ok(html.includes('not a live browser scan'));
});

test('hero uses the handed-off renderer, and homepage colors are neutral', () => {
  assert.equal(createHash('sha256').update(read('assets/pkgx-ascii-hero.js')).digest('hex'), '8412e787be059ba8555c1faa9bc881f87e26f7290c9c8a4420141a82817bcc00');
  assert.equal(createHash('sha256').update(read('assets/pkgx-ascii-hero.css')).digest('hex'), '37fde00d289ea6827b01433250f47c88782cd92e2c081fa3978d4a5965a23e62');
  for (const [, hex] of read('home.css').matchAll(/#([\da-f]{3,8})\b/gi)) {
    const channels = hex.length <= 4 ? hex.slice(0, 3).split('') : hex.slice(0, 6).match(/../g);
    assert.equal(new Set(channels).size, 1, `non-neutral color #${hex}`);
  }
  assert.doesNotMatch(html, /class="wordmark"|brand-cursor|Move pointer to explore|Local · static · evidence-led/);
  assert.match(html, /<h1 class="sr-only" id="intro-title">pkg x-ray<\/h1>/);
});

function scene({ width = 1040, height = 310, displayedWidth = width, displayedHeight = height, reduced = false } = {}) {
  class Element {
    constructor() { this.events = {}; this.style = {}; this.hidden = false; this.textContent = ''; this.attrs = {}; this.classList = { add() {} }; }
    addEventListener(type, fn, opts) { (this.events[type] ??= []).push({ fn, capture: opts?.capture }); }
    dispatchEvent(event) {
      for (const item of [...(this.events[event.type] || [])].sort((a,b) => Number(!!b.capture)-Number(!!a.capture))) {
        if (event.stopped) break;
        item.fn(event);
      }
    }
    setAttribute(k,v) { this.attrs[k] = v; }
    async fire(type) { for (const e of this.events[type] || []) await e.fn({ type }); }
  }
  class PointerEvent {
    constructor(type, args = {}) { Object.assign(this, { type }, args); }
    stopImmediatePropagation() { this.stopped = true; }
  }
  const ctx = { frame: [], setTransform() {}, fillRect() { this.frame = []; }, fillText(ch,x,y) { this.frame.push([ch,x,y,this.fillStyle]); } };
  const live = new Element(); live.getContext = () => ctx;
  live.getBoundingClientRect = () => ({left:0,top:0,width:displayedWidth,height:displayedHeight});
  const still = new Element(); still.hidden = true;
  still.getContext = () => ({ drawImage() { still.frame = structuredClone(ctx.frame); } });
  const hero = new Element();
  hero.getBoundingClientRect = () => ({left:0,top:0,width,height});
  hero.querySelector = s => s.includes('__field') ? live : still;
  const button = new Element(), copy = new Element(), label = new Element(), status = new Element();
  const command = { textContent: publishedCommand };
  copy.dataset = { copyTarget: 'scan-command' }; copy.querySelector = () => label;
  const motion = new Element(); motion.matches = reduced;
  let id = 0, copied, selected = false;
  const queue = new Map();
  const raf = fn => { queue.set(++id, fn); return id; };
  const window = new Element();
  Object.assign(window, { matchMedia: () => motion, devicePixelRatio: 1, setTimeout: () => 1, getSelection: () => ({removeAllRanges() {},addRange() {selected = true;}}) });
  const navigator = { clipboard: { async writeText(value) { copied = value; } } };
  const document = {
    querySelector(s) { return ({'.pkgx-ascii-hero':hero,'.motion-button':button,'.copy-status':status})[s]; },
    querySelectorAll: () => [copy], getElementById: () => command,
    createRange: () => ({ selectNodeContents() {} })
  };
  const context = vm.createContext({ document, window, navigator, PointerEvent, requestAnimationFrame: raf, cancelAnimationFrame: n => queue.delete(n), clearTimeout() {} });
  vm.runInContext(read('assets/pkgx-ascii-hero.js'), context);
  vm.runInContext(read('app.js'), context);
  function tick(time) { const tasks=[...queue.values()]; queue.clear(); tasks.forEach(fn=>fn(time)); }
  const letters = () => JSON.stringify(ctx.frame.filter(cell => cell[3] === 'rgba(245,246,247,0.99)'));
  const field = () => JSON.stringify(ctx.frame.filter(cell => cell[3] !== 'rgba(245,246,247,0.99)'));
  return {hero,live,still,button,copy,label,status,command,motion,window,navigator,queue,tick,letters,field,PointerEvent, get copied(){return copied;},get selected(){return selected;}};
}

test('ASCII letters are identical over time and pointer movement at desktop and mobile sizes', () => {
  for (const size of [{}, {width:560,height:340,displayedWidth:278,displayedHeight:218}]) {
    const a = scene(size), b = scene(size);
    a.tick(100); b.tick(100); a.tick(150); b.tick(150);
    const letters = a.letters();
    a.hero.dispatchEvent(new a.PointerEvent('pointermove', { clientX:140, clientY:100, pointerType:'mouse' }));
    for (let t = 250; t <= 1250; t += 50) { a.tick(t); b.tick(t); }
    assert.equal(a.letters(), letters);
    assert.ok(a.field() !== b.field(), 'pointer must affect the field at the same timestamp');
    a.tick(5000);
    assert.equal(a.letters(), letters);
  }
});

test('reduced motion settles, blocks pointer animation, and pause keeps a fixed frame', async () => {
  const a = scene({reduced:true});
  a.tick(100); a.tick(150);
  assert.equal(a.queue.size, 0);
  const frame = JSON.stringify(a.still.frame);
  a.hero.dispatchEvent(new a.PointerEvent('pointermove', {clientX:100,clientY:100}));
  assert.equal(a.queue.size, 0);
  assert.equal(JSON.stringify(a.still.frame), frame);
  assert.equal(a.button.disabled, true);
  const b = scene(); b.tick(100); b.tick(150);
  await b.button.fire('click'); b.tick(200);
  const paused = JSON.stringify(b.still.frame);
  b.tick(3000);
  assert.equal(JSON.stringify(b.still.frame), paused);
  assert.equal(b.live.style.visibility, 'hidden');
  await b.button.fire('click');
  assert.equal(b.still.hidden, true);
  assert.equal(b.live.style.visibility, '');
});

test('copy uses the visible command and falls back to selection on denial', async () => {
  const a = scene();
  await a.copy.fire('click');
  assert.equal(a.copied, a.command.textContent);
  assert.equal(a.label.textContent, 'Copied');
  a.navigator.clipboard.writeText = async () => { throw new Error('denied'); };
  await a.copy.fire('click');
  assert.equal(a.selected, true);
  assert.match(a.status.textContent, /Clipboard unavailable/);
});

test('public MCP URL is copyable with client-specific feedback', async () => {
  const url = html.match(/<code id="mcp-url">([^<]+)<\/code>/)?.[1];
  assert.equal(url, 'https://mcp.pkgxray.ca/mcp');
  assert.match(html, /data-copy-target="mcp-url"/);
  const a = scene();
  a.command.textContent = url;
  a.copy.dataset.copyMessage = 'MCP URL copied. Add it as a remote server in your MCP client.';
  await a.copy.fire('click');
  assert.equal(a.copied, url);
  assert.equal(a.status.textContent, a.copy.dataset.copyMessage);
});

// Run from the repository root after generating the stats pages.
import fs from 'node:fs/promises';
import crypto from 'node:crypto';
const directory = new URL('./', import.meta.url);
const pages = JSON.parse(await fs.readFile(new URL('pages.json', directory), 'utf8'));
const bases = [pages.production.url + '/', 'https://pkgxray.ca/', 'https://www.pkgxray.ca/'];
const files = ['index.html', 'app.js', 'home.css', 'styles.css', 'assets/pkgx-ascii-hero.js',
  'assets/pkgx-ascii-hero.css', 'scanner/engine.mjs', 'scanner/worker.mjs', 'stats/index.html',
  'assets/evidence/ms-2.1.3.json'];
const hash = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const strip = bytes => bytes.toString().replaceAll('<!--email_off-->', '').replaceAll('<!--/email_off-->', '');
const rows = [];
for (const base of bases) for (const file of files) {
  const suffix = file === 'assets/pkgx-ascii-hero.js' ? '?v=8412e787be05' : '';
  const url = base + (file === 'index.html' ? '' : file) + suffix;
  const response = await fetch(url, { cache: 'no-store' });
  const actual = Buffer.from(await response.arrayBuffer());
  const expected = await fs.readFile('website/' + file);
  const exact = actual.equals(expected);
  const onlyEmailMarkers = !exact && file.endsWith('.html') && strip(actual) === strip(expected);
  const decoder = file.endsWith('.html') && actual.includes(Buffer.from('email-decode.min.js'));
  const passed = response.status === 200 && (exact || onlyEmailMarkers) && !decoder;
  rows.push({ url, status: response.status, expectedSha256: hash(expected), actualSha256: hash(actual),
    exact, onlyEmailMarkers, injectedEmailDecoder: decoder, passed });
}
await fs.writeFile(new URL('website-live-final.json', directory), JSON.stringify(rows, null, 2) + '\n');
console.log(JSON.stringify({ passed: rows.filter(row => row.passed).length, total: rows.length,
  failures: rows.filter(row => !row.passed) }, null, 2));
if (rows.some(row => !row.passed)) process.exitCode = 1;

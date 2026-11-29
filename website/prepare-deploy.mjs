// Preserve canonical historical pages while preventing Cloudflare's email
// obfuscator from treating npm's package@version syntax as an email address.
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const source = path.dirname(fileURLToPath(import.meta.url));
const destination = process.argv[2] && path.resolve(process.argv[2]);
if (!destination || destination === source || (destination.startsWith(source + path.sep) && path.dirname(destination) !== source)) {
  throw new Error('Usage: node website/prepare-deploy.mjs <empty release directory>');
}
await fs.mkdir(destination, { recursive: true });
if ((await fs.readdir(destination)).length) throw new Error('Deployment directory must be empty');
// The mirror root also contains Git metadata. Copy only deployable source;
// never include credentials, Git state, node_modules, or a prior staged build.
for (const name of ['README.md', '_headers', 'app.js', 'assets', 'check-home.mjs',
  'home.css', 'index.html', 'prepare-deploy.mjs', 'scanner', 'stats', 'styles.css',
  'test', 'validate.mjs', 'wrangler.toml']) {
  await fs.cp(path.join(source, name), path.join(destination, name), { recursive: true });
}
let protectedPages = 0;
async function protect(directory) {
  for (const entry of await fs.readdir(directory, { withFileTypes: true })) {
    const file = path.join(directory, entry.name);
    if (entry.isDirectory()) await protect(file);
    else if (entry.name.endsWith('.html')) {
      const html = await fs.readFile(file, 'utf8');
      if (!html.includes('<!--email_off-->')) {
        if (!html.includes('<body>') || !html.includes('</body>')) throw new Error(`Missing body in ${file}`);
        await fs.writeFile(file, html.replace('<body>', '<body><!--email_off-->').replace('</body>', '<!--/email_off--></body>'));
        protectedPages++;
      }
    }
  }
}
await protect(destination);
console.log(JSON.stringify({ destination, protectedPages, historicalSourceUnchanged: true }));

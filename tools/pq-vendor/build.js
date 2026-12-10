// Builds ../../app/assets/vendor/cbpq.js: one readable IIFE that sets globalThis.cbPQ (see entry.js), from the exact
// packages pinned in package-lock.json. The app has no build step; this file is committed and served from the site
// itself, so the page's Content-Security-Policy (script-src 'self') does not change.
//
//   npm ci --ignore-scripts && node build.js           rebuild the file
//   npm ci --ignore-scripts && node build.js --check   exit 1 unless the committed file is byte-identical to a rebuild
//
// The output is reproducible: same lockfile, same esbuild version, same bytes (paths in it are relative to this folder).
'use strict';
const fs = require('fs'), path = require('path'), crypto = require('crypto');
const esbuild = require('esbuild');

const OUT = path.join(__dirname, '..', '..', 'app', 'assets', 'vendor', 'cbpq.js');
const PKGS = ['@noble/post-quantum', '@noble/curves', '@noble/hashes', '@noble/ciphers', 'esbuild'];
const lock = require('./package-lock.json');
const installed = (p) => JSON.parse(fs.readFileSync(path.join(__dirname, 'node_modules', p, 'package.json'), 'utf8')).version;
for (const p of PKGS) {
  const want = lock.packages['node_modules/' + p];
  if (!want || want.version !== installed(p)) throw new Error(`${p}: installed ${installed(p)} but the lockfile pins ${want && want.version}; run npm ci --ignore-scripts`);
}
const noble = PKGS.filter((p) => p.startsWith('@noble/'));
// which packages actually have code in the file (a package can be installed only as a dependency of another): a
// first pass finds them, so cbPQ.versions and the header list exactly those
const probe = esbuild.buildSync({ absWorkingDir: __dirname, entryPoints: ['entry.js'], bundle: true, format: 'iife', platform: 'browser',
  write: false, logLevel: 'error', metafile: true, define: { __CBPQ_VERSIONS__: '{}' } });
const probeInputs = Object.keys(probe.metafile.inputs);
const bundled = noble.filter((p) => probeInputs.some((f) => f.startsWith('node_modules/' + p + '/')));
const notBundled = noble.filter((p) => !bundled.includes(p));
const versions = Object.fromEntries(bundled.map((p) => [p, installed(p)]));

// After the IIFE: the library object is frozen and the global binding made read-only, so no later script can swap it
// out (cbcrypto.js also captures it once, after a self-test). The runtime needs ES2022 (noble uses Object.hasOwn).
const FOOTER = 'Object.freeze(cbPQ);\nObject.defineProperty(globalThis, "cbPQ", { value: cbPQ, writable: false, configurable: false, enumerable: true });';
const result = esbuild.buildSync({
  absWorkingDir: __dirname, entryPoints: ['entry.js'], bundle: true, format: 'iife', globalName: 'cbPQ',
  target: 'es2022', platform: 'browser', legalComments: 'inline', charset: 'ascii', write: false, logLevel: 'error',
  metafile: true, define: { __CBPQ_VERSIONS__: JSON.stringify(versions) }, footer: { js: FOOTER },
});
const body = result.outputFiles[0].text;
const inputs = Object.keys(result.metafile.inputs);
if (bundled.some((p) => !inputs.some((f) => f.startsWith('node_modules/' + p + '/')))) throw new Error('the probe and the build disagree on bundled packages');
const header = [
  '// chainboard: vendored post-quantum crypto. GENERATED FILE, do not edit: rebuild with tools/pq-vendor/build.js.',
  '// Sets globalThis.cbPQ = { xwing, mlkem768, ed25519Sign, ed25519PublicKey, ed25519Verify, versions } (see',
  '// tools/pq-vendor/entry.js).',
  '// Code from (npm, exact versions and integrity from tools/pq-vendor/package-lock.json; all MIT licensed):',
  ...bundled.map((p) => `//   ${p}@${versions[p]} ${lock.packages['node_modules/' + p].integrity}`),
  ...(notBundled.length ? [`// Installed for the build but with no code in this file: ${notBundled.map((p) => p + '@' + installed(p)).join(', ')}.`] : []),
  `// Bundled with esbuild@${installed('esbuild')} (iife, ES2022, not minified). @noble/post-quantum is self-audited only`,
  '// (not independently audited). tests/crypto-unit.js checks this file against the X-Wing draft vectors, the CFRG',
  '// MLKEM768-X25519 vectors and NIST\'s ACVP ML-KEM-768 vectors.',
  '',
].join('\n');
// the MIT license texts of the bundled packages, at the end of the file
const licenses = bundled.map((p) => {
  const t = fs.readFileSync(path.join(__dirname, 'node_modules', p, 'LICENSE'), 'utf8').trim().replace(/\*\//g, '* /');
  return `\n/* ${p}@${versions[p]} LICENSE:\n\n${t}\n*/`;
}).join('\n');
const out = header + body + licenses + '\n';
const sha = (alg, s) => crypto.createHash(alg).update(s).digest('base64');
if (process.argv.includes('--check')) {
  const cur = fs.existsSync(OUT) ? fs.readFileSync(OUT, 'utf8') : '';
  if (cur !== out) { console.error('cbpq.js differs from a rebuild of the pinned packages'); process.exit(1); }
  console.log('cbpq.js matches a rebuild:', Buffer.byteLength(out), 'bytes, sha384-' + sha('sha384', out));
} else {
  fs.mkdirSync(path.dirname(OUT), { recursive: true });
  fs.writeFileSync(OUT, out);
  console.log('wrote', path.relative(process.cwd(), OUT), Buffer.byteLength(out), 'bytes, sha384-' + sha('sha384', out));
}

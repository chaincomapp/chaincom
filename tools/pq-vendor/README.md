# tools/pq-vendor

Builds `app/assets/vendor/cbpq.js`, the only third-party code behind chainboard's quantum-safe messages:

- `@noble/post-quantum` — X-Wing (ML-KEM-768 + X25519), exported by noble as `ml_kem768_x25519`
- `@noble/curves` — Ed25519 signing, so a burner can sign SIMD-0385 v1 transactions in the page
- `@noble/hashes` — SHA-3 / SHAKE used by both

The app has no build step, so the bundle is committed. To check that the committed file is exactly what the pinned
packages produce:

    cd tools/pq-vendor
    npm ci --ignore-scripts
    node build.js --check

`node build.js` rewrites it (for example after changing a pinned version in `package.json` and `package-lock.json`).
Nothing here is installed with the app or the CLI.

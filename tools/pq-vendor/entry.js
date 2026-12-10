// Entry point of app/assets/vendor/cbpq.js: only what chainboard's encrypted messages use.
//   xwing             X-Wing hybrid KEM (ML-KEM-768 + X25519, draft-connolly-cfrg-xwing-kem): noble's ml_kem768_x25519
//   ed25519Sign       Ed25519 signature (RFC 8032) of a message with a 32-byte seed: burners sign SIMD-0385 v1
//                     transactions in the page with it (web3.js 1.x cannot build those)
//   ed25519PublicKey  the 32-byte public key of a seed (to check that a seed belongs to an address)
//   ed25519Verify     strict RFC 8032 verification (zip215: false): checks the signature on a messaging-key
//                     announcement against its author address without trusting the RPC that returned it
//   mlkem768          ML-KEM-768 alone (FIPS 203), already inside X-Wing; exported so tests/crypto-unit.js can check
//                     this exact file against NIST's ACVP vectors. The app does not use it.
//   versions          the exact package versions inside this file
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { ed25519 } from '@noble/curves/ed25519.js';

export const xwing = ml_kem768_x25519;
export const mlkem768 = ml_kem768;
export const ed25519Sign = (message, seed) => ed25519.sign(message, seed);
export const ed25519PublicKey = (seed) => ed25519.getPublicKey(seed);
export const ed25519Verify = (signature, message, publicKey) => ed25519.verify(signature, message, publicKey, { zip215: false });
// filled in by build.js from the installed packages (esbuild "define")
export const versions = Object.freeze(__CBPQ_VERSIONS__);

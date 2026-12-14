// Unit tests for app/assets/cbcrypto.js (encrypted rooms and quantum-safe DMs). No network, no chain.
//   npm run test:crypto
// Every format detail is checked twice: through the module (WebCrypto) and through an independent re-implementation
// with node:crypto (OpenSSL), so a bug that is symmetric in encrypt and decrypt still fails.
// The last tests cover profile photos and the command line offline: the photo topic T(A) (spec vectors, independent
// derivation); the SDK's fetchProfilePhotos / listOwnPhotos / setProfilePhoto / removeProfilePhoto against an in-memory
// chain (reader rules, the author filter, closes that fail part way); and cli.js itself, run as a child process against
// a fake RPC on 127.0.0.1 with a throwaway key (option parsing, profile refusals, partial failures). Nothing reaches
// devnet or mainnet.
// Output: one line per test (public values only; never keys or secrets), then "N/N passed". Exit code 1 on failure.
'use strict';
const nc = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
globalThis.__CBCRYPTO_TEST_HOOKS__ = true;   // exposes cb._test (fixed randomness, raw encoders); pages never set it
const cb = require('../app/assets/cbcrypto.js');
const SRC_PATH = path.join(__dirname, '..', 'app', 'assets', 'cbcrypto.js');

// ============================================================ tiny harness
let passed = 0, failed = 0;
async function test(name, fn) {
  try { await fn(); passed++; console.log('ok    ' + name); }
  catch (e) { failed++; console.log('FAIL  ' + name + ' -- ' + (e && e.message ? e.message : String(e))); }
}
// Messages are written by the tests and never contain key material.
function ok(cond, msg) { if (!cond) throw new Error(msg || 'assertion failed'); }
function eq(a, b, msg) { if (a !== b) throw new Error((msg || 'not equal') + ` (got ${typeof a === 'string' && a.length > 80 ? a.slice(0, 80) + '…' : a}, want ${b})`); }
const sameBytes = (a, b) => a && b && a.length === b.length && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
async function rejects(p, code, msg) {
  let e = null; try { await p; } catch (x) { e = x; }
  ok(e, (msg || 'expected an error') + ': none thrown');
  if (code) eq(e.code, code, msg || 'error code');
  return e;
}
// A decoder call that must neither throw nor return anything but null.
async function nullNoThrow(fn, label) {
  let r;
  try { r = await fn(); } catch (e) { throw new Error(`${label}: threw ${e && e.name}`); }
  ok(r === null, `${label}: expected null`);
}
const rnd = (n) => new Uint8Array(nc.randomBytes(n));
const b64u = (b) => Buffer.from(b).toString('base64url');

// ============================================================ independent helpers (node:crypto / OpenSSL)
const ED_PKCS8 = Buffer.from('302e020100300506032b657004220420', 'hex');
const X_PKCS8 = Buffer.from('302e020100300506032b656e04220420', 'hex');
const X_SPKI = Buffer.from('302a300506032b656e032100', 'hex');
function edKeypair(seed = rnd(32)) {
  const priv = nc.createPrivateKey({ key: Buffer.concat([ED_PKCS8, seed]), format: 'der', type: 'pkcs8' });
  const pub = new Uint8Array(nc.createPublicKey(priv).export({ format: 'der', type: 'spki' }).subarray(12));
  return { seed, pub, priv, secretKey: new Uint8Array(Buffer.concat([seed, pub])), address: cb.b58Encode(pub) };
}
const xPrivObj = (secret) => nc.createPrivateKey({ key: Buffer.concat([X_PKCS8, secret]), format: 'der', type: 'pkcs8' });
const xPubObj = (u) => nc.createPublicKey({ key: Buffer.concat([X_SPKI, u]), format: 'der', type: 'spki' });
const xPubOf = (secret) => new Uint8Array(nc.createPublicKey(xPrivObj(secret)).export({ format: 'der', type: 'spki' }).subarray(12));
const xDH = (secret, u) => new Uint8Array(nc.diffieHellman({ privateKey: xPrivObj(secret), publicKey: xPubObj(u) }));
const sha512first32 = (seed) => new Uint8Array(nc.createHash('sha512').update(seed).digest().subarray(0, 32));
const hkdfNode = (ikm, salt, info, len) => new Uint8Array(nc.hkdfSync('sha256', ikm, salt, Buffer.from(info), len));
function gcmOpen(key, iv, ctTag, aad) {
  try {
    const d = nc.createDecipheriv('aes-256-gcm', key, iv);
    d.setAAD(Buffer.from(aad)); d.setAuthTag(ctTag.subarray(ctTag.length - 16));
    return new Uint8Array(Buffer.concat([d.update(ctTag.subarray(0, ctTag.length - 16)), d.final()]));
  } catch (_) { return null; }
}
const ROOM_TOPIC_32 = 'r' + 'a'.repeat(31);

(async () => {
// ============================================================ encodings
await test('base64url: round trip vs Buffer for lengths 0..200', () => {
  for (let n = 0; n <= 200; n++) {
    const b = rnd(n), s = cb.b64urlEncode(b);
    eq(s, b64u(b), `encode length ${n}`);
    ok(sameBytes(cb.b64urlDecode(s), b), `decode length ${n}`);
  }
});
await test('base64url: strict decoder rejects padding, other alphabets, bad lengths, non-zero trailing bits', () => {
  for (const s of ['AA==', 'AA=', 'A+8', 'A/8', 'AB C', ' AAA', 'AAA\n', 'AAAAA', 'A', 'AB', 'AAB', 'ÄAAA', 'AA\u0000A', 'AAAA'.repeat(3) + 'Q'])
    ok(cb.b64urlDecode(s) === null, `should reject ${JSON.stringify(s)}`);
  ok(sameBytes(cb.b64urlDecode('AA'), [0]) && sameBytes(cb.b64urlDecode('AAA'), [0, 0]) && sameBytes(cb.b64urlDecode(''), []), 'canonical short forms');
  ok(cb.b64urlDecode('AAAA', 2) === null && cb.b64urlDecode(12) === null && cb.b64urlDecode(null) === null, 'maxBytes and non-strings');
});
await test('base32: RFC 4648 test vectors (lowercase, no padding) and strict decoding', () => {
  const vec = { '': '', f: 'my', fo: 'mzxq', foo: 'mzxw6', foob: 'mzxw6yq', fooba: 'mzxw6ytb', foobar: 'mzxw6ytboi' };
  for (const [plain, enc] of Object.entries(vec)) {
    eq(cb.b32Encode(Buffer.from(plain)), enc, `encode ${plain}`);
    eq(Buffer.from(cb.b32Decode(enc)).toString(), plain, `decode ${enc}`);
  }
  for (let n = 0; n < 64; n++) { const b = rnd(n); ok(sameBytes(cb.b32Decode(cb.b32Encode(b)), b), `round trip ${n}`); }
  for (const s of ['MY', 'my======', 'm1', 'm8', 'm', 'mzx', 'mzxw6y', 'mz', 'mzxw7', ' my']) ok(cb.b32Decode(s) === null, `should reject ${s}`);
});
await test('base58: matches bs58 (with leading zero bytes), strict decoding', () => {
  const bs58 = (() => { const m = require('bs58'); return m.default || m; })();
  for (let i = 0; i < 300; i++) {
    const b = rnd(32); if (i % 10 === 0) b[0] = 0; if (i % 30 === 0) b[1] = 0;
    const s = cb.b58Encode(b);
    eq(s, bs58.encode(b), 'encode');
    ok(sameBytes(cb.b58Decode(s), b), 'decode');
    eq(cb.addressText(s), s, 'address round trip');
  }
  eq(cb.b58Encode(new Uint8Array(32)), '1'.repeat(32), 'all zeros');
  for (const s of ['0OIl', 'abc0', 'O' + '1'.repeat(40)]) ok(cb.b58Decode(s) === null, 'bad chars');
  ok(cb.addressBytes('1'.repeat(31)) === null && cb.addressBytes('z'.repeat(45)) === null && cb.addressBytes(new Uint8Array(31)) === null, 'bad address sizes');
});
await test('utf8: invalid sequences rejected, leading BOM kept', () => {
  ok(cb.utf8Decode(new Uint8Array([0xc3, 0x28])) === null && cb.utf8Decode(new Uint8Array([0xed, 0xa0, 0x80])) === null, 'invalid UTF-8');
  eq(cb.utf8Decode(cb.utf8Encode('﻿hi')), '﻿hi', 'BOM');
});

// ============================================================ size limits
await test('legacy limits: general 945, dm-inbox 944, a 32-character room topic 920; equal to the SDK for every topic length', () => {
  const sdk = require('../sdk/chainboard.js');
  eq(cb.maxTextBytes('general'), 945, 'general');
  eq(cb.maxTextBytes('dm-inbox'), 944, 'dm-inbox');
  eq(cb.maxTextBytes(ROOM_TOPIC_32), 920, '32-char');
  eq(cb.maxTextBytes('dm-keys'), 945, 'dm-keys');
  for (let n = 1; n <= 32; n++) { const t = 'x'.repeat(n); eq(cb.maxTextBytes(t), sdk.maxLegacyPostTextBytes(t), `topic length ${n}`); }
  for (const bad of ['', 'A', 'x'.repeat(33), 'a b', null, 5]) { let threw = false; try { cb.maxTextBytes(bad); } catch (e) { threw = e.code === 'BAD_TOPIC'; } ok(threw, `bad topic ${JSON.stringify(bad)}`); }
  eq(cb.roomTextLimit(ROOM_TOPIC_32), 656, 'room text limit (P 658)');
  eq(cb.dm2TextLimit(), 512, 'message text limit (P 547)');
  eq(cb._test.roomBuckets(ROOM_TOPIC_32).join(','), '32,64,128,256,384,512,640,658', 'room buckets');
  eq(cb._test.dm2Buckets().join(','), '64,128,256,384,512,547', 'message buckets');
});

// ============================================================ rooms
const K = cb.newRoomKey();
const TOPIC = await cb.roomTopic(K);
const ME = edKeypair().address, OTHER = edKeypair().address;   // room post authors
await test('room topic: "r" + 31 base32 chars from HKDF(K, "chainboard/room/v1/topic", 20), matches node:crypto', async () => {
  ok(/^r[a-z2-7]{31}$/.test(TOPIC) && TOPIC.length === 32 && cb.isRoomTopic(TOPIC), 'format');
  eq(TOPIC, 'r' + cb.b32Encode(hkdfNode(K, Buffer.alloc(0), 'chainboard/room/v1/topic', 20)).slice(0, 31), 'independent HKDF');
  eq(await cb.roomTopic(cb.roomKeyText(K)), TOPIC, 'from key text');
  ok((await cb.roomTopic(cb.newRoomKey())) !== TOPIC, 'another key, another topic');
  eq(cb.maxTextBytes(TOPIC), 920, 'room topic limit');
  ok(cb.newRoomKey().length === 32, 'key length');
});
await test('room round trip: ASCII, emoji, CJK, BOM, newlines, 1 byte and the 656-byte maximum', async () => {
  const texts = ['hello room', '🔐 secret 🎉', '漢字かな交じり文', '﻿BOM first', 'a\nb\r\n\tc', 'x', 'y'.repeat(656), 'é'.repeat(328)];
  for (const t of texts) {
    const env = await cb.encryptRoom(K, TOPIC, t, ME);
    ok(env.startsWith('cbx1:') && /^[\x21-\x7e]+$/.test(env), 'ASCII envelope');
    ok(env.length <= 920, 'fits one legacy post');
    eq(cb.isEnvelope(env), 'room', 'kind');
    eq(await cb.decryptRoom(K, TOPIC, env, ME), t, 'round trip');
    eq(await cb.decryptRoom(cb.roomKeyText(K), TOPIC, env, cb.addressBytes(ME)), t, 'round trip with key text, byte address');
  }
  const a = await cb.encryptRoom(K, TOPIC, 'same', ME), b = await cb.encryptRoom(K, TOPIC, 'same', ME);
  ok(a !== b, 'fresh nonce per post');
});
await test('room format matches the spec, checked with node:crypto (HKDF aead key, nonce || AES-256-GCM, aad "cbx1|"+topic+"|"+author)', async () => {
  const env = await cb.encryptRoom(K, TOPIC, 'spec check ✓', ME);
  const bin = Buffer.from(env.slice(5), 'base64url');
  const kenc = hkdfNode(K, Buffer.alloc(0), 'chainboard/room/v1/aead', 32);
  const P = gcmOpen(kenc, bin.subarray(0, 12), bin.subarray(12), 'cbx1|' + TOPIC + '|' + ME);
  ok(P, 'opens');
  ok(gcmOpen(kenc, bin.subarray(0, 12), bin.subarray(12), 'cbx1|' + TOPIC) === null, 'the topic-only AAD of the first draft does not open it');
  eq(P.length, 32, 'bucket 32');
  const len = (P[0] << 8) | P[1];
  eq(Buffer.from(P.subarray(2, 2 + len)).toString(), 'spec check ✓', 'text');
  ok(P.subarray(2 + len).every((x) => x === 0), 'zero padding');
});
await test('room bucket sizes at every boundary; 657 bytes refused with a clear error', async () => {
  const cases = [[1, 32], [30, 32], [31, 64], [62, 64], [63, 128], [126, 128], [127, 256], [254, 256], [255, 384], [382, 384],
    [383, 512], [510, 512], [511, 640], [638, 640], [639, 658], [656, 658]];
  for (const [n, bucket] of cases) {
    const env = await cb.encryptRoom(K, TOPIC, 'z'.repeat(n), ME);
    eq(Buffer.from(env.slice(5), 'base64url').length - 28, bucket, `text ${n} bytes`);
    eq(await cb.decryptRoom(K, TOPIC, env, ME), 'z'.repeat(n), `round trip ${n}`);
  }
  eq((await cb.encryptRoom(K, TOPIC, 'z'.repeat(656), ME)).length, 920, 'largest envelope fills the legacy limit exactly');
  const e = await rejects(cb.encryptRoom(K, TOPIC, 'z'.repeat(657), ME), 'TOO_LONG', '657 bytes');
  ok(/657 bytes/.test(e.message) && /656/.test(e.message) && /remove 1 byte\b/.test(e.message) && e.left === -1, 'message says size, limit and how many bytes to remove');
  const e2 = await rejects(cb.encryptRoom(K, TOPIC, '€'.repeat(219), ME), 'TOO_LONG', 'multi-byte over limit');   // 657 bytes
  eq(e2.bytes, 657, 'counts UTF-8 bytes');
  await rejects(cb.encryptRoom(K, TOPIC, '', ME), 'EMPTY', 'empty');
  await rejects(cb.encryptRoom(K, TOPIC, 5, ME), 'BAD_TEXT', 'non-string');
  await rejects(cb.encryptRoom(new Uint8Array(31), TOPIC, 'x', ME), 'BAD_KEY', 'short key');
  await rejects(cb.encryptRoom(K, 'Bad Topic', 'x', ME), 'BAD_TOPIC', 'bad topic');
  // ME + 'xxx': three more base58 digits always push the value past 2^256 (one more digit does not when ME is small, so
  // ME + 'x' was a valid address in about 2% of runs)
  for (const bad of [undefined, null, '', 'not-an-address', ME + 'xxx', new Uint8Array(31)]) await rejects(cb.encryptRoom(K, TOPIC, 'x', bad), 'BAD_ADDRESS', 'author ' + String(bad).slice(0, 12));
  // a shorter topic leaves more room: the cap bucket grows with it
  const short = 'r', capShort = cb._test.roomBuckets(short).slice(-1)[0];
  eq((await cb.encryptRoom(K, short, 'q'.repeat(capShort - 2), ME)).length <= cb.maxTextBytes(short), true, 'short-topic cap fits');
});
await test('room wrong key and wrong topic (AAD) do not decrypt', async () => {
  const env = await cb.encryptRoom(K, TOPIC, 'only for this room', ME);
  ok((await cb.decryptRoom(cb.newRoomKey(), TOPIC, env, ME)) === null, 'wrong key');
  const otherTopic = await cb.roomTopic(cb.newRoomKey());
  ok((await cb.decryptRoom(K, otherTopic, env, ME)) === null, 'wrong topic, same key');
  ok((await cb.decryptRoom(K, 'general', env, ME)) === null, 'general');
  // same key, envelope made for another topic: AAD binds it
  const env2 = await cb.encryptRoom(K, 'general', 'posted on general', ME);
  eq(await cb.decryptRoom(K, 'general', env2, ME), 'posted on general', 'right topic');
  ok((await cb.decryptRoom(K, TOPIC, env2, ME)) === null, 'replayed into the room topic');
});
await test('room author binding: the exact bytes re-posted (or shouted) by another address do not decrypt; no author, no text', async () => {
  const env = await cb.encryptRoom(K, TOPIC, 'alice: meet at 6', ME);
  eq(await cb.decryptRoom(K, TOPIC, env, ME), 'alice: meet at 6', 'the author reads it');
  ok((await cb.decryptRoom(K, TOPIC, env, OTHER)) === null, 'a copy posted by another address is refused, so it cannot read as their words');
  for (const bad of [undefined, null, '', 'x', ME.toLowerCase(), new Uint8Array(32).fill(1).subarray(1)]) ok((await cb.decryptRoom(K, TOPIC, env, bad)) === null, 'bad author ' + String(bad).slice(0, 10));
  // a key holder can only write as themselves: an envelope made for another author does not open under their own address
  const forged = await cb.encryptRoom(K, TOPIC, 'words put in OTHER mouth', OTHER);
  ok((await cb.decryptRoom(K, TOPIC, forged, ME)) === null, 'made for OTHER, posted by ME: refused');
});
await test('room tamper: every byte of nonce, ciphertext and tag; every character of the text', async () => {
  const env = await cb.encryptRoom(K, TOPIC, 'tamper me', ME);
  const dr = (t) => cb.decryptRoom(K, TOPIC, t, ME);
  const bin = Buffer.from(env.slice(5), 'base64url');
  for (let i = 0; i < bin.length; i++) {
    for (const bit of [0x01, 0x80]) {
      const t = Buffer.from(bin); t[i] ^= bit;
      ok((await dr('cbx1:' + b64u(t))) === null, `byte ${i} bit ${bit}`);
    }
  }
  const body = env.slice(5);
  for (let i = 0; i < body.length; i++) {
    for (const c of ['A', 'z', '_']) {
      if (body[i] === c) continue;
      const t = 'cbx1:' + body.slice(0, i) + c + body.slice(i + 1);
      ok((await dr(t)) === null, `char ${i}`);
    }
  }
  ok((await dr(env.slice(0, -4))) === null, 'truncated');
  ok((await dr(env + 'AAAA')) === null, 'extended');
  ok((await dr('cbx1:' + b64u(Buffer.concat([bin, Buffer.alloc(3)])))) === null, 'appended bytes');
  ok((await dr('CBX1:' + body)) === null && (await dr('cbx2:' + body)) === null, 'wrong prefix');
  ok((await dr(env + '=')) === null && (await dr(env + ' ')) === null, 'padding / space');
});
await test('room plaintext strictness: non-zero padding, bad length field, empty text, invalid UTF-8, off-bucket size', async () => {
  const mk = (len, body, size) => { const P = new Uint8Array(size); P[0] = len >> 8; P[1] = len & 255; P.set(body, 2); return P; };
  const good = mk(3, Buffer.from('abc'), 32);
  const rt = async (P) => cb.decryptRoom(K, TOPIC, await cb._test.sealRoomP(K, TOPIC, ME, P), ME);
  eq(await rt(good), 'abc', 'control: hand-made P decrypts');
  const pad = Uint8Array.from(good); pad[31] = 1;
  ok((await rt(pad)) === null, 'non-zero last padding byte');
  const pad2 = Uint8Array.from(good); pad2[5] = 0x20;
  ok((await rt(pad2)) === null, 'non-zero first padding byte');
  ok((await rt(mk(31, Buffer.alloc(0), 32))) === null, 'length past the end');
  ok((await rt(mk(0xffff, Buffer.alloc(0), 32))) === null, 'length 65535');
  ok((await rt(mk(0, Buffer.alloc(0), 32))) === null, 'length 0');
  ok((await rt(mk(2, Buffer.from([0xc3, 0x28]), 32))) === null, 'invalid UTF-8');
  eq(await rt(mk(30, Buffer.from('w'.repeat(30)), 32)), 'w'.repeat(30), 'control: full bucket');
  for (const size of [31, 33, 100, 641, 657, 659, 700, 2000])
    ok((await rt(mk(3, Buffer.from('abc'), size))) === null, `P of ${size} bytes`);
  ok((await rt(new Uint8Array(0))) === null, 'empty P');
});

// ============================================================ members-only room invites (the text inside a quantum-safe message)
await test('room invite text: build and parse with and without a name; strict about prefix, key, name and length', async () => {
  const t = cb.roomInviteText(K, 'book club 📚'), bare = cb.roomInviteText(K);
  eq(bare, 'cbri1:' + b64u(K), 'format without a name');
  eq(t, 'cbri1:' + b64u(K) + ':' + b64u(Buffer.from('book club 📚')), 'format with a name');
  const p = cb.parseRoomInvite(t);
  ok(p && p.k === b64u(K) && sameBytes(p.key, K) && p.name === 'book club 📚' && (await cb.roomTopic(p.key)) === TOPIC, 'parse: key, name, the same room');
  eq(cb.parseRoomInvite(bare).name, '', 'no name');
  const n160 = 'x'.repeat(160);
  eq(cb.parseRoomInvite(cb.roomInviteText(K, n160)).name, n160, 'a 160-byte name');
  let threw = 0; try { cb.roomInviteText(K, 'x'.repeat(161)); } catch (e) { threw = e.code === 'BAD_NAME'; }
  ok(threw, 'a 161-byte name is refused');
  const bad = [undefined, null, 7, '', 'cbri1:', 'cbri2:' + b64u(K), 'CBRI1:' + b64u(K), ' ' + bare, bare + ' ', bare + ':', bare + '::', t + ':x',
    'cbri1:' + b64u(K).slice(1), 'cbri1:' + b64u(K) + 'A', 'cbri1:' + b64u(K).slice(0, 42) + 'B', bare + ':' + b64u(Buffer.from([0xff, 0xfe])),
    bare + ':' + 'x'.repeat(300), bare + ':' + b64u(Buffer.from('x')) + '=', 'cbri1:' + Buffer.from(K).toString('base64')];
  for (const b of bad) ok(cb.parseRoomInvite(b) === null, `rejects ${String(b).slice(0, 40)}`);
});

// ============================================================ invite links
await test('invite link: build, parse, verify topic; key only in the fragment; old hash replaced', async () => {
  const link = cb.inviteLink('https://chainboard.example/app/?x=1#/general', TOPIC, K);
  eq(link, `https://chainboard.example/app/?x=1#/${TOPIC}?k=${b64u(K)}`, 'format');
  const inv = cb.parseInvite(link);
  ok(inv && inv.topic === TOPIC && sameBytes(inv.key, K) && inv.k === b64u(K), 'parse full URL');
  ok(cb.parseInvite(`#/${TOPIC}?k=${b64u(K)}`), 'parse bare fragment');
  ok(await cb.openInvite(link), 'verified');
  // a link pairing this key with another room's topic is refused
  const other = await cb.roomTopic(cb.newRoomKey());
  ok(cb.parseInvite(`#/${other}?k=${b64u(K)}`) && (await cb.openInvite(`#/${other}?k=${b64u(K)}`)) === null, 'topic/key mismatch');
  const bad = [undefined, null, 7, '', 'https://x/', `#/${TOPIC}`, `#/${TOPIC}?k=${b64u(K).slice(1)}`, `#/${TOPIC}?k=${b64u(K)}A`,
    `#/${TOPIC}?k=${b64u(K)}&x=1`, `#/${TOPIC.toUpperCase()}?k=${b64u(K)}`, `#/general?k=${b64u(K)}`, `#${TOPIC}?k=${b64u(K)}`,
    `#/${TOPIC}?k=${b64u(K).slice(0, 42)}B`, `#/${TOPIC}?k=${Buffer.from(K).toString('base64').slice(0, 43)}+`, '#/' + 'r'.repeat(10000)];
  for (const b of bad) { ok(cb.parseInvite(b) === null, `parse rejects ${String(b).slice(0, 40)}`); ok((await cb.openInvite(b)) === null, 'open rejects'); }
  let threw = 0;
  for (const f of [() => cb.inviteLink('https://x/', 'general', K), () => cb.inviteLink('https://x/', TOPIC, new Uint8Array(5)), () => cb.inviteLink(null, TOPIC, K)]) { try { f(); } catch (_) { threw++; } }
  eq(threw, 3, 'builder refuses bad input');
});

// cli.js room new makes a link room offline (no RPC call). On mainnet it prints a full link to the site; on devnet or
// with a local RPC only the part from #, to put after the address of a build of the site on that network.
await test('cli room new: mainnet prints https://chaincom.xyz/#/r…?k=…, devnet and a local RPC print the # part; each opens', async () => {
  const { execFileSync } = require('node:child_process');
  const env = { ...process.env, CHAINCOM_CLUSTER: '', CHAINCOM_RPC: '', CHAINBOARD_RPC: '' };
  const run = (...args) => JSON.parse(execFileSync(process.execPath, [path.join(__dirname, '..', 'cli.js'), 'room', 'new', '--json', ...args],
    { env, encoding: 'utf8', timeout: 30000 }));
  const main = run(), dev = run('--cluster', 'devnet'), local = run('--rpc', 'http://127.0.0.1:8899');
  ok(/^https:\/\/chaincom\.xyz\/#\/r[a-z2-7]{31}\?k=[A-Za-z0-9_-]{43}$/.test(main.invite), 'mainnet: a full link to the site');
  for (const [name, r] of [['devnet', dev], ['local RPC', local]]) ok(/^#\/r[a-z2-7]{31}\?k=[A-Za-z0-9_-]{43}$/.test(r.invite), name + ': only the part from #');
  for (const r of [main, dev, local]) { const inv = await cb.openInvite(r.invite); ok(inv && inv.topic === r.topic, 'opens, for its own topic'); }
  eq(new Set([main.topic, dev.topic, local.topic]).size, 3, 'a new key each time');
});

// ============================================================ X25519 public keys (the X25519 half of X-Wing keys and ciphertexts)
await test('small-order keys: the module list is exactly what OpenSSL refuses; isValidXpub refuses them and non-canonical u', () => {
  const P = (1n << 255n) - 19n;
  const le = (x) => { const o = new Uint8Array(32); for (let i = 0; i < 32; i++) { o[i] = Number(x & 255n); x >>= 8n; } return o; };
  const sec = rnd(32);
  for (const u of cb._test.LOW_ORDER_U) {
    let threw = false; try { xDH(sec, le(u)); } catch (_) { threw = true; }
    ok(threw, 'OpenSSL refuses a listed small-order u');
    ok(!cb.isValidXpub(le(u)), 'isValidXpub rejects it');
  }
  ok(!cb.isValidXpub(le(P)) && !cb.isValidXpub(le(P + 1n)) && !cb.isValidXpub(new Uint8Array(32).fill(255)), 'non-canonical u >= p');
  ok(!cb.isValidXpub(new Uint8Array(31)) && !cb.isValidXpub('x') && !cb.isValidXpub(null), 'wrong types');
  for (let i = 0; i < 50; i++) { const s2 = rnd(32); ok(cb.isValidXpub(xPubOf(s2)), 'a real X25519 public key is usable'); }
});
const alice = edKeypair(), bob = edKeypair(), carol = edKeypair();

// ============================================================ quantum-safe messages (cbd2:, cbdk2:)
// The vendored bundle is a plain browser script: run it in this realm so globalThis.cbPQ exists, as in the page.
vm.runInThisContext(fs.readFileSync(path.join(__dirname, '..', 'app', 'assets', 'vendor', 'cbpq.js'), 'utf8'), { filename: 'cbpq.js' });
const PQ = globalThis.cbPQ;
const PQ_READY = await cb.pqReady();
const unhex = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const unb64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));
const sha256hex = (b) => nc.createHash('sha256').update(b).digest('hex');
const u8 = (b) => new Uint8Array(b);
const cat = (...p) => u8(Buffer.concat(p.map((x) => Buffer.from(x))));
const u16 = (n) => Buffer.from([n >> 8, n & 255]);
const hmac = (k, m) => u8(nc.createHmac('sha256', Buffer.from(k)).update(Buffer.from(m)).digest());
function gcmSeal(key, iv, pt, aad) {
  const c = nc.createCipheriv('aes-256-gcm', key, iv); c.setAAD(Buffer.from(aad));
  return u8(Buffer.concat([c.update(Buffer.from(pt)), c.final(), c.getAuthTag()]));
}
const edSignNode = (kp, msg) => u8(nc.sign(null, Buffer.from(msg), kp.priv));   // OpenSSL Ed25519
// The spec, written out again with node:crypto (HKDF, HMAC, AES-GCM, Ed25519) and the bundle's X-Wing only.
function specKeys(kp, n = 1) {
  const sk = hkdfNode(kp.seed, kp.pub, Buffer.concat([Buffer.from('chainboard/dm/v2/xwing-seed'), u16(n)]), 32);
  const pub = u8(PQ.xwing.keygen(sk).publicKey);
  const sig = edSignNode(kp, cat(Buffer.from('chainboard/dm/v2/key'), kp.pub, [3], u16(n), pub));
  return { sk, self: hkdfNode(kp.seed, kp.pub, 'chainboard/dm/v2/self', 32), pub, announcement: 'cbdk2:' + b64u(cat([3], u16(n), pub, sig)) };
}
const BUCKETS2 = [64, 128, 256, 384, 512, 547];
function specP(recipientPub32, text) {
  const t = Buffer.from(text, 'utf8'), bucket = BUCKETS2.find((b) => b >= 35 + t.length);
  const P = Buffer.alloc(bucket); P[0] = 1; Buffer.from(recipientPub32).copy(P, 1); P.writeUInt16BE(t.length, 33); t.copy(P, 35);
  return u8(P);
}
function specSeal({ sender, senderSelf, rpub, P, eseed, N, selfCk }) {
  const { cipherText: CT, sharedSecret: ss } = PQ.xwing.encapsulate(rpub, eseed);
  const ck = hkdfNode(ss, cat([3], CT), 'chainboard/dm/v2/content', 32);
  const kn = hkdfNode(senderSelf, cat([3], CT, N), 'chainboard/dm/v2/self-wrap', 44);
  const H = cat([3], CT, gcmSeal(kn.subarray(0, 32), kn.subarray(32), selfCk || ck, 'cbd2-self'), hmac(ck, 'chainboard/dm/v2/commit'), N);
  return 'cbd2:' + b64u(cat(H, gcmSeal(ck, N, P, cat(Buffer.from('cbd2'), sender, H))));
}
// -> { recipient (base58), text } or null; as the recipient (decapsulate) or as the sender (self copy)
function specOpen(env, author, { sk, self }) {
  const bin = Buffer.from(env.slice(5), 'base64url');
  if (bin[0] !== 3) return null;
  const CT = bin.subarray(1, 1121), SS = bin.subarray(1121, 1169), KC = bin.subarray(1169, 1201), N = bin.subarray(1201, 1213), H = bin.subarray(0, 1213), C = bin.subarray(1213);
  let ck;
  if (self) { const kn = hkdfNode(self, cat([3], CT, N), 'chainboard/dm/v2/self-wrap', 44); ck = gcmOpen(kn.subarray(0, 32), kn.subarray(32), SS, Buffer.from('cbd2-self')); }
  else ck = hkdfNode(u8(PQ.xwing.decapsulate(u8(CT), sk)), cat([3], CT), 'chainboard/dm/v2/content', 32);
  if (!ck || !Buffer.from(hmac(ck, 'chainboard/dm/v2/commit')).equals(KC)) return null;
  const P = gcmOpen(ck, N, C, cat(Buffer.from('cbd2'), author, H));
  if (!P) return null;
  const len = (P[33] << 8) | P[34];
  return { recipient: cb.b58Encode(P.subarray(1, 33)), text: Buffer.from(P.subarray(35, 35 + len)).toString('utf8') };
}
const dave = edKeypair();
const aliceQ = await cb.pqKeyFromBurner(alice.secretKey), bobQ = await cb.pqKeyFromBurner(bob.secretKey);
const carolQ = await cb.pqKeyFromBurner(carol.secretKey);
const H2 = 1213;   // header bytes before C

await test('library: pqReady() passes its known answers (X-Wing draft vector 1, RFC 8032 test 1) and captures the library; the backend here is the library', async () => {
  ok(PQ_READY === true && cb.pqSupported() === true, 'ready');
  eq(cb.pqBackend(), 'library', 'Node has no native X-Wing');
  ok(Object.isFrozen(PQ), 'cbPQ frozen');
  const d = Object.getOwnPropertyDescriptor(globalThis, 'cbPQ');
  ok(d && d.writable === false && d.configurable === false, 'global binding read-only');
  try { vm.runInThisContext('cbPQ = { fake: true }'); } catch (_) { /* strict hosts throw; either way nothing changes */ }
  ok(globalThis.cbPQ === PQ && cb.pqBackend() === 'library', 'a later assignment changes nothing');
  eq(cb.CBPQ_PATH, 'assets/vendor/cbpq.js', 'path');
  const file = fs.readFileSync(path.join(__dirname, '..', 'app', 'assets', 'vendor', 'cbpq.js'));
  eq('sha384-' + nc.createHash('sha384').update(file).digest('base64'), cb.CBPQ_INTEGRITY, 'CBPQ_INTEGRITY is the sha384 of the vendored file (rebuild => update it)');
});
await test('library: no library, or one that gives a wrong answer, is never used (NO_PQ; decryptDm2 throws instead of saying "not for me")', async () => {
  const src = fs.readFileSync(SRC_PATH, 'utf8');
  const realm = (extra = {}) => { const sb = { crypto: globalThis.crypto, TextEncoder, TextDecoder, ...extra }; vm.runInNewContext(src, sb, { filename: 'cbcrypto.js' }); return sb; };
  const none = realm().cbCrypto;
  ok((await none.pqReady()) === false && none.pqSupported() === false && none.pqBackend() === null, 'no library: not ready');
  ok(none._test === undefined, 'no test hooks without the test flag');
  await rejects(none.pqKeyFromBurner(alice.secretKey), 'NO_PQ', 'keys');
  await rejects(none.encryptDm2({ recipientAddress: bob.address, recipientPub: new Uint8Array(1216), sender: {}, text: 'x' }), 'NO_PQ', 'encrypt');
  await rejects(none.decryptDm2('cbd2:AAAA', {}, alice.address), 'NO_PQ', 'decrypt throws: not an answer to cache');
  ok(none.decodeAnnouncement2(bobQ.announcement, bob.address) === null, 'announcements cannot be checked without it');
  // a library whose X-Wing returns a wrong shared secret: refused
  const wrong = Object.freeze({ ...PQ, xwing: Object.freeze({ ...PQ.xwing, encapsulate: (pk, r) => { const e = PQ.xwing.encapsulate(pk, r); const ss = Uint8Array.from(e.sharedSecret); ss[0] ^= 1; return { cipherText: e.cipherText, sharedSecret: ss }; } }) });
  const bad = realm({ cbPQ: wrong }).cbCrypto;
  ok((await bad.pqReady()) === false && bad.pqSupported() === false, 'wrong X-Wing answer: refused');
  const badEd = realm({ cbPQ: Object.freeze({ ...PQ, ed25519Verify: () => true }) }).cbCrypto;
  ok((await badEd.pqReady()) === false, 'a verify that accepts anything: refused');
  // forgetting a key makes decryptDm2 throw NO_KEY (not null)
  const tmp = await cb.pqKeyFromBurner(dave.secretKey); cb.forgetPqKey(tmp);
  await rejects(cb.decryptDm2('cbd2:AAAA', tmp, alice.address), 'NO_KEY', 'forgotten handle');
});
await test('X-Wing: the vendored bundle matches the draft\'s 3 test vectors and the CFRG MLKEM768-X25519 vectors (keygen, encapsulate, decapsulate)', () => {
  const runs = [['xwing.json', 'seed', 'eseed'], ['xwing-cfrg.json', 'seed', 'randomness']];
  let n = 0;
  for (const [file, seedK, randK] of runs) {
    const V = JSON.parse(fs.readFileSync(path.join(__dirname, 'vectors', file), 'utf8'));
    ok(V.vectors.length >= 3 && typeof V.source === 'string' && V.source.length > 40, file + ': vectors with their source');
    for (const v of V.vectors) {
      const k = PQ.xwing.keygen(unhex(v[seedK]));
      ok(Buffer.from(k.publicKey).toString('hex') === v.pk && Buffer.from(k.secretKey).toString('hex') === v.sk, file + ' keygen');
      const e = PQ.xwing.encapsulate(k.publicKey, unhex(v[randK]));
      ok(Buffer.from(e.cipherText).toString('hex') === v.ct && Buffer.from(e.sharedSecret).toString('hex') === v.ss, file + ' encapsulate');
      ok(Buffer.from(PQ.xwing.decapsulate(e.cipherText, k.secretKey)).toString('hex') === v.ss, file + ' decapsulate');
      n++;
    }
  }
  eq(n, 13, 'vectors run'); eq(PQ.xwing.lengths.publicKey, 1216, 'public key'); eq(PQ.xwing.lengths.cipherText, 1120, 'ciphertext');
});
await test('ML-KEM-768 inside the bundle: NIST ACVP vectors (25 keyGen, 25 encapsulation, 10 decapsulation incl. modified ciphertexts) and the encapsulation-key check', () => {
  const V = JSON.parse(fs.readFileSync(path.join(__dirname, 'vectors', 'mlkem768-acvp.json'), 'utf8'));
  ok(/ACVP/.test(V.source) && /ML-KEM-768/.test(V.source), 'source');
  for (const t of V.keyGen) {
    const k = PQ.mlkem768.keygen(cat(unhex(t.d), unhex(t.z)));
    ok(sha256hex(k.publicKey) === t.ekSha256 && sha256hex(k.secretKey) === t.dkSha256, `keyGen tc ${t.tcId}`);
  }
  for (const t of V.encapsulation) {
    const e = PQ.mlkem768.encapsulate(unb64(t.ek), unhex(t.m));
    ok(sha256hex(e.cipherText) === t.cSha256 && Buffer.from(e.sharedSecret).toString('hex') === t.k, `encapsulation tc ${t.tcId}`);
  }
  let modified = 0;
  for (const t of V.decapsulation) {
    ok(Buffer.from(PQ.mlkem768.decapsulate(unb64(t.c), unb64(t.dk))).toString('hex') === t.k, `decapsulation tc ${t.tcId} (${t.reason})`);
    if (/modified/i.test(t.reason)) modified++;
  }
  ok(modified >= 1, 'implicit rejection cases present');
  // the modulus check readers rely on: cbCrypto's own, the full X-Wing key check, and noble's encapsulate agree with NIST
  const goodX = bobQ.pub.subarray(1184);
  let valid = 0, invalid = 0;
  for (const t of V.encapsulationKeyCheck) {
    const ek = unb64(t.ek);
    let threw = false; try { PQ.mlkem768.encapsulate(ek); } catch (_) { threw = true; }
    ok(cb._test.mlkemModulusOk(ek) === t.valid && cb.isValidPqPub(cat(ek, goodX)) === t.valid && threw === !t.valid, `ek check tc ${t.tcId} (${t.reason})`);
    if (t.valid) valid++; else invalid++;
  }
  ok(V.keyGen.length === 25 && V.encapsulation.length === 25 && V.decapsulation.length === 10 && valid >= 1 && invalid >= 1, 'counts');
});
await test('PQ keys: HKDF of the burner seed (salt = address, info = label || u16be(n)); signed announcement equal to an OpenSSL-signed one; the handle holds no secret', async () => {
  ok(cb.pqSupported() === true, 'supported here');
  const spec = specKeys(alice);
  ok(sameBytes(aliceQ.pub, spec.pub), 'public key as specified');
  eq(aliceQ.announcement, spec.announcement, 'announcement byte for byte (Ed25519 is deterministic)');
  eq(aliceQ.n, 1, 'key number'); eq(aliceQ.address, alice.address, 'address');
  ok(sameBytes((await cb.pqKeyFromBurner(alice.secretKey)).pub, aliceQ.pub), 'deterministic');
  const two = await cb.pqKeyFromBurner(alice.secretKey, 2), spec2 = specKeys(alice, 2);
  ok(sameBytes(two.pub, spec2.pub) && two.announcement === spec2.announcement && !sameBytes(two.pub, aliceQ.pub), 'key number 2: another key');
  const k258 = await cb.pqKeyFromBurner(alice.secretKey, 258);
  ok(sameBytes(k258.pub, specKeys(alice, 258).pub), 'key number 258 (two-byte info)');
  eq(Object.keys(aliceQ).join(','), 'n,address,pub,announcement', 'only public fields');
  const dump = JSON.stringify(aliceQ) + JSON.stringify(Object.getOwnPropertyDescriptors(aliceQ));
  for (const secret of [spec.sk, spec.self, alice.seed]) {
    ok(!dump.includes(Buffer.from(secret).toString('hex')) && !dump.includes(b64u(secret)) && !dump.includes(JSON.stringify(Array.from(secret)).slice(1, -1)), 'no secret in the handle');
  }
  const p = aliceQ.pub; p.fill(0); ok(sameBytes(aliceQ.pub, spec.pub), 'pub is a copy: changing it changes nothing');
  ok(Object.isFrozen(aliceQ) && cb.isPqKey(aliceQ) && !cb.isPqKey({ ...aliceQ }) && !cb.isPqKey(null), 'opaque handle');
  await rejects(cb.pqKeyFromBurner(cat(alice.seed, bob.pub)), 'BAD_SECRET', 'seed of one address with another address');
  await rejects(cb.pqKeyFromBurner(alice.seed), 'BAD_SECRET', '32 bytes');
  await rejects(cb.pqKeyFromBurner(alice.secretKey, 0), 'BAD_KEY_NUMBER', 'key number 0');
  await rejects(cb.pqKeyFromBurner(alice.secretKey, 65536), 'BAD_KEY_NUMBER', 'key number 65536');
  ok(sameBytes(alice.secretKey.subarray(0, 32), alice.seed), 'the caller\'s secret key is left as it was');
  const gone = await cb.pqKeyFromBurner(dave.secretKey);
  cb.forgetPqKey(gone);
  ok(!cb.isPqKey(gone), 'forgotten');
  await rejects(cb.encryptDm2({ recipientAddress: bob.address, recipientPub: bobQ.pub, sender: gone, text: 'x' }), 'NO_KEY', 'a forgotten handle cannot send');
  const fa = await cb.pqFingerprint(aliceQ.pub), fb = await cb.pqFingerprint(bobQ.pub);
  ok(/^[a-z2-7]{4}(-[a-z2-7]{4}){3}$/.test(fa) && fa !== fb && fa === await cb.pqFingerprint(spec.pub) && (await cb.pqFingerprint(new Uint8Array(1216))) === null, 'fingerprint');
  eq(fa, cb.b32Encode(nc.createHash('sha256').update(spec.pub).digest().subarray(0, 10)).match(/.{4}/g).join('-'), 'fingerprint = first 10 bytes of SHA-256(pub) in base32');
});
await test('cbdk2: announcement: 1,717 characters; only the author\'s own signature makes it count (wrong author, tampered fields, another key\'s signature, a malleable signature)', () => {
  const t = bobQ.announcement;
  eq(t.length, 1717, 'length'); eq(cb.ANNOUNCEMENT2_TEXT_LEN, 1717, 'constant'); eq(cb.isEnvelope(t), 'dmkey2', 'kind');
  const d = cb.decodeAnnouncement2(t, bob.address);
  ok(d && d.n === 1 && sameBytes(d.pub, bobQ.pub), 'round trip with its author');
  ok(cb.decodeAnnouncement2(t, alice.address) === null, 'the same text under another author (a re-post or a fabricated account) is refused');
  ok(cb.decodeAnnouncement2(t, cb.addressBytes(bob.address)) !== null && cb.decodeAnnouncement2(t) === null && cb.decodeAnnouncement2(t, 'nope') === null, 'author as bytes; missing or bad author');
  const raw = Buffer.from(t.slice(6), 'base64url');
  const sign = (kp, n, pub, label = 'chainboard/dm/v2/key', A = kp.pub) => edSignNode(kp, cat(Buffer.from(label), A, [3], u16(n), pub));
  const bad = (bytes, label) => ok(cb.decodeAnnouncement2('cbdk2:' + b64u(bytes), bob.address) === null, label);
  for (const i of [0, 1, 2, 3, 600, 1186, 1218, 1219, 1250, 1282]) { const b = Buffer.from(raw); b[i] ^= 1; bad(b, `byte ${i} changed`); }
  bad(cat([3, 0, 1], bobQ.pub, sign(alice, 1, bobQ.pub, undefined, bob.pub)), 'signed by another key');
  bad(cat([3, 0, 1], bobQ.pub, sign(bob, 1, bobQ.pub, 'chainboard/dm/v2/kez')), 'signature over another label');
  bad(cat([3, 0, 2], bobQ.pub, sign(bob, 1, bobQ.pub)), 'number changed after signing');
  // properly signed by bob, but the key itself is not usable: still refused
  const reSign = (pub) => cat([3, 0, 1], pub, sign(bob, 1, pub));
  { const pub = u8(bobQ.pub); pub[0] = 0xff; pub[1] |= 0x0f; bad(reSign(pub), 'ML-KEM coefficient >= 3329 (signed)'); }
  { const pub = u8(bobQ.pub); pub.fill(0, 1184); bad(reSign(pub), 'X25519 half zero (signed)'); }
  { const pub = u8(bobQ.pub); pub.set(Buffer.from(BigInt(cb._test.LOW_ORDER_U[3]).toString(16).padStart(64, '0'), 'hex').reverse(), 1184); bad(reSign(pub), 'X25519 half of order 8 (signed)'); }
  { const pub = u8(bobQ.pub); pub[1215] |= 0x80; bad(reSign(pub), 'X25519 half not canonical (signed)'); }
  bad(cat([2, 0, 1], bobQ.pub, sign(bob, 1, bobQ.pub)), 'version 2');
  bad(cat([3, 0, 0], bobQ.pub, edSignNode(bob, cat(Buffer.from('chainboard/dm/v2/key'), bob.pub, [3], u16(0), bobQ.pub))), 'key number 0 (signed)');
  // the same signature with S + L (still verifies under lax ZIP-215 rules): strict verification refuses it
  { const sig = raw.subarray(1219); const S = BigInt('0x' + Buffer.from(sig.subarray(32)).reverse().toString('hex')) + 2n ** 252n + 27742317777372353535851937790883648493n;
    if (S < 2n ** 256n) bad(cat(raw.subarray(0, 1219), sig.subarray(0, 32), Buffer.from(S.toString(16).padStart(64, '0'), 'hex').reverse()), 'malleable signature (S + L)'); }
  ok(cb.decodeAnnouncement2(t.slice(0, -1), bob.address) === null && cb.decodeAnnouncement2(t + 'A', bob.address) === null, 'length');
  ok(cb.decodeAnnouncement2(t.replace('cbdk2:', 'cbdk9:'), bob.address) === null && cb.decodeAnnouncement2(t.slice(0, -2) + '==', bob.address) === null, 'prefix, padding');
  eq(cb._test.encodeAnnouncement2(1, bobQ.pub, raw.subarray(1219)), t, 'raw encoder reproduces it');
});
await test('cbd2: round trips: to another burner and as a note to yourself; ASCII, emoji, CJK, 1 byte, 512 bytes; every bucket', async () => {
  const texts = ['hello bob', '🔐 quantum-safe 🎉', '漢字かな交じり文', 'x', 'y'.repeat(29), 'z'.repeat(30), 'w'.repeat(221), 'q'.repeat(222), 'r'.repeat(349), 'v'.repeat(477), 'u'.repeat(478), 'm'.repeat(512), 'é'.repeat(256)];
  const seen = new Set();
  for (const t of texts) {
    const env = await cb.encryptDm2({ recipientAddress: bob.address, recipientPub: bobQ.pub, sender: aliceQ, text: t });
    ok(env.startsWith('cbd2:') && /^[A-Za-z0-9_:-]+$/.test(env), 'ASCII envelope');
    eq(cb.isEnvelope(env), 'dm2', 'kind');
    eq(env.length, cb.dm2EnvelopeLength(Buffer.byteLength(t)), 'length helper');
    seen.add(env.length);
    const r = await cb.decryptDm2(env, bobQ, alice.address);
    ok(r && r.direction === 'received' && r.counterpart === alice.address && r.text === t, 'recipient reads it');
    const s = await cb.decryptDm2(env, aliceQ, alice.address);
    ok(s && s.direction === 'sent' && s.counterpart === bob.address && s.text === t, 'sender reads it');
  }
  eq([...seen].sort((a, b) => a - b).join(','), '1729,1815,1985,2156,2327,2373', 'one length per bucket');
  const note = await cb.encryptDm2({ recipientAddress: alice.address, recipientPub: aliceQ.pub, sender: aliceQ, text: 'note to self' });
  const n = await cb.decryptDm2(note, aliceQ, alice.address);
  ok(n && n.direction === 'sent' && n.counterpart === alice.address && n.text === 'note to self', 'note to yourself');
  eq(cb.dm2TextLimit(), 512, 'text limit'); eq(cb.DM2_MAX_ENVELOPE_LEN, 2373, 'largest envelope');
  eq(cb.dm2EnvelopeLength(513), 0, 'too long'); eq(cb._test.dm2Buckets().join(','), BUCKETS2.join(','), 'buckets');
});
await test('cbd2: matches an independent implementation of the spec (node:crypto + X-Wing), both ways and byte for byte', async () => {
  const aSpec = specKeys(alice), bSpec = specKeys(bob);
  for (const t of ['spec check', '🔐'.repeat(100), 'k'.repeat(512)]) {
    const env = await cb.encryptDm2({ recipientAddress: bob.address, recipientPub: bobQ.pub, sender: aliceQ, text: t });
    const asRecipient = specOpen(env, alice.pub, { sk: bSpec.sk });
    ok(asRecipient && asRecipient.text === t && asRecipient.recipient === bob.address, 'spec opens the module\'s envelope as the recipient (KC checked)');
    const asSender = specOpen(env, alice.pub, { self: aSpec.self });
    ok(asSender && asSender.text === t, 'spec opens the sender\'s copy (SS, KC checked)');
    const eseed = rnd(64), N = rnd(12), P = specP(bob.pub, t);
    const mine = await cb._test.sealDm2P(bobQ.pub, aliceQ, P, { eseed, N });
    const theirs = specSeal({ sender: alice.pub, senderSelf: aSpec.self, rpub: bSpec.pub, P, eseed, N });
    eq(mine, theirs, 'same randomness, same bytes');
    const r = await cb.decryptDm2(theirs, bobQ, alice.address);
    ok(r && r.text === t, 'the module opens the spec\'s envelope');
  }
});
await test('cbd2: key commitment: a sender cannot make her own view differ from the recipient\'s (SS holding another key reads as unreadable, never as another text)', async () => {
  const aSpec = specKeys(alice), bSpec = specKeys(bob);
  // SS wraps an unrelated key: the recipient reads the real text; the sender's view is "sent, unreadable"
  const env = await cb._test.sealDm2P(bobQ.pub, aliceQ, specP(bob.pub, 'the real text'), { selfCk: rnd(32) });
  const r = await cb.decryptDm2(env, bobQ, alice.address);
  ok(r && r.direction === 'received' && r.text === 'the real text', 'recipient');
  const s = await cb.decryptDm2(env, aliceQ, alice.address);
  ok(s === cb.UNREADABLE_SENT && s.unreadable === true && s.text === null && s.direction === 'sent', 'sender: unreadable, still listed as sent');
  // the same with a spec-built envelope whose SS key and C key differ and whose KC matches the SS key instead
  const eseed = rnd(64), N = rnd(12), P = specP(bob.pub, 'kem text');
  const { cipherText: CT, sharedSecret: ss } = PQ.xwing.encapsulate(bSpec.pub, eseed);
  const ckKem = hkdfNode(ss, cat([3], CT), 'chainboard/dm/v2/content', 32), ckOther = rnd(32);
  const kn = hkdfNode(aSpec.self, cat([3], CT, N), 'chainboard/dm/v2/self-wrap', 44);
  const H = cat([3], CT, gcmSeal(kn.subarray(0, 32), kn.subarray(32), ckOther, 'cbd2-self'), hmac(ckOther, 'chainboard/dm/v2/commit'), N);
  const forged = 'cbd2:' + b64u(cat(H, gcmSeal(ckKem, N, P, cat(Buffer.from('cbd2'), alice.pub, H))));
  await nullNoThrow(() => cb.decryptDm2(forged, bobQ, alice.address), 'recipient refuses: KC is not the KEM key\'s');
  ok((await cb.decryptDm2(forged, aliceQ, alice.address)) === cb.UNREADABLE_SENT, 'sender: SS opens, KC matches, but C does not open under that key');
  // own post that does not open at all, sent to someone else: unreadable, not dropped
  const b = Buffer.from(env.slice(5), 'base64url'); b[H2 + 3] ^= 1;
  ok((await cb.decryptDm2('cbd2:' + b64u(b), aliceQ, alice.address)) === cb.UNREADABLE_SENT, 'own broken post: unreadable');
});
await test('cbd2: direction comes from the author: my note to myself whose SS does not open still reads as sent (to me), never as received', async () => {
  const env = await cb._test.sealDm2P(aliceQ.pub, aliceQ, specP(alice.pub, 'my note'), { selfCk: rnd(32) });
  const n = await cb.decryptDm2(env, aliceQ, alice.address);
  ok(n && n.direction === 'sent' && n.counterpart === alice.address && n.text === 'my note', JSON.stringify(n && { d: n.direction, c: n.counterpart === alice.address }));
});
await test('cbd2: my own cbd2: post that does not parse (a later version byte or bucket) still shows as mine, unreadable; nobody else gets anything', async () => {
  const env = await cb.encryptDm2({ recipientAddress: bob.address, recipientPub: bobQ.pub, sender: aliceQ, text: 'from a later version' });
  const bin = Buffer.from(env.slice(5), 'base64url');
  const v4 = Buffer.from(bin); v4[0] = 4;                                   // a later version byte
  const longer = Buffer.concat([bin, Buffer.alloc(64)]);                     // a bucket this version does not know
  for (const t of ['cbd2:' + b64u(v4), 'cbd2:' + b64u(longer), 'cbd2:AAAA', 'cbd2:' + b64u(bin).slice(0, -1)]) {
    ok((await cb.decryptDm2(t, aliceQ, alice.address)) === cb.UNREADABLE_SENT, 'my own post: unreadable, not dropped');
    await nullNoThrow(() => cb.decryptDm2(t, bobQ, alice.address), 'the recipient: nothing');
  }
  await nullNoThrow(() => cb.decryptDm2('hello, plain text', aliceQ, alice.address), 'a plain post of mine is not a message');
  await nullNoThrow(() => cb.decryptDm2('cbd1:AAAA', aliceQ, alice.address), 'a text in another format (cbd1:) is not a cbd2 message, not even my own');
});
await test('pins compare the full SHA-256 of a key (pqKeyHash), not the 80-bit fingerprint', async () => {
  const h = await cb.pqKeyHash(bobQ.pub);
  eq(h, nc.createHash('sha256').update(bobQ.pub).digest('base64url'), 'SHA-256 of the key, base64url');
  ok(h.length === 43 && h !== (await cb.pqKeyHash(aliceQ.pub)), 'full length, distinct');
  ok((await cb.pqKeyHash(new Uint8Array(1216))) === null && (await cb.pqKeyHash('x')) === null, 'null for a key that is not usable');
});
await test('pqSign: Ed25519 through the checked library (equals OpenSSL), refuses bad input; a later swap of globalThis.cbPQ changes nothing', async () => {
  const msg = new Uint8Array(nc.randomBytes(200));
  ok(sameBytes(cb.pqSign(msg, alice.seed), edSignNode(alice, msg)), 'same signature as OpenSSL');
  let threw = 0; for (const [m, s] of [[msg, alice.seed.subarray(1)], ['x', alice.seed], [msg, null]]) { try { cb.pqSign(m, s); } catch (e) { if (e.code === 'BAD_INPUT') threw++; } }
  eq(threw, 3, 'bad input refused');
  const src = fs.readFileSync(SRC_PATH, 'utf8');
  const sb = { crypto: globalThis.crypto, TextEncoder, TextDecoder }; vm.runInNewContext(src, sb, { filename: 'cbcrypto.js' });
  try { sb.cbCrypto.pqSign(msg, alice.seed); ok(false, 'should need pqReady'); } catch (e) { eq(e.code, 'NO_PQ', 'no library yet: NO_PQ'); }
  vm.runInContext(fs.readFileSync(path.join(__dirname, '..', 'app', 'assets', 'vendor', 'cbpq.js'), 'utf8'), vm.createContext(sb), { filename: 'cbpq.js' });
  ok(await sb.cbCrypto.pqReady(), 'ready in that realm');
  let refused = false;
  try { sb.cbPQ = { ed25519Sign: () => new Uint8Array(64) }; } catch (e) { refused = e instanceof TypeError || e.name === 'TypeError'; }
  ok(refused, 'the global binding is read-only (a strict-mode swap throws)');
  ok(sameBytes(sb.cbCrypto.pqSign(msg, alice.seed), edSignNode(alice, msg)), 'still the checked library');
});
await test('cbd2: only the recipient and the sender read it; a re-post by another author, a third burner and a wrong recipient in P get nothing; no address-derived X25519 key inside', async () => {
  const env = await cb.encryptDm2({ recipientAddress: bob.address, recipientPub: bobQ.pub, sender: aliceQ, text: 'for bob only' });
  await nullNoThrow(() => cb.decryptDm2(env, carolQ, alice.address), 'third burner');
  await nullNoThrow(() => cb.decryptDm2(env, bobQ, carol.address), 're-posted by carol (bob)');
  ok((await cb.decryptDm2(env, carolQ, carol.address)) === cb.UNREADABLE_SENT, 're-posted by carol: her own post, shown to her as sent but unreadable');
  ok((await cb.decryptDm2(env, bobQ, bob.address)) === cb.UNREADABLE_SENT, 're-posted by bob himself: the sender binding fails, so his own post shows as unreadable, not as alice\'s text');
  // P names carol, but the envelope is encrypted to bob's key: bob decrypts it and must still refuse it
  const env2 = await cb._test.sealDm2P(bobQ.pub, aliceQ, specP(carol.pub, 'misaddressed'), {});
  await nullNoThrow(() => cb.decryptDm2(env2, bobQ, alice.address), 'P names someone else');
  const s = await cb.decryptDm2(env2, aliceQ, alice.address);
  ok(s && s.counterpart === carol.address && s.text === 'misaddressed', 'the sender sees what she encrypted (her copy is her claim)');
  // what a quantum attacker gets from an address (its Ed25519 scalar, SHA-512(seed)[0..32], which is also an X25519
  // secret) is in no envelope: the X25519 half of CT is not the X25519 public key of either address's scalar
  const bin = Buffer.from(env.slice(5), 'base64url');
  for (const kp of [alice, bob]) ok(!sameBytes(bin.subarray(1 + 1088, 1121), xPubOf(sha512first32(kp.seed))), 'no address key inside');
});
await test('cbd2: changing any byte, truncating, extending or re-encoding gives null (recipient) or unreadable (sender)', async () => {
  const env = await cb.encryptDm2({ recipientAddress: bob.address, recipientPub: bobQ.pub, sender: aliceQ, text: 'tamper me' });
  const bin = Buffer.from(env.slice(5), 'base64url');
  const spots = [0, 1, 500, 1087, 1088, 1100, 1119, 1121, 1140, 1168, 1169, 1185, 1200, 1201, 1212, H2, H2 + 20, bin.length - 17, bin.length - 1];
  for (const i of spots) {
    const b = Buffer.from(bin); b[i] ^= (i === 1088 + 31 ? 0x01 : 0x40);
    const t = 'cbd2:' + b64u(b);
    await nullNoThrow(() => cb.decryptDm2(t, bobQ, alice.address), `byte ${i} (recipient)`);
    const s = await cb.decryptDm2(t, aliceQ, alice.address);
    ok(s === null || s === cb.UNREADABLE_SENT, `byte ${i} (sender): ${s && s.text}`);
  }
  for (const t of [env.slice(0, -1), env.slice(0, -4), env + 'AAAA', 'cbd2:' + b64u(Buffer.concat([bin, Buffer.alloc(16)])), env.slice(0, -2) + '==', ' ' + env, env.replace('cbd2:', 'cbd1:'), env.replace('cbd2:', 'CBD2:')])
    await nullNoThrow(() => cb.decryptDm2(t, bobQ, alice.address), 'malformed');
});
await test('cbd2: hostile input never throws: fuzz, wrong buckets, small-order or non-canonical X25519 half (refused by the parser itself, DESIGN 3.5), envelopes of another format, non-handles', async () => {
  const env = await cb.encryptDm2({ recipientAddress: bob.address, recipientPub: bobQ.pub, sender: aliceQ, text: 'base' });
  const bin = Buffer.from(env.slice(5), 'base64url');
  ok(cb._test.parseDm2(env) !== null, 'parse takes the untouched envelope');
  // decryptDm2 gives null for these with or without the parse rule (the library throws on small order, the combiner
  // hashes ct_X), so the rule is checked where it lives: parseDm2 must refuse them (T10)
  for (const low of [0n, 1n, ...cb._test.LOW_ORDER_U.map(BigInt)]) {
    const b = Buffer.from(bin), le = Buffer.from(low.toString(16).padStart(64, '0'), 'hex').reverse();
    le.copy(b, 1 + 1088);
    ok(cb._test.parseDm2('cbd2:' + b64u(b)) === null, `parse refuses a small-order X25519 half (u = ${low < 10n ? low : 'order-8 point'})`);
    await nullNoThrow(() => cb.decryptDm2('cbd2:' + b64u(b), bobQ, alice.address), 'small-order X25519 half');
    await nullNoThrow(() => cb.decryptDm2('cbd2:' + b64u(b), aliceQ, bob.address), 'small-order X25519 half (other reader)');
  }
  const top = Buffer.from(bin); top[1 + 1088 + 31] |= 0x80;
  ok(cb._test.parseDm2('cbd2:' + b64u(top)) === null, 'parse refuses a non-canonical X25519 half (top bit set)');
  await nullNoThrow(() => cb.decryptDm2('cbd2:' + b64u(top), bobQ, alice.address), 'non-canonical X25519 half');
  for (const extra of [-1, 1, 63, 65]) {
    const b = Buffer.concat([bin.subarray(0, H2), rnd(64 + 16 + extra)]);
    await nullNoThrow(() => cb.decryptDm2('cbd2:' + b64u(b), bobQ, alice.address), `not a bucket (${extra})`);
  }
  for (const t of ['cbd1:' + b64u(rnd(157 + 64)), 'cbdk1:' + b64u(rnd(35)), 'cbd3:' + b64u(rnd(H2 + 16 + 64))]) {
    await nullNoThrow(() => cb.decryptDm2(t, bobQ, alice.address), 'an envelope of another format');
    await nullNoThrow(() => cb.decryptDm2(t, aliceQ, alice.address), 'an envelope of another format, posted by me');
  }
  for (const k of [null, undefined, {}, bobQ.pub, { ...bobQ }, 'bob', bob.secretKey]) await rejects(cb.decryptDm2(env, k, alice.address), 'NO_KEY', 'not a handle: an error, not an answer');
  for (const a of [null, '', 'x', 42, new Uint8Array(31)]) await nullNoThrow(() => cb.decryptDm2(env, bobQ, a), 'bad author');
  for (let i = 0; i < 300; i++) {
    const len = [0, 1, 4, 100, H2 + 16 + 64, H2 + 16 + 547, 3000][i % 7];
    const t = i % 3 === 0 ? 'cbd2:' + b64u(rnd(len)) : i % 3 === 1 ? 'cbd2:' + nc.randomBytes(len).toString('latin1') : 'cbd2:' + b64u(Buffer.concat([Buffer.from([3]), rnd(Math.max(0, len - 1))]));
    await nullNoThrow(() => cb.decryptDm2(t, bobQ, alice.address), 'fuzz');
    ok(cb.decodeAnnouncement2('cbdk2:' + t.slice(5), bob.address) === null, 'fuzz announcement');
  }
  for (const v of [null, 5, {}, [], 'cbd2:', 'cbd2:' + 'A'.repeat(4000)]) await nullNoThrow(() => cb.decryptDm2(v, bobQ, alice.address), 'non-string / huge');
});
await test('cbd2: plain-language errors (empty, too long with byte counts, unusable recipient key, bad address, not a handle)', async () => {
  const base = { recipientAddress: bob.address, recipientPub: bobQ.pub, sender: aliceQ };
  await rejects(cb.encryptDm2({ ...base, text: '' }), 'EMPTY');
  const e = await rejects(cb.encryptDm2({ ...base, text: 'x'.repeat(513) }), 'TOO_LONG');
  ok(e.bytes === 513 && e.limit === 512 && /513 bytes/.test(e.message) && /512/.test(e.message), 'byte counts in the message');
  await rejects(cb.encryptDm2({ ...base, recipientPub: bobQ.pub.subarray(1) }), 'BAD_KEY', 'short key');
  await rejects(cb.encryptDm2({ ...base, recipientPub: new Uint8Array(1216) }), 'BAD_KEY', 'zero key');
  await rejects(cb.encryptDm2({ ...base, recipientAddress: 'nope' }), 'BAD_ADDRESS');
  await rejects(cb.encryptDm2({ ...base, sender: { ...aliceQ } }), 'NO_KEY');
  await rejects(cb.encryptDm2({ ...base, text: 5 }), 'BAD_TEXT');
});
await test('cbd2 sizes: every envelope fits one version-1 Post on dm-inbox (292 + 8 + text <= 4,096, with an 8-byte priority fee too) and none fits a legacy one (944)', () => {
  for (let n = 1; n <= 512; n++) {
    const L = cb.dm2EnvelopeLength(n);
    ok(L > cb.maxTextBytes('dm-inbox') && 292 + 8 + 8 + L <= 4096, `text ${n}`);
  }
  ok(1717 > cb.maxTextBytes('dm-keys') && 292 + 7 + 8 + 1717 <= 4096, 'announcement: v1 only, fits');
});
await test('cbd2 speed (informational): 40 messages from others decrypted', async () => {
  const envs = [];
  for (let i = 0; i < 40; i++) envs.push(await cb.encryptDm2({ recipientAddress: bob.address, recipientPub: bobQ.pub, sender: carolQ, text: 'msg ' + i }));
  const t0 = performance.now();
  for (const env of envs) ok(await cb.decryptDm2(env, bobQ, carol.address), 'reads');
  const per = (performance.now() - t0) / envs.length;
  const t1 = performance.now();
  for (const env of envs) ok((await cb.decryptDm2(env, aliceQ, carol.address)) === null, 'not mine');
  const rej = (performance.now() - t1) / envs.length;
  console.log(`      ${per.toFixed(2)} ms per received message, ${rej.toFixed(2)} ms to rule out one meant for someone else`);
  ok(per < 100 && rej < 100, 'under 100 ms each');
});

// ============================================================ hostile input
await test('hostile input: decoders return null and never throw (bad base64, short, huge, wrong version, wrong types, fuzz)', async () => {
  const K2 = cb.newRoomKey(), T2 = await cb.roomTopic(K2);
  const junk = [undefined, null, 0, 1, NaN, true, {}, [], () => 1, Symbol('s'), 10n, new Uint8Array(40), '', ' ', 'cbx1:', 'cbd2:', 'cbdk2:',
    'cbx1:@@@@', 'cbd2:!!!!', 'cbx1:A', 'cbx1:AAAA', 'cbd2:AA==', 'cbx1:' + 'A'.repeat(1_000_000), 'cbd2:' + 'A'.repeat(1_000_000),
    'cbx1:' + 'A'.repeat(3795), 'cbd2:' + 'A'.repeat(3795), 'cbx1:' + '\u{1F600}'.repeat(100), 'cbd2:\u0000', 'hello world', 'x'.repeat(5000)];
  for (const j of junk) {
    await nullNoThrow(() => cb.decryptRoom(K2, T2, j, alice.address), 'decryptRoom text');
    await nullNoThrow(() => cb.decryptRoom(j, T2, 'cbx1:AAAA', alice.address), 'decryptRoom key');
    await nullNoThrow(() => cb.decryptRoom(K2, j, 'cbx1:AAAA', alice.address), 'decryptRoom topic');
    await nullNoThrow(() => cb.decryptRoom(K2, T2, 'cbx1:AAAA', j), 'decryptRoom author');
    await nullNoThrow(() => cb.decryptDm2(j, bobQ, alice.address), 'decryptDm2 text');
    await nullNoThrow(() => cb.decryptDm2('cbd2:AAAA', bobQ, j), 'decryptDm2 author');
    await nullNoThrow(() => cb.decodeAnnouncement2(j, bob.address), 'decodeAnnouncement2 text');
    await nullNoThrow(() => cb.decodeAnnouncement2(bobQ.announcement, j), 'decodeAnnouncement2 author');
    await nullNoThrow(() => cb.parseInvite(j), 'parseInvite');
    await nullNoThrow(() => cb.openInvite(j), 'openInvite');
    if (typeof j !== 'string') await nullNoThrow(() => cb.b64urlDecode(j), 'b64urlDecode');
    let kind; try { kind = cb.isEnvelope(j); } catch (e) { throw new Error('isEnvelope threw'); }
    ok(kind === null || typeof j === 'string', 'isEnvelope on non-strings is null');
  }
  // structurally plausible garbage: right prefix, right lengths, random bytes
  for (let i = 0; i < 300; i++) {
    const roomLen = 28 + [32, 64, 128, 658, 7, 0][i % 6] + (i % 5 === 0 ? 1 : 0);
    await nullNoThrow(() => cb.decryptRoom(K2, T2, 'cbx1:' + b64u(rnd(roomLen)), alice.address), 'random room bytes');
  }
});
await test('isEnvelope: kinds by prefix + base64url body; everything else is plain text', async () => {
  eq(cb.isEnvelope('cbx1:AAAA'), 'room');
  eq(cb.isEnvelope('cbd2:AAAA'), 'dm2'); eq(cb.isEnvelope('cbdk2:AAAA'), 'dmkey2'); eq(cb.isEnvelope('cbd2:AA A'), null); eq(cb.isEnvelope('cbdk2:'), null);
  // any other envelope-shaped text reads as 'other' (same rule as the SDK, CLI and viewer): the formats from before
  // messages became quantum-safe (cbd1:, cbdk1:) and any unknown one alike; look-alikes stay plain text
  for (const t of ['cbd1:AAAA', 'cbdk1:' + 'A'.repeat(47), 'cbd3:AAAA', 'cbx2:abc_-', 'cb1:x', 'cbzz12:' + 'A'.repeat(3790)]) eq(cb.isEnvelope(t), 'other', t.slice(0, 12));
  for (const t of ['cbd3:', 'cbd3:AA=', 'CBD3:AAAA', 'cbd:AAAA', 'cb:AAAA', 'cbd3 :AAAA', 'cbd3:AA AA', 'xcbd3:AAAA', 'cbd2:AA=', 'cbd3:' + 'A'.repeat(3796)]) eq(cb.isEnvelope(t), null, JSON.stringify(t.slice(0, 12)));
  for (const t of ['hello', 'cbx1: hi there', 'CBX1:AAAA', 'cbx1:', 'cbx1:AA AA', 'cbd1:AA=', 'xcbx1:AAAA', 'cbdk:AAAA', 'cbx1:AAAA\n', '']) eq(cb.isEnvelope(t), null, JSON.stringify(t));
});

// ============================================================ module shape
await test('module: no DOM or storage use, no eval; loads as a plain browser script (sets globalThis.cbCrypto) and works there', async () => {
  const src = fs.readFileSync(SRC_PATH, 'utf8');
  const code = src.replace(/\/\/.*$/gm, '');
  ok(!/\b(document|window|localStorage|sessionStorage|navigator)\s*[.[]/.test(code), 'no DOM / storage');
  ok(!/\beval\s*\(|new\s+Function\b|innerHTML|\brequire\s*\(|\bfetch\s*\(|console\./.test(code), 'no eval / require / fetch / console');
  const sandbox = { crypto: globalThis.crypto, TextEncoder, TextDecoder };
  vm.runInNewContext(src, sandbox, { filename: 'cbcrypto.js' });
  const w = sandbox.cbCrypto;
  ok(w && typeof w.encryptRoom === 'function', 'globalThis.cbCrypto set');
  const k = w.newRoomKey(), t = await w.roomTopic(k);
  eq(t, await cb.roomTopic(k), 'same topic in both realms');
  eq(await cb.decryptRoom(k, t, await w.encryptRoom(k, t, 'browser path', alice.address), alice.address), 'browser path', 'room across realms');
  eq(w.pqSupported(), false, 'no quantum-safe messages without the vendored library');
  await rejects(w.pqKeyFromBurner(alice.secretKey), 'NO_PQ', 'no library: a plain error');
  // with the library in that realm too: a handle there, the same keys, and messages across realms
  vm.runInContext(fs.readFileSync(path.join(__dirname, '..', 'app', 'assets', 'vendor', 'cbpq.js'), 'utf8'), vm.createContext(sandbox), { filename: 'cbpq.js' });
  ok((await w.pqReady()) === true && w.pqSupported() === true, 'library loaded later is picked up by pqReady()');
  const aW = await w.pqKeyFromBurner(alice.secretKey);
  ok(sameBytes(aW.pub, aliceQ.pub) && aW.announcement === aliceQ.announcement, 'same key and announcement in both realms');
  const envW = await w.encryptDm2({ recipientAddress: bob.address, recipientPub: bobQ.pub, sender: aW, text: 'pq across realms' });
  eq((await cb.decryptDm2(envW, bobQ, alice.address)).text, 'pq across realms', 'cbd2 across realms');
  eq((await w.decryptDm2(envW, aW, alice.address)).direction, 'sent', 'the sender\'s copy across realms');
  ok(!w.isPqKey(aliceQ), 'handles do not cross realms');
  await rejects(w.decryptDm2(envW, aliceQ, alice.address), 'NO_KEY', 'a handle from another realm is refused');
  ok(Object.isFrozen(cb) && Object.isFrozen(cb.PREFIX), 'frozen API');
});

// ============================================================ profile photos: the photo board topic T(A)
// T(A) = "p" + base32(SHA-256(utf8("chaincom/photo/v1") || A's 32 key bytes)).slice(0, 31). The SDK computes it with its
// own base32 and node:crypto; checked here against the spec's vectors and against an independent derivation (OpenSSL
// SHA-256 + this module's base32). The site's copy (app/assets/pfp.js) is checked in the browser by privacy-mock pfp1.
await test('profile photos: SDK photoTopic gives the spec vectors and matches an independent derivation; PHOTO_TOPIC_RE never matches a room, dm-inbox or dm-keys', async () => {
  const sdk = require('../sdk/chainboard.js');
  const VECTORS = [
    ['11111111111111111111111111111111', 'pb5b2bzkxbb2jv3qfspgdbfr5ep3npxv'],
    ['CC39daKggQW8L6wMJyHmb81KzQkEDyJwF2A1fcZVBA9C', 'po6s7i7yhot3jf5nvqgmiwgqjpjxlonk'],
    ['FR9MpKyP3F7FU4c7mPaDvmyH5s5qzq7gEMjeogu43KWZ', 'phlvsx36rj2xrnpfdmayf3clogcuqnyp'],
  ];
  const indep = (addr) => 'p' + cb.b32Encode(nc.createHash('sha256').update(Buffer.concat([Buffer.from('chaincom/photo/v1', 'utf8'), Buffer.from(cb.addressBytes(addr))])).digest()).slice(0, 31);
  for (const [a, t] of VECTORS) {
    eq(sdk.photoTopic(a), t, 'SDK vector ' + a.slice(0, 4));
    eq(indep(a), t, 'independent vector ' + a.slice(0, 4));
    ok(sdk.PHOTO_TOPIC_RE.test(t) && sdk.isPhotoTopic(t), 'matches PHOTO_TOPIC_RE');
    eq(sdk.photoBoardPda(a).toBase58(), sdk.boardPda(t).toBase58(), 'photoBoardPda = boardPda(T(A))');
  }
  for (let i = 0; i < 200; i++) {
    const a = cb.b58Encode(rnd(32));
    const t = sdk.photoTopic(a);
    eq(t, indep(a), 'random address ' + i);
    ok(t.length === 32 && sdk.PHOTO_TOPIC_RE.test(t), 'shape ' + t);
    ok(!/^r[a-z2-7]{31}$/.test(t), 'never a room topic');
  }
  const RE = sdk.PHOTO_TOPIC_RE;
  ok(String(RE) === '/^p[a-z2-7]{31}$/', 'PHOTO_TOPIC_RE is /^p[a-z2-7]{31}$/');
  for (const t of ['dm-inbox', 'dm-keys', 'general', 'r' + 'a'.repeat(31), 'p' + 'a'.repeat(30), 'p' + 'a'.repeat(32), 'P' + 'a'.repeat(31), 'p' + 'a'.repeat(30) + '1'])
    ok(!RE.test(t) && !sdk.isPhotoTopic(t), 'not a photo topic: ' + t);
  eq(sdk.isPhotoTopic(null), false, 'isPhotoTopic(null)');
  const L = sdk.PHOTO_LIMITS;
  ok(L.readMaxSide === 128 && L.readMaxBytes === 2048 && L.writeSide === 64 && L.writeBytes === 800 && L.scan === 4, 'PHOTO_LIMITS as in the spec');
  let threw = false; try { sdk.photoTopic('not an address'); } catch (_) { threw = true; }
  ok(threw, 'photoTopic refuses a string that is not an address');
});

// ============================================================ profile photos and the CLI offline: shared fakes
// The program's account layouts (as tests/pq-mock.js builds them), written out here so this file also runs where only
// the CLI is checked out. memChain() is a chain in memory: it decodes the legacy transactions it gets, applies ClosePost
// as the program does (only the signer's own post goes, its deposit back) and refuses the transactions it is told to, by
// number from 1 (a refusal still counts as received). memConn(chain) is that chain as a web3.js connection for the SDK.
let KIT = null;
function photoKit() {
  if (KIT) return KIT;
  const sdk = require('../sdk/chainboard.js'), W = require('@solana/web3.js'), bs58 = ((m) => m.default || m)(require('bs58'));
  const LPB = 2575;   // rent per byte, in lamports (mainnet's rate)
  const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
  const MIME_CODES = { 'image/webp': 1, 'image/jpeg': 2, 'image/png': 3, 'image/avif': 4, 'image/gif': 5 };
  const pq = {
    boardData(topic, postCount) {   // CBBOARD1, 114 bytes
      const d = Buffer.alloc(114); d.write('CBBOARD1', 0, 'ascii'); d[8] = 255; d[9] = topic.length; d.write(topic, 10, 'ascii');
      u64(postCount).copy(d, 42); d.writeBigInt64LE(1700000000n, 90); d.writeBigInt64LE(1700000500n, 98); u64(Math.max(0, postCount - 1)).copy(d, 106);
      return d;
    },
    mediaData(board, index, author, media, { mime = 'image/webp', width = 64, height = 64, state = 1, sha = null } = {}) {   // CBMEDIA1: 160-byte header, no caption
      const m = Buffer.from(media), d = Buffer.alloc(160 + m.length);
      d.write('CBMEDIA1', 0, 'ascii'); d[8] = 255; d[9] = 1; new W.PublicKey(board).toBuffer().copy(d, 10); u64(index).copy(d, 42);
      new W.PublicKey(author).toBuffer().copy(d, 50); d.writeBigInt64LE(1700000000n + BigInt(index), 82); u64(1000 + index).copy(d, 90);
      d.writeBigUInt64LE(0xffffffffffffffffn, 98);
      d[106] = state; d[107] = MIME_CODES[mime] || 0; d.writeUInt16LE(width, 108); d.writeUInt16LE(height, 110); d.writeUInt32LE(m.length, 112);
      (sha ? Buffer.from(sha) : nc.createHash('sha256').update(m).digest()).copy(d, 116); d.writeUInt16LE(0, 148);
      if (state === 1) d.writeBigInt64LE(1700000600n, 150);
      m.copy(d, 160);
      return d;
    },
  };
  const PROGRAM = sdk.PROGRAM_ID.toBase58();
  const hexOf = (a) => Buffer.from(bs58.decode(a)).toString('hex');
  // the posts a received transaction closes (ClosePost: tag 2, accounts [author, post]), in the order sent
  const closesIn = (rec) => rec.ixs.filter((ix) => ix.program === PROGRAM && ix.tag === 2).map((ix) => ix.keys[1]);
  function memChain() {
    const acc = new Map(), sent = [];
    let refused = new Set();
    const chain = {
      acc, sent, onV1: null,
      put(addr, data) { acc.set(String(addr), { data: Buffer.from(data), owner: sdk.PROGRAM_ID, lamports: (data.length + 128) * LPB, executable: false }); },
      refuse(...n) { refused = new Set(n); },
      // one transaction as the RPC gets it -> { n, version, signature, ixs: [{ program, tag, keys, data }] } (legacy decoded)
      receive(raw) {
        const b = Buffer.from(raw), legacy = !(b[0] & 0x80);   // a version-1 wire starts with 0x81, a legacy one with its signature count
        const rec = { n: sent.length + 1, version: legacy ? 'legacy' : 1, signature: null, ixs: [] };
        if (legacy) {
          const tx = W.Transaction.from(b);
          rec.signature = bs58.encode(tx.signature);
          rec.ixs = tx.instructions.map((ix) => ({ program: ix.programId.toBase58(), tag: ix.data[0], keys: ix.keys.map((k) => k.pubkey.toBase58()), data: Buffer.from(ix.data) }));
        }
        sent.push(rec);
        if (refused.has(rec.n)) throw new Error(`simulated refusal of transaction ${rec.n}`);
        const closing = rec.ixs.filter((ix) => ix.program === PROGRAM && ix.tag === 2);
        for (const ix of closing) {
          const a = acc.get(ix.keys[1]);
          if (!a || a.data.subarray(50, 82).toString('hex') !== hexOf(ix.keys[0])) throw new Error(`ClosePost of ${ix.keys[1]}: not a post of the signer`);
        }
        for (const ix of closing) acc.delete(ix.keys[1]);
        if (!legacy && chain.onV1) chain.onV1(rec);
        return rec;
      },
      programAccounts(filters) {   // getProgramAccounts with memcmp filters (bytes in base58)
        const f = (filters || []).map((x) => ({ o: x.memcmp.offset, b: Buffer.from(bs58.decode(x.memcmp.bytes)) }));
        return [...acc.entries()].filter(([, a]) => f.every((x) => a.data.subarray(x.o, x.o + x.b.length).equals(x.b)));
      },
    };
    return chain;
  }
  const memConn = (chain, extra = {}) => ({
    async getLatestBlockhash() { return { blockhash: bs58.encode(nc.randomBytes(32)), lastValidBlockHeight: 1000 }; },
    async getBlockHeight() { return 1; },
    async getAccountInfo(k) { return chain.acc.get(new W.PublicKey(k).toBase58()) || null; },
    async getMultipleAccountsInfo(keys) { return keys.map((k) => chain.acc.get(new W.PublicKey(k).toBase58()) || null); },
    async getProgramAccounts(pid, cfg) { return chain.programAccounts(cfg && cfg.filters).map(([k, a]) => ({ pubkey: new W.PublicKey(k), account: a })); },
    async sendRawTransaction(raw) { return chain.receive(raw).signature; },
    async getSignatureStatuses(sigs) { return { context: { slot: 1 }, value: sigs.map(() => ({ slot: 1, confirmations: null, err: null, confirmationStatus: 'confirmed' })) }; },
    ...extra,
  });
  return (KIT = { sdk, W, bs58, pq, LPB, memChain, memConn, closesIn });
}
// cli.js as a child process, offline. rpcServer(chain) puts a memChain behind a JSON-RPC server on 127.0.0.1 and logs
// every request it gets, so a refusal can be shown to read and send nothing; the transactions it receives stay in this
// process. cli() runs node cli.js with no cluster, RPC or key from the caller's environment, HOME and the working folder
// in a scratch folder, and CHAINCOM_RPC set to the given URL; it keeps every output for the key-material check at the end.
// The key file is a throwaway that was never funded: it signs only for the fake RPC.
let CLI_KIT = null;
function cliKit() {
  if (CLI_KIT) return CLI_KIT;
  const kit = photoKit(), { W, bs58, LPB } = kit, os = require('node:os'), http = require('node:http'), { execFile } = require('node:child_process');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cb-unit-cli-'));
  const cleanup = () => { try { fs.rmSync(dir, { recursive: true, force: true }); } catch (_) {} };
  process.once('exit', cleanup);   // also when the harness stops early
  const signer = W.Keypair.generate(), keyFile = path.join(dir, 'throwaway-key.json');
  fs.writeFileSync(keyFile, JSON.stringify(Array.from(signer.secretKey)), { mode: 0o600 });
  const outputs = [], rpcUrls = [];
  async function rpcServer(chain) {
    const log = [], genesis = bs58.encode(nc.randomBytes(32));   // an unknown genesis: a local validator, which the CLI allows
    const info = (a) => (a ? { data: [a.data.toString('base64'), 'base64'], executable: false, lamports: a.lamports, owner: a.owner.toBase58(), rentEpoch: 0, space: a.data.length } : null);
    const ctx = (value) => ({ context: { slot: 1 }, value });
    const H = {
      getGenesisHash: () => genesis,
      getBalance: () => ctx(4e9),
      getLatestBlockhash: () => ctx({ blockhash: bs58.encode(nc.randomBytes(32)), lastValidBlockHeight: 1000 }),
      getBlockHeight: () => 1,
      getMinimumBalanceForRentExemption: ([n]) => (Number(n) + 128) * LPB,
      getAccountInfo: ([k]) => ctx(info(chain.acc.get(k))),
      getMultipleAccounts: ([ks]) => ctx(ks.map((k) => info(chain.acc.get(k)))),
      getProgramAccounts: ([, cfg]) => chain.programAccounts(cfg && cfg.filters).map(([k, a]) => ({ pubkey: k, account: info(a) })),
      sendTransaction: ([b64]) => chain.receive(Buffer.from(b64, 'base64')).signature || bs58.encode(nc.randomBytes(64)),
      getSignatureStatuses: ([sigs]) => ctx(sigs.map(() => ({ slot: 1, confirmations: null, err: null, confirmationStatus: 'confirmed' }))),
      getTransaction: () => null,
    };
    const srv = http.createServer((req, res) => {
      const parts = [];
      req.on('data', (c) => parts.push(c));
      req.on('end', () => {
        let q = {};
        try { q = JSON.parse(Buffer.concat(parts).toString('utf8')); } catch (_) {}
        const one = (m) => {
          log.push(m.method);
          if (chain.failRead && chain.failRead(m.method)) return { jsonrpc: '2.0', id: m.id, error: { code: -32005, message: 'simulated read failure: ' + m.method } };
          if (!H[m.method]) return { jsonrpc: '2.0', id: m.id, error: { code: -32601, message: 'Method not found' } };
          try { return { jsonrpc: '2.0', id: m.id, result: H[m.method](m.params || []) }; }
          catch (e) { return { jsonrpc: '2.0', id: m.id, error: { code: -32002, message: e.message, data: { logs: [] } } }; }
        };
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify(Array.isArray(q) ? q.map(one) : one(q)));
      });
    });
    await new Promise((ok2) => srv.listen(0, '127.0.0.1', ok2));
    const url = `http://127.0.0.1:${srv.address().port}`;
    rpcUrls.push(url);
    return { url, log, close: () => new Promise((ok2) => { srv.closeAllConnections(); srv.close(() => ok2()); }) };
  }
  const cli = (args, rpc = 'http://127.0.0.1:9') => new Promise((resolve) => execFile(process.execPath, [path.join(__dirname, '..', 'cli.js'), ...args], {
    cwd: dir, encoding: 'utf8', timeout: 60000,
    env: { ...process.env, HOME: dir, CHAINCOM_CLUSTER: '', CHAINCOM_RPC: rpc, CHAINBOARD_RPC: '', CHAINCOM_KEY: '', CHAINBOARD_KEY: '', HELIUS_API_KEY: '' },
  }, (err, stdout, stderr) => { outputs.push(stdout, stderr); resolve({ code: err ? (typeof err.code === 'number' ? err.code : -1) : 0, stdout, stderr }); }));
  // a photo to upload: 120 x 90, so the square crop is 90 px and the CLI sends 64 x 64
  const png = async () => {
    const f = path.join(dir, 'photo.png');
    if (!fs.existsSync(f)) fs.writeFileSync(f, await require('sharp')({ create: { width: 120, height: 90, channels: 3, background: { r: 200, g: 60, b: 20 } } }).png().toBuffer());
    return f;
  };
  // one memChain behind its own fake RPC for a run of fn(chain, rpc); the server is closed after
  const withRpc = async (chain, fn) => { const rpc = await rpcServer(chain); try { return await fn(chain, rpc); } finally { await rpc.close(); } };
  return (CLI_KIT = { ...kit, dir, signer, keyFile, outputs, rpcUrls, rpcServer, withRpc, cli, png, cleanup });
}
// stderr without Node's own warning lines ("(node:123) …Warning: …", "(Use `node --trace-… ") and blank lines
const errText = (s) => String(s).split('\n').filter((l) => l && !/^\(node:\d+\) /.test(l) && !/^\(Use `node --trace/.test(l)).join('\n');

// The SDK's reader rules (spec section 2) offline, against an in-memory chain: the newest valid OWN photo wins; a
// stranger's photo, an unfinished one, a hash mismatch, a GIF, one over 128 px and one over 2,048 B never count;
// getProgramAccounts (memcmp 0 CBMEDIA1, 10 board, 50 author) only for a board with more than 4 posts whose newest 4 all
// failed. (The SDK has no image decoder: animation is checked by the site.)
await test('profile photos: SDK fetchProfilePhotos / listOwnPhotos follow the reader rules on an in-memory chain', async () => {
  const { sdk, W, bs58, pq } = photoKit();
  const kp = () => W.Keypair.generate().publicKey.toBase58();
  const [A, X, F, S, N, M] = [kp(), kp(), kp(), kp(), kp(), kp()];
  const acc = new Map(), calls = [];
  const put = (addr, data) => acc.set(addr, { data: Buffer.from(data), owner: sdk.PROGRAM_ID, lamports: (data.length + 128) * 6960, executable: false });
  const img = (n) => Buffer.concat([Buffer.from('RIFF'), nc.randomBytes(n)]);
  const board = (owner, posts) => {   // posts: [[author, bytes, opts]]
    const t = sdk.photoTopic(owner), b = sdk.boardPda(t);
    put(b.toBase58(), pq.boardData(t, posts.length));
    posts.forEach(([author, bytes, o], i) => put(sdk.postPda(b, i).toBase58(), pq.mediaData(b, i, author, bytes, o || {})));
  };
  const good = { a0: img(300), a1: img(310), x0: img(320), f0: img(330) };
  board(A, [[A, good.a0], [A, good.a1], [M, img(200)], [A, img(200), { state: 0 }], [A, img(200), { sha: nc.randomBytes(32) }]]);
  board(X, [[X, good.x0], [X, img(200), { width: 129, height: 64 }], [X, img(2049)], [X, img(200), { mime: 'image/gif' }], [X, img(200), { mime: 'image/avif' }]]);
  board(F, [[F, good.f0], ...Array.from({ length: 9 }, () => [M, img(150)])]);
  board(S, [[M, img(150)]]);
  // a decoy: a valid photo by N at index 0 of N's board, but the board account is missing (no board means no photo)
  put(sdk.postPda(sdk.photoBoardPda(N), 0).toBase58(), pq.mediaData(sdk.photoBoardPda(N), 0, N, img(100)));
  const conn = {
    async getMultipleAccountsInfo(keys) { calls.push({ m: 'gma', n: keys.length }); return keys.map((k) => acc.get(k.toBase58()) || null); },
    async getAccountInfo(k) { calls.push({ m: 'gai' }); return acc.get(new W.PublicKey(k).toBase58()) || null; },
    async getProgramAccounts(pid, cfg) {
      const f = cfg.filters.map((x) => ({ o: x.memcmp.offset, b: Buffer.from(bs58.decode(x.memcmp.bytes)) }));
      calls.push({ m: 'gpa', author: cfg.filters.find((x) => x.memcmp.offset === 50).memcmp.bytes, offs: f.map((x) => x.o).join() });
      return [...acc.entries()].filter(([, a]) => f.every((x) => a.data.subarray(x.o, x.o + x.b.length).equals(x.b))).map(([k, a]) => ({ pubkey: new W.PublicKey(k), account: a }));
    },
  };
  const r = await sdk.fetchProfilePhotos(conn, [A, X, F, S, N, M, 'not an address', A]);
  const sha = (b) => nc.createHash('sha256').update(b).digest('hex');
  eq(r.get(A) && r.get(A).index, 1, 'A: the newest valid own photo');
  ok(r.get(A).sha256 === sha(good.a1) && Buffer.from(r.get(A).bytes).equals(good.a1) && r.get(A).topic === sdk.photoTopic(A), 'A: bytes and topic');
  eq(r.get(X) && r.get(X).index, 0, 'X: 129 px, 2,049 B, GIF and AVIF skipped (author filter)');
  eq(r.get(F) && r.get(F).index, 0, 'F: found under 9 of a stranger\'s photos (author filter)');
  ok(r.get(S) === null && r.get(N) === null && r.get(M) === null && r.get('not an address') === null, 'S, N, M and a bad string: no photo');
  const gpa = calls.filter((c) => c.m === 'gpa');
  ok(gpa.length === 2 && gpa.every((c) => c.offs === '0,10,50') && [X, F].every((a) => gpa.some((c) => c.author === a)), 'author filter only for X and F: ' + JSON.stringify(gpa));
  ok(calls.filter((c) => c.m === 'gma').length === 2, 'two batched reads (boards, then candidates)');
  const own = await sdk.listOwnPhotos(conn, A);
  ok(JSON.stringify(own.map((p) => [p.index, p.complete])) === '[[4,true],[3,false],[1,true],[0,true]]', 'listOwnPhotos(A) newest first, any state, never the stranger\'s: ' + JSON.stringify(own.map((p) => p.index)));
  ok((await sdk.listOwnPhotos(conn, N)).length === 0, 'no board: no own photos');
});

// ---- the SDK's closes when a transaction fails part way (closePostsPacked packs 28 ClosePost per legacy transaction)
await test('profile photos: SDK setProfilePhoto with 33 older own photos, the second close transaction refused: the photo is set; closeError, the 28 closed (refunds, signature) and the 5 left open (unclosed) are reported', async () => {
  const { sdk, W, pq, memChain, memConn, closesIn } = photoKit();
  const me = W.Keypair.generate(), A = me.publicKey.toBase58(), M = W.Keypair.generate().publicKey.toBase58();
  const topic = sdk.photoTopic(A), board = sdk.boardPda(topic).toBase58(), post = (i) => sdk.postPda(board, i).toBase58();
  const authorOf = (i) => (i === 4 || i === 20 ? M : A);   // two posts by someone else on T(A): never closed
  const chain = memChain(), conn = memConn(chain), media = nc.randomBytes(700);
  for (let i = 0; i < 35; i++) chain.put(post(i), pq.mediaData(board, i, authorOf(i), nc.randomBytes(200 + 3 * i), { state: i === 9 ? 0 : 1 }));   // No.9 never finished
  chain.put(board, pq.boardData(topic, 35));
  chain.onV1 = () => { chain.put(post(35), pq.mediaData(board, 35, A, media)); chain.put(board, pq.boardData(topic, 36)); };   // the upload lands as No.35
  const lamports = new Map([...chain.acc].map(([k, a]) => [k, a.lamports]));
  const older = [...Array(35).keys()].filter((i) => authorOf(i) === A).reverse();   // 33, newest first: the order they are closed in
  chain.refuse(3);   // 1 = the upload, 2 = the first close transaction, 3 = the second
  const r = await sdk.setProfilePhoto(conn, me, { bytes: media, mime: 'image/webp', width: 64, height: 64 });
  eq(r.index, 35, 'the new photo is No.35');
  ok(/simulated refusal of transaction 3/.test(r.closeError || ''), 'closeError: ' + r.closeError);
  eq(chain.sent.map((s) => s.version).join(), '1,legacy,legacy', 'the upload, then two close transactions');
  const first = closesIn(chain.sent[1]), second = closesIn(chain.sent[2]);
  ok(older.length === 33 && first.length === 28 && second.length === 5, `28 + 5 ClosePost (got ${first.length} + ${second.length})`);
  eq(JSON.stringify(r.closed.map((c) => c.index)), JSON.stringify(older.slice(0, 28)), 'closed: the 28 the first transaction held');
  eq(JSON.stringify(r.closed.map((c) => c.post)), JSON.stringify(first), 'closed = the accounts of the transaction that went through');
  ok(r.closed.every((c) => c.post === post(c.index) && c.refundLamports === lamports.get(c.post) && c.signature === chain.sent[1].signature), 'each closed post with its refund and its transaction');
  eq(r.refundLamports, r.closed.reduce((s, c) => s + lamports.get(c.post), 0), 'refundLamports: the closed ones only');
  eq(JSON.stringify(r.unclosed), JSON.stringify(older.slice(28).map((i) => ({ post: post(i), index: i }))), 'unclosed: the other 5, as {post, index}');
  eq(JSON.stringify(r.unclosed.map((u) => u.post)), JSON.stringify(second), 'unclosed = the accounts of the refused transaction');
  ok(r.uploadSignatures.length === 1 && r.signatures.length === 2 && r.signatures[0] === r.uploadSignatures[0] && r.signatures[1] === chain.sent[1].signature, 'signatures: the upload and the close that went through');
  ok(r.closed.every((c) => !chain.acc.has(c.post)) && r.unclosed.every((u) => chain.acc.has(u.post)) && chain.acc.has(post(4)) && chain.acc.has(post(20)), 'on chain: the closed ones are gone; the unclosed and the stranger\'s posts are there');
  eq(JSON.stringify((await sdk.listOwnPhotos(conn, A)).map((p) => p.index)), JSON.stringify([35, ...older.slice(28)]), 'listOwnPhotos: the new photo and the unclosed ones');
  eq((await sdk.fetchProfilePhotos(conn, [A])).get(A).index, 35, 'the new photo is the profile photo');
  // listing the older photos fails after the upload: the photo is still set; nothing closed, and no unclosed list (unknown)
  const c2 = memChain();
  c2.put(board, pq.boardData(topic, 2)); c2.put(post(0), pq.mediaData(board, 0, A, nc.randomBytes(300))); c2.put(post(1), pq.mediaData(board, 1, A, nc.randomBytes(300)));
  const r2 = await sdk.setProfilePhoto(memConn(c2, { async getProgramAccounts() { throw new Error('getProgramAccounts refused'); } }), me, { bytes: media, mime: 'image/webp', width: 64, height: 64 });
  ok(r2.index === 2 && r2.closeError === 'getProgramAccounts refused' && !r2.closed.length && r2.refundLamports === 0 && !('unclosed' in r2) && r2.signatures.length === 1 && c2.sent.length === 1,
    'listing refused: ' + JSON.stringify({ i: r2.index, e: r2.closeError, closed: r2.closed.length, unclosed: r2.unclosed, sent: c2.sent.length }));
});
await test('profile photos: SDK removeProfilePhoto closes oldest first; a refused close transaction throws with what the earlier ones closed (closePostsPacked: e.closed, e.signatures, e.refundLamports), e.topic and e.total; the newest photo stays the profile photo', async () => {
  const { sdk, W, pq, memChain, memConn, closesIn } = photoKit();
  const me = W.Keypair.generate(), A = me.publicKey.toBase58(), M = W.Keypair.generate().publicKey.toBase58();
  const topic = sdk.photoTopic(A), board = sdk.boardPda(topic).toBase58(), post = (i) => sdk.postPda(board, i).toBase58();
  const own = [...Array(31).keys()].filter((i) => i !== 12);   // 30 own photo posts, oldest first; No.12 is someone else's
  const setup = () => {
    const chain = memChain();
    for (let i = 0; i < 31; i++) chain.put(post(i), pq.mediaData(board, i, i === 12 ? M : A, nc.randomBytes(150 + i)));
    chain.put(board, pq.boardData(topic, 31));
    return chain;
  };
  let chain = setup(), conn = memConn(chain);
  const lamports = new Map([...chain.acc].map(([k, a]) => [k, a.lamports])), refund = (list) => list.reduce((s, i) => s + lamports.get(post(i)), 0);
  const r = await sdk.removeProfilePhoto(conn, me);
  eq(JSON.stringify(chain.sent.flatMap(closesIn)), JSON.stringify(own.map(post)), 'ClosePost accounts in the order sent: oldest first');
  eq(JSON.stringify(chain.sent.map((s) => closesIn(s).length)), '[28,2]', 'two transactions: 28 + 2');
  eq(JSON.stringify(r.closed.map((c) => c.index)), JSON.stringify(own), 'closed: all 30, oldest first');
  ok(r.topic === topic && r.signatures.length === 2 && r.signatures.every((s, i) => s === chain.sent[i].signature) && r.refundLamports === refund(own), 'topic, signatures, refund');
  ok(own.every((i) => !chain.acc.has(post(i))) && chain.acc.has(post(12)) && (await sdk.fetchProfilePhotos(conn, [A])).get(A) === null, 'all own posts gone, the stranger\'s left, no photo');
  // the second transaction refused: the 28 oldest are closed, the 2 newest stay, and the photo shown does not change
  chain = setup(); conn = memConn(chain);
  eq((await sdk.fetchProfilePhotos(conn, [A])).get(A).index, 30, 'control: the newest own photo, No.30, is the profile photo');
  chain.refuse(2);
  const e = await rejects(sdk.removeProfilePhoto(conn, me), null, 'the second close transaction refused');
  ok(/simulated refusal of transaction 2/.test(e.message), 'the error: ' + e.message);
  ok(e.topic === topic && e.total === 30, `e.topic and e.total (photo posts found): ${e.topic === topic} ${e.total}`);
  eq(JSON.stringify((e.closed || []).map((c) => c.index)), JSON.stringify(own.slice(0, 28)), 'e.closed: the 28 oldest');
  ok(e.closed.every((c) => c.post === post(c.index) && c.refundLamports === lamports.get(c.post) && c.signature === chain.sent[0].signature), 'each with its refund and the transaction that closed it');
  ok(Array.isArray(e.signatures) && e.signatures.length === 1 && e.signatures[0] === chain.sent[0].signature, 'e.signatures: the one transaction that went through');
  eq(e.refundLamports, refund(own.slice(0, 28)), 'e.refundLamports: the 28 oldest');
  eq(JSON.stringify(closesIn(chain.sent[1])), JSON.stringify(own.slice(28).map(post)), 'the refused transaction held the 2 newest');
  eq(JSON.stringify((await sdk.listOwnPhotos(conn, A)).map((p) => p.index)), '[30,29]', 'left: the 2 newest');
  eq((await sdk.fetchProfilePhotos(conn, [A])).get(A).index, 30, 'the profile photo is still No.30, never an older one');
  // the first transaction refused: nothing was closed, and the error says so
  chain = setup(); conn = memConn(chain); chain.refuse(1);
  const e1 = await rejects(sdk.removeProfilePhoto(conn, me), null, 'the first close transaction refused');
  ok(e1.topic === topic && e1.total === 30 && Array.isArray(e1.closed) && !e1.closed.length && Array.isArray(e1.signatures) && !e1.signatures.length && e1.refundLamports === 0,
    'nothing closed: ' + JSON.stringify({ closed: e1.closed, signatures: e1.signatures, refund: e1.refundLamports, total: e1.total }));
  ok(own.every((i) => chain.acc.has(post(i))), 'every own post still there');
});
await test('profile photos: SDK fetchProfilePhotos takes a failed getProgramAccounts (refused, thrown, or not offered) as no photo for that address and still answers the rest; listOwnPhotos and removeProfilePhoto still fail (a remove never says there is nothing to remove)', async () => {
  const { sdk, W, pq, memChain, memConn } = photoKit();
  const me = W.Keypair.generate(), A = me.publicKey.toBase58(), [B, C, M] = [1, 2, 3].map(() => W.Keypair.generate().publicKey.toBase58());
  const chain = memChain();
  const photoBoard = (owner, authors) => {
    const t = sdk.photoTopic(owner), b = sdk.boardPda(t).toBase58();
    chain.put(b, pq.boardData(t, authors.length));
    authors.forEach((au, i) => chain.put(sdk.postPda(b, i).toBase58(), pq.mediaData(b, i, au, nc.randomBytes(120))));
  };
  photoBoard(A, [A, M, M, M, M, M]);   // A's photo is under 5 newer posts by someone else: only the author filter finds it
  photoBoard(B, [B, B]);               // B's newest post is its photo: the scan finds it; C has no board
  let gpa = 0;
  const counted = memConn(chain, { async getProgramAccounts(pid, cfg) { gpa++; return memConn(chain).getProgramAccounts(pid, cfg); } });
  const control = await sdk.fetchProfilePhotos(counted, [A, B, C]);
  ok(control.get(A) && control.get(A).index === 0 && control.get(B).index === 1 && gpa === 1, 'control: the author filter finds A\'s photo No.0 (one call, for A only)');
  const failing = {
    'a refused call': { async getProgramAccounts() { gpa++; throw new Error('429 Too Many Requests'); } },
    'a synchronous throw': { getProgramAccounts() { gpa++; throw new Error('getProgramAccounts is disabled on this provider'); } },
    'no such method': { getProgramAccounts: undefined },
  };
  for (const [label, extra] of Object.entries(failing)) {
    gpa = 0;
    let r;
    try { r = await sdk.fetchProfilePhotos(memConn(chain, extra), [A, B, C]); } catch (e) { throw new Error(`${label}: fetchProfilePhotos rejected (${e.message})`); }
    ok(r.get(A) === null, label + ': no photo for A');
    ok(r.get(B) && r.get(B).index === 1 && r.get(C) === null && r.size === 3, label + ': B and C answered as usual');
    ok(label === 'no such method' || gpa === 1, label + ': getProgramAccounts tried once, for A only');
  }
  const broken = memConn(chain, failing['a refused call']);
  await rejects(sdk.listOwnPhotos(broken, A), null, 'listOwnPhotos rejects');
  const e = await rejects(sdk.removeProfilePhoto(broken, me), null, 'removeProfilePhoto rejects');
  ok(/429/.test(e.message) && !chain.sent.length, 'removeProfilePhoto: the listing error, nothing sent');
});

// ---- cli.js option parsing (node cli.js …, offline: a fake RPC on 127.0.0.1 that logs every request)
await test('cli options: an unknown option, and an option that needs a value followed by another option or by nothing, are refused ("error: …", exit 1) before any RPC request', async () => {
  const { cli, withRpc, memChain } = cliKit();
  const needs = (k) => `--${k} needs a value (for a value that starts with --, write --${k}=VALUE)`, unknown = (k) => `unknown option --${k} (node cli.js --help lists them; a text that starts with - goes last, after --)`;
  const single = (k) => `unknown option ${k} (options start with --, as in --cluster devnet; a text that starts with - goes last, after --)`;
  const after = (k) => `--${k} after -- would be posted as text: put every option before -- (node cli.js post --topic t -- "-text"); for a text that is exactly an option, use --file`;
  const empty = (k) => `--${k} is empty: give it a value`, flag = (k) => `--${k} takes no value (leave it out for no)`;
  const cases = [
    [['profile', '--clster', 'devnet'], unknown('clster')],                           // a typo of --cluster no longer runs on mainnet
    [['dm', 'send', '11111111111111111111111111111111', 'hi', '--accept-new-keys'], unknown('accept-new-keys')],
    [['profile', '--name', '--photo', 'x.png'], needs('name')],                        // not a name "--photo"
    [['profile', '--photo', '--remove-photo'], needs('photo')],
    [['profile', '--name', 'x', '--bio'], needs('bio')],
    [['post', 'hi', '--topic'], needs('topic')],
    [['post', 'hi', '--cluster', '--json'], needs('cluster')],
    [['post', 'hi', '--rpc', '--json'], needs('rpc')],
    [['profile', '--key', '--', 'k.json'], needs('key')],
    [['profile', '--' + 'x'.repeat(100)], unknown('x'.repeat(40))],                   // the echo is capped at 40 characters
    [['profile', '--kye=/home/someone/.config/solana/id.json'], unknown('kye')],       // the value after = is not echoed
    [['post', 'hi', '--rcp=http://rpc.example.invalid/?api-key=k123'], unknown('rcp')],
    [['dm', 'send', '11111111111111111111111111111111', 'hi', '--accept-new-key=false'], flag('accept-new-key')],   // not "yes"
    [['profile', '--remove-photo=no'], flag('remove-photo')],
    [['read', '--json=false'], flag('json')],
    [['post', 'hi', '-u', 'devnet'], single('-u')],                                     // the Solana CLI habit: not text on mainnet
    [['post', 'hi', '--key', 'k.json', '-cluster', 'devnet'], single('-cluster')],
    [['post', 'hi', '-key=/home/someone/.config/solana/id.json'], single('-key')],       // the value after = is not echoed
    [['read', '--cluster='], empty('cluster')],                                          // not the mainnet default
    [['read', '--cluster', ''], empty('cluster')],
    [['post', 'hi', '--topic='], empty('topic')],
    [['room', 'new', '--members='], empty('members')],                                   // not a link room
    [['profile', '--key='], empty('key')],
    [['profile', '--photo='], empty('photo')],
    [['profile', '--name='], empty('name')],
    [['post', '--', '-hello', '--topic', 'agents', '--cluster', 'devnet'], after('topic')],   // not a mainnet post of that whole line
    [['post', '--', '--topic'], after('topic')],
    [['room', 'new', '--', '--members', 'x'], after('members')],
    [['post', '--', 'hi', '--json=1'], after('json')],
  ];
  await Promise.all(cases.map(([args, msg]) => withRpc(memChain(), async (chain, rpc) => {
    const r = await cli(args, rpc.url), label = args.join(' ').slice(0, 50);
    eq(errText(r.stderr), 'error: ' + msg, label + ': stderr');
    ok(r.code === 1 && r.stdout === '', `${label}: exit ${r.code}, stdout ${JSON.stringify(r.stdout.slice(0, 80))}`);
    eq(rpc.log.length, 0, label + ': RPC requests');
  })));
});
await test('cli options: every option cli.js reads or its --help lists is known; --name=--x, --bio=--y and --cluster=--x pass the value as written; a lone -- ends the options (room new -- --members x: a link room, offline; post -- --topic: the text "--topic")', async () => {
  const { sdk, cli, withRpc, memChain, signer, keyFile } = cliKit();
  const src = fs.readFileSync(path.join(__dirname, '..', 'cli.js'), 'utf8'), lines = src.split('\n');
  let end = 1; while (end < lines.length && lines[end].startsWith('//')) end++;   // the comment block --help prints
  const opts = new Set([...lines.slice(1, end).join('\n').matchAll(/--([a-z][a-z-]*)/g)].map((m) => m[1]));
  for (const m of src.matchAll(/flags\.([a-z]+)\b|flags\["([a-z-]+)"\]|"([a-z-]+)" in flags/g)) opts.add(m[1] || m[2] || m[3]);
  ok(opts.size >= 20 && ['key', 'cluster', 'rpc', 'json', 'help', 'name', 'bio', 'photo', 'remove-photo', 'accept-new-key', 'members'].every((o) => opts.has(o)), 'options found: ' + [...opts].join(' '));
  await withRpc(memChain(), async (chain, rpc) => {
    // each option with a word after it (a value option takes it, a flag leaves it as a word), then --help prints the usage
    const value = { cluster: 'devnet', rpc: rpc.url };   // checked as the CLI starts
    const r = await cli([...[...opts].flatMap((o) => ['--' + o, value[o] || 'v']), '--help'], rpc.url);
    ok(r.code === 0 && r.stdout.includes('node cli.js profile [--name X [--bio Y]] [--photo file | --remove-photo] [--key path]'), `all ${opts.size} options known: ${errText(r.stderr).slice(0, 200)}`);
    const c = await cli(['read', '--cluster=--x'], rpc.url);
    ok(c.code === 1 && errText(c.stderr) === 'error: --cluster must be mainnet or devnet, not "--x"', '--cluster=--x reaches the cluster check as "--x": ' + c.stderr.slice(0, 200));
    const room = await cli(['room', 'new', '--json', '--', 'members', 'x'], rpc.url);
    let made = null; try { made = JSON.parse(room.stdout); } catch (_) {}
    ok(room.code === 0 && made && /^r[a-z2-7]{31}$/.test(made.topic) && made.invite.includes(made.topic), 'room new -- members x: a link room: ' + errText(room.stderr).slice(0, 200));
    eq(rpc.log.length, 0, 'RPC requests (help, the cluster check and a link room are offline)');
  });
  await withRpc(memChain(), async (chain, rpc) => {   // the profile transaction carries exactly "--x" and "--y"
    const r = await cli(['profile', '--name=--x', '--bio=--y', '--json', '--key', keyFile], rpc.url);
    ok(r.code === 0, 'profile --name=--x --bio=--y: ' + errText(r.stderr).slice(0, 300));
    const ix = chain.sent.length === 1 && chain.sent[0].ixs.length === 1 ? chain.sent[0].ixs[0] : null;
    ok(ix && ix.tag === 3 && ix.keys[1] === sdk.profilePda(signer.publicKey).toBase58(), 'one SetProfile transaction: ' + chain.sent.length);
    const d = ix.data, nl = d[1], name = d.subarray(2, 2 + nl).toString('utf8'), bio = d.subarray(3 + nl, 3 + nl + d[2 + nl]).toString('utf8');
    ok(name === '--x' && bio === '--y', `set name ${JSON.stringify(name)}, bio ${JSON.stringify(bio)}`);
    eq(JSON.parse(r.stdout).profile, sdk.profilePda(signer.publicKey).toBase58(), '--json: the profile address');
  });
  await withRpc(memChain(), async (chain, rpc) => {   // after --, a text that starts with a single - is text too
    const r = await cli(['post', '--json', '--key', keyFile, '--', '-hello'], rpc.url);
    const ix = chain.sent.length === 1 ? chain.sent[0].ixs[0] : null, d = ix && ix.data;
    ok(r.code === 0 && ix && ix.tag === 0 && d.subarray(10 + d[1]).toString() === '-hello', 'post -- -hello: ' + errText(r.stderr).slice(0, 200));
  });
  await withRpc(memChain(), async (chain, rpc) => {   // a text that is exactly an option's name goes through --file
    const f = path.join(require('node:os').tmpdir(), 'cb-unit-text-' + process.pid + '.txt');
    fs.writeFileSync(f, '--topic');
    const r = await cli(['post', '--json', '--key', keyFile, '--file', f], rpc.url);
    fs.rmSync(f, { force: true });
    ok(r.code === 0, 'post --file (text "--topic"): ' + errText(r.stderr).slice(0, 300));
    const ix = chain.sent.length === 1 ? chain.sent[0].ixs[0] : null, d = ix && ix.data;
    ok(ix && ix.tag === 0 && d.subarray(2, 2 + d[1]).toString() === 'general' && d.subarray(10 + d[1]).toString() === '--topic', 'a Post on general with the text "--topic"');
    eq(JSON.parse(r.stdout).topic, 'general', '--json: topic');
  });
});

// ---- cli.js profile: refusals, and a photo or removal that fails after an earlier step was sent
await test('cli profile: --bio without --name (alone, with --photo, with --remove-photo), stray words and --photo with --remove-photo are refused, exit 1, before any RPC request (the network check included)', async () => {
  const { cli, withRpc, memChain, keyFile } = cliKit();
  const bioMsg = 'error: --bio goes with --name: profile --name X --bio Y';
  const words = (w) => `error: profile takes no words of its own (got "${w}"): node cli.js profile [--name X [--bio Y]] [--photo file | --remove-photo]`;
  const cases = [
    [['profile', '--bio', 'hi'], bioMsg],   // it used to show the profile, the bio silently dropped
    [['profile', '--bio', 'hi', '--photo', 'missing.png'], bioMsg],
    [['profile', '--remove-photo', '--bio', 'hi'], bioMsg],
    [['profile', '--name', 'two', 'words'], words('words')],   // it used to set the name "two"
    [['profile', 'me.png'], words('me.png')],                  // a forgotten --photo
    [['profile', '--photo', 'a.png', '--remove-photo'], 'error: use --photo <file> or --remove-photo, not both'],
  ];
  await Promise.all(cases.map(([args, msg]) => withRpc(memChain(), async (chain, rpc) => {
    const r = await cli([...args, '--key', keyFile], rpc.url), label = args.join(' ');
    ok(r.code === 1 && r.stdout === '' && errText(r.stderr) === msg, `${label}: exit ${r.code}, ${JSON.stringify(errText(r.stderr).slice(0, 160))}`);
    ok(rpc.log.length === 0 && !chain.sent.length, `${label}: RPC requests ${rpc.log.join()}`);
  })));
});
await test('cli profile --name with --photo: the name is set, then the upload is refused: it prints what was done (--json: profile and photoError) and exits 1', async () => {
  const { sdk, cli, withRpc, memChain, signer, keyFile, png } = cliKit();
  const photo = await png();
  for (const json of [true, false]) {
    const chain = memChain();
    chain.refuse(2);   // 1 = SetProfile, 2 = the photo upload
    await withRpc(chain, async (_, rpc) => {
      const r = await cli(['profile', '--name', 'Alice', '--photo', photo, '--key', keyFile, ...(json ? ['--json'] : [])], rpc.url);
      ok(r.code === 1 && /^error: [\s\S]*simulated refusal of transaction 2/.test(errText(r.stderr)), `exit ${r.code}, the error on stderr: ` + r.stderr.slice(0, 200));
      ok(chain.sent.length === 2 && chain.sent[0].ixs[0].tag === 3 && chain.sent[1].version === 1, 'SetProfile went through, then the upload was refused');
      if (json) {
        const o = JSON.parse(r.stdout);
        eq(Object.keys(o).join(), 'profile,photoError', '--json keys');
        ok(o.profile.signature === chain.sent[0].signature && o.profile.profile === sdk.profilePda(signer.publicKey).toBase58(), 'profile: the transaction that set the name');
        ok(/simulated refusal of transaction 2/.test(o.photoError), 'photoError: ' + o.photoError);
      } else ok(/^profile set: Alice /.test(r.stdout) && r.stdout.includes('\nprofile photo: failed (the error follows)\n'), 'text: ' + r.stdout.slice(0, 300));
    });
  }
});
await test('cli profile --remove-photo: a close transaction refused part way prints what was closed (28 of 30, oldest first, the refund) and exits 1; with --name the name is reported; nothing closed and no name: only the error', async () => {
  const { sdk, cli, withRpc, memChain, pq, signer, keyFile, LPB } = cliKit();
  const A = signer.publicKey.toBase58(), topic = sdk.photoTopic(A), board = sdk.boardPda(topic).toBase58(), post = (i) => sdk.postPda(board, i).toBase58();
  const setup = (refuse) => {
    const chain = memChain();
    for (let i = 0; i < 30; i++) chain.put(post(i), pq.mediaData(board, i, A, nc.randomBytes(100 + i)));
    chain.put(board, pq.boardData(topic, 30));
    chain.refuse(refuse);
    return chain;
  };
  const oldest28 = [...Array(28).keys()], refund28 = oldest28.reduce((s, i) => s + (128 + 160 + 100 + i) * LPB, 0);
  let chain = setup(2);   // no --name; the second close transaction refused
  await withRpc(chain, async (_, rpc) => {
    const r = await cli(['profile', '--remove-photo', '--json', '--key', keyFile], rpc.url);
    ok(r.code === 1 && /simulated refusal of transaction 2/.test(r.stderr), `exit ${r.code}: ` + r.stderr.slice(0, 200));
    const o = JSON.parse(r.stdout);
    eq(Object.keys(o).join(), 'removed,removedError', '--json keys');
    eq(JSON.stringify(o.removed.closed.map((c) => c.index)), JSON.stringify(oldest28), 'removed.closed: No.0 to No.27, oldest first');
    ok(o.removed.topic === topic && o.removed.signatures.length === 1 && o.removed.signatures[0] === chain.sent[0].signature && o.removed.refundLamports === refund28, 'topic, the signature, the refund of the 28');
    ok(/simulated refusal of transaction 2/.test(o.removedError) && chain.acc.has(post(28)) && chain.acc.has(post(29)) && !chain.acc.has(post(27)), 'removedError; No.28 and No.29 still open');
  });
  chain = setup(2);
  await withRpc(chain, async (_, rpc) => {   // the same as text
    const r = await cli(['profile', '--remove-photo', '--key', keyFile], rpc.url), first = r.stdout.split('\n')[0];
    ok(r.code === 1 && first.startsWith(`profile photo not fully removed: closed 28 of 30 photo posts on /${topic}, oldest first (refunded `) && first.endsWith('your newest photo post is still open: run --remove-photo again'), 'text: ' + first);
    eq(r.stdout.split('\n').filter((l) => /^ {2}closed {2}No\.\d+ {2}/.test(l)).map((l) => l.match(/No\.(\d+)/)[1]).join(), oldest28.join(), 'one "closed No.n" line per post, oldest first');
  });
  for (const json of [true, false]) {   // with --name: 1 = SetProfile, 2 = the first close transaction, refused
    chain = setup(2);
    await withRpc(chain, async (_, rpc) => {
      const r = await cli(['profile', '--name', 'Alice', '--remove-photo', '--key', keyFile, ...(json ? ['--json'] : [])], rpc.url);
      ok(r.code === 1 && chain.sent.length === 2 && chain.sent[0].ixs[0].tag === 3 && [...Array(30).keys()].every((i) => chain.acc.has(post(i))), `exit ${r.code}; SetProfile sent, nothing closed`);
      if (json) {
        const o = JSON.parse(r.stdout);
        ok(Object.keys(o).join() === 'profile,removedError' && o.profile.signature === chain.sent[0].signature && /simulated refusal of transaction 2/.test(o.removedError), '--json: ' + Object.keys(o).join());
      } else ok(/^profile set: Alice /.test(r.stdout) && r.stdout.includes('\nprofile photo: removing failed (the error follows)\n'), 'text: ' + r.stdout.slice(0, 300));
    });
  }
  chain = setup(1);   // no --name and the first close transaction refused: nothing was done, so only the error
  await withRpc(chain, async (_, rpc) => {
    const r = await cli(['profile', '--remove-photo', '--json', '--key', keyFile], rpc.url);
    ok(r.code === 1 && r.stdout === '' && /^error: [\s\S]*simulated refusal of transaction 1/.test(errText(r.stderr)), `exit ${r.code}, stdout ${JSON.stringify(r.stdout.slice(0, 100))}`);
  });
});
await test('cli profile --photo: the photo is set but the older ones cannot all be closed: exit 0, the result names the ones still open (--json: closeError, unclosed; text: "left No.1, No.0 still open")', async () => {
  const { sdk, cli, withRpc, memChain, pq, signer, keyFile, png } = cliKit();
  const photo = await png();
  const A = signer.publicKey.toBase58(), topic = sdk.photoTopic(A), board = sdk.boardPda(topic).toBase58(), post = (i) => sdk.postPda(board, i).toBase58();
  const setup = () => {
    const chain = memChain();
    for (let i = 0; i < 30; i++) chain.put(post(i), pq.mediaData(board, i, A, nc.randomBytes(100 + i)));
    chain.put(board, pq.boardData(topic, 30));
    chain.refuse(3);   // 1 = the upload (No.30), 2 = 28 closes (newest first), 3 = the last 2
    return chain;
  };
  let chain = setup();
  await withRpc(chain, async (_, rpc) => {
    const r = await cli(['profile', '--photo', photo, '--json', '--key', keyFile], rpc.url);
    ok(r.code === 0, `exit ${r.code}: ` + errText(r.stderr).slice(0, 300));
    const o = JSON.parse(r.stdout);
    ok(o.index === 30 && o.topic === topic && o.width === 64 && o.height === 64 && o.mediaBytes <= 800 && /simulated refusal of transaction 3/.test(o.closeError || ''), 'set No.30, 64 x 64, <= 800 B; closeError: ' + o.closeError);
    eq(JSON.stringify(o.closed.map((c) => c.index)), JSON.stringify([...Array(28).keys()].map((i) => 29 - i)), 'closed: No.29 down to No.2');
    eq(JSON.stringify(o.unclosed), JSON.stringify([1, 0].map((i) => ({ post: post(i), index: i }))), 'unclosed: No.1 and No.0');
    ok(o.signatures.length === 2 && o.signatures[1] === chain.sent[1].signature, 'signatures: the upload and the close that went through');
  });
  chain = setup();
  await withRpc(chain, async (_, rpc) => {
    const r = await cli(['profile', '--photo', photo, '--key', keyFile], rpc.url);
    ok(r.code === 0 && /\n {2}closed {2}28 older photos \(No\.29, No\.28, [^\n]*No\.2\): refunded [0-9.]+ SOL\n/.test(r.stdout), 'closed line: ' + r.stdout.slice(0, 400));
    ok(r.stdout.includes('\n  left    No.1, No.0 still open: ') && r.stdout.includes(`only the newest photo counts; the next profile --photo closes them, or close one: node cli.js close 1 --topic ${topic} --key ${keyFile}`), 'left line: ' + r.stdout.slice(0, 700));
  });
});
// After a transaction landed, a balance read that fails must not turn it into an error: the command succeeds, the cost
// is "unknown". (The rent rate a photo's deposit is priced at is read before anything is sent.)
await test('cli: a balance read that fails after the transactions landed leaves the cost unknown (exit 0, costLamports null), for profile --name --photo, --remove-photo and post', async () => {
  const { sdk, cli, withRpc, memChain, pq, signer, keyFile, png } = cliKit();
  const photo = await png();
  const A = signer.publicKey.toBase58(), topic = sdk.photoTopic(A), board = sdk.boardPda(topic).toBase58();
  // the first two balance reads after each send fail (the read and its one retry); the read before the next send works
  const afterSend = (chain) => {
    let seen = 0, fails = 0;
    chain.failRead = (m) => {
      if (m !== 'getBalance') return false;
      if (chain.sent.length > seen) { seen = chain.sent.length; fails = 0; }
      if (chain.sent.length > 0 && fails < 2) { fails++; return true; }
      return false;
    };
    return chain;
  };
  await withRpc(afterSend(memChain()), async (chain, rpc) => {
    const r = await cli(['profile', '--name', 'Alice', '--photo', photo, '--json', '--key', keyFile], rpc.url);
    ok(r.code === 0, `exit ${r.code}: ` + errText(r.stderr).slice(0, 300));
    const o = JSON.parse(r.stdout);
    ok(o.profile && o.profile.costLamports === null && o.photo && o.photo.costLamports === null && o.photo.index === 0 && o.photo.depositLamports > 0, 'both set, costs unknown: ' + JSON.stringify({ p: o.profile && o.profile.costLamports, ph: o.photo && o.photo.costLamports }));
    eq(chain.sent.length, 2, 'SetProfile and the upload were sent');
  });
  await withRpc(afterSend(memChain()), async (chain, rpc) => {
    const r = await cli(['profile', '--name', 'Bob', '--photo', photo, '--key', keyFile], rpc.url);
    ok(r.code === 0 && /^profile set: Bob {2}cost unknown \(the balance could not be read afterwards\)/.test(r.stdout) && r.stdout.includes('\n  net     unknown (the balance could not be read afterwards)'), 'text: ' + r.stdout.slice(0, 400));
  });
  await withRpc(afterSend(memChain()), async (chain, rpc) => {
    chain.put(sdk.postPda(board, 0).toBase58(), pq.mediaData(board, 0, A, nc.randomBytes(300)));
    chain.put(board, pq.boardData(topic, 1));
    const r = await cli(['profile', '--remove-photo', '--key', keyFile], rpc.url);
    ok(r.code === 0 && /^profile photo removed: closed 1 photo post on \/p[a-z2-7]{31}, refunded [0-9.]+ SOL \(net unknown \(the balance could not be read afterwards\) after fees\)/.test(r.stdout), 'remove: ' + (r.stdout + errText(r.stderr)).slice(0, 300));
  });
  await withRpc(afterSend(memChain()), async (chain, rpc) => {
    const r = await cli(['post', 'hello', '--json', '--key', keyFile], rpc.url);
    ok(r.code === 0 && JSON.parse(r.stdout).costLamports === null, 'post: ' + (r.stdout + errText(r.stderr)).slice(0, 300));
  });
});
await test('cli: no run printed the throwaway key\'s secret (in any encoding) or the RPC\'s address', async () => {
  const { outputs, rpcUrls, signer, bs58 } = cliKit();
  const sk = Buffer.from(signer.secretKey), seed = sk.subarray(0, 32);
  const secrets = [sk.toString('hex'), seed.toString('hex'), sk.toString('base64'), seed.toString('base64'), JSON.stringify(Array.from(sk)), Array.from(seed).join(','), bs58.encode(sk)];
  const all = outputs.join('\n');
  ok(outputs.length >= 40 && rpcUrls.length >= 20, `outputs checked: ${outputs.length}, RPC servers: ${rpcUrls.length}`);
  ok(!secrets.some((s) => all.includes(s)), 'a secret key shows up in the CLI output');
  ok(!rpcUrls.some((u) => all.includes(u.slice('http://'.length))) && !all.includes('127.0.0.1'), 'an RPC address shows up in the CLI output');
});
if (CLI_KIT) CLI_KIT.cleanup();

console.log(`${passed}/${passed + failed} passed`);
process.exit(failed ? 1 : 0);
})().catch((e) => { console.log('FAIL  harness -- ' + (e && e.message)); console.log(`${passed}/${passed + failed + 1} passed`); process.exit(1); });

// Unit tests for app/assets/cbcrypto.js (encrypted rooms and quantum-safe DMs). No network, no chain.
//   npm run test:crypto
// Every format detail is checked twice: through the module (WebCrypto) and through an independent re-implementation
// with node:crypto (OpenSSL), so a bug that is symmetric in encrypt and decrypt still fails.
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

console.log(`${passed}/${passed + failed} passed`);
process.exit(failed ? 1 : 0);
})().catch((e) => { console.log('FAIL  harness -- ' + (e && e.message)); console.log(`${passed}/${passed + failed + 1} passed`); process.exit(1); });

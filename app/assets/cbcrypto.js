// chaincom crypto core for encrypted rooms (cbx1:) and quantum-safe direct messages (cbd2:, cbdk2:; burners only).
//
// No DOM, no storage, no network: only WebCrypto (crypto.subtle + crypto.getRandomValues), which browsers (secure
// contexts) and Node 22 both have, so the same file runs in the app (plain <script>, sets globalThis.cbCrypto) and in
// the Node tests (module.exports). The UI plugins (rooms.js, messages.js) own storage, chain reads and copy.
//
// Everything travels inside ordinary CBPOST01 text posts as an ASCII prefix + base64url, so the program never changes.
//   rooms ...... K = 32 random bytes. topic = "r" + base32(HKDF(K, "chainboard/room/v1/topic", 20))[0..31];
//                text = "cbx1:" + b64url(nonce(12) || AES-GCM(HKDF(K, "chainboard/room/v1/aead"), P,
//                aad "cbx1|" + topic + "|" + author)) with P = u16be(len) || utf8 || zero padding to a size bucket.
//                The author (post author, or the signer of a shout) is in the AAD: a copy re-posted by anyone else
//                does not decrypt, so it can never read as the re-poster's words.
//   messages ... "cbd2:" on topic dm-inbox, keys "cbdk2:" on topic dm-keys: X-Wing (ML-KEM-768 + X25519), signed keys
//                and a key commitment. See "quantum-safe messages" below for the exact format. They need the vendored
//                assets/vendor/cbpq.js (globalThis.cbPQ).
//
// Contract: every decoder is strict (lengths, versions, buckets, zero padding, canonical base64) and never throws on
// hostile input: it returns null. Encoders throw an Error with a `code` and a plain-language message.
// Secrets never leave this module except as the values a caller asked for; nothing here logs.
(function (root, factory) {
  'use strict';
  const api = factory(root);
  if (typeof module === 'object' && module && module.exports) module.exports = api;
  else root.cbCrypto = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function (G) {
'use strict';

// ============================================================ constants (shared with the program / SDK / spec)
const MAX_TEXT = 3800;                       // program limit for one text post (bytes)
const TOPIC_RE = /^[a-z0-9_-]{1,32}$/;
const PREFIX = Object.freeze({ room: 'cbx1:', dm2: 'cbd2:', dmkey2: 'cbdk2:' });
const DM_TOPIC = 'dm-inbox', DM_KEYS_TOPIC = 'dm-keys';
const ROOM_BUCKETS = Object.freeze([32, 64, 128, 256, 384, 512, 640]);
const NONCE_LEN = 12, TAG_LEN = 16, KEY_LEN = 32, WRAP_LEN = KEY_LEN + TAG_LEN;   // WRAP_LEN: a key sealed with AES-GCM
const ROOM_OVERHEAD = NONCE_LEN + TAG_LEN;                               // 28 bytes around P
const DM_P_HEAD = 1 + 32 + 2;                                            // a message's P: version, recipient, length
const MAX_KEY_NUMBER = 65535;
const INFO = Object.freeze({
  topic: 'chainboard/room/v1/topic', aead: 'chainboard/room/v1/aead',
  pqSeed: 'chainboard/dm/v2/xwing-seed', pqSelf: 'chainboard/dm/v2/self', pqContent: 'chainboard/dm/v2/content',
  pqSelfWrap: 'chainboard/dm/v2/self-wrap', pqCommit: 'chainboard/dm/v2/commit', pqKeySig: 'chainboard/dm/v2/key',
});
const ROOM_TOPIC_RE = /^r[a-z2-7]{31}$/;
const EMPTY = new Uint8Array(0);

// ============================================================ small helpers
const isBytes = (x) => Object.prototype.toString.call(x) === '[object Uint8Array]';   // realm-independent
const TE = new TextEncoder();
// fatal: invalid UTF-8 is an error, not U+FFFD; ignoreBOM: keep a leading U+FEFF so text round-trips exactly
const TD = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const utf8Encode = (s) => TE.encode(s);
function utf8Decode(b) { try { return TD.decode(b); } catch (_) { return null; } }
function sameBytes(a, b) {
  if (!isBytes(a) || !isBytes(b) || a.length !== b.length) return false;
  let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}
function concat(...parts) {
  let n = 0; for (const p of parts) n += p.length;
  const out = new Uint8Array(n); let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
function err(code, message) { const e = new Error(message); e.code = code; return e; }
function subtle() {
  const s = G.crypto && G.crypto.subtle;
  if (!s) throw err('NO_WEBCRYPTO', 'This browser cannot encrypt here: it needs a secure (https) page with WebCrypto.');
  return s;
}
function randomBytes(n) { const b = new Uint8Array(n); G.crypto.getRandomValues(b); return b; }
const hasWebCrypto = () => !!(G.crypto && G.crypto.subtle && G.crypto.getRandomValues);

// ============================================================ base64url (RFC 4648 section 5, no padding, canonical only)
const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const B64_INV = new Int16Array(128).fill(-1);
for (let i = 0; i < 64; i++) B64_INV[B64.charCodeAt(i)] = i;
const b64Len = (n) => Math.ceil(n * 4 / 3);
function b64urlEncode(bytes) {
  let out = '', i = 0;
  for (; i + 3 <= bytes.length; i += 3) {
    const v = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out += B64[v >> 18] + B64[(v >> 12) & 63] + B64[(v >> 6) & 63] + B64[v & 63];
  }
  const r = bytes.length - i;
  if (r === 1) { const v = bytes[i] << 4; out += B64[v >> 6] + B64[v & 63]; }
  else if (r === 2) { const v = (bytes[i] << 10) | (bytes[i + 1] << 2); out += B64[v >> 12] + B64[(v >> 6) & 63] + B64[v & 63]; }
  return out;
}
// Returns null for anything but the one canonical encoding: other alphabets, padding, whitespace, an impossible length
// (n % 4 == 1) or non-zero trailing bits. maxBytes bounds the work before decoding.
function b64urlDecode(s, maxBytes) {
  if (typeof s !== 'string') return null;
  if (maxBytes != null && s.length > b64Len(maxBytes)) return null;
  const out = new Uint8Array(Math.floor(s.length * 3 / 4));
  let acc = 0, bits = 0, o = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i), v = c < 128 ? B64_INV[c] : -1;
    if (v < 0) return null;
    acc = (acc << 6) | v; bits += 6;
    if (bits >= 8) { bits -= 8; out[o++] = (acc >> bits) & 255; acc &= (1 << bits) - 1; }
  }
  if (bits >= 6 || acc !== 0 || o !== out.length) return null;
  return out;
}

// ============================================================ base32 (RFC 4648 alphabet, lowercase, no padding, canonical only)
const B32 = 'abcdefghijklmnopqrstuvwxyz234567';
function b32Encode(bytes) {
  let out = '', acc = 0, bits = 0;
  for (let i = 0; i < bytes.length; i++) {
    acc = (acc << 8) | bytes[i]; bits += 8;
    while (bits >= 5) { bits -= 5; out += B32[(acc >> bits) & 31]; }
    acc &= (1 << bits) - 1;
  }
  if (bits > 0) out += B32[(acc << (5 - bits)) & 31];
  return out;
}
function b32Decode(s) {
  if (typeof s !== 'string' || s.length > 1 << 16) return null;
  const out = new Uint8Array(Math.floor(s.length * 5 / 8));
  let acc = 0, bits = 0, o = 0;
  for (let i = 0; i < s.length; i++) {
    const v = B32.indexOf(s[i]);
    if (v < 0) return null;
    acc = (acc << 5) | v; bits += 5;
    if (bits >= 8) { bits -= 8; out[o++] = (acc >> bits) & 255; }
    acc &= (1 << bits) - 1;
  }
  if (bits >= 5 || acc !== 0 || o !== out.length) return null;
  return out;
}

// ============================================================ base58 (Solana addresses)
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function b58Encode(bytes) {
  let zeros = 0; while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
  const digits = [];
  for (let i = zeros; i < bytes.length; i++) {
    let carry = bytes[i];
    for (let j = 0; j < digits.length; j++) { carry += digits[j] * 256; digits[j] = carry % 58; carry = Math.floor(carry / 58); }
    while (carry > 0) { digits.push(carry % 58); carry = Math.floor(carry / 58); }
  }
  let out = '1'.repeat(zeros);
  for (let j = digits.length - 1; j >= 0; j--) out += B58[digits[j]];
  return out;
}
function b58Decode(s) {
  if (typeof s !== 'string' || s.length > 128) return null;
  let zeros = 0; while (zeros < s.length && s[zeros] === '1') zeros++;
  const bytes = [];
  for (let i = zeros; i < s.length; i++) {
    let carry = B58.indexOf(s[i]);
    if (carry < 0) return null;
    for (let j = 0; j < bytes.length; j++) { carry += bytes[j] * 58; bytes[j] = carry & 255; carry >>= 8; }
    while (carry > 0) { bytes.push(carry & 255); carry >>= 8; }
  }
  const out = new Uint8Array(zeros + bytes.length);
  for (let j = 0; j < bytes.length; j++) out[out.length - 1 - j] = bytes[j];
  return out;
}
// An address as 32 bytes (from base58 text or bytes), or null.
function addressBytes(a) {
  if (isBytes(a)) return a.length === 32 ? Uint8Array.from(a) : null;
  if (typeof a !== 'string' || a.length < 32 || a.length > 44) return null;
  const b = b58Decode(a);
  return b && b.length === 32 && b58Encode(b) === a ? b : null;
}
function addressText(a) { const b = addressBytes(a); return b ? b58Encode(b) : null; }

// ============================================================ size limits
// Largest text in one legacy Post transaction, the kind room posts go out in (sdk legacyTxSize:
// 268 + compactU16(dl) + dl <= 1232 with dl = 10 + topic + text): general 945, dm-inbox 944, a 32-char topic 920.
// Shouts have a larger legacy limit, so anything that fits a post also fits a shout on the same topic.
function maxTextBytes(topic) {
  if (typeof topic !== 'string' || !TOPIC_RE.test(topic)) throw err('BAD_TOPIC', 'Not a valid topic: use 1–32 characters of a–z, 0–9, _ and -.');
  return Math.min(MAX_TEXT, 952 - topic.length);
}
// Largest plaintext P whose envelope (prefix + base64url(overhead + P)) still fits `limit` bytes of ASCII text.
const largestP = (limit, prefixLen, overhead) => Math.floor((limit - prefixLen) * 3 / 4) - overhead;
// The size buckets in use for a limit: the listed ones below the cap, then the cap itself (so the longest texts still fit).
function bucketsUpTo(list, cap) { return list.filter((b) => b < cap).concat([cap]); }
const roomBuckets = (topic) => bucketsUpTo(ROOM_BUCKETS, largestP(maxTextBytes(topic), PREFIX.room.length, ROOM_OVERHEAD));
const pickBucket = (list, need) => { for (const b of list) if (b >= need) return b; return 0; };
// Longest text (UTF-8 bytes) a room post can carry: 656 with a 32-char topic. (A message: dm2TextLimit, 512.)
const roomTextLimit = (topic) => { const l = roomBuckets(topic); return l[l.length - 1] - 2; };
function textBytesOrThrow(text, limit, what) {
  if (typeof text !== 'string') throw err('BAD_TEXT', 'The message must be text.');
  const bytes = utf8Encode(text);
  if (bytes.length === 0) throw err('EMPTY', 'Write something first.');
  if (bytes.length > limit) {
    const over = bytes.length - limit;
    const e = err('TOO_LONG', `Too long: ${bytes.length} bytes, and ${what} holds at most ${limit}. ` +
      `0 bytes left; remove ${over} byte${over === 1 ? '' : 's'}.`);
    e.bytes = bytes.length; e.limit = limit; e.left = limit - bytes.length;
    throw e;
  }
  return bytes;
}
// Plaintext layout check shared by rooms and DMs: u16be length at `at`, then 1..n UTF-8 bytes, then only zero bytes.
function readPadded(P, at) {
  if (P.length < at + 2) return null;
  const len = (P[at] << 8) | P[at + 1], end = at + 2 + len;
  if (len < 1 || end > P.length) return null;
  for (let i = end; i < P.length; i++) if (P[i] !== 0) return null;
  return utf8Decode(P.subarray(at + 2, end));
}

// ============================================================ HKDF-SHA256 and AES-256-GCM (WebCrypto)
async function hkdf(ikm, salt, info, len) {
  return hkdfWith(await subtle().importKey('raw', ikm, 'HKDF', false, ['deriveBits']), salt, info, len);
}
// The same from a non-extractable HKDF CryptoKey (a secret this module keeps without holding its bytes)
async function hkdfWith(baseKey, salt, info, len) {
  const infoBytes = typeof info === 'string' ? utf8Encode(info) : info;   // text labels, or label bytes || u16be(n)
  return new Uint8Array(await subtle().deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info: infoBytes }, baseKey, len * 8));
}
async function aesKey(raw) { return subtle().importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']); }
async function seal(key, iv, pt, aad) {
  return new Uint8Array(await subtle().encrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, key, pt));
}
// null when the tag does not verify (wrong key, wrong AAD or changed bytes)
async function open(key, iv, ct, aad) {
  try { return new Uint8Array(await subtle().decrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, key, ct)); }
  catch (_) { return null; }
}

// ============================================================ rooms
const newRoomKey = () => randomBytes(KEY_LEN);
// A room key as 32 bytes, from bytes or its base64url text (the form saved in localStorage and invite links).
function roomKeyBytes(K) {
  if (isBytes(K)) return K.length === KEY_LEN ? Uint8Array.from(K) : null;
  const b = b64urlDecode(K, KEY_LEN);
  return b && b.length === KEY_LEN ? b : null;
}
function roomKeyText(K) {
  const k = roomKeyBytes(K);
  if (!k) throw err('BAD_KEY', 'Not a room key.');
  return b64urlEncode(k);
}
const isRoomTopic = (t) => typeof t === 'string' && ROOM_TOPIC_RE.test(t);
async function roomTopic(K) {
  const k = roomKeyBytes(K);
  if (!k) throw err('BAD_KEY', 'Not a room key.');
  return 'r' + b32Encode(await hkdf(k, EMPTY, INFO.topic, 20)).slice(0, 31);
}
// Kenc per key, cached so a board of posts derives it once. Holds non-extractable CryptoKeys only.
const roomKeyCache = new Map();
function roomAead(k) {
  const id = b64urlEncode(k);
  let p = roomKeyCache.get(id);
  if (!p) {
    p = hkdf(k, EMPTY, INFO.aead, KEY_LEN).then(aesKey);
    p.catch(() => roomKeyCache.delete(id));
    if (roomKeyCache.size >= 64) roomKeyCache.delete(roomKeyCache.keys().next().value);
    roomKeyCache.set(id, p);
  }
  return p;
}
// AAD: the topic and the author (base58). The author is the post's on-chain author, or the signer of a shout.
const roomAad = (topic, author) => utf8Encode('cbx1|' + topic + '|' + author);
async function sealRoomP(k, topic, author, P) {
  const nonce = randomBytes(NONCE_LEN);
  const ct = await seal(await roomAead(k), nonce, P, roomAad(topic, author));
  return PREFIX.room + b64urlEncode(concat(nonce, ct));
}
// author: the address that will sign the post or shout (base58 or 32 bytes).
async function encryptRoom(K, topic, text, author) {
  const k = roomKeyBytes(K);
  if (!k) throw err('BAD_KEY', 'Not a room key.');
  const a = addressText(author);
  if (!a) throw err('BAD_ADDRESS', 'The author must be a Solana address.');
  const list = roomBuckets(topic);                                   // throws BAD_TOPIC
  const bytes = textBytesOrThrow(text, list[list.length - 1] - 2, 'an encrypted post in this room');
  const P = new Uint8Array(pickBucket(list, 2 + bytes.length));
  P[0] = bytes.length >> 8; P[1] = bytes.length & 255; P.set(bytes, 2);
  const out = await sealRoomP(k, topic, a, P);
  if (out.length > maxTextBytes(topic)) throw err('TOO_LONG', 'Internal size error: the envelope does not fit one post.');
  return out;
}
// The text, or null (not a room envelope, wrong key, wrong topic, another author, changed bytes, bad size or padding).
// author: the post's on-chain author, or the signer of the shout.
async function decryptRoom(K, topic, envelopeText, author) {
  try {
    if (typeof envelopeText !== 'string' || envelopeText.length > MAX_TEXT || !envelopeText.startsWith(PREFIX.room)) return null;
    if (typeof topic !== 'string' || !TOPIC_RE.test(topic)) return null;
    const k = roomKeyBytes(K), a = addressText(author);
    if (!k || !a) return null;
    const bin = b64urlDecode(envelopeText.slice(PREFIX.room.length), MAX_TEXT);
    if (!bin || !roomBuckets(topic).includes(bin.length - ROOM_OVERHEAD)) return null;
    const P = await open(await roomAead(k), bin.subarray(0, NONCE_LEN), bin.subarray(NONCE_LEN), roomAad(topic, a));
    return P ? readPadded(P, 0) : null;
  } catch (_) { return null; }
}

// ============================================================ invite links: <page URL without hash>#/<topic>?k=<base64url(K)>
// The key lives only in the fragment, which browsers never send to servers.
const INVITE_RE = /^#\/(r[a-z2-7]{31})\?k=([A-Za-z0-9_-]{43})$/;
function inviteLink(pageUrl, topic, K) {
  if (typeof pageUrl !== 'string') throw err('BAD_URL', 'Not a page URL.');
  if (!isRoomTopic(topic)) throw err('BAD_TOPIC', 'Not an encrypted room topic.');
  const k = roomKeyText(K);
  return pageUrl.split('#')[0] + '#/' + topic + '?k=' + k;
}
// { topic, key (32 bytes), k (base64url) } from a full URL or a bare "#/..." fragment, or null. Format only.
function parseInvite(urlOrHash) {
  try {
    if (typeof urlOrHash !== 'string' || urlOrHash.length > 8192) return null;
    const i = urlOrHash.indexOf('#');
    if (i < 0) return null;
    const m = INVITE_RE.exec(urlOrHash.slice(i));
    if (!m) return null;
    const key = b64urlDecode(m[2], KEY_LEN);
    if (!key || key.length !== KEY_LEN) return null;
    return { topic: m[1], key, k: m[2] };
  } catch (_) { return null; }
}
// parseInvite plus the check that the topic really is this key's topic (a link cannot pair a key with another board).
async function openInvite(urlOrHash) {
  const inv = parseInvite(urlOrHash);
  if (!inv) return null;
  try { return (await roomTopic(inv.key)) === inv.topic ? inv : null; } catch (_) { return null; }
}

// ============================================================ members-only room invites
// A members-only room is an ordinary room (the same key, topic and cbx1: posts) whose key never travels as a link: each
// member gets it inside a quantum-safe message (cbd2:) whose text is
//   "cbri1:" + base64url(K) [+ ":" + base64url(utf8(name))]          name: the room's name, 1..160 bytes
// so the room's key reaches only the addresses the sender picks. The name is inside the message, so it stays encrypted.
const INVITE_PREFIX = 'cbri1:', MAX_INVITE_NAME = 160;
function roomInviteText(K, name = '') {
  const k = roomKeyText(K);
  const nb = utf8Encode(typeof name === 'string' ? name : '');
  if (nb.length > MAX_INVITE_NAME) throw err('BAD_NAME', `A room name in an invite is at most ${MAX_INVITE_NAME} bytes.`);
  return INVITE_PREFIX + k + (nb.length ? ':' + b64urlEncode(nb) : '');
}
// { k (base64url), key (32 bytes), name } for exactly that form, else null: canonical base64url, a 32-byte key, and a
// name of 1..160 bytes of valid UTF-8 when there is one. The room's topic is roomTopic(key).
function parseRoomInvite(text) {
  try {
    if (typeof text !== 'string' || !text.startsWith(INVITE_PREFIX) || text.length > INVITE_PREFIX.length + 44 + b64Len(MAX_INVITE_NAME)) return null;
    const parts = text.slice(INVITE_PREFIX.length).split(':');
    if (parts.length > 2) return null;
    const key = roomKeyBytes(parts[0]);
    if (!key) return null;
    let name = '';
    if (parts.length === 2) {
      const b = b64urlDecode(parts[1], MAX_INVITE_NAME);
      if (!b || !b.length) return null;
      name = utf8Decode(b);
      if (name === null) return null;
    }
    return { k: parts[0], key, name };
  } catch (_) { return null; }
}

// ============================================================ X25519 public keys (the X25519 half of X-Wing keys and ciphertexts)
const P25519 = (1n << 255n) - 19n;
// Canonical u-coordinates of small order (on the curve or its twist): X25519 of any clamped secret with one of them
// is all zeros, so an X25519 half with one of them adds no secret. The tests check each against OpenSSL.
const LOW_ORDER_U = Object.freeze([0n, 1n, P25519 - 1n,
  325606250916557431795983626356110631294008115727848805560023387167927233504n,
  39382357235489614581723060781553021112529911719440698176882885853963445705823n]);
function leToBig(b) { let x = 0n; for (let i = b.length - 1; i >= 0; i--) x = (x << 8n) | BigInt(b[i]); return x; }
// A usable X25519 public key: 32 bytes, canonical (u < p, so the top bit is clear) and not of small order.
function isValidXpub(pub) {
  if (!isBytes(pub) || pub.length !== 32) return false;
  const u = leToBig(pub);
  return u < P25519 && !LOW_ORDER_U.includes(u);
}

// ============================================================ quantum-safe messages (cbd2:, cbdk2:), burners only
// X-Wing (draft-connolly-cfrg-xwing-kem, an Internet-Draft; on 13 vectors identical to the CFRG concrete hybrid
// MLKEM768-X25519) from the vendored assets/vendor/cbpq.js (globalThis.cbPQ). A message stays secret as long as either
// ML-KEM-768 (FIPS 203) or X25519 holds, so recording the chain now and breaking X25519 later with a quantum computer
// does not open it. Everything else is symmetric (HKDF-SHA256, HMAC-SHA256, AES-256-GCM).
// Version byte 0x03 means exactly this construction; any change to it takes a new byte.
//   keys ....... s = the burner's 32-byte Ed25519 seed, A = its address (32 bytes), n = key number (1 for now):
//                X-Wing secret (a 32-byte seed) = HKDF(s, salt A, "chainboard/dm/v2/xwing-seed" || u16be(n), 32);
//                self key = HKDF(s, salt A, "chainboard/dm/v2/self", 32). Shor's algorithm gives an attacker the Ed25519
//                scalar behind the address, not s, so neither can be recomputed from the address.
//   cbdk2: ..... "cbdk2:" + b64url(0x03 || u16be(n) || X-Wing public key(1216) || sig(64)) on topic dm-keys, 1,717
//                characters, where sig = Ed25519(s, "chainboard/dm/v2/key" || A || 0x03 || u16be(n) || public key).
//                Readers check sig against the post's author, so an RPC that returns a fabricated post cannot slip in
//                its own key. (After Ed25519 falls, signatures can be forged too: keys a reader has pinned stay safe.)
//   cbd2: ...... (CT(1120), ss) = X-Wing.Encaps(the recipient's key); ck = HKDF(ss, salt 0x03 || CT, ".../content", 32);
//                KC = HMAC-SHA256(ck, "chainboard/dm/v2/commit"): commits the envelope to one ck, so the sender's view
//                and the recipient's view can never open to different texts (AES-GCM alone does not commit to its key);
//                N = 12 random bytes; KS || NS = HKDF(self key, salt 0x03 || CT || N, ".../self-wrap", 44);
//                SS = AES-GCM(KS, NS, ck, aad "cbd2-self"): the sender's own copy of ck, without public-key crypto;
//                H = 0x03 || CT || SS || KC || N (1,213 bytes); P = 0x01 || recipient(32) || u16be(len) || UTF-8 ||
//                zero padding to a size bucket (64, 128, 256, 384, 512 or 547 bytes: text up to 512 bytes);
//                text = "cbd2:" + b64url(H || AES-GCM(ck, N, P, aad "cbd2" || sender address(32) || H)) on topic
//                dm-inbox: 1,729 to 2,373 characters. Too big for a legacy transaction, so it goes out as a version-1
//                transaction (assets/v1tx.js), which only burners can sign today.
// Reading: a post whose author is me is "sent", whichever way it opens (SS, or the KEM for a note to myself); one that
// does not open is reported as sent but unreadable, never dropped. Anyone else decapsulates CT and accepts the
// message only when P names them. Both ways check KC before opening C.
// Hostile input: a public key is usable only if it is 1,216 bytes, its ML-KEM half passes the FIPS 203 modulus check
// and its X25519 half is canonical (below 2^255 - 19) and not one of the small-order points; a cbd2 envelope whose
// X25519 half of CT fails the same test is invalid. noble throws on small-order points: every call is wrapped.
const PQ_VERSION = 3;                                                     // first byte of cbd2: and cbdk2: binaries
const XWING = Object.freeze({ pub: 1216, ct: 1120, seed: 32, pubX: 1184, ctX: 1088 });   // pubX/ctX: X25519 half offsets
const SIG_LEN = 64, COMMIT_LEN = 32;
const ANN2_LEN = 1 + 2 + XWING.pub + SIG_LEN;                             // 1,283 bytes
const ANNOUNCEMENT2_TEXT_LEN = PREFIX.dmkey2.length + b64Len(ANN2_LEN);   // 1,717 characters
const DM2_HEAD = 1 + XWING.ct + WRAP_LEN + COMMIT_LEN + NONCE_LEN;        // 1,213 bytes before C
const DM2_OVERHEAD = DM2_HEAD + TAG_LEN;                                  // 1,229 bytes around P
const DM2_BUCKETS = Object.freeze([64, 128, 256, 384, 512, 547]);         // P sizes: text up to 512 bytes
const dm2TextLimit = () => DM2_BUCKETS[DM2_BUCKETS.length - 1] - DM_P_HEAD;
// Characters (= bytes of post text) of the cbd2: envelope for a text of `textBytes` UTF-8 bytes; 0 when it is too long.
function dm2EnvelopeLength(textBytes) {
  const n = Number.isInteger(textBytes) && textBytes > 0 ? textBytes : 1;
  const b = n <= dm2TextLimit() ? pickBucket(DM2_BUCKETS, DM_P_HEAD + n) : 0;
  return b ? PREFIX.dm2.length + b64Len(DM2_OVERHEAD + b) : 0;
}
const DM2_MAX_ENVELOPE_LEN = dm2EnvelopeLength(dm2TextLimit());          // 2,373
const AAD_C2 = utf8Encode('cbd2'), AAD_SELF2 = utf8Encode('cbd2-self');
const COMMIT_LABEL = utf8Encode(INFO.pqCommit), KEYSIG_LABEL = utf8Encode(INFO.pqKeySig);
const dm2Aad = (sender, header) => concat(AAD_C2, sender, header);
const u16be = (n) => [n >> 8, n & 255];
const seedInfo = (n) => concat(utf8Encode(INFO.pqSeed), u16be(n));
function keyNumberOrThrow(n) {
  if (!Number.isInteger(n) || n < 1 || n > MAX_KEY_NUMBER) throw err('BAD_KEY_NUMBER', 'A messaging key number is 1 to ' + MAX_KEY_NUMBER + '.');
  return n;
}
// What an announcement's signature covers: label || author address || 0x03 || u16be(n) || public key
const keySigMessage = (A, n, pub) => concat(KEYSIG_LABEL, A, [PQ_VERSION], u16be(n), pub);

// The vendored library (assets/vendor/cbpq.js, loaded by the page when first needed). pqReady() checks it against
// known answers and only then captures it; this module never reads the global again, so a script that replaces
// globalThis.cbPQ later changes nothing here. The page pins the file with Subresource Integrity (CBPQ_INTEGRITY).
const CBPQ_PATH = 'assets/vendor/cbpq.js';
const CBPQ_INTEGRITY = 'sha384-e8ZRU68zKLgUQQ55/pRbvZ3R1oCip4TmFdNetbGVU7rQSf6xcllKSE4gl8SY6E5A';   // tests/crypto-unit.js checks it
// Known answers: X-Wing draft vector 1 (seed, encapsulation randomness, SHA-256 of the public key and of the
// ciphertext, shared secret) and RFC 8032 section 7.1 test 1 (Ed25519, empty message).
const KAT = Object.freeze({
  seed: 'f5wrpOiPgn1hYEVQdgWFPtc7gJP277yI6xpurPpm7yY',
  eseed: 'PLHuqYgAS5MQPPsK7v0qaG4B-kpY6KNjnKih4_muV-I1uMyHPCPcYrjSYBaa-i91q5FqWNl0kYg10l5qQ1CFsg',
  pkSha: 'LoFt7rzXbFyA0M0tF0R4hxZY6OL_QrydSm5IY3LoVrs', ctSha: 'F81TLWV-RMiXymWD5UilQk_HC_VPmVFaTSvPmeNGnzM',
  ss: '0t8FIhKPCd2OLJKx6QXHk9j1elTD2iWGHxC_TKYT44Q',
  edSeed: 'nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A', edPub: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
  edSig: '5VZDAMNgrHKQhuLMgG6CioSHfx645dl02HPgZSJJAVVfuIIVkKM7rMYeOXAc-bRr0lv18FlbviRlUUFDjnoQCw',
});
const katBytes = (k) => b64urlDecode(KAT[k]);
const sha256 = async (b) => new Uint8Array(await subtle().digest('SHA-256', b));
let PQL = null, pqReadyP = null;
function pqCandidate() {
  const L = G.cbPQ;
  return L && L.xwing && typeof L.xwing.keygen === 'function' && typeof L.xwing.encapsulate === 'function' &&
    typeof L.xwing.decapsulate === 'function' && typeof L.ed25519PublicKey === 'function' &&
    typeof L.ed25519Sign === 'function' && typeof L.ed25519Verify === 'function' ? L : null;
}
const pqLib = () => PQL;
function pqLibOrThrow() {
  if (!PQL) throw err('NO_PQ', 'Quantum-safe messages need a part of this page that did not load. Reload the page and try again.');
  return PQL;
}
// Resolves true once the library is present and gives the known answers (X-Wing key generation, encapsulation and
// decapsulation; Ed25519 public key, signature, strict verification). Resolves false otherwise, and can be called
// again after the file has loaded. Never rejects.
function pqReady() {
  if (PQL) return Promise.resolve(true);
  if (!pqReadyP) {
    pqReadyP = (async () => {
      try {
        const L = pqCandidate();
        if (!L || !hasWebCrypto()) return false;
        // each step is a few ms (much more on a slow phone): let the page breathe between them
        const breathe = () => (typeof G.setTimeout === 'function' ? new Promise((r) => G.setTimeout(r, 0)) : Promise.resolve());
        const kp = L.xwing.keygen(katBytes('seed'));
        await breathe();
        const e = L.xwing.encapsulate(kp.publicKey, katBytes('eseed'));
        await breathe();
        const ss = katBytes('ss'), m = new Uint8Array(0), sig = L.ed25519Sign(m, katBytes('edSeed'));
        await breathe();
        const ok = sameBytes(await sha256(kp.publicKey), katBytes('pkSha')) && sameBytes(await sha256(e.cipherText), katBytes('ctSha')) &&
          sameBytes(e.sharedSecret, ss) && sameBytes(L.xwing.decapsulate(e.cipherText, kp.secretKey), ss) &&
          sameBytes(L.ed25519PublicKey(katBytes('edSeed')), katBytes('edPub')) && sameBytes(sig, katBytes('edSig')) &&
          L.ed25519Verify(sig, m, katBytes('edPub')) === true && L.ed25519Verify(sig, new Uint8Array(1), katBytes('edPub')) === false;
        if (ok) PQL = L;
        return ok;
      } catch (_) { return false; }
    })().then((ok) => { if (!ok) pqReadyP = null; return ok; });
  }
  return pqReadyP;
}
// true once pqReady() has succeeded (and WebCrypto has HKDF, HMAC and AES-GCM). Synchronous; never throws.
function pqSupported() { try { return !!(PQL && hasWebCrypto()); } catch (_) { return false; } }

// Native X-Wing: some browsers' WebCrypto implement it as "MLKEM768-X25519" (Chromium 158 does). pqNative() resolves
// true only if it agrees with the checked library: the same public key from the known-answer seed, the known-answer
// ciphertext opens to the known secret, a fresh library encapsulation opens, and a small-order X25519 half is refused.
// Then decapsulation runs natively (about 20 times faster) with a non-extractable key. Never rejects.
const XWING_ALG = Object.freeze({ name: 'MLKEM768-X25519' });
let nativeP = null, NATIVE = false;
async function nativePub(S, priv) {
  const jwk = await S.exportKey('jwk', await S.getPublicKey(priv, ['encapsulateBits']));
  return jwk && typeof jwk.pub === 'string' ? b64urlDecode(jwk.pub, XWING.pub) : null;
}
function pqNative() {
  if (!nativeP) {
    nativeP = (async () => {
      try {
        const S = subtle(), L = PQL;
        if (!L || typeof S.decapsulateBits !== 'function' || typeof S.getPublicKey !== 'function') return false;
        const priv = await S.importKey('raw-seed', katBytes('seed'), XWING_ALG, false, ['decapsulateBits']);
        const pub = await nativePub(S, priv);
        if (!pub || !sameBytes(await sha256(pub), katBytes('pkSha')) || priv.extractable) return false;
        const ct = L.xwing.encapsulate(pub, katBytes('eseed')).cipherText;
        if (!sameBytes(new Uint8Array(await S.decapsulateBits(XWING_ALG, priv, ct)), katBytes('ss'))) return false;
        const e = L.xwing.encapsulate(pub);
        if (!sameBytes(new Uint8Array(await S.decapsulateBits(XWING_ALG, priv, e.cipherText)), e.sharedSecret)) return false;
        const lo = ct.slice(); lo.fill(0, XWING.ctX);
        try { await S.decapsulateBits(XWING_ALG, priv, lo); return false; } catch (_) { /* refused, as required */ }
        NATIVE = true;
        return true;
      } catch (_) { return false; }
    })();
  }
  return nativeP;
}
// 'native' | 'library' | null: what decapsulates for handles made from now on
const pqBackend = () => (!PQL ? null : NATIVE ? 'native' : 'library');

// ML-KEM-768 encapsulation key check (FIPS 203, 7.2): its 768 12-bit coefficients are all below q = 3329.
function mlkemModulusOk(pk) {
  for (let i = 0; i < 1152; i += 3) {
    if ((pk[i] | ((pk[i + 1] & 15) << 8)) >= 3329 || ((pk[i + 1] >> 4) | (pk[i + 2] << 4)) >= 3329) return false;
  }
  return true;
}
// A usable X-Wing public key: 1,216 bytes; the ML-KEM half passes the FIPS 203 check; the X25519 half (the last 32
// bytes) is canonical and not of small order.
function isValidPqPub(pub) {
  return isBytes(pub) && pub.length === XWING.pub && mlkemModulusOk(pub) && isValidXpub(pub.subarray(XWING.pubX));
}
// Strict Ed25519 verification (RFC 8032) through the vendored library; false on anything malformed. Never throws.
function verifyEd25519(L, sig, msg, A) { try { return L.ed25519Verify(sig, msg, A) === true; } catch (_) { return false; } }

// A burner's quantum-safe messaging key, as an opaque handle { n, address, pub, announcement }. The secrets stay inside
// this module (a WeakMap keyed by the handle; the self key is a non-extractable CryptoKey), so logging or storing the
// handle never exposes them. `announcement` is the signed cbdk2: text to publish (Ed25519 is deterministic, so it is
// the same every time). secretKey: the burner's 64-byte Solana secret key (seed || address).
const pqSecrets = new WeakMap();
async function pqKeyFromBurner(secretKey, keyNumber = 1) {
  if (!(await pqReady())) pqLibOrThrow();
  const L = pqLibOrThrow();
  if (!isBytes(secretKey) || secretKey.length !== 64) throw err('BAD_SECRET', 'A burner secret key is 64 bytes.');
  const n = keyNumberOrThrow(keyNumber);
  const seed = secretKey.slice(0, 32), A = secretKey.slice(32, 64), wipe = [seed];
  let sk = null, kept = false;
  try {
    let match = false;
    try { match = sameBytes(L.ed25519PublicKey(seed), A); } catch (_) { match = false; }
    if (!match) throw err('BAD_SECRET', 'This secret key does not belong to its address.');
    sk = await hkdf(seed, A, seedInfo(n), XWING.seed);
    const selfRaw = await hkdf(seed, A, INFO.pqSelf, KEY_LEN); wipe.push(selfRaw);
    let pub = null;
    try { const k = L.xwing.keygen(wipe[wipe.push(sk.slice()) - 1]); wipe.push(k.secretKey); pub = Uint8Array.from(k.publicKey); } catch (_) { pub = null; }
    // before anyone is told to use this key: it must pass the same checks readers apply, and round-trip once
    let roundTrip = false;
    if (isValidPqPub(pub)) {
      try { const e = L.xwing.encapsulate(pub); roundTrip = sameBytes(L.xwing.decapsulate(e.cipherText, wipe[wipe.push(sk.slice()) - 1]), e.sharedSecret); } catch (_) { roundTrip = false; }
    }
    if (!roundTrip) throw err('BAD_KEY', 'Could not make a quantum-safe messaging key.');
    const sigMsg = keySigMessage(A, n, pub), sig = Uint8Array.from(L.ed25519Sign(sigMsg, seed));
    if (!verifyEd25519(L, sig, sigMsg, A)) throw err('BAD_KEY', 'Could not sign the quantum-safe messaging key.');
    const announcement = PREFIX.dmkey2 + b64urlEncode(concat([PQ_VERSION], u16be(n), pub, sig));
    const self = await subtle().importKey('raw', selfRaw, 'HKDF', false, ['deriveBits']);
    // native backend: the X-Wing secret goes into a non-extractable key, checked against the library's public key and
    // one round trip; the bytes are then wiped. Otherwise the library keeps the bytes (until forgetPqKey).
    let nat = null;
    if (await pqNative()) {
      try {
        const S = subtle(), k = await S.importKey('raw-seed', sk, XWING_ALG, false, ['decapsulateBits']), e = L.xwing.encapsulate(pub);
        if (sameBytes(await nativePub(S, k), pub) && sameBytes(new Uint8Array(await S.decapsulateBits(XWING_ALG, k, e.cipherText)), e.sharedSecret)) nat = k;
      } catch (_) { nat = null; }
    }
    if (nat) { sk.fill(0); sk = null; }
    const handle = Object.freeze({ n, address: b58Encode(A), get pub() { return pub.slice(); }, announcement });
    pqSecrets.set(handle, Object.freeze({ sk, nat, self, A, pub }));
    kept = true;
    return handle;
  } finally { for (const b of wipe) if (b) b.fill(0); if (sk && !kept) sk.fill(0); }
}
// Wipes a handle's X-Wing secret bytes (on a switch away from the burner, or its Forget; best effort, as anything in
// JavaScript). The handle stops working.
function forgetPqKey(handle) {
  const sec = handle && typeof handle === 'object' ? pqSecrets.get(handle) : null;
  if (sec) { if (sec.sk) sec.sk.fill(0); pqSecrets.delete(handle); }
}
const isPqKey = (handle) => !!(handle && typeof handle === 'object' && pqSecrets.has(handle));

// { pub, n } or null, for a post's text and its on-chain author. Strict: exact length, canonical base64url, version,
// key number 1..65535, a usable key, and a valid Ed25519 signature by the author over exactly these bytes.
function decodeAnnouncement2(text, author) {
  try {
    const L = pqLib(), A = addressBytes(author);
    if (!L || !A || typeof text !== 'string' || text.length !== ANNOUNCEMENT2_TEXT_LEN || !text.startsWith(PREFIX.dmkey2)) return null;
    const b = b64urlDecode(text.slice(PREFIX.dmkey2.length), ANN2_LEN);
    if (!b || b.length !== ANN2_LEN || b[0] !== PQ_VERSION) return null;
    const n = (b[1] << 8) | b[2], pub = b.slice(3, 3 + XWING.pub), sig = b.slice(3 + XWING.pub);
    if (n < 1 || !isValidPqPub(pub)) return null;
    return verifyEd25519(L, sig, keySigMessage(A, n, pub), A) ? { pub, n } : null;
  } catch (_) { return null; }
}
// A short fingerprint of a public key for comparing out of band: the first 10 bytes of SHA-256(pub), as four groups
// of four base32 characters ("abcd-efgh-ijkl-mnop"). Never throws: null for anything that is not a usable key.
async function pqFingerprint(pub) {
  try {
    if (!isValidPqPub(pub)) return null;
    const h = new Uint8Array(await subtle().digest('SHA-256', pub));
    return b32Encode(h.subarray(0, 10)).match(/.{4}/g).join('-');
  } catch (_) { return null; }
}

// The full SHA-256 of a public key, base64url (43 characters): what a pin stores and compares. The 16-character
// fingerprint above is for people; an 80-bit comparison would fall to a quantum search (Grover) long before 128 bits.
async function pqKeyHash(pub) {
  try { return isValidPqPub(pub) ? b64urlEncode(await sha256(pub)) : null; } catch (_) { return null; }
}
// Ed25519 signature of `message` with a burner's 32-byte seed, through the library this module checked and captured
// (pqReady), never through whatever globalThis.cbPQ holds now. The page signs version-1 transactions with it.
function pqSign(message, seed) {
  const L = pqLibOrThrow();
  if (!isBytes(message) || !isBytes(seed) || seed.length !== 32) throw err('BAD_INPUT', 'Signing needs message bytes and a 32-byte seed.');
  return Uint8Array.from(L.ed25519Sign(message, seed));
}

// KS (as an AES key) and NS for the sender's own copy of ck
async function selfWrap(self, CT, N) {
  const kn = await hkdfWith(self, concat([PQ_VERSION], CT, N), INFO.pqSelfWrap, KEY_LEN + NONCE_LEN);
  try { return { key: await aesKey(kn.subarray(0, KEY_LEN)), nonce: kn.slice(KEY_LEN) }; } finally { kn.fill(0); }
}
const contentKey = (ss, CT) => hkdf(ss, concat([PQ_VERSION], CT), INFO.pqContent, KEY_LEN);
async function keyCommit(ck) {
  const k = await subtle().importKey('raw', ck, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await subtle().sign('HMAC', k, COMMIT_LABEL));
}
// opts (tests only): eseed (64 bytes of encapsulation randomness), N (12 bytes), selfCk (put another key in SS)
async function sealDm2P(rpub, sec, P, opts = {}) {
  const L = pqLibOrThrow();
  if (!isValidPqPub(rpub)) throw err('BAD_KEY', 'This address cannot receive quantum-safe messages: its key is not usable.');
  let enc;
  try { enc = opts.eseed ? L.xwing.encapsulate(rpub, opts.eseed) : L.xwing.encapsulate(rpub); }
  catch (_) { throw err('BAD_KEY', 'This address cannot receive quantum-safe messages: its key is not usable.'); }
  const CT = enc.cipherText, N = opts.N || randomBytes(NONCE_LEN);
  let ck = null;
  try {
    ck = await contentKey(enc.sharedSecret, CT);
    const sw = await selfWrap(sec.self, CT, N);
    const H = concat([PQ_VERSION], CT, await seal(sw.key, sw.nonce, opts.selfCk || ck, AAD_SELF2), await keyCommit(ck), N);
    const C = await seal(await aesKey(ck), N, P, dm2Aad(sec.A, H));
    return PREFIX.dm2 + b64urlEncode(concat(H, C));
  } finally { enc.sharedSecret.fill(0); if (ck) ck.fill(0); }
}
// Envelope text for topic dm-inbox. sender: this burner's handle (pqKeyFromBurner); recipientPub: the recipient's
// announced X-Wing key (decodeAnnouncement2(text, author).pub). A note to yourself is recipientAddress = your own
// address with your own key (handle.pub).
async function encryptDm2({ recipientAddress, recipientPub, sender, text } = {}) {
  if (!(await pqReady())) pqLibOrThrow();
  const r = addressBytes(recipientAddress);
  if (!r) throw err('BAD_ADDRESS', 'Not a Solana address.');
  const sec = isPqKey(sender) ? pqSecrets.get(sender) : null;
  if (!sec) throw err('NO_KEY', 'Your quantum-safe messaging key is not ready.');
  if (!isValidPqPub(recipientPub)) throw err('BAD_KEY', 'This address cannot receive quantum-safe messages: its key is not usable.');
  const bytes = textBytesOrThrow(text, dm2TextLimit(), 'an encrypted message');
  const P = new Uint8Array(pickBucket(DM2_BUCKETS, DM_P_HEAD + bytes.length));
  P[0] = 1; P.set(r, 1); P[33] = bytes.length >> 8; P[34] = bytes.length & 255; P.set(bytes, DM_P_HEAD);
  try {
    const out = await sealDm2P(recipientPub, sec, P);
    if (out.length > DM2_MAX_ENVELOPE_LEN) throw err('TOO_LONG', 'Internal size error: the envelope is too long.');
    return out;
  } finally { P.fill(0); bytes.fill(0); }
}
// Parsed binary of a cbd2: text, or null. Strict: prefix, canonical base64url, version, a bucket length, and the
// X25519 half of CT canonical and not of small order.
function parseDm2(envelopeText) {
  if (typeof envelopeText !== 'string' || envelopeText.length > DM2_MAX_ENVELOPE_LEN || !envelopeText.startsWith(PREFIX.dm2)) return null;
  const bin = b64urlDecode(envelopeText.slice(PREFIX.dm2.length), DM2_OVERHEAD + DM2_BUCKETS[DM2_BUCKETS.length - 1]);
  if (!bin || bin[0] !== PQ_VERSION || !DM2_BUCKETS.includes(bin.length - DM2_OVERHEAD)) return null;
  const CT = bin.subarray(1, 1 + XWING.ct);
  if (!isValidXpub(CT.subarray(XWING.ctX))) return null;
  const at = 1 + XWING.ct, kcAt = at + WRAP_LEN, nAt = kcAt + COMMIT_LEN;
  return { header: bin.subarray(0, DM2_HEAD), CT, SS: bin.subarray(at, kcAt), KC: bin.subarray(kcAt, nAt), N: bin.subarray(nAt, DM2_HEAD), C: bin.subarray(DM2_HEAD) };
}
// What decryptDm2 returns for my own post that does not open (another client's format, or a broken envelope): it is
// still mine to see and delete.
const UNREADABLE_SENT = Object.freeze({ direction: 'sent', counterpart: null, text: null, unreadable: true });
// { direction: 'received' | 'sent', counterpart: base58 address, text }, UNREADABLE_SENT, or null ("not for me" or
// malformed: a definitive answer for this key, safe to cache). Throws NO_PQ when the library is not ready and NO_KEY
// for a handle that is not (or no longer) a key: those are not answers and must not be cached. myKey: this burner's
// handle. postAuthor: the post's on-chain author, which must be the sender bound inside the envelope (a copy posted
// by anyone else returns null). Only messages by others cost a decapsulation (about 2–3 ms on a laptop with the
// library, about 0.1 ms natively).
async function decryptDm2(envelopeText, myKey, postAuthor) {
  const L = pqLibOrThrow();
  if (!isPqKey(myKey)) throw err('NO_KEY', 'This messaging key is not ready (it was never made here, or it was forgotten).');
  const sec = pqSecrets.get(myKey);
  try {
    const author = addressBytes(postAuthor);
    if (!author) return null;
    const mine = sameBytes(author, sec.A), env = parseDm2(envelopeText);
    // my own cbd2: post that this version cannot parse (a later version byte or bucket, or a broken one): still mine to
    // see and delete
    if (!env) return mine && typeof envelopeText === 'string' && envelopeText.startsWith(PREFIX.dm2) ? UNREADABLE_SENT : null;
    // ck -> P, only when ck is the one the envelope committed to
    const openC = async (ck) => {
      try {
        if (!ck || ck.length !== KEY_LEN || !sameBytes(await keyCommit(ck), env.KC)) return null;
        return await open(await aesKey(ck), env.N, env.C, dm2Aad(author, env.header));
      } finally { if (ck) ck.fill(0); }
    };
    let P = null;
    if (mine) {
      const sw = await selfWrap(sec.self, env.CT, env.N);
      P = await openC(await open(sw.key, sw.nonce, env.SS, AAD_SELF2));
    }
    if (!P) {
      let ss = null;
      try { ss = sec.nat ? new Uint8Array(await subtle().decapsulateBits(XWING_ALG, sec.nat, env.CT)) : L.xwing.decapsulate(env.CT, sec.sk); } catch (_) { ss = null; }
      if (ss) { try { P = await openC(await contentKey(ss, env.CT)); } finally { ss.fill(0); } }
    }
    const text = P && P[0] === 1 ? readPadded(P, 33) : null, recipient = P ? P.slice(1, 33) : null;
    if (P) P.fill(0);
    if (mine) return text == null ? UNREADABLE_SENT : { direction: 'sent', counterpart: b58Encode(recipient), text };
    if (text == null || !sameBytes(recipient, sec.A)) return null;
    return { direction: 'received', counterpart: b58Encode(author), text };
  } catch (_) { return null; }
}

// ============================================================ kinds
// 'room' | 'dm2' | 'dmkey2' | 'other' | null. A known prefix followed by base64url characters only is that kind (a known
// prefix with any other body is plain text). Any other "cb" + letters + digits + ":" + base64url text is 'other': an
// envelope in a format this page does not read, shown as encrypted rather than as a wall of characters (the SDK, CLI
// and viewer apply the same rule). Anything else is plain text. (No prefix is the start of another.)
const BODY_RE = /^[A-Za-z0-9_-]+$/;
const OTHER_RE = /^cb[a-z]*\d+:[A-Za-z0-9_-]+$/;
const KINDS = Object.freeze(['dmkey2', 'dm2', 'room']);
function isEnvelope(text) {
  if (typeof text !== 'string' || text.length > MAX_TEXT) return null;
  const kind = KINDS.find((k) => text.startsWith(PREFIX[k])) || null;
  if (kind) return BODY_RE.test(text.slice(PREFIX[kind].length)) ? kind : null;
  return OTHER_RE.test(text) ? 'other' : null;
}

const API = {
  version: 4,
  PREFIX, DM_TOPIC, DM_KEYS_TOPIC, ROOM_BUCKETS, MAX_TEXT, MAX_KEY_NUMBER,
  PQ_VERSION, ANNOUNCEMENT2_TEXT_LEN, DM2_MAX_ENVELOPE_LEN, XWING,
  // encodings
  b64urlEncode, b64urlDecode, b32Encode, b32Decode, b58Encode, b58Decode, utf8Encode, utf8Decode, addressBytes, addressText, sameBytes,
  // limits
  maxTextBytes, roomTextLimit,
  // rooms
  newRoomKey, roomKeyBytes, roomKeyText, roomTopic, isRoomTopic, encryptRoom, decryptRoom, inviteLink, parseInvite, openInvite,
  roomInviteText, parseRoomInvite, MAX_INVITE_NAME,
  // quantum-safe messages (cbd2:, cbdk2:)
  pqReady, pqSupported, pqBackend, pqKeyFromBurner, forgetPqKey, isPqKey, isValidPqPub, isValidXpub, decodeAnnouncement2, pqFingerprint,
  pqKeyHash, pqSign,
  encryptDm2, decryptDm2, dm2TextLimit, dm2EnvelopeLength, UNREADABLE_SENT, CBPQ_PATH, CBPQ_INTEGRITY,
  // detection
  isEnvelope, hasWebCrypto,
};
// Test hooks (fixed randomness, raw encoders, the library backend on demand): only when a test sets
// globalThis.__CBCRYPTO_TEST_HOOKS__ = true before this file loads. Pages never do, so production has no _test.
if (G.__CBCRYPTO_TEST_HOOKS__ === true) {
  API._test = Object.freeze({
    sealRoomP: (K, topic, author, P) => sealRoomP(roomKeyBytes(K), topic, addressText(author), P),
    roomBuckets, LOW_ORDER_U,
    // a cbd2: envelope around a chosen P, optionally with fixed randomness (eseed 64 bytes, N 12 bytes)
    sealDm2P: (rpub, senderHandle, P, opts) => { const sec = pqSecrets.get(senderHandle); if (!sec) throw err('NO_KEY', 'no key'); return sealDm2P(rpub, sec, P, opts); },
    dm2Buckets: () => DM2_BUCKETS.slice(), parseDm2: (t) => { const e = parseDm2(t); return e ? { CT: e.CT.slice(), SS: e.SS.slice(), KC: e.KC.slice(), N: e.N.slice(), C: e.C.slice() } : null; },
    // an announcement from raw parts, signature included (to build hostile ones); mlkemModulusOk for the ACVP vectors
    encodeAnnouncement2: (n, pub, sig) => PREFIX.dmkey2 + b64urlEncode(concat([PQ_VERSION], u16be(n), pub, sig)),
    keySigMessage: (address, n, pub) => keySigMessage(addressBytes(address), n, pub), mlkemModulusOk,
    // handles made after this use the library even where native X-Wing works (to compare the two in a browser)
    useLibraryOnly: () => { nativeP = Promise.resolve(false); NATIVE = false; },
  });
}
return Object.freeze(API);
});

// CHAINBOARD v1.1 SDK (CommonJS, @solana/web3.js v1 + @solana/kit for SIMD-0385 v1 transactions).
// v1.1 = v1 + photo posts (BeginMedia / WriteMedia / FinalizeMedia, CBMEDIA1 accounts). Every v1 export is unchanged.
//
// Layouts / encodings: see ../program/src/lib.rs header (identical to the CHAINBOARD v1.1 spec).
// Never logs RPC URLs or key material.
//
// Transaction size limits (exact, 1 signer, fee payer = poster; dl = ix data length = 10 + topic_len + text_len):
//   legacy Post  tx = 268 + compact_u16(dl) + dl <= 1232  -> text <= 952 - topic_len   (945 B on "general", 920 B for a 32-char topic)
//   legacy Shout tx = 202 + compact_u16(dl) + dl <= 1232  -> text <= 1018 - topic_len  (1011 B on "general", 986 B for a 32-char topic)
//   v1 (SIMD-0385) Post tx <= 4096                        -> text <= 3804 - topic_len  (3797 B on "general"); Shout always fits 3800.
//   Helpers: legacyTxSize(kind, topic, textBytes), maxLegacyPostTextBytes(topic), maxLegacyShoutTextBytes(topic),
//            maxPostTextBytes(topic), maxShoutTextBytes(). sendIxs() still measures the real serialized size.
//
// Photo posts (exact sizes; t = topic bytes, c = caption bytes, m = media bytes, n = chunk bytes):
//   legacy Begin          tx = 268 + cu16(53+t+c) + 53+t+c                (5 keys, like Post)
//   legacy Write          tx = 202 + cu16(5+n) + 5+n <= 1232  -> n <= 1023  (3 keys: author, post, program)
//   legacy Write+Finalize tx = 208 + cu16(5+n) + 5+n <= 1232  -> n <= 1017
//   legacy Finalize       tx = 204
//   v1 Begin+Write(all)+Finalize = 353 + t + c + m <= 4096    -> m <= 3743 - t - c (3736 B on "general", no caption)
//   Helpers: legacyMediaTxSize(kind, {topic, captionBytes, chunkBytes}), v1FastMediaTxSize(topic, captionBytes, mediaLen),
//            maxLegacyWriteChunk(reserve), maxFastMediaBytes(topic, captionBytes), planMediaUpload(...).
"use strict";
const crypto = require("crypto");
const w = require("@solana/web3.js");
const B58 = (() => { const m = require("bs58"); return m.default || m; })();

const PROGRAM_ID = new w.PublicKey(process.env.CHAINBOARD_PROGRAM_ID || "CC39daKggQW8L6wMJyHmb81KzQkEDyJwF2A1fcZVBA9C");
const SYSTEM_PROGRAM_ID = w.SystemProgram.programId;

const DISC = { board: Buffer.from("CBBOARD1"), post: Buffer.from("CBPOST01"), profile: Buffer.from("CBPROF01"), media: Buffer.from("CBMEDIA1") };
const BOARD_SIZE = 114, POST_HEADER = 110, PROFILE_SIZE = 264;
const MAX_TOPIC = 32, MAX_TEXT = 3800, MAX_NAME = 32, MAX_BIO = 160;
const NO_REPLY = 0xffffffffffffffffn;
const LEGACY_TX_LIMIT = 1232, V1_TX_LIMIT = 4096;
const ACCOUNT_OVERHEAD = 128, DEFAULT_LAMPORTS_PER_BYTE = 5080, BASE_FEE = 5000;
const IX = { POST: 0, SHOUT: 1, CLOSE_POST: 2, SET_PROFILE: 3, BEGIN_MEDIA: 4, WRITE_MEDIA: 5, FINALIZE_MEDIA: 6 };
const ERRORS = { 1: "BadTopic", 2: "BadText", 3: "NotUtf8", 4: "BadBoardPda", 5: "BadPostPda", 6: "BadBoardData",
  7: "NotAuthor", 8: "BadPostData", 9: "BadReply", 10: "BadProfile", 11: "BadProfilePda",
  12: "BadMedia", 13: "MediaHashMismatch", 14: "BadMediaState" };
// ---- photo posts (v1.1) ----
const MEDIA_HEADER = 160, MAX_MEDIA = 9600, MAX_CAPTION = 280, MAX_DIM = 4096;
const MEDIA_STATE = { UPLOADING: 0, COMPLETE: 1 };
const MIME = { 1: "image/webp", 2: "image/jpeg", 3: "image/png", 4: "image/avif", 5: "image/gif" };
const MIME_CODE = Object.fromEntries(Object.entries(MIME).map(([k, v]) => [v, Number(k)]));
// default client target for a low-res photo (CLI + frontends)
const MEDIA_DEFAULTS = { maxSide: 192, targetBytes: 5000, format: "webp" };
// v1 transaction config (both default to 0 in v1 and MUST be set)
const V1_LOADED_ACCOUNTS_DATA_SIZE_LIMIT = 256 * 1024;

const TOPIC_RE = /^[a-z0-9_-]{1,32}$/;
const u64le = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
const pk = (x) => (x instanceof w.PublicKey ? x : new w.PublicKey(x));
const utf8 = (s) => (Buffer.isBuffer(s) || s instanceof Uint8Array ? Buffer.from(s) : Buffer.from(String(s), "utf8"));

function checkTopic(topic) {
  if (typeof topic !== "string" || !TOPIC_RE.test(topic)) throw new Error(`bad topic ${JSON.stringify(topic)}: 1..32 chars of [a-z0-9_-]`);
  return Buffer.from(topic, "utf8");
}
function checkText(text) {
  const b = utf8(text);
  if (b.length < 1 || b.length > MAX_TEXT) throw new Error(`text must be 1..${MAX_TEXT} bytes (got ${b.length})`);
  if (!Buffer.from(b.toString("utf8"), "utf8").equals(b)) throw new Error("text is not valid UTF-8");
  return b;
}
const replyBytes = (r) => u64le(r === null || r === undefined || r === -1 ? NO_REPLY : BigInt(r));

// ---------- PDAs ----------
const boardPda = (topic) => w.PublicKey.findProgramAddressSync([Buffer.from("board"), checkTopic(topic)], PROGRAM_ID)[0];
const postPda = (board, index) => w.PublicKey.findProgramAddressSync([Buffer.from("post"), pk(board).toBuffer(), u64le(index)], PROGRAM_ID)[0];
const profilePda = (author) => w.PublicKey.findProgramAddressSync([Buffer.from("profile"), pk(author).toBuffer()], PROGRAM_ID)[0];

// ---------- instruction data encoders ----------
function encodeMsg(tag, { topic, text, replyTo }) {
  const t = checkTopic(topic), x = checkText(text);
  return Buffer.concat([Buffer.from([tag, t.length]), t, replyBytes(replyTo), x]);
}
const encodePost = (a) => encodeMsg(IX.POST, a);
const encodeShout = (a) => encodeMsg(IX.SHOUT, a);
const encodeClosePost = () => Buffer.from([IX.CLOSE_POST]);
function encodeSetProfile({ name, bio = "" }) {
  const n = utf8(name), b = utf8(bio);
  if (n.length < 1 || n.length > MAX_NAME) throw new Error(`name must be 1..${MAX_NAME} bytes`);
  if (b.length > MAX_BIO) throw new Error(`bio must be 0..${MAX_BIO} bytes`);
  return Buffer.concat([Buffer.from([IX.SET_PROFILE, n.length]), n, Buffer.from([b.length]), b]);
}

// ---- photo posts ----
const sha256 = (b) => crypto.createHash("sha256").update(b).digest();
function mimeCode(mime) {
  const c = typeof mime === "number" ? mime : MIME_CODE[String(mime).toLowerCase()];
  if (!MIME[c]) throw new Error(`unsupported mime ${JSON.stringify(mime)} (one of ${Object.values(MIME).join(", ")})`);
  return c;
}
function checkCaption(caption) {
  const b = utf8(caption === undefined || caption === null ? "" : caption);
  if (b.length > MAX_CAPTION) throw new Error(`caption must be 0..${MAX_CAPTION} bytes (got ${b.length})`);
  if (!Buffer.from(b.toString("utf8"), "utf8").equals(b)) throw new Error("caption is not valid UTF-8");
  return b;
}
function checkDims(width, height) {
  for (const [k, v] of [["width", width], ["height", height]]) if (!Number.isInteger(v) || v < 1 || v > MAX_DIM) throw new Error(`${k} must be 1..${MAX_DIM}`);
}
// [4][topic_len][topic][reply_to u64][mime u8][width u16][height u16][media_len u32][sha256 32][caption_len u16][caption]
function encodeBeginMedia({ topic, replyTo, mime, width, height, mediaLen, sha256: hash, caption }) {
  const t = checkTopic(topic), cap = checkCaption(caption), m = mimeCode(mime);
  checkDims(width, height);
  if (!Number.isInteger(mediaLen) || mediaLen < 1 || mediaLen > MAX_MEDIA) throw new Error(`media must be 1..${MAX_MEDIA} bytes (got ${mediaLen})`);
  const h = Buffer.from(hash);
  if (h.length !== 32) throw new Error("sha256 must be 32 bytes");
  const f = Buffer.alloc(9);
  f.writeUInt8(m, 0); f.writeUInt16LE(width, 1); f.writeUInt16LE(height, 3); f.writeUInt32LE(mediaLen, 5);
  const cl = Buffer.alloc(2); cl.writeUInt16LE(cap.length);
  return Buffer.concat([Buffer.from([IX.BEGIN_MEDIA, t.length]), t, replyBytes(replyTo), f, h, cl, cap]);
}
// [5][offset u32][bytes]
function encodeWriteMedia({ offset, bytes }) {
  const b = Buffer.from(bytes);
  if (b.length < 1) throw new Error("chunk must be >= 1 byte");
  if (!Number.isInteger(offset) || offset < 0 || offset + b.length > MAX_MEDIA) throw new Error("chunk out of range");
  const o = Buffer.alloc(5); o[0] = IX.WRITE_MEDIA; o.writeUInt32LE(offset, 1);
  return Buffer.concat([o, b]);
}
const encodeFinalizeMedia = () => Buffer.from([IX.FINALIZE_MEDIA]);

// ---------- instruction builders (web3.js TransactionInstruction) ----------
function postIx({ poster, topic, index, text, replyTo }) {
  const board = boardPda(topic);
  return new w.TransactionInstruction({ programId: PROGRAM_ID, data: encodePost({ topic, text, replyTo }), keys: [
    { pubkey: pk(poster), isSigner: true, isWritable: true },
    { pubkey: board, isSigner: false, isWritable: true },
    { pubkey: postPda(board, index), isSigner: false, isWritable: true },
    { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false }] });
}
function shoutIx({ poster, topic, text, replyTo }) {
  return new w.TransactionInstruction({ programId: PROGRAM_ID, data: encodeShout({ topic, text, replyTo }), keys: [
    { pubkey: pk(poster), isSigner: true, isWritable: false },
    { pubkey: boardPda(topic), isSigner: false, isWritable: false }] });
}
function closePostIx({ author, post }) {
  return new w.TransactionInstruction({ programId: PROGRAM_ID, data: encodeClosePost(), keys: [
    { pubkey: pk(author), isSigner: true, isWritable: true },
    { pubkey: pk(post), isSigner: false, isWritable: true }] });
}
function setProfileIx({ author, name, bio }) {
  return new w.TransactionInstruction({ programId: PROGRAM_ID, data: encodeSetProfile({ name, bio }), keys: [
    { pubkey: pk(author), isSigner: true, isWritable: true },
    { pubkey: profilePda(author), isSigner: false, isWritable: true },
    { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false }] });
}

// accounts as Post: poster (signer, writable, pays), board (writable), post PDA for index (writable), system program
function beginMediaIx({ poster, topic, index, replyTo, mime, width, height, mediaLen, sha256: hash, caption }) {
  const board = boardPda(topic);
  return new w.TransactionInstruction({ programId: PROGRAM_ID, data: encodeBeginMedia({ topic, replyTo, mime, width, height, mediaLen, sha256: hash, caption }), keys: [
    { pubkey: pk(poster), isSigner: true, isWritable: true },
    { pubkey: board, isSigner: false, isWritable: true },
    { pubkey: postPda(board, index), isSigner: false, isWritable: true },
    { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false }] });
}
// accounts: author (signer; read-only in the ix, the tx fee payer makes it writable), media post (writable)
function writeMediaIx({ author, post, offset, bytes }) {
  return new w.TransactionInstruction({ programId: PROGRAM_ID, data: encodeWriteMedia({ offset, bytes }), keys: [
    { pubkey: pk(author), isSigner: true, isWritable: false },
    { pubkey: pk(post), isSigner: false, isWritable: true }] });
}
function finalizeMediaIx({ author, post }) {
  return new w.TransactionInstruction({ programId: PROGRAM_ID, data: encodeFinalizeMedia(), keys: [
    { pubkey: pk(author), isSigner: true, isWritable: false },
    { pubkey: pk(post), isSigner: false, isWritable: true }] });
}

// ---------- account decoders (return null if not a valid account of that type) ----------
// Length fields are bound-checked against the v1 limits (not just trusted from program invariants), so a
// malformed buffer never yields a topic/name/bio sliced out of the neighbouring fields.
const b58 = (d, a, b) => new w.PublicKey(d.subarray(a, b)).toBase58();
const i64 = (d, o) => Number(d.readBigInt64LE(o));
function decodeBoard(data) {
  const d = data && Buffer.from(data);
  if (!d || d.length !== BOARD_SIZE || !d.subarray(0, 8).equals(DISC.board)) return null;
  const tl = d[9];
  if (tl < 1 || tl > MAX_TOPIC) return null;
  const topic = d.subarray(10, 10 + tl).toString("utf8");
  if (!TOPIC_RE.test(topic)) return null;
  return { bump: d[8], topic, postCount: Number(d.readBigUInt64LE(42)),
    shoutCount: Number(d.readBigUInt64LE(50)), creator: b58(d, 58, 90), createdAt: i64(d, 90), lastPostAt: i64(d, 98),
    lastPostIndex: Number(d.readBigUInt64LE(106)) };
}
function decodePost(data) {
  const d = data && Buffer.from(data);
  if (!d || d.length < POST_HEADER || !d.subarray(0, 8).equals(DISC.post)) return null;
  const textLen = d.readUInt16LE(106);
  if (textLen < 1 || textLen > MAX_TEXT || d.length !== POST_HEADER + textLen) return null;
  const reply = d.readBigUInt64LE(98);
  const textBytes = d.subarray(POST_HEADER, POST_HEADER + textLen);
  return { kind: "text", bump: d[8], version: d[9], board: b58(d, 10, 42), index: Number(d.readBigUInt64LE(42)), author: b58(d, 50, 82),
    createdAt: i64(d, 82), slot: Number(d.readBigUInt64LE(90)), replyTo: reply === NO_REPLY ? null : Number(reply),
    textLen, text: textBytes.toString("utf8"), textBytes };
}
// Photo post (CBMEDIA1). Every length field is bound-checked; returns null for anything malformed.
// displayable === (state complete && sha256(media) === committed hash): only then show the image.
function decodeMedia(data) {
  const d = data && Buffer.from(data);
  if (!d || d.length < MEDIA_HEADER || !d.subarray(0, 8).equals(DISC.media)) return null;
  const state = d[106], mimeC = d[107], width = d.readUInt16LE(108), height = d.readUInt16LE(110);
  const mediaLen = d.readUInt32LE(112), captionLen = d.readUInt16LE(148);
  if (state > 1 || !MIME[mimeC] || width < 1 || width > MAX_DIM || height < 1 || height > MAX_DIM) return null;
  if (mediaLen < 1 || mediaLen > MAX_MEDIA || captionLen > MAX_CAPTION || d.length !== MEDIA_HEADER + captionLen + mediaLen) return null;
  const reply = d.readBigUInt64LE(98);
  const captionBytes = Buffer.from(d.subarray(MEDIA_HEADER, MEDIA_HEADER + captionLen));
  const media = Buffer.from(d.subarray(MEDIA_HEADER + captionLen, MEDIA_HEADER + captionLen + mediaLen));
  const hash = Buffer.from(d.subarray(116, 148));
  const hashOk = sha256(media).equals(hash);
  const complete = state === MEDIA_STATE.COMPLETE;
  return { kind: "media", bump: d[8], version: d[9], board: b58(d, 10, 42), index: Number(d.readBigUInt64LE(42)), author: b58(d, 50, 82),
    createdAt: i64(d, 82), slot: Number(d.readBigUInt64LE(90)), replyTo: reply === NO_REPLY ? null : Number(reply),
    state, uploading: state === MEDIA_STATE.UPLOADING, complete, mimeCode: mimeC, mime: MIME[mimeC], width, height, mediaLen,
    sha256: hash.toString("hex"), captionLen, caption: captionBytes.toString("utf8"), captionBytes, media, completedAt: i64(d, 150),
    hashOk, displayable: complete && hashOk };
}
// text post or photo post (null for anything else)
const decodeAnyPost = (data) => decodePost(data) || decodeMedia(data);
function decodeProfile(data) {
  const d = data && Buffer.from(data);
  if (!d || d.length !== PROFILE_SIZE || !d.subarray(0, 8).equals(DISC.profile)) return null;
  const nl = d[9], bl = d[42];
  if (nl < 1 || nl > MAX_NAME || bl > MAX_BIO) return null;
  return { bump: d[8], name: d.subarray(10, 10 + nl).toString("utf8"), bio: d.subarray(43, 43 + bl).toString("utf8"),
    author: b58(d, 203, 235), createdAt: i64(d, 235), updatedAt: i64(d, 243) };
}
const owned = (info) => info && info.owner.equals(PROGRAM_ID);

// ---------- encrypted texts (the web app's rooms and direct messages, app/assets/cbcrypto.js) ----------
// They are ordinary text posts: a known prefix, then a non-empty base64url body (the same rule as cbcrypto.isEnvelope).
// The SDK holds no keys and never decrypts. Readers show envelopeLabel() instead of the base64.
//   room ........ cbx1:   encrypted room post or shout
//   dm2, dmkey2 . cbd2:, cbdk2:  quantum-safe message (X-Wing: ML-KEM-768 + X25519) and the signed messaging key a burner
//                 publishes on /dm-keys when it turns messages on
//   other ....... any other "cb" + letters + version digits + ":" + base64url text: an encrypted text in a format the
//                 web app does not read. It is labelled, never printed, so it is not a wall of base64 here either.
const ENVELOPE_PREFIX = { room: "cbx1:", dm2: "cbd2:", dmkey2: "cbdk2:" };
const ENVELOPE_BODY_RE = /^[A-Za-z0-9_-]+$/;
const OTHER_ENVELOPE_RE = /^cb[a-z]*\d+:[A-Za-z0-9_-]+$/;
const ENVELOPE_KINDS = ["dmkey2", "dm2", "room"];   // cbcrypto's order (no prefix is the start of another)
// "room" | "dm2" | "dmkey2" | "other" | null (plain text). The three known kinds are exactly cbcrypto.isEnvelope;
// "other" is a text of the envelope shape whose prefix is none of them.
function envelopeKind(text) {
  if (typeof text !== "string" || text.length > MAX_TEXT) return null;
  const kind = ENVELOPE_KINDS.find((k) => text.startsWith(ENVELOPE_PREFIX[k]));
  if (kind) return ENVELOPE_BODY_RE.test(text.slice(ENVELOPE_PREFIX[kind].length)) ? kind : null;
  return OTHER_ENVELOPE_RE.test(text) ? "other" : null;
}
const ENVELOPE_LABEL = {
  dm2: "Quantum-safe message", dmkey2: "Quantum-safe messaging key",
  other: "Encrypted (other format)",
};
// A short placeholder for an envelope ("Encrypted room post", "Quantum-safe message", "Encrypted (other format)", …),
// or null for plain text.
function envelopeLabel(text, where = "post") {
  const kind = envelopeKind(text);
  if (kind === "room") return where === "shout" ? "Encrypted room shout" : "Encrypted room post";
  return kind ? ENVELOPE_LABEL[kind] : null;
}

// ---------- reads ----------
async function fetchBoard(conn, topic, commitment = "confirmed") {
  const address = boardPda(topic);
  const info = await conn.getAccountInfo(address, commitment);
  const b = owned(info) ? decodeBoard(info.data) : null;
  return b ? { address: address.toBase58(), lamports: info.lamports, ...b } : null;
}
async function getMultiple(conn, keys, commitment) {
  const out = [];
  for (let i = 0; i < keys.length; i += 100) out.push(...(await conn.getMultipleAccountsInfo(keys.slice(i, i + 100), commitment)));
  return out;
}
// Newest first. from = highest index to read (default board.postCount-1), count = how many indices to scan.
// Each entry is a text post (kind "text", v1 fields) or a photo post (kind "media", see decodeMedia);
// includeClosed adds {index, closed: true} for empty indices.
async function fetchPosts(conn, topic, { from, count = 20, includeClosed = false, commitment = "confirmed", board } = {}) {
  board = board || (await fetchBoard(conn, topic, commitment));
  if (!board || board.postCount === 0) return [];
  const top = Math.min(from === undefined || from === null ? board.postCount - 1 : Number(from), board.postCount - 1);
  const idx = [];
  for (let i = top; i >= 0 && idx.length < count; i--) idx.push(i);
  const keys = idx.map((i) => postPda(board.address, i));
  const infos = await getMultiple(conn, keys, commitment);
  const posts = [];
  infos.forEach((info, k) => {
    const p = owned(info) ? decodeAnyPost(info.data) : null;
    if (p) posts.push({ address: keys[k].toBase58(), topic, lamports: info.lamports, ...p });
    else if (includeClosed) posts.push({ address: keys[k].toBase58(), topic, index: idx[k], closed: true });
  });
  return posts;
}
async function fetchPost(conn, topic, index, commitment = "confirmed") {
  const address = postPda(boardPda(topic), index);
  const info = await conn.getAccountInfo(address, commitment);
  const p = owned(info) ? decodeAnyPost(info.data) : null;
  return p ? { address: address.toBase58(), topic, lamports: info.lamports, ...p } : null;
}
// returns { [authorBase58]: profile | null }
async function fetchProfiles(conn, authors, commitment = "confirmed") {
  const uniq = [...new Set(authors.map((a) => pk(a).toBase58()))];
  const infos = await getMultiple(conn, uniq.map(profilePda), commitment);
  const out = {};
  uniq.forEach((a, i) => { const p = owned(infos[i]) ? decodeProfile(infos[i].data) : null; out[a] = p && p.author === a ? p : null; });
  return out;
}

// ---------- profile photos (no program change: a photo post on the address's own photo board) ----------
// Topic T(A) = "p" + base32lower(SHA-256(utf8("chaincom/photo/v1") || A's 32 public-key bytes)).slice(0, 31): 32 chars,
// PHOTO_TOPIC_RE. It never matches a room topic (/^r[a-z2-7]{31}$/), dm-inbox or dm-keys.
// A's profile photo is the NEWEST VALID photo post on T(A) AUTHORED BY A (anyone can post on T(A); those never count).
// Valid = owned by the program, decodes as CBMEDIA1, its board field is boardPda(T(A)), its index field is n and its
// address is postPda(board, n), author A, state complete, sha256(media) = the committed hash, mime webp/jpeg/png,
// width and height <= readMaxSide, mediaLen <= readMaxBytes. (The web app also runs its image check; the SDK does not.)
// Writers: square, <= writeSide px, <= writeBytes, no caption, no reply, one transaction; then close the older ones.
const PHOTO_TOPIC_LABEL = "chaincom/photo/v1";
const PHOTO_TOPIC_RE = /^p[a-z2-7]{31}$/;
const PHOTO_LIMITS = Object.freeze({ readMaxSide: 128, readMaxBytes: 2048, writeSide: 64, writeBytes: 800, scan: 4 });
const PHOTO_MIMES = new Set(["image/webp", "image/jpeg", "image/png"]);
const B32 = "abcdefghijklmnopqrstuvwxyz234567";
// RFC 4648 base32, lowercase, no padding, MSB-first (the same encoder as the web app's cbcrypto b32Encode)
function b32Encode(bytes) {
  let out = "", acc = 0, bits = 0;
  for (let i = 0; i < bytes.length; i++) {
    acc = (acc << 8) | bytes[i]; bits += 8;
    while (bits >= 5) { bits -= 5; out += B32[(acc >> bits) & 31]; }
    acc &= (1 << bits) - 1;
  }
  if (bits > 0) out += B32[(acc << (5 - bits)) & 31];
  return out;
}
const photoTopic = (address) => "p" + b32Encode(sha256(Buffer.concat([Buffer.from(PHOTO_TOPIC_LABEL, "utf8"), pk(address).toBuffer()]))).slice(0, 31);
const isPhotoTopic = (t) => typeof t === "string" && PHOTO_TOPIC_RE.test(t);
const photoBoardPda = (address) => boardPda(photoTopic(address));
// The reader rules for one candidate account at index n on A's photo board; returns the decoded post or null.
function validPhoto(info, { postAddress, board, index, author }) {
  if (!owned(info)) return null;
  const m = decodeMedia(info.data);
  if (!m || m.board !== board || m.index !== index || m.author !== author || !m.complete || !m.hashOk) return null;
  if (postPda(board, index).toBase58() !== postAddress) return null;
  if (!PHOTO_MIMES.has(m.mime) || m.width > PHOTO_LIMITS.readMaxSide || m.height > PHOTO_LIMITS.readMaxSide || m.mediaLen > PHOTO_LIMITS.readMaxBytes) return null;
  return m;
}
const photoInfo = (m, postAddress, topic, lamports) => ({ post: postAddress, index: m.index, topic, mime: m.mime, width: m.width, height: m.height,
  mediaLen: m.mediaLen, sha256: m.sha256, bytes: m.media, author: m.author, createdAt: m.createdAt, lamports });
// Every photo post (CBMEDIA1) on `board` written by `author`, through getProgramAccounts (memcmp on the discriminator,
// the board field and the author field). Returns [{address, info}].
async function photoAccountsBy(conn, board, author, commitment = "confirmed") {
  const res = await conn.getProgramAccounts(PROGRAM_ID, { commitment, filters: [
    { memcmp: { offset: 0, bytes: B58.encode(DISC.media) } },
    { memcmp: { offset: 10, bytes: pk(board).toBase58() } },
    { memcmp: { offset: 50, bytes: pk(author).toBase58() } }] });
  return res.map((r) => ({ address: r.pubkey.toBase58(), info: r.account }));
}
// Profile photos of many addresses at once (lookup: boards, then the newest `scan` posts of each, then a
// getProgramAccounts fallback only for a board with more than `scan` posts where none of those passed).
// Returns Map(address base58 -> {post, index, topic, mime, width, height, mediaLen, sha256, bytes, author, createdAt,
// lamports} | null). Inputs that are not addresses map to null under their own string.
async function fetchProfilePhotos(conn, addresses, { scan = PHOTO_LIMITS.scan, commitment = "confirmed" } = {}) {
  const out = new Map(), uniq = [];
  for (const a of addresses || []) {
    let s;
    try { s = pk(a).toBase58(); } catch (_) { out.set(String(a), null); continue; }
    if (!out.has(s)) { out.set(s, null); uniq.push(s); }
  }
  if (!uniq.length) return out;
  scan = Math.max(1, Math.floor(Number(scan) || PHOTO_LIMITS.scan));
  const topics = uniq.map(photoTopic), boards = topics.map((t) => boardPda(t));
  const binfos = await getMultiple(conn, boards, commitment);
  const cands = [], keys = [], deep = [];
  uniq.forEach((a, i) => {
    const b = owned(binfos[i]) ? decodeBoard(binfos[i].data) : null;
    if (!b || b.topic !== topics[i] || b.postCount < 1) return;
    const board = boards[i].toBase58();
    const job = { a, i, board, postCount: b.postCount, from: keys.length };
    for (let n = b.postCount - 1; n >= Math.max(0, b.postCount - scan); n--) { const k = postPda(board, n); cands.push({ job, n, k: k.toBase58() }); keys.push(k); }
    job.to = keys.length;
    deep.push(job);
  });
  const pinfos = keys.length ? await getMultiple(conn, keys, commitment) : [];
  for (const job of deep) {
    let hit = null;
    for (let j = job.from; j < job.to && !hit; j++) {   // newest first
      const c = cands[j], m = validPhoto(pinfos[j], { postAddress: c.k, board: job.board, index: c.n, author: job.a });
      if (m) hit = photoInfo(m, c.k, topics[job.i], pinfos[j].lamports);
    }
    if (!hit && job.postCount > scan) {
      // someone may have flooded T(A) with their own posts: find A's own ones directly, take the highest valid index
      // (a provider without getProgramAccounts, or a refused call, means no photo here, as on the site)
      let best = null, mine = [];
      try { mine = await photoAccountsBy(conn, job.board, job.a, commitment); } catch (_) { mine = []; }
      for (const { address, info } of mine) {
        let idx;
        try { idx = Number(Buffer.from(info.data).readBigUInt64LE(42)); } catch (_) { continue; }
        if (best && idx <= best.m.index) continue;
        const m = validPhoto(info, { postAddress: address, board: job.board, index: idx, author: job.a });
        if (m) best = { m, address, lamports: info.lamports };
      }
      if (best) hit = photoInfo(best.m, best.address, topics[job.i], best.lamports);
    }
    out.set(job.a, hit);
  }
  return out;
}
// Every photo post the address wrote on its own photo board (complete or not, valid or not), newest first:
// [{post, index, topic, lamports, complete, displayable, mime, width, height, mediaLen, sha256, createdAt}].
async function listOwnPhotos(conn, address, { commitment = "confirmed" } = {}) {
  const a = pk(address).toBase58(), topic = photoTopic(a), board = boardPda(topic).toBase58();
  const binfo = await conn.getAccountInfo(pk(board), commitment);
  if (!owned(binfo) || !decodeBoard(binfo.data)) return [];
  const list = [];
  for (const { address: post, info } of await photoAccountsBy(conn, board, a, commitment)) {
    if (!owned(info)) continue;
    const m = decodeMedia(info.data);
    if (!m || m.board !== board || m.author !== a || postPda(board, m.index).toBase58() !== post) continue;
    list.push({ post, index: m.index, topic, lamports: info.lamports, complete: m.complete, displayable: m.displayable, mime: m.mime,
      width: m.width, height: m.height, mediaLen: m.mediaLen, sha256: m.sha256, createdAt: m.createdAt });
  }
  return list.sort((x, y) => y.index - x.index);
}
// Close own posts (ClosePost) packed into as few legacy transactions as fit, in the order given. posts: [{post, index,
// lamports}]. Returns {closed: [{post, index, refundLamports, signature}], signatures, refundLamports}. When a later
// transaction fails, the error carries what the earlier ones closed (e.closed, e.signatures, e.refundLamports).
async function closePostsPacked(conn, signer, posts, opts = {}) {
  const groups = [], probe = { blockhash: w.PublicKey.default.toBase58() };
  let cur = [];
  for (const p of posts) {
    const next = [...cur, p];
    let size;   // web3.js refuses to serialize a legacy tx over 1232 B: that also means "does not fit"
    try { size = buildLegacy(signer, next.map((x) => closePostIx({ author: signer.publicKey, post: x.post })), probe).size; } catch (_) { size = Infinity; }
    if (size > LEGACY_TX_LIMIT && cur.length) { groups.push(cur); cur = [p]; } else cur = next;
  }
  if (cur.length) groups.push(cur);
  const closed = [], signatures = [], refund = () => closed.reduce((s, x) => s + (x.refundLamports || 0), 0);
  for (const g of groups) {
    let r;
    try { r = await sendIxs(conn, signer, g.map((x) => closePostIx({ author: signer.publicKey, post: x.post })), { ...opts, legacyOnly: true }); }
    catch (e) { e.closed = closed.slice(); e.signatures = signatures.slice(); e.refundLamports = refund(); throw e; }
    signatures.push(r.signature);
    for (const x of g) closed.push({ post: x.post, index: x.index, refundLamports: x.lamports, signature: r.signature });
  }
  return { closed, signatures, refundLamports: refund() };
}
// Set the signer's profile photo: one photo post on T(me) (Begin + Write(all) + Finalize in one transaction), then
// close the signer's older photo posts there. The photo must pass the reader rules (webp/jpeg/png, <= readMaxSide px,
// <= readMaxBytes); the site and CLI send a square <= writeSide px, <= writeBytes.
// Returns {post, index, topic, board, boardCreated, path, mediaLen, sha256, signatures (upload + closes),
// uploadSignatures, closed: [{post, index, refundLamports, signature}], refundLamports, closeError?, unclosed?}. When
// closing fails, the new photo is still set: closeError says why and unclosed lists the older posts left open
// ([{post, index}]; only the newest photo counts, and the next set closes them).
async function setProfilePhoto(conn, signer, { bytes, mime = "image/webp", width, height, onProgress, ...opts } = {}) {
  const media = Buffer.from(bytes || []);
  if (!PHOTO_MIMES.has(String(mime).toLowerCase())) throw new Error(`a profile photo must be image/webp, image/jpeg or image/png (got ${JSON.stringify(mime)})`);
  if (!Number.isInteger(width) || !Number.isInteger(height) || width < 1 || height < 1 || width > PHOTO_LIMITS.readMaxSide || height > PHOTO_LIMITS.readMaxSide)
    throw new Error(`a profile photo must be 1..${PHOTO_LIMITS.readMaxSide} px on each side (got ${width}x${height})`);
  if (media.length < 1 || media.length > PHOTO_LIMITS.readMaxBytes) throw new Error(`a profile photo must be 1..${PHOTO_LIMITS.readMaxBytes} bytes (got ${media.length})`);
  const me = signer.publicKey.toBase58(), topic = photoTopic(me);
  const r = await postMedia(conn, signer, { ...opts, topic, bytes: media, mime, width, height, caption: "", replyTo: null, forceChunked: false, onProgress });
  const res = { post: r.post, index: r.index, topic, board: r.board, boardCreated: r.boardCreated, path: r.path, txCount: r.txCount, version: r.version,
    mediaLen: r.mediaLen, sha256: r.sha256, signature: r.signature, uploadSignatures: [...r.signatures], signatures: [...r.signatures], closed: [], refundLamports: 0 };
  let older = null;
  try {
    older = (await listOwnPhotos(conn, me)).filter((p) => p.index < r.index);
    if (older.length) {
      const c = await closePostsPacked(conn, signer, older, opts);
      res.closed = c.closed; res.refundLamports = c.refundLamports; res.signatures.push(...c.signatures);
    }
  } catch (e) {   // the new photo is set; what was closed before the failure is reported, the rest stays open
    res.closeError = e.message;
    if (Array.isArray(e.closed)) { res.closed = e.closed; res.refundLamports = e.refundLamports || 0; res.signatures.push(...(e.signatures || [])); }
    if (older) { const done = new Set(res.closed.map((c) => c.post)); res.unclosed = older.filter((p) => !done.has(p.post)).map((p) => ({ post: p.post, index: p.index })); }
  }
  return res;
}
// Close every photo post the signer wrote on its own photo board, oldest first (a failure part way through leaves the
// newest photo in place, never an older one back on show). Returns {topic, closed, signatures, refundLamports}; a failed
// transaction throws with e.topic, e.total (photo posts found) and what was closed before it (e.closed, e.signatures,
// e.refundLamports).
async function removeProfilePhoto(conn, signer, opts = {}) {
  const topic = photoTopic(signer.publicKey), own = await listOwnPhotos(conn, signer.publicKey);
  if (!own.length) return { topic, closed: [], signatures: [], refundLamports: 0 };
  try { return { topic, ...(await closePostsPacked(conn, signer, own.slice().reverse(), opts)) }; }
  catch (e) { e.topic = topic; e.total = own.length; throw e; }
}

// ---------- logs ----------
const LOG = "Program log: ";
const HDR_POST = /^chainboard:post ([a-z0-9_-]{1,32}) #(\d+) reply=(\d+|-)$/;
const HDR_SHOUT = /^chainboard:shout ([a-z0-9_-]{1,32}) reply=(\d+|-)$/;
const HDR_CLOSE = /^chainboard:close #(\d+)$/;
const HDR_MEDIA = /^chainboard:media ([a-z0-9_-]{1,32}) #(\d+) reply=(\d+|-) (image\/(?:webp|jpeg|png|avif|gif)) (\d+)x(\d+) (\d+)B$/;
const HDR_MEDIA_DONE = /^chainboard:media-done #(\d+)$/;
const DATA = "Program data: ";
const CHUNK_TAG = Buffer.from("cbchunk");
// All chainboard events in a tx's logMessages, only counting "Program log:" / "Program data:" lines emitted while
// CHAINBOARD is the executing program (other programs cannot spoof events).
// Events: post | shout {topic,index,reply,author,text} · close {index} · profile {name}
//   media {topic,index,reply,mime,width,height,mediaLen,author,caption} · media-done {index}
//   chunk {index,offset,length,bytes(Buffer)} (from WriteMedia's sol_log_data)
function parseAllLogs(logs, programId = PROGRAM_ID) { return parseLogEvents(logs, programId, null); }
// srcs (optional array): srcs[i] = {top, inner} = the logged invocation that emitted event i: top = n-th "invoke [1]"
// line, inner = n-th deeper "invoke [k]" line under it (null for the top-level one). srcs.calls = {tops: [program per
// top-level invocation], inners: [[program per inner invocation] per top]} lets watch() align them with the tx's
// instructions by program id. Used by watch({topic}).
function parseLogEvents(logs, programId, srcs) {
  const pid = pk(programId).toBase58(), stack = [], frames = [], out = [];
  let cur = null, top = -1, inner = -1;
  const calls = { tops: [], inners: [] };
  if (srcs) srcs.calls = calls;
  const emit = (ev) => { if (srcs) srcs.push(frames.length ? { ...frames[frames.length - 1] } : null); out.push(ev); };
  for (const l of logs || []) {
    if (l.startsWith(LOG)) {
      if (stack[stack.length - 1] !== pid) continue;
      const s = l.slice(LOG.length);
      if (cur && cur.need === "author") { cur.author = s; cur.need = cur.kind === "media" ? "caption" : "text"; continue; }
      if (cur && cur.need === "text") { cur.text = s; delete cur.need; emit(cur); cur = null; continue; }
      if (cur && cur.need === "caption") { cur.caption = s; delete cur.need; emit(cur); cur = null; continue; }
      if (cur && cur.need === "name") { cur.name = s; delete cur.need; emit(cur); cur = null; continue; }
      let m;
      const rep = (r) => (r === "-" ? null : Number(r));
      if ((m = HDR_POST.exec(s))) cur = { kind: "post", topic: m[1], index: Number(m[2]), reply: rep(m[3]), need: "author" };
      else if ((m = HDR_SHOUT.exec(s))) cur = { kind: "shout", topic: m[1], index: null, reply: rep(m[2]), need: "author" };
      else if ((m = HDR_MEDIA.exec(s))) cur = { kind: "media", topic: m[1], index: Number(m[2]), reply: rep(m[3]), mime: m[4],
        width: Number(m[5]), height: Number(m[6]), mediaLen: Number(m[7]), need: "author" };
      else if ((m = HDR_MEDIA_DONE.exec(s))) emit({ kind: "media-done", index: Number(m[1]) });
      else if ((m = HDR_CLOSE.exec(s))) emit({ kind: "close", index: Number(m[1]) });
      else if (s === "chainboard:profile") cur = { kind: "profile", need: "name" };
      continue;
    }
    if (l.startsWith(DATA)) {
      if (stack[stack.length - 1] !== pid) continue;
      cur = null;
      const f = l.slice(DATA.length).split(" ");
      if (f.length !== 2) continue;
      const tag = Buffer.from(f[0], "base64");
      if (tag.length !== 19 || !tag.subarray(0, 7).equals(CHUNK_TAG)) continue;
      const bytes = Buffer.from(f[1], "base64");
      emit({ kind: "chunk", index: Number(tag.readBigUInt64LE(7)), offset: tag.readUInt32LE(15), length: bytes.length, bytes });
      continue;
    }
    let m;
    if ((m = /^Program (\S+) invoke \[(\d+)\]$/.exec(l))) {
      if (m[2] === "1") { top++; inner = -1; frames.push({ top, inner: null }); calls.tops.push(m[1]); calls.inners.push([]); }
      else { frames.push({ top, inner: ++inner }); if (top >= 0) calls.inners[top].push(m[1]); }
      stack.push(m[1]); cur = null;
    }
    else if ((m = /^Program (\S+) (success|failed)/.exec(l))) { if (stack[stack.length - 1] === m[1]) { stack.pop(); frames.pop(); } cur = null; }
  }
  return out;
}
// First chainboard event: {kind, topic, index, author, text, reply} (profile: {kind,name}; close: {kind,index}) or null.
const parseLogs = (logs, programId) => parseAllLogs(logs, programId)[0] || null;

// ---------- errors ----------
function customErrorCode(e) {
  const err = e && (e.txErr || e.err || e);
  try {
    const ie = err && err.InstructionError;
    if (ie && ie[1] && typeof ie[1].Custom === "number") return ie[1].Custom;
  } catch (_) {}
  const text = [e && e.message, ...((e && (e.logs || e.transactionLogs)) || [])].join("\n");
  const m = /custom program error: 0x([0-9a-f]+)/i.exec(text);
  return m ? parseInt(m[1], 16) : null;
}

// ---------- transaction plumbing (no websockets: polls signature status) ----------
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// Preflight runs at "processed" (same commitment post() reads board.post_count at), so an index race is
// normally caught in free simulation (error 5) instead of failing on-chain and costing the fee.
async function sendWire(conn, wire, signature, lastValidBlockHeight, { skipPreflight = false, preflightCommitment = "processed" } = {}) {
  const raw = Buffer.from(wire);
  try {
    await conn.sendRawTransaction(raw, { skipPreflight, preflightCommitment, maxRetries: 0 });
  } catch (e) {
    let logs = e.logs;
    try { if (!logs && e.getLogs) logs = await e.getLogs(conn); } catch (_) {}
    const err = new Error(e.message); err.logs = logs || []; err.signature = signature; err.code = customErrorCode({ message: e.message, logs: err.logs });
    throw err;
  }
  let n = 0;
  for (;;) {
    const s = (await conn.getSignatureStatuses([signature])).value[0];
    if (s && (s.confirmationStatus === "confirmed" || s.confirmationStatus === "finalized")) {
      if (s.err) { const err = new Error("transaction failed " + JSON.stringify(s.err)); err.txErr = s.err; err.signature = signature; err.code = customErrorCode(err); throw err; }
      return signature;
    }
    if ((await conn.getBlockHeight("confirmed")) > lastValidBlockHeight) throw Object.assign(new Error("blockhash expired " + signature), { signature });
    if (++n % 4 === 0) conn.sendRawTransaction(raw, { skipPreflight: true, maxRetries: 0 }).catch(() => {});
    await sleep(700);
  }
}

let _kit;
const kit = () => (_kit = _kit || require("@solana/kit"));
const kitIx = (ix) => {
  const k = kit(), R = k.AccountRole;
  return { programAddress: k.address(ix.programId.toBase58()), data: new Uint8Array(ix.data),
    accounts: ix.keys.map((m) => ({ address: k.address(m.pubkey.toBase58()),
      role: m.isSigner ? (m.isWritable ? R.WRITABLE_SIGNER : R.READONLY_SIGNER) : (m.isWritable ? R.WRITABLE : R.READONLY) })) };
};
// Builds + signs a SIMD-0385 version-1 transaction (up to 4096 bytes). Returns {wire, signature, size}.
async function buildV1(signer, ixs, { blockhash, lastValidBlockHeight }, { computeUnitLimit, loadedAccountsDataSizeLimit = V1_LOADED_ACCOUNTS_DATA_SIZE_LIMIT } = {}) {
  const k = kit();
  const ks = await k.createKeyPairSignerFromBytes(signer.secretKey);
  const msg = k.pipe(k.createTransactionMessage({ version: 1 }),
    (m) => k.setTransactionMessageFeePayerSigner(ks, m),
    (m) => k.setTransactionMessageLifetimeUsingBlockhash({ blockhash, lastValidBlockHeight: BigInt(lastValidBlockHeight) }, m),
    (m) => k.setTransactionMessageConfig({ computeUnitLimit, loadedAccountsDataSizeLimit }, m),
    (m) => k.appendTransactionMessageInstructions(ixs.map(kitIx), m));
  const tx = await k.signTransactionMessageWithSigners(msg);
  const wire = k.getTransactionEncoder().encode(tx);
  return { wire, signature: k.getSignatureFromTransaction(tx), size: wire.length };
}
function buildLegacy(signer, ixs, { blockhash }) {
  const tx = new w.Transaction({ feePayer: signer.publicKey, recentBlockhash: blockhash }).add(...ixs);
  tx.sign(signer);
  const wire = tx.serialize();
  return { wire, signature: B58.encode(tx.signature), size: wire.length };
}
// CU budget for v1 txs. Measured worst case (non-ASCII UTF-8 validation ~15.2 CU/byte):
// post 3780 B of 2/3-byte chars = 61,781 CU; ASCII 3780 B = 11,192 CU. Formula keeps >15% margin.
const cuFor = (ix) => 20000 + 18 * ix.data.length;
// Largest text that fits in one tx: post data = 10+topic+text in a 5-address v1 tx (4096 B);
// shout always fits MAX_TEXT. (post on "general" => 3797 B)
const maxPostTextBytes = (topic) => Math.min(MAX_TEXT, 3804 - checkTopic(topic).length);
const maxShoutTextBytes = () => MAX_TEXT;
// Exact serialized size of the legacy tx the SDK builds for one Post / Shout (1 signature, fee payer = poster).
// Post: 5 keys (poster, board, post, system, program), 4 metas; Shout: 3 keys, 2 metas.
const compactU16Len = (n) => (n < 0x80 ? 1 : n < 0x4000 ? 2 : 3);
function legacyTxSize(kind, topic, textBytes) {
  if (kind !== "post" && kind !== "shout") throw new Error(`legacyTxSize: kind must be "post" or "shout"`);
  const dl = 10 + checkTopic(topic).length + textBytes;
  return (kind === "post" ? 268 : 202) + compactU16Len(dl) + dl;
}
function maxLegacyText(kind, topic) {
  let t = MAX_TEXT;
  while (t > 0 && legacyTxSize(kind, topic, t) > LEGACY_TX_LIMIT) t--;
  return t;
}
// Largest text that still goes out as a legacy tx (945 B for a Post on "general", 1011 B for a Shout).
const maxLegacyPostTextBytes = (topic) => maxLegacyText("post", topic);
const maxLegacyShoutTextBytes = (topic) => maxLegacyText("shout", topic);
// Legacy tx when it fits in 1232 bytes, else v1 (<= 4096 bytes). opts.forceV1 forces v1; opts.legacyOnly refuses
// (before sending) anything that does not fit a legacy tx.
async function sendIxs(conn, signer, ixs, opts = {}) {
  const bh = await conn.getLatestBlockhash("confirmed");
  let built = null, version = "legacy";
  if (!opts.forceV1) {
    try { built = buildLegacy(signer, ixs, bh); } catch (_) { built = null; }
    if (built && built.size > LEGACY_TX_LIMIT) built = null;
    if (!built && opts.legacyOnly) throw new Error(`legacy transaction too large (> ${LEGACY_TX_LIMIT} bytes)`);
  }
  if (!built) {
    version = 1;
    built = await buildV1(signer, ixs, bh, { computeUnitLimit: opts.computeUnitLimit || Math.min(1400000, ixs.reduce((a, ix) => a + cuFor(ix), 0)) });
    if (built.size > V1_TX_LIMIT) throw new Error(`transaction too large: ${built.size} > ${V1_TX_LIMIT} bytes (shorten the text)`);
  }
  const signature = await sendWire(conn, built.wire, built.signature, bh.lastValidBlockHeight, opts);
  return { signature, version, txSize: built.size };
}

// ---------- high-level actions (signer = web3.js Keypair) ----------
async function post(conn, signer, { topic = "general", text, replyTo = null, maxRetries = 6, ...opts } = {}) {
  const tb = checkText(text);
  if (tb.length > maxPostTextBytes(topic)) throw new Error(`post text too long for one transaction on topic "${topic}": ${tb.length} > ${maxPostTextBytes(topic)} bytes`);
  const board = boardPda(topic);
  let lastErr;
  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    const b = await fetchBoard(conn, topic, "processed");
    const index = b ? b.postCount : 0;
    const ix = postIx({ poster: signer.publicKey, topic, index, text, replyTo });
    try {
      const r = await sendIxs(conn, signer, [ix], opts);
      return { ...r, topic, index, board: board.toBase58(), post: postPda(board, index).toBase58(), boardCreated: !b, attempts: attempt + 1 };
    } catch (e) {
      lastErr = e;
      if (e.code !== 5) throw e; // 5 = BadPostPda: index raced (someone else took post_count) -> refetch + retry
      await sleep(400 + Math.floor(Math.random() * 600));
    }
  }
  throw lastErr;
}
async function shout(conn, signer, { topic = "general", text, replyTo = null, ...opts } = {}) {
  const r = await sendIxs(conn, signer, [shoutIx({ poster: signer.publicKey, topic, text, replyTo })], opts);
  return { ...r, topic, board: boardPda(topic).toBase58() };
}
// {topic, index} or {post: address}
async function closePost(conn, signer, { topic = "general", index, post: postAddr, ...opts } = {}) {
  const post = postAddr ? pk(postAddr) : postPda(boardPda(topic), index);
  const info = await conn.getAccountInfo(post, "confirmed");
  const p = owned(info) ? decodeAnyPost(info.data) : null;
  if (!p) throw new Error("no such post " + post.toBase58());
  if (p.author !== signer.publicKey.toBase58()) throw new Error("not the author of " + post.toBase58());
  const r = await sendIxs(conn, signer, [closePostIx({ author: signer.publicKey, post })], opts);
  return { ...r, post: post.toBase58(), index: p.index, kind: p.kind, refundLamports: info.lamports };
}
async function setProfile(conn, signer, { name, bio = "", ...opts } = {}) {
  const r = await sendIxs(conn, signer, [setProfileIx({ author: signer.publicKey, name, bio })], opts);
  return { ...r, profile: profilePda(signer.publicKey).toBase58() };
}

// ---------- photo posts: exact tx sizes, planning, upload, resume ----------
const beginDataLen = (topic, captionBytes) => 53 + checkTopic(topic).length + captionBytes;
// Exact serialized size of the legacy txs the SDK (and frontends) build for photo posts (1 signature, fee payer = author).
// kind: "begin" (5 keys like Post) | "write" | "write+finalize" | "finalize" (3 keys: author, post, program)
function legacyMediaTxSize(kind, { topic = "general", captionBytes = 0, chunkBytes = 0 } = {}) {
  if (kind === "begin") { const dl = beginDataLen(topic, captionBytes); return 268 + compactU16Len(dl) + dl; }
  if (kind === "finalize") return 204;
  const dl = 5 + chunkBytes;
  if (kind === "write") return 202 + compactU16Len(dl) + dl;
  if (kind === "write+finalize") return 208 + compactU16Len(dl) + dl;
  throw new Error(`legacyMediaTxSize: unknown kind ${kind}`);
}
// reserve = bytes kept free in every planned legacy tx for wallets that append instructions (e.g. 52 B for
// SetComputeUnitLimit + SetComputeUnitPrice). Integer 0..MAX_MEDIA_RESERVE: the largest value that still leaves a
// 1-byte Write+Finalize (1232 - 215 = 1017). Anything else (negative, NaN, fractional, too big) throws.
const MAX_MEDIA_RESERVE = LEGACY_TX_LIMIT - legacyMediaTxSize("write+finalize", { chunkBytes: 1 });
function checkReserve(reserve) {
  if (!Number.isInteger(reserve) || reserve < 0 || reserve > MAX_MEDIA_RESERVE) throw new Error(`reserve must be an integer 0..${MAX_MEDIA_RESERVE} bytes, got ${String(reserve)}`);
  return reserve;
}
function checkCaptionBytes(captionBytes) {
  if (!Number.isInteger(captionBytes) || captionBytes < 0 || captionBytes > MAX_CAPTION) throw new Error(`caption must be an integer 0..${MAX_CAPTION} bytes, got ${String(captionBytes)}`);
  return captionBytes;
}
// Largest chunk per legacy WriteMedia tx (1023 B; 1017 B when Finalize rides along), always >= 1 for a valid reserve.
function maxLegacyWriteChunk(reserve = 0, withFinalize = false) {
  checkReserve(reserve);
  let n = MAX_MEDIA;
  while (n > 0 && legacyMediaTxSize(withFinalize ? "write+finalize" : "write", { chunkBytes: n }) > LEGACY_TX_LIMIT - reserve) n--;
  return n;
}
// v1 (SIMD-0385) [Begin, Write(all at offset 0), Finalize]: 294 + sum(ix data) = 353 + topic + caption + media
const v1FastMediaTxSize = (topic, captionBytes, mediaLen) => 294 + beginDataLen(topic, captionBytes) + (5 + mediaLen) + 1;
const maxFastMediaBytes = (topic, captionBytes = 0) => Math.max(0, Math.min(MAX_MEDIA, V1_TX_LIMIT - v1FastMediaTxSize(topic, captionBytes, 0)));
// CU limit for the v1 fast path. Measured on solana-test-validator 4.4.1 (devnet numbers in tests/test-media.js output):
//   Begin    ~3.3k (existing board, empty caption) .. ~6.5k (280 B CJK/emoji caption: UTF-8 check ~11 CU/byte), +~3k if it
//            creates the board; Write ~505 + 1.0 CU/byte (sol_log_data); Finalize ~527 + 0.5 CU/byte (sha256).
//   fast path 3686 B media + 40 B caption = 10,284 CU. Limit = 30,000 + 30/caption byte + 3/media byte (>= 2x worst case).
const mediaFastCu = (captionBytes, mediaLen) => 30000 + 30 * captionBytes + 3 * mediaLen;

// Transaction plan shared by SDK, CLI and frontends.
//   path "v1-single":      [{kind:"begin+write+finalize", version:1}]                       (local keypair only)
//   path "legacy-chunked": begin (confirm) -> writes (any order, in parallel) -> confirm all -> final
//                          final = "write+finalize" (carries the last chunk) or "finalize"
// Browser wallets sign legacy txs only => always forceChunked.
function planMediaUpload({ topic = "general", mediaLen, captionBytes = 0, forceChunked = false, reserve = 0 } = {}) {
  checkTopic(topic);
  if (!Number.isInteger(mediaLen) || mediaLen < 1 || mediaLen > MAX_MEDIA) throw new Error(`media must be 1..${MAX_MEDIA} bytes`);
  checkCaptionBytes(captionBytes); checkReserve(reserve);
  const fastSize = v1FastMediaTxSize(topic, captionBytes, mediaLen);
  if (!forceChunked && fastSize <= V1_TX_LIMIT)
    return { path: "v1-single", txCount: 1, txs: [{ kind: "begin+write+finalize", version: 1, size: fastSize, chunks: [{ offset: 0, length: mediaLen }], computeUnitLimit: mediaFastCu(captionBytes, mediaLen) }] };
  const beginSize = legacyMediaTxSize("begin", { topic, captionBytes });
  if (beginSize + reserve > LEGACY_TX_LIMIT) throw new Error(`legacy Begin tx is ${beginSize} B for this topic/caption, so reserve ${reserve} does not fit in ${LEGACY_TX_LIMIT} B (max reserve here ${LEGACY_TX_LIMIT - beginSize})`);
  const chunk = maxLegacyWriteChunk(reserve), chunkFin = maxLegacyWriteChunk(reserve, true);
  if (chunk < 1 || chunkFin < 1) throw new Error(`internal: no chunk fits with reserve ${reserve}`);
  const chunks = [];
  for (let o = 0; o < mediaLen; o += chunk) chunks.push({ offset: o, length: Math.min(chunk, mediaLen - o) });
  const txs = [{ kind: "begin", version: "legacy", size: legacyMediaTxSize("begin", { topic, captionBytes }), chunks: [] }];
  const last = chunks[chunks.length - 1];
  const carryLast = last.length <= chunkFin;
  for (const c of carryLast ? chunks.slice(0, -1) : chunks) txs.push({ kind: "write", version: "legacy", size: legacyMediaTxSize("write", { chunkBytes: c.length }), chunks: [c] });
  txs.push(carryLast ? { kind: "write+finalize", version: "legacy", size: legacyMediaTxSize("write+finalize", { chunkBytes: last.length }), chunks: [last] }
    : { kind: "finalize", version: "legacy", size: legacyMediaTxSize("finalize"), chunks: [] });
  // second safety net, against the fixed limit and against the reserve
  if (txs.some((t) => !(t.size <= LEGACY_TX_LIMIT) || !(t.size + reserve <= LEGACY_TX_LIMIT))) throw new Error("internal: planned legacy tx exceeds 1232 bytes");
  return { path: "legacy-chunked", txCount: txs.length, chunkSize: chunk, txs };
}

// Upload a photo post. bytes = encoded image (<= 9600 B, default target <= 5000 B); mime "image/webp" etc.
// Index race (error 5 on Begin) => refetch post_count and retry, like post(). onProgress({stage, ...}) is optional.
async function postMedia(conn, signer, { topic = "general", bytes, mime = "image/webp", width, height, caption = "", replyTo = null,
  forceChunked = false, maxRetries = 6, onProgress, ...opts } = {}) {
  const media = Buffer.from(bytes), cap = checkCaption(caption), hash = sha256(media);
  checkDims(width, height); mimeCode(mime);
  const plan = planMediaUpload({ topic, mediaLen: media.length, captionBytes: cap.length, forceChunked });
  const board = boardPda(topic);
  const prog = (o) => { try { onProgress && onProgress(o); } catch (_) {} };
  const sigs = [];
  let index, boardCreated, attempts = 0, lastErr;
  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    attempts = attempt + 1;
    const b = await fetchBoard(conn, topic, "processed");
    index = b ? b.postCount : 0; boardCreated = !b;
    const post = postPda(board, index);
    const begin = beginMediaIx({ poster: signer.publicKey, topic, index, replyTo, mime, width, height, mediaLen: media.length, sha256: hash, caption: cap });
    try {
      if (plan.path === "v1-single") {
        const ixs = [begin, writeMediaIx({ author: signer.publicKey, post, offset: 0, bytes: media }), finalizeMediaIx({ author: signer.publicKey, post })];
        const r = await sendIxs(conn, signer, ixs, { ...opts, forceV1: true, computeUnitLimit: plan.txs[0].computeUnitLimit });
        sigs.push(r.signature);
        prog({ stage: "done", index, signature: r.signature });
        return { topic, index, board: board.toBase58(), post: post.toBase58(), boardCreated, attempts, path: plan.path, plan, signatures: sigs, signature: r.signature, txCount: 1, version: r.version, txSize: r.txSize, mediaLen: media.length, sha256: hash.toString("hex") };
      }
      const r = await sendIxs(conn, signer, [begin], { ...opts, legacyOnly: true });
      sigs.push(r.signature);
      prog({ stage: "begin", index, signature: r.signature });
      break;
    } catch (e) {
      lastErr = e;
      if (e.code !== 5) throw e;
      await sleep(400 + Math.floor(Math.random() * 600));
      if (attempt === maxRetries) throw lastErr;
    }
  }
  const post = postPda(board, index);
  let rest;
  try { rest = await sendMediaChunks(conn, signer, { post, media, plan, onProgress: prog, ...opts }); }
  catch (e) { // Begin landed: the post exists in state uploading -> resumeMedia() / closePost() can finish or discard it
    Object.assign(e, { index, post: post.toBase58(), topic, signatures: sigs, resumable: true });
    throw e;
  }
  sigs.push(...rest.signatures);
  return { topic, index, board: board.toBase58(), post: post.toBase58(), boardCreated, attempts, path: plan.path, plan, signatures: sigs,
    signature: sigs[sigs.length - 1], txCount: sigs.length, version: "legacy", mediaLen: media.length, sha256: hash.toString("hex") };
}
// Legacy chunk phase: all plain write txs in parallel, wait for every confirmation, then the final tx.
// skipOffsets = Set of chunk offsets already on-chain (resume).
async function sendMediaChunks(conn, signer, { post, media, plan, onProgress, skipOffsets, concurrency = 6, ...opts }) {
  const author = signer.publicKey, signatures = [];
  const writes = plan.txs.filter((t) => t.kind === "write").map((t) => t.chunks[0]).filter((c) => !(skipOffsets && skipOffsets.has(c.offset)));
  let done = 0;
  for (let i = 0; i < writes.length; i += concurrency) {
    const batch = writes.slice(i, i + concurrency);
    const rs = await Promise.all(batch.map((c) => sendIxs(conn, signer, [writeMediaIx({ author, post, offset: c.offset, bytes: media.subarray(c.offset, c.offset + c.length) })], { ...opts, legacyOnly: true })));
    for (const r of rs) { signatures.push(r.signature); done++; onProgress && onProgress({ stage: "chunk", done, total: writes.length, signature: r.signature }); }
  }
  const fin = plan.txs[plan.txs.length - 1];
  const ixs = [];
  if (fin.kind === "write+finalize") {
    const c = fin.chunks[0];
    if (!(skipOffsets && skipOffsets.has(c.offset))) ixs.push(writeMediaIx({ author, post, offset: c.offset, bytes: media.subarray(c.offset, c.offset + c.length) }));
  }
  ixs.push(finalizeMediaIx({ author, post }));
  const r = await sendIxs(conn, signer, ixs, { ...opts, legacyOnly: true });
  signatures.push(r.signature);
  onProgress && onProgress({ stage: "done", signature: r.signature });
  return { signatures };
}
async function fetchMediaAt(conn, { topic = "general", index, post }) {
  const addr = post ? pk(post) : postPda(boardPda(topic), index);
  const info = await conn.getAccountInfo(addr, "confirmed");
  const m = owned(info) ? decodeMedia(info.data) : null;
  return { addr, info, m };
}
// Finish an interrupted upload from the original file bytes: checks length + committed sha256, rewrites only the chunks
// whose on-chain bytes differ, then finalizes. Returns {alreadyComplete} if the post is already complete.
async function resumeMedia(conn, signer, { topic = "general", index, post: postAddr, bytes, onProgress, ...opts } = {}) {
  const { addr, m } = await fetchMediaAt(conn, { topic, index, post: postAddr });
  if (!m) throw new Error("no photo post at " + addr.toBase58());
  if (m.author !== signer.publicKey.toBase58()) throw new Error("not the author of " + addr.toBase58());
  if (m.complete) return { post: addr.toBase58(), index: m.index, alreadyComplete: true, signatures: [] };
  const media = Buffer.from(bytes);
  if (media.length !== m.mediaLen || sha256(media).toString("hex") !== m.sha256) throw new Error("local file does not match the committed media (length/sha256)");
  const plan = planMediaUpload({ topic, mediaLen: m.mediaLen, captionBytes: m.captionLen, forceChunked: true });
  const skip = new Set();
  for (const t of plan.txs) for (const c of t.chunks) if (m.media.subarray(c.offset, c.offset + c.length).equals(media.subarray(c.offset, c.offset + c.length))) skip.add(c.offset);
  const r = await sendMediaChunks(conn, signer, { post: addr, media, plan, onProgress, skipOffsets: skip, ...opts });
  return { post: addr.toBase58(), index: m.index, alreadyComplete: false, skippedChunks: skip.size, signatures: r.signatures, txCount: r.signatures.length };
}
// Send FinalizeMedia alone (every chunk must already be on-chain, else error 13).
async function finalizeMedia(conn, signer, { topic = "general", index, post: postAddr, ...opts } = {}) {
  const addr = postAddr ? pk(postAddr) : postPda(boardPda(topic), index);
  const r = await sendIxs(conn, signer, [finalizeMediaIx({ author: signer.publicKey, post: addr })], opts);
  return { ...r, post: addr.toBase58() };
}

// Raw getTransaction (works for legacy, v0 and v1 txs; web3.js parsing is bypassed).
async function getTransactionRaw(conn, signature, commitment = "confirmed") {
  const res = await conn._rpcRequest("getTransaction", [signature, { encoding: "json", maxSupportedTransactionVersion: 1, commitment }]);
  if (res.error) throw new Error(res.error.message);
  return res.result;
}

// ---------- costs ----------
const rentFor = (bytes, lamportsPerByte = DEFAULT_LAMPORTS_PER_BYTE) => (ACCOUNT_OVERHEAD + bytes) * lamportsPerByte;
async function lamportsPerByte(conn) { return conn ? (await conn.getMinimumBalanceForRentExemption(0)) / ACCOUNT_OVERHEAD : DEFAULT_LAMPORTS_PER_BYTE; }
// kind: post | shout | profile | close | media | close-media.  Returns lamports {rent, fee, total, refundable} (+ txCount, path for media).
// media: {mediaBytes, captionBytes, topic, forceChunked} -> rent for 160 + caption + media bytes, fee = 5000 x planned tx count.
function estimateCost({ kind = "post", textBytes = 0, newBoard = false, newProfile = true, lamportsPerByte: lpb = DEFAULT_LAMPORTS_PER_BYTE,
  mediaBytes = 0, captionBytes = 0, topic = "general", forceChunked = false } = {}) {
  let rent = 0, refundable = 0;
  if (kind === "media") {
    const plan = planMediaUpload({ topic, mediaLen: mediaBytes, captionBytes, forceChunked });
    refundable = rentFor(MEDIA_HEADER + captionBytes + mediaBytes, lpb); rent = refundable + (newBoard ? rentFor(BOARD_SIZE, lpb) : 0);
    const fee = BASE_FEE * plan.txCount;
    return { rent, fee, total: rent + fee, refundable, txCount: plan.txCount, path: plan.path };
  }
  if (kind === "close-media") { const r = rentFor(MEDIA_HEADER + captionBytes + mediaBytes, lpb); return { rent: -r, fee: BASE_FEE, total: BASE_FEE - r, refundable: 0 }; }
  if (kind === "post") { refundable = rentFor(POST_HEADER + textBytes, lpb); rent = refundable + (newBoard ? rentFor(BOARD_SIZE, lpb) : 0); }
  else if (kind === "profile") rent = newProfile ? rentFor(PROFILE_SIZE, lpb) : 0;
  else if (kind === "close") return { rent: -rentFor(POST_HEADER + textBytes, lpb), fee: BASE_FEE, total: BASE_FEE - rentFor(POST_HEADER + textBytes, lpb), refundable: 0 };
  return { rent, fee: BASE_FEE, total: rent + BASE_FEE, refundable };
}

// ---------- live feed: logsSubscribe(mentions PROGRAM_ID) over websocket (works keyless on public devnet) ----------
// Events as parseAllLogs() plus {signature, slot}, delivered in arrival order.
// topic filter: post / shout / media events carry their topic and are matched on it. close, chunk and media-done log
// lines carry only the post index (the 19-byte cbchunk tag and "media-done #N" / "close #N" name no board), so for
// those watch() loads the transaction once (getTransaction via `conn`, else `rpcUrl`, else the http(s) twin of `url`)
// and delivers the event only if the account the emitting instruction wrote (account 1 = the post) is
// postPda(boardPda(topic), index). If that transaction cannot be loaded, the event is dropped and onError is told.
// profile events belong to no board and are always delivered. A signature is delivered once: RPC nodes (seen on
// solana-test-validator 4.4.1) can send the same confirmed tx's logsNotification again for a later slot.
const BOARD_SCOPED_BY_ACCOUNT = new Set(["close", "chunk", "media-done"]);
// solana-test-validator / agave convention: websocket port = rpc port + 1
function httpUrlFromWs(url) {
  const u = new URL(url);
  u.protocol = u.protocol === "wss:" ? "https:" : "http:";
  if (u.port) u.port = String(Number(u.port) - 1);
  return u.toString();
}
const redactUrlSecrets = (s) => String(s).replace(/api-key=[^&\s"']+/gi, "api-key=REDACTED");
// Align logged invocations (program ids in log order) with instructions (program ids in tx order): programs whose
// invocations are not logged are skipped. Returns logged index -> instruction index, or null if they do not line up.
function alignInvocations(logged, ixPrograms) {
  const map = [];
  let i = 0;
  for (const p of logged) {
    while (i < ixPrograms.length && ixPrograms[i] !== p) i++;
    if (i >= ixPrograms.length) return null;
    map.push(i++);
  }
  return map;
}
// The post account (instruction account 1) of the chainboard instruction that emitted an event, or null.
function emittingPostAccount(tx, src, calls, programId = PROGRAM_ID) {
  if (!tx || !src || !calls || !tx.transaction || !tx.transaction.message) return null;
  const msg = tx.transaction.message, meta = tx.meta || {}, la = meta.loadedAddresses || {};
  const keys = [...(msg.accountKeys || []).map((k) => (typeof k === "string" ? k : k && k.pubkey)), ...(la.writable || []), ...(la.readonly || [])];
  const pidOf = (ix) => keys[ix.programIdIndex];
  const tops = alignInvocations(calls.tops, (msg.instructions || []).map(pidOf));
  if (!tops || tops[src.top] === undefined) return null;
  let ix = msg.instructions[tops[src.top]];
  if (src.inner !== null) {
    const group = (meta.innerInstructions || []).find((g) => g.index === tops[src.top]);
    const list = (group && group.instructions) || [];
    const inner = alignInvocations(calls.inners[src.top] || [], list.map(pidOf));
    if (!inner || inner[src.inner] === undefined) return null;
    ix = list[inner[src.inner]];
  }
  if (!ix || pidOf(ix) !== pk(programId).toBase58() || !Array.isArray(ix.accounts) || ix.accounts.length < 2) return null;
  return keys[ix.accounts[1]] || null;
}
async function getTransactionForWatch(conn, signature, { tries = 20, delayMs = 500 } = {}) {
  for (let i = 0; i < tries; i++) {
    const t = await getTransactionRaw(conn, signature, "confirmed");
    if (t) return t;
    await sleep(delayMs);
  }
  return null;
}
function watch({ url = "wss://api.devnet.solana.com/", topic, onEvent, onError, onOpen, commitment = "confirmed", conn, rpcUrl } = {}) {
  if (topic) checkTopic(topic); // falsy topic = no filter (all boards)
  const WebSocket = require("ws");
  let agent;
  const proxy = process.env.HTTPS_PROXY || process.env.https_proxy;
  if (proxy && url.startsWith("wss:")) { const { HttpsProxyAgent } = require("https-proxy-agent"); agent = new HttpsProxyAgent(proxy); }
  const ws = new WebSocket(url, { agent });   // no Origin header: Solana's public mainnet RPC refuses any request that has one
  const board = topic ? boardPda(topic) : null;
  let http = conn || null, ping, closed = false, queue = Promise.resolve();
  const seen = new Set(), seenOrder = [];
  const firstTime = (sig) => { if (seen.has(sig)) return false; seen.add(sig); seenOrder.push(sig); if (seenOrder.length > 4096) seen.delete(seenOrder.shift()); return true; };
  const rpc = () => http || (http = new w.Connection(rpcUrl || httpUrlFromWs(url), "confirmed"));
  const fail = (e) => { try { onError && onError(e); } catch (_) {} };
  ws.on("open", () => {
    ws.send(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "logsSubscribe", params: [{ mentions: [PROGRAM_ID.toBase58()] }, { commitment }] }));
    ping = setInterval(() => { try { ws.ping(); } catch (_) {} }, 20000);
    onOpen && onOpen();
  });
  async function scoped(v, slot, evs, srcs) {
    let tx = null, txErr = null;
    if (evs.some((ev) => BOARD_SCOPED_BY_ACCOUNT.has(ev.kind))) {
      try { tx = await getTransactionForWatch(rpc(), v.signature); } catch (e) { txErr = e; }
    }
    for (let i = 0; i < evs.length && !closed; i++) {
      const ev = evs[i];
      let keep;
      if (ev.kind === "profile") keep = true;
      else if (!BOARD_SCOPED_BY_ACCOUNT.has(ev.kind)) keep = ev.topic === topic;
      else if (!tx) {
        keep = false;
        fail(new Error(`watch: could not load tx ${v.signature} to check the board of ${ev.kind} #${ev.index}; event dropped${txErr ? ": " + redactUrlSecrets(txErr.message) : ""}`));
      } else keep = emittingPostAccount(tx, srcs[i], srcs.calls) === postPda(board, ev.index).toBase58();
      if (keep && onEvent) onEvent({ ...ev, signature: v.signature, slot });
    }
  }
  ws.on("message", (raw) => {
    let m; try { m = JSON.parse(raw); } catch (_) { return; }
    if (m.id === 1) { if (m.error && onError) onError(new Error(m.error.message)); return; }
    const v = m.params && m.params.result && m.params.result.value;
    if (!v || v.err || typeof v.signature !== "string" || !firstTime(v.signature)) return;
    const slot = m.params.result.context && m.params.result.context.slot;
    const srcs = [];
    const evs = parseLogEvents(v.logs, PROGRAM_ID, srcs);
    if (!evs.length) return;
    if (!topic) { queue = queue.then(() => { for (const ev of evs) if (!closed && onEvent) onEvent({ ...ev, signature: v.signature, slot }); }).catch(fail); return; }
    queue = queue.then(() => scoped(v, slot, evs, srcs)).catch(fail);
  });
  ws.on("error", (e) => onError && onError(e));
  ws.on("close", () => clearInterval(ping));
  return { close: () => { closed = true; clearInterval(ping); ws.close(); }, ws };
}

module.exports = {
  PROGRAM_ID, SYSTEM_PROGRAM_ID, DISC, BOARD_SIZE, POST_HEADER, PROFILE_SIZE, MAX_TOPIC, MAX_TEXT, MAX_NAME, MAX_BIO, NO_REPLY,
  LEGACY_TX_LIMIT, V1_TX_LIMIT, V1_LOADED_ACCOUNTS_DATA_SIZE_LIMIT, ERRORS, IX,
  MEDIA_HEADER, MAX_MEDIA, MAX_CAPTION, MAX_DIM, MEDIA_STATE, MIME, MIME_CODE, MEDIA_DEFAULTS,
  boardPda, postPda, profilePda,
  encodePost, encodeShout, encodeClosePost, encodeSetProfile,
  encodeBeginMedia, encodeWriteMedia, encodeFinalizeMedia,
  postIx, shoutIx, closePostIx, setProfileIx,
  beginMediaIx, writeMediaIx, finalizeMediaIx,
  decodeBoard, decodePost, decodeProfile, decodeMedia, decodeAnyPost, ENVELOPE_PREFIX, OTHER_ENVELOPE_RE, envelopeKind, envelopeLabel,
  fetchBoard, fetchPosts, fetchPost, fetchProfiles,
  post, shout, closePost, setProfile,
  postMedia, resumeMedia, finalizeMedia, sendMediaChunks, planMediaUpload,
  legacyMediaTxSize, v1FastMediaTxSize, maxLegacyWriteChunk, maxFastMediaBytes, mediaFastCu, sha256,
  parseLogs, parseAllLogs, customErrorCode, getTransactionRaw,
  buildV1, buildLegacy, sendIxs, sendWire,
  estimateCost, rentFor, lamportsPerByte, maxPostTextBytes, maxShoutTextBytes,
  legacyTxSize, maxLegacyPostTextBytes, maxLegacyShoutTextBytes, watch, emittingPostAccount, MAX_MEDIA_RESERVE,
  PHOTO_TOPIC_RE, PHOTO_LIMITS, photoTopic, isPhotoTopic, photoBoardPda, fetchProfilePhotos, listOwnPhotos, setProfilePhoto, removeProfilePhoto,
};

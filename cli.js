#!/usr/bin/env node
// chaincom CLI (program v1.1). Solana mainnet by default; --cluster devnet for testing.
//   node cli.js post "<text>" [--topic general] [--reply N] [--key path] [--file path]
//   node cli.js shout "<text>" [--topic general] [--reply N] [--key path]
//   node cli.js image <file> [--caption "..."] [--topic general] [--reply N] [--max-side 192] [--target-bytes 5000] [--chunked] [--save out.webp]
//   node cli.js resume <index> <file> [--topic general] [--max-side 192] [--target-bytes 5000]   (finish an interrupted photo upload)
//   node cli.js get-image <index> [--topic general] [--out file]                               (save a photo post's bytes)
//   node cli.js read [--topic general] [--limit 20] [--from N] [--all]
//   node cli.js profile [--name X [--bio Y]] [--photo file | --remove-photo] [--key path]   (no option: show profile)
//   node cli.js close <index> [--topic general] [--key path]  (text or photo post)
//   node cli.js watch [--topic T] [--ws URL]                 (Ctrl-C to stop)
//   node cli.js info [--topic general] [--key path]
//   node cli.js room new --members <address,...> [--name "..."] [--key path]   (a room only those addresses can read)
//   node cli.js room new                                     (a link room: prints its invite link)
//   node cli.js room post <room> "<text>" [--reply N] [--key path]   (room: /topic of a members-only room, or a link)
//   node cli.js room shout <room> "<text>" [--key path]
//   node cli.js room read <room> [--limit 20] [--from N] [--key path]
//   node cli.js room add <room> <address> [--key path]       (members-only: one more member)
//   node cli.js dm on | off | status [--key path]            (quantum-safe messages for this key)
//   node cli.js dm send <address> "<text>" [--accept-new-key] [--key path]   (your own address: a note)
//   node cli.js dm read [--with <address>] [--limit 200] [--key path]
// Global: --cluster mainnet|devnet (or env CHAINCOM_CLUSTER; default mainnet), --json (machine-readable output)
//   --key path (or env CHAINCOM_KEY): always needed on mainnet; on devnet the default is ~/.config/solana/devnet-wallet.json
//   --rpc URL (or env CHAINCOM_RPC): default Helius when HELIUS_API_KEY is set, else Solana's public RPC; checked to
//   be on the --cluster network before anything is read or sent
// Never prints RPC URLs or key material, except the invite link that room new makes for a link room.
"use strict";
const fs = require("fs"), path = require("path");
const lib = require("./lib.js");
const cb = require("./sdk/chainboard.js");
const w = lib.w;

// Every option is known: a typo (say --clster devnet, or -u devnet) is refused instead of silently running on mainnet;
// an option that needs a value never takes the next option as its value (--name --photo me.png is refused, not a name
// "--photo") and is never empty (--cluster= is refused, not mainnet); a flag takes no value (--accept-new-key=false is
// refused, not "yes"). A value that starts with -- is written --name=--x; a lone -- ends the options, so a text that
// starts with - goes last, after it, with every option before it (node cli.js post --topic t -- "-> hi"). An option's
// name after -- is refused rather than posted as text (a text that is exactly one goes in a file: --file).
const BOOL_FLAGS = new Set(["all", "json", "help", "chunked", "force", "accept-new-key", "remove-photo"]);
const EMPTY_OK = new Set(["bio", "caption"]);   // an empty bio or caption means none
const VALUE_FLAGS = new Set(["key", "cluster", "rpc", "topic", "reply", "file", "caption", "max-side", "target-bytes", "save", "out",
  "limit", "from", "name", "bio", "photo", "ws", "members", "with"]);
function parseArgs(argv) {
  const pos = [], flags = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--") {
      for (const t of argv.slice(i + 1)) {
        const m = /^--([a-z][a-z-]*)(=|$)/.exec(t);
        if (m && (BOOL_FLAGS.has(m[1]) || VALUE_FLAGS.has(m[1]))) throw new Error(`--${m[1]} after -- would be posted as text: put every option before -- (node cli.js post --topic t -- "-text"); for a text that is exactly an option, use --file`);
      }
      pos.push(...argv.slice(i + 1)); break;
    }
    if (a.startsWith("--")) {
      const eq = a.indexOf("="), k = eq > 2 ? a.slice(2, eq) : a.slice(2);   // --key path and --key=path
      if (BOOL_FLAGS.has(k)) { if (eq > 2) throw new Error(`--${k} takes no value (leave it out for no)`); flags[k] = true; }
      else if (VALUE_FLAGS.has(k)) {
        let v;
        if (eq > 2) v = a.slice(eq + 1);
        else if (i + 1 < argv.length && !argv[i + 1].startsWith("--")) v = argv[++i];
        else throw new Error(`--${k} needs a value (for a value that starts with --, write --${k}=VALUE)`);
        if (v === "" && !EMPTY_OK.has(k)) throw new Error(`--${k} is empty: give it a value`);
        flags[k] = v;
      } else throw new Error(`unknown option --${k.slice(0, 40)} (node cli.js --help lists them; a text that starts with - goes last, after --)`);
    } else if (/^-[A-Za-z]/.test(a)) throw new Error(`unknown option ${a.split("=")[0].slice(0, 40)} (options start with --, as in --cluster devnet; a text that starts with - goes last, after --)`);
    else pos.push(a);
  }
  return { pos, flags };
}
let parsed;
try { parsed = parseArgs(process.argv.slice(2)); } catch (e) { console.error("error: " + e.message); process.exit(1); }
const { pos, flags } = parsed;
const cmd = pos.shift();
// Network: --cluster (or CHAINCOM_CLUSTER) mainnet, the default, or devnet. The RPC follows it unless --rpc or
// CHAINCOM_RPC names one, and checkCluster() refuses an RPC on the other network, so a devnet run never spends real SOL.
const CLUSTERS = { mainnet: "mainnet-beta", "mainnet-beta": "mainnet-beta", devnet: "devnet" };
const clusterArg = String(flags.cluster || process.env.CHAINCOM_CLUSTER || "mainnet").trim();
const NETWORK = CLUSTERS[clusterArg];
if (!NETWORK) { console.error(`error: --cluster must be mainnet or devnet, not "${clusterArg.slice(0, 40)}"`); process.exit(1); }
const ON_DEVNET = NETWORK === "devnet";
const HKEY = String(process.env.HELIUS_API_KEY || "").trim();
const rpcUrl = flags.rpc || process.env.CHAINCOM_RPC || process.env.CHAINBOARD_RPC;   // CHAINBOARD_*: the names before the rename
const conn = rpcUrl ? new w.Connection(rpcUrl, "confirmed") : ON_DEVNET ? lib.conn
  : new w.Connection(HKEY ? `https://mainnet.helius-rpc.com/?api-key=${HKEY}` : "https://api.mainnet-beta.solana.com", "confirmed");
// On mainnet the key file is always named (--key or CHAINCOM_KEY): real SOL never moves with a key picked by default.
const keyPath = flags.key || process.env.CHAINCOM_KEY || process.env.CHAINBOARD_KEY
  || (ON_DEVNET ? path.join(require("os").homedir(), ".config/solana/devnet-wallet.json") : null);
const signer = () => {
  if (!keyPath) throw new Error("no key file: on mainnet pass --key <file> (or set CHAINCOM_KEY), a Solana key file of your own");
  if (!fs.existsSync(keyPath)) throw new Error(`no key file at ${keyPath}: pass --key <file> (make one with solana-keygen new, or export a burner from the site)`);
  return lib.load(keyPath);
};
const GENESIS = { "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d": "mainnet-beta", EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG: "devnet",
  "4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY": "testnet" };
const netName = (c) => (c === "mainnet-beta" ? "mainnet" : c);
async function checkCluster() {   // an unknown genesis (a local validator) is allowed
  const on = GENESIS[await conn.getGenesisHash()];
  if (on && on !== NETWORK) throw new Error(`the RPC is on ${netName(on)}, but this command is set to ${netName(NETWORK)}: pass --cluster ${netName(on)}, or an RPC on ${netName(NETWORK)}`);
}
const topic = flags.topic || "general";
const cluster = rpcUrl && /127\.0\.0\.1|localhost/.test(rpcUrl) ? "custom" : NETWORK;
// The web app, on mainnet. room new prints a link room's invite as a full link to it there.
const SITE = "https://chaincom.xyz/";
// Links open Orb, Helius's Solana explorer, always with ?cluster= (Orb also lets a visitor pick a cluster in its menu).
// Orb knows mainnet-beta, devnet and testnet only, so against a local validator the bare id is printed instead.
const orb = (p) => (cluster === "custom" ? null : `https://orbmarkets.io/${p}?cluster=${cluster}`);
const txLink = (s) => orb(`tx/${s}`) || s;
const addrLink = (a) => orb(`address/${a}/history`) || a;
const short = (a) => a.slice(0, 4) + "…" + a.slice(-4);
const sol = (l) => (l / 1e9).toFixed(9).replace(/0+$/, "").replace(/\.$/, "") + " SOL";
// a result's cost (costLamports is null when the balance could not be read after the transaction landed)
const cost = (r, f = (x) => x) => (r.costLamports == null ? "unknown (the balance could not be read afterwards)" : sol(f(r.costLamports)));
const iso = (t) => new Date(t * 1000).toISOString().replace(".000Z", "Z");
const out = (obj, text) => console.log(flags.json ? JSON.stringify(obj, null, 1) : text);
// An error as one line (with the program's error name when the program itself failed, and a hint when the wallet is
// short of SOL), with any RPC key taken out.
const scrub = (s) => { let t = String(s); if (HKEY) t = t.split(HKEY).join("REDACTED"); return t.replace(/api-key=[^&\s"']+/gi, "api-key=REDACTED"); };
function errorText(e) {
  // the program's own error names only when the program itself failed (a System Program 0x1 is "not enough SOL")
  const ours = (e.logs || []).some((l) => l.startsWith(`Program ${cb.PROGRAM_ID.toBase58()} failed: custom program error`));
  const name = ours && e.code && cb.ERRORS[e.code] ? ` (${cb.ERRORS[e.code]})` : "";
  const broke = /insufficient lamports|may not be used to pay transaction fees|no record of a prior credit|insufficient funds/i.test([e.message].concat(e.logs || []).join("\n"));
  return scrub(e.message + name) + (broke ? "\n  (not enough SOL in this key's wallet for the fee and the refundable deposit)" : "");
}
const replyArg = () => (flags.reply === undefined ? null : Number(flags.reply));
function textArg() {
  if (flags.file) return fs.readFileSync(flags.file, "utf8");
  const t = pos.join(" ");
  if (t === "-") return fs.readFileSync(0, "utf8");
  if (!t) throw new Error("missing text");
  return t;
}

// after fn's transactions landed, a failed balance read leaves the cost unknown (null) instead of failing the command
const balanceAfter = (kp) => conn.getBalance(kp.publicKey, "confirmed").catch(() => conn.getBalance(kp.publicKey, "confirmed")).catch(() => null);
async function withCost(kp, fn) {
  const b0 = await conn.getBalance(kp.publicKey, "confirmed");
  const r = await fn();
  const b1 = await balanceAfter(kp);
  let meta = null;
  try { const t = await cb.getTransactionRaw(conn, r.signature); meta = t && t.meta; } catch (_) {}
  return { ...r, costLamports: b1 === null ? null : b0 - b1, fee: meta && meta.fee, computeUnits: meta && meta.computeUnitsConsumed };
}

// cost of a multi-tx action: balance delta + per-tx fee/CU from getTransaction
async function withCostTxs(kp, fn) {
  const b0 = await conn.getBalance(kp.publicKey, "confirmed");
  const r = await fn();
  const b1 = await balanceAfter(kp);
  const txs = [];
  for (const sig of r.signatures || []) {
    let m = null;
    try { const t = await cb.getTransactionRaw(conn, sig); m = t && t.meta; } catch (_) {}
    txs.push({ signature: sig, fee: m && m.fee, computeUnits: m && m.computeUnitsConsumed });
  }
  return { ...r, costLamports: b1 === null ? null : b0 - b1, fees: txs.reduce((a, t) => a + (t.fee || 0), 0), txs };
}
const nfmt = (n) => Number(n).toLocaleString("en-US");
// the options a printed follow-up command needs to run against the same network with the same key (never --rpc: an RPC
// address can carry a key)
// a shell word: POSIX single quotes, or on Windows double quotes (cmd.exe and PowerShell read those; Node keeps the path)
const shq = (p) => (/^[A-Za-z0-9_@%+=:,.\/-]+$/.test(p) ? p : process.platform === "win32" ? '"' + p.replace(/"/g, '""') + '"' : "'" + p.replace(/'/g, "'\\''") + "'");
const runFlags = () => (ON_DEVNET ? " --cluster devnet" : "") + (flags.key ? " --key " + shq(flags.key) : "");
// profile's argument rules, checked before anything reads the network (and again by the command itself)
function checkProfileArgs() {
  if ("photo" in flags && flags["remove-photo"]) throw new Error("use --photo <file> or --remove-photo, not both");
  if ("bio" in flags && !("name" in flags)) throw new Error("--bio goes with --name: profile --name X --bio Y");
  if (pos.length) throw new Error(`profile takes no words of its own (got "${String(pos[0]).slice(0, 40)}"): node cli.js profile [--name X [--bio Y]] [--photo file | --remove-photo]`);
}
const photoTag = (p) => `[photo ${p.width}x${p.height} ${p.mime.split("/")[1]} ${nfmt(p.mediaLen)} B${p.uploading ? ", uploading" : !p.hashOk ? ", HASH MISMATCH" : ""}]`;
const encOpts = () => ({ maxSide: Number(flags["max-side"] || cb.MEDIA_DEFAULTS.maxSide), targetBytes: Number(flags["target-bytes"] || cb.MEDIA_DEFAULTS.targetBytes) });
const jsonPost = (p) => (p.kind === "media" ? { ...p, media: undefined, captionBytes: undefined, mediaBase64: p.media.toString("base64") } : { ...p, textBytes: undefined, ...(p.kind === "text" ? { envelope: cb.envelopeKind(p.text) } : null) });
// read and watch print encrypted texts as a label, not base64: room posts and shouts, quantum-safe messages and messaging
// keys (cbd2: / cbdk2:), and any other cb<letters><digits>: text ("Encrypted (other format)"). room read (with the invite
// link) and dm read (with the key file) open them. --json keeps the raw text and adds envelope: room | dm2 | dmkey2 | other | null.
const shownText = (text, where) => { const label = cb.envelopeLabel(text, where); return label ? `[${label}]` : text; };

// ---- encrypted rooms and quantum-safe messages. They use the web app's own crypto module (app/assets/cbcrypto.js), so
// the CLI writes and reads exactly what the site does. The post-quantum library is the site's vendored file, checked
// against the SHA-384 the page pins with Subresource Integrity before it runs.
let CBC = null;
function loadCrypto() {
  if (CBC) return CBC;
  const C = require("./app/assets/cbcrypto.js");
  const file = fs.readFileSync(path.join(__dirname, "app", C.CBPQ_PATH));
  if ("sha384-" + require("crypto").createHash("sha384").update(file).digest("base64") !== C.CBPQ_INTEGRITY) throw new Error(`app/${C.CBPQ_PATH} is not the pinned post-quantum library; nothing was done`);
  require("vm").runInThisContext(file.toString("utf8"), { filename: "cbpq.js" });
  return (CBC = C);
}
// every post on a board, newest first
async function allPosts(t) {
  const board = await cb.fetchBoard(conn, t);
  return board ? cb.fetchPosts(conn, t, { board, count: board.postCount }) : [];
}
// The messaging keys on /dm-keys, read whole (never one address's, so the RPC cannot tell whom you write to). As on the
// site, a key post is a cbdk2: text of exactly the announced length, and an address's newest one is its key.
async function keyBoard(C, me) {
  const newest = new Map(), mine = [];
  for (const p of await allPosts(C.DM_KEYS_TOPIC)) {
    if (p.kind !== "text" || p.text.length !== C.ANNOUNCEMENT2_TEXT_LEN || cb.envelopeKind(p.text) !== "dmkey2") continue;
    if (!newest.has(p.author)) newest.set(p.author, p);
    if (p.author === me) mine.push(p);
  }
  return { newest, mine };
}
// Pins: the full SHA-256 of each contact's key, saved on the first send next to the key file, as the site does per burner.
const pinsPath = () => keyPath + ".dm-pins.json";
function readPins() { try { const j = JSON.parse(fs.readFileSync(pinsPath(), "utf8")); if (j && j.v === 1 && j.pins && typeof j.pins === "object") return j; } catch (_) {} return { v: 1, pins: {} }; }
function savePin(me, to, hash) { const j = readPins(); (j.pins[me] = j.pins[me] || {})[to] = hash; fs.writeFileSync(pinsPath(), JSON.stringify(j, null, 1) + "\n", { mode: 0o600 }); }
const indent = (s) => String(s).split("\n").map((l) => "    " + l).join("\n");
const isAddress = (a) => { try { return new w.PublicKey(a).toBase58() === a; } catch (_) { return false; } };
// The --key file as a burner for quantum-safe messages: its messaging key (the one the site makes for the same secret
// key) and its state on /dm-keys: off | on | duplicate | mismatch.
async function dmSetup() {
  const C = loadCrypto();
  if (!(await C.pqReady())) throw new Error("the post-quantum library did not pass its self-test; nothing was done");
  const kp = signer(), me = kp.publicKey.toBase58();
  const mine = await C.pqKeyFromBurner(kp.secretKey), fp = await C.pqFingerprint(mine.pub);
  const kb = await keyBoard(C, me);
  const state = !kb.mine.length ? "off" : kb.mine[0].text !== mine.announcement ? "mismatch" : kb.mine.length > 1 ? "duplicate" : "on";
  return { C, kp, me, mine, fp, kb, state };
}
// One quantum-safe message (dm send, room add) with the site's checks: both sides turned on, the recipient's newest key
// signed by them, its pin (a changed key stops the send unless --accept-new-key). Throws the reason; nothing is sent then.
async function dmSendText({ C, kp, me, mine, fp, kb, state }, to, text) {
  if (!isAddress(to)) throw new Error(`not a Solana address: ${String(to).slice(0, 50)}`);
  const note = to === me;
  let pub = mine.pub, theirs = fp, hash = null;
  if (!note) {
    if (state === "off" || state === "mismatch") throw new Error("turn on messages for this key first (node cli.js dm on), so they can reply. Nothing was sent.");
    const kpost = kb.newest.get(to);
    if (!kpost) throw new Error(`${to} hasn't turned on messages, so you can't message this address yet. Nothing was sent.`);
    const a = C.decodeAnnouncement2(kpost.text, to);
    if (!a || a.n !== 1) throw new Error(`the messaging key that ${to} published (dm-keys #${kpost.index}) is not usable. Nothing was sent.`);
    pub = a.pub;
    [theirs, hash] = await Promise.all([C.pqFingerprint(pub), C.pqKeyHash(pub)]);
    const pinned = (readPins().pins[me] || {})[to];
    if (pinned && pinned !== hash && !flags["accept-new-key"]) throw new Error(`${to}'s messaging key changed since you last wrote (now ${theirs}). If you did not expect this, check with them another way; add --accept-new-key to send anyway. Nothing was sent.`);
  }
  const env = await C.encryptDm2({ recipientAddress: to, recipientPub: pub, sender: mine, text });
  const r = await withCost(kp, () => cb.post(conn, kp, { topic: C.DM_TOPIC, text: env }));
  if (!note) savePin(me, to, hash);
  return { ...r, to, note, fingerprint: theirs };
}
// A room's key from this key file's own quantum-safe invites on /dm-inbox (one it got, or one it sent: the sender keeps a
// copy): { key, name } for the newest invite to that topic among the newest INVITE_SCAN posts, or null.
const INVITE_SCAN = 1000;
async function findInvite({ C, mine }, topic) {
  const board = await cb.fetchBoard(conn, C.DM_TOPIC);
  const posts = board ? await cb.fetchPosts(conn, C.DM_TOPIC, { board, count: Math.min(board.postCount, INVITE_SCAN) }) : [];
  for (const p of posts) {
    if (p.kind !== "text" || cb.envelopeKind(p.text) !== "dm2") continue;
    const m = await C.decryptDm2(p.text, mine, p.author), inv = m && m.text ? C.parseRoomInvite(m.text) : null;
    if (inv && (await C.roomTopic(inv.key)) === topic) return { key: inv.key, name: inv.name };
  }
  return null;
}
// <room>: a link room's invite link, or a members-only room's topic (/r… or r…), whose key comes from this key file's invites
async function openRoom(C, arg) {
  const t = String(arg || "").replace(/^\//, "");
  if (C.isRoomTopic(t)) {
    const s = await dmSetup(), found = await findInvite(s, t);
    if (!found) throw new Error(`no invite to /${t} for this key file in the newest ${INVITE_SCAN} posts on /dm-inbox: a members-only room opens only for its members (and its creator, from the invites they sent)`);
    return { topic: t, key: found.key, name: found.name, mo: true, s };
  }
  const inv = await C.openInvite(arg || "");
  if (!inv) throw new Error("not a room: give a link room's invite link (…#/r…?k=…) or a members-only room's topic (/r…)");
  return { topic: inv.topic, key: inv.key, mo: false };
}
// room new --members a,b [--name …]: a room locked to those addresses. Each one that has turned on messages gets the key in
// a quantum-safe invite; nothing is made unless at least one can. The key is never printed.
async function roomNewMembers(C) {
  const s = await dmSetup();
  const list = [...new Set(String(flags.members).split(/[\s,;]+/).filter(Boolean))];
  const bad = list.find((a) => !isAddress(a));
  if (bad) throw new Error(`not a Solana address: ${bad.slice(0, 50)}`);
  const others = list.filter((a) => a !== s.me);
  if (!others.length) throw new Error("--members needs at least one address other than yours");
  if (s.state === "off" || s.state === "mismatch") throw new Error("turn on messages for this key first (node cli.js dm on): each member gets the room's key in a quantum-safe message. No room was made.");
  const failed = others.filter((a) => !s.kb.newest.has(a)).map((a) => ({ address: a, error: "hasn't turned on messages" }));
  const can = others.filter((a) => s.kb.newest.has(a));
  if (!can.length) throw new Error(`none of these addresses has turned on messages, so no room was made: ${others.join(", ")}`);
  const name = flags.name || "";
  const K = C.newRoomKey(), topic = await C.roomTopic(K), text = C.roomInviteText(K, name);
  K.fill(0);
  const invited = [];
  for (const a of can) {
    try { const r = await dmSendText(s, a, text); invited.push({ address: a, index: r.index, signature: r.signature, fingerprint: r.fingerprint }); }
    catch (e) { failed.push({ address: a, error: e.message }); }
  }
  return out({ topic, name, invited, failed }, `members-only room /${topic}${name ? ` "${name}"` : ""}: invited ${invited.length} of ${others.length}
${invited.map((x) => `  sent  ${x.address}  dm-inbox #${x.index} (their key ${x.fingerprint})`).join("\n")}${failed.length ? "\n" + failed.map((x) => `  not   ${x.address}: ${x.error}`).join("\n") : ""}
  post   node cli.js room post /${topic} "<text>"
  read   node cli.js room read /${topic}
  add    node cli.js room add /${topic} <address>
  Only these addresses get the key, in quantum-safe messages; it is never printed. Each invite locks a refundable deposit.`);
}

const commands = {
  async image() {
    const file = pos[0];
    if (!file) throw new Error("usage: image <file> [--caption ...] [--max-side 192] [--target-bytes 5000] [--chunked]");
    const { encodeLowRes } = require("./media-encode.js");
    const enc = await encodeLowRes(fs.readFileSync(file), encOpts());
    if (flags.save) fs.writeFileSync(flags.save, enc.bytes);
    const kp = signer();
    const caption = flags.caption || "";
    let r;
    try {
      r = await withCostTxs(kp, () => cb.postMedia(conn, kp, { topic, bytes: enc.bytes, mime: enc.mime, width: enc.width, height: enc.height, caption, replyTo: replyArg(),
        forceChunked: !!flags.chunked, onProgress: (o) => { if (!flags.json && o.stage === "chunk") process.stderr.write(`  chunk ${o.done}/${o.total}${o.done === o.total ? "\n" : "\r"}`); } }));
    } catch (e) {
      if (e.resumable) e.message += `\n  photo post #${e.index} is still uploading; finish it with: node cli.js resume ${e.index} ${file} --topic ${topic} --max-side ${encOpts().maxSide} --target-bytes ${encOpts().targetBytes}  (or discard: node cli.js close ${e.index})`;
      throw e;
    }
    const lpb = await cb.lamportsPerByte(conn);
    const rent = cb.rentFor(cb.MEDIA_HEADER + Buffer.byteLength(caption) + enc.bytes.length, lpb);
    const o = { ...r, plan: undefined, width: enc.width, height: enc.height, mediaBytes: enc.bytes.length, quality: enc.quality, source: enc.source, rentLamports: rent };
    out(o, `posted photo ${r.topic} #${r.index}${r.boardCreated ? " (board created)" : ""}  [photo ${enc.width}x${enc.height} webp ${nfmt(enc.bytes.length)} B, q=${enc.quality}, from ${enc.source.width}x${enc.source.height} ${enc.source.format}]
  path   ${r.path}: ${r.txCount} tx${r.txCount > 1 ? "s" : ""} (${r.plan.txs.map((t) => t.kind).join(", ")})
  cost   ${cost(r)} = rent ${sol(rent)} (refundable on close) + fees ${sol(r.fees)}${r.boardCreated ? " + board rent" : ""}
  post   ${addrLink(r.post)}
${r.signatures.map((sg, i) => `  tx${String(i + 1).padEnd(4)} ${txLink(sg)}`).join("\n")}`);
  },
  async resume() {
    if (pos[0] === undefined || !pos[1]) throw new Error("usage: resume <index> <file> [--topic T] [--max-side N] [--target-bytes N]");
    const kp = signer();
    const index = Number(pos[0]);
    const p = await cb.fetchPost(conn, topic, index);
    if (!p || p.kind !== "media") throw new Error(`no photo post at ${topic} #${index}`);
    if (p.complete) return out({ index, alreadyComplete: true }, `${topic} #${index} is already complete ${photoTag(p)}`);
    let bytes = fs.readFileSync(pos[1]);
    if (cb.sha256(bytes).toString("hex") !== p.sha256) { // not the encoded file itself: re-encode the source with the same options
      const { encodeLowRes } = require("./media-encode.js");
      bytes = (await encodeLowRes(bytes, encOpts())).bytes;
    }
    const r = await withCostTxs(kp, () => cb.resumeMedia(conn, kp, { topic, index, bytes }));
    out(r, `resumed ${topic} #${index}: ${r.skippedChunks} chunk(s) already on-chain, sent ${r.txCount} tx(s), cost ${cost(r)}\n  post   ${addrLink(r.post)}\n${r.signatures.map((sg) => `  tx     ${txLink(sg)}`).join("\n")}`);
  },
  async "get-image"() {
    if (pos[0] === undefined) throw new Error("usage: get-image <index> [--topic T] [--out file]");
    const p = await cb.fetchPost(conn, topic, Number(pos[0]));
    if (!p || p.kind !== "media") throw new Error(`no photo post at ${topic} #${pos[0]}`);
    if (!p.displayable && !flags.force) throw new Error(`${topic} #${p.index} is not displayable yet ${photoTag(p)} (use --force to save anyway)`);
    const ext = p.mime.split("/")[1];
    const file = flags.out || `${topic}-${p.index}.${ext}`;
    fs.writeFileSync(file, p.media);
    out({ file, index: p.index, mime: p.mime, bytes: p.mediaLen, sha256: p.sha256, displayable: p.displayable }, `saved ${topic} #${p.index} ${photoTag(p)} -> ${file}  sha256 ${p.sha256}`);
  },
  async post() {
    const kp = signer();
    const r = await withCost(kp, () => cb.post(conn, kp, { topic, text: textArg(), replyTo: replyArg() }));
    out(r, `posted ${r.topic} #${r.index}${r.boardCreated ? " (board created)" : ""}  tx=${r.version === 1 ? "v1" : "legacy"} ${r.txSize} B  cost ${cost(r)} (fee ${r.fee}, CU ${r.computeUnits})\n  post   ${addrLink(r.post)}\n  tx     ${txLink(r.signature)}`);
  },
  async shout() {
    const kp = signer();
    const r = await withCost(kp, () => cb.shout(conn, kp, { topic, text: textArg(), replyTo: replyArg() }));
    out(r, `shouted on ${r.topic}  tx=${r.version === 1 ? "v1" : "legacy"} ${r.txSize} B  cost ${cost(r)} (CU ${r.computeUnits})\n  tx     ${txLink(r.signature)}`);
  },
  async read() {
    const board = await cb.fetchBoard(conn, topic);
    if (!board) return out({ board: null, posts: [] }, `no board "${topic}" yet (first post creates it)`);
    const posts = await cb.fetchPosts(conn, topic, { board, count: Number(flags.limit || 20), from: flags.from, includeClosed: !!flags.all });
    const profiles = await cb.fetchProfiles(conn, posts.filter((p) => !p.closed).map((p) => p.author));
    if (flags.json) return out({ board, posts: posts.map((p) => ({ ...jsonPost(p), name: p.author && profiles[p.author] ? profiles[p.author].name : null })) });
    console.log(`board "${topic}"  ${board.postCount} posts  ${board.address}`);
    for (const p of posts) {
      if (p.closed) { console.log(`\n#${p.index}  (closed)`); continue; }
      const who = profiles[p.author] ? `${profiles[p.author].name} (${short(p.author)})` : p.author;
      const body = p.kind === "media" ? `${photoTag(p)} ${p.caption}` : shownText(p.text, "post");
      console.log(`\n#${p.index}  ${who}  ${iso(p.createdAt)}${p.replyTo !== null ? `  reply→#${p.replyTo}` : ""}${p.kind === "media" ? "" : `  [${p.textLen} B]`}`);
      console.log(body.split("\n").map((l) => "    " + l).join("\n"));
    }
  },
  async profile() {
    checkProfileArgs();
    const wantPhoto = "photo" in flags, removePhoto = !!flags["remove-photo"];
    const photoLine = (ph) => (ph ? `photo   ${ph.width}x${ph.height} ${ph.mime.split("/")[1]} ${nfmt(ph.mediaLen)} B  /${ph.topic} No.${ph.index}` : "photo   none");
    const photoJson = (ph) => (ph ? { post: ph.post, index: ph.index, topic: ph.topic, mime: ph.mime, width: ph.width, height: ph.height, mediaLen: ph.mediaLen, sha256: ph.sha256, createdAt: ph.createdAt } : null);
    if (!flags.name && !wantPhoto && !removePhoto) {   // show
      const kp = signer(), me = kp.publicKey.toBase58();
      const [p, photos] = await Promise.all([cb.fetchProfiles(conn, [kp.publicKey]).then((x) => x[me]), cb.fetchProfilePhotos(conn, [me])]);
      const ph = photos.get(me);
      return out({ address: cb.profilePda(kp.publicKey).toBase58(), profile: p, photo: photoJson(ph) },
        (p ? `${p.name}\n  bio: ${p.bio}\n  author ${p.author}\n  created ${iso(p.createdAt)} updated ${iso(p.updatedAt)}` : "no profile yet (use --name)") + `\n  ${photoLine(ph)}`);
    }
    // encode first (a bad file fails before the key is read or anything is sent): square centre crop, <= 64 px, <= 800 B
    let enc = null;
    if (wantPhoto) {
      const { encodeLowRes } = require("./media-encode.js");
      enc = await encodeLowRes(fs.readFileSync(flags.photo), { maxSide: cb.PHOTO_LIMITS.writeSide, targetBytes: cb.PHOTO_LIMITS.writeBytes, square: true });
      if (enc.bytes.length > cb.PHOTO_LIMITS.writeBytes || enc.width > cb.PHOTO_LIMITS.writeSide || enc.height > cb.PHOTO_LIMITS.writeSide) throw new Error(`could not make a ${cb.PHOTO_LIMITS.writeSide} px photo of at most ${cb.PHOTO_LIMITS.writeBytes} B from ${flags.photo}`);
    }
    const kp = signer();
    const lpb = wantPhoto ? await cb.lamportsPerByte(conn) : null;   // read before anything is sent (it prices the deposit)
    const res = {}, text = [];
    // a step that fails after an earlier one was sent: print what was done (--json: with <step>Error), then the error
    const failAfter = (step, e) => {
      res[step + "Error"] = errorText(e);
      if (text.length) console.log(flags.json ? JSON.stringify(res, null, 1) : text.join("\n"));
      else if (flags.json) console.log(JSON.stringify(res, null, 1));
      console.error("error:", errorText(e));
      process.exit(1);
    };
    if (flags.name) {
      const r = await withCost(kp, () => cb.setProfile(conn, kp, { name: flags.name, bio: flags.bio || "" }));
      res.profile = r;
      text.push(`profile set: ${flags.name}  cost ${cost(r)} (CU ${r.computeUnits})\n  profile ${addrLink(r.profile)}\n  tx      ${txLink(r.signature)}`);
    }
    if (wantPhoto) {
      let r;
      try { r = await withCostTxs(kp, () => cb.setProfilePhoto(conn, kp, { bytes: enc.bytes, mime: enc.mime, width: enc.width, height: enc.height })); }
      catch (e) { if (!res.profile) throw e; text.push("profile photo: failed (the error follows)"); failAfter("photo", e); }
      const deposit = cb.rentFor(cb.MEDIA_HEADER + enc.bytes.length, lpb), boardRent = r.boardCreated ? cb.rentFor(cb.BOARD_SIZE, lpb) : 0;
      res.photo = { ...r, width: enc.width, height: enc.height, mime: enc.mime, mediaBytes: enc.bytes.length, quality: enc.quality, source: enc.source,
        depositLamports: deposit, boardRentLamports: boardRent };
      const nc = r.closed.length, left = r.unclosed || [];
      // older photos that could not be closed stay open (only the newest counts): the next --photo closes them, or
      // close one by its number (--remove-photo would also take away the photo just set)
      const leftLine = r.closeError ? `\n  left    ${left.length ? left.map((p) => "No." + p.index).join(", ") + " still open" : "older photos may still be open"}: ${scrub(r.closeError)}
          only the newest photo counts; the next profile --photo closes them, or close one: node cli.js close ${left.length ? left[0].index : "<index>"} --topic ${r.topic}${runFlags()}` : "";
      text.push(`profile photo set: ${enc.width}x${enc.height} ${enc.mime.split("/")[1]} ${nfmt(enc.bytes.length)} B (q=${enc.quality}, from ${enc.source.width}x${enc.source.height} ${enc.source.format})  /${r.topic} No.${r.index}${r.boardCreated ? " (photo board created)" : ""}
  deposit ${sol(deposit)} while it is your photo (comes back when you replace or remove it)${r.boardCreated ? `\n  board   ${sol(boardRent)} one-time photo board deposit (not refunded)` : ""}
  closed  ${nc ? `${nc} older photo${nc > 1 ? "s" : ""} (${r.closed.map((c) => "No." + c.index).join(", ")}): refunded ${sol(r.refundLamports)}` : r.closeError ? "none" : "no older photos"}${leftLine}
  net     ${cost(r)} (fees ${sol(r.fees)})
  post    ${addrLink(r.post)}
${r.signatures.map((sg, i) => `  tx${String(i + 1).padEnd(5)} ${txLink(sg)}`).join("\n")}`);
    }
    if (removePhoto) {
      const closedLines = (r) => `${r.closed.map((c) => `  closed  No.${c.index}  ${addrLink(c.post)}`).join("\n")}
${r.signatures.map((sg, i) => `  tx${String(i + 1).padEnd(5)} ${txLink(sg)}`).join("\n")}`;
      let r;
      try { r = await withCostTxs(kp, () => cb.removeProfilePhoto(conn, kp)); }
      catch (e) {   // a later close transaction failed: the earlier ones are done (oldest first; the newest photo stays)
        if (!(e.closed && e.closed.length) && !res.profile) throw e;
        if (e.closed && e.closed.length) {
          res.removed = { topic: e.topic, closed: e.closed, signatures: e.signatures, refundLamports: e.refundLamports };
          text.push(`profile photo not fully removed: closed ${e.closed.length} of ${e.total} photo posts on /${e.topic}, oldest first (refunded ${sol(e.refundLamports)}), then a transaction failed (the error follows); your newest photo post is still open: run --remove-photo again
${closedLines(e)}`);
        } else text.push("profile photo: removing failed (the error follows)");
        failAfter("removed", e);
      }
      res.removed = r;
      const nc = r.closed.length;
      text.push(nc ? `profile photo removed: closed ${nc} photo post${nc > 1 ? "s" : ""} on /${r.topic}, refunded ${sol(r.refundLamports)} (net ${cost(r, (x) => -x)} after fees)
${closedLines(r)}` : `no profile photo to remove (no photo posts of yours on /${r.topic})`);
    }
    // --json: one object; a single action returns that action's result (as before for --name alone)
    const keys = Object.keys(res);
    out(keys.length === 1 ? res[keys[0]] : res, text.join("\n"));
  },
  async close() {
    const kp = signer();
    if (pos[0] === undefined) throw new Error("usage: close <index> [--topic T]");
    const r = await withCost(kp, () => cb.closePost(conn, kp, { topic, index: Number(pos[0]) }));
    out(r, `closed ${topic} #${r.index}${r.kind === "media" ? " (photo)" : ""}: refunded ${sol(r.refundLamports)} (net ${cost(r, (x) => -x)}, CU ${r.computeUnits})\n  tx ${txLink(r.signature)}`);
  },
  async info() {
    const board = await cb.fetchBoard(conn, topic);
    let me = null;
    try { const kp = signer(); me = { address: kp.publicKey.toBase58(), balance: await conn.getBalance(kp.publicKey, "confirmed"), profile: (await cb.fetchProfiles(conn, [kp.publicKey]))[kp.publicKey.toBase58()] }; } catch (_) {}
    const lpb = await cb.lamportsPerByte(conn);
    const est = { shout: cb.estimateCost({ kind: "shout" }), post100: cb.estimateCost({ kind: "post", textBytes: 100, lamportsPerByte: lpb }), post1000: cb.estimateCost({ kind: "post", textBytes: 1000, lamportsPerByte: lpb }), post3000: cb.estimateCost({ kind: "post", textBytes: 3000, lamportsPerByte: lpb }), profile: cb.estimateCost({ kind: "profile", lamportsPerByte: lpb }),
      photo3000fast: cb.estimateCost({ kind: "media", mediaBytes: 3000, captionBytes: 60, topic, lamportsPerByte: lpb }), photo5000chunked: cb.estimateCost({ kind: "media", mediaBytes: 5000, captionBytes: 60, topic, forceChunked: true, lamportsPerByte: lpb }) };
    const o = { programId: cb.PROGRAM_ID.toBase58(), topic, boardAddress: cb.boardPda(topic).toBase58(), board, maxPostTextBytes: cb.maxPostTextBytes(topic), maxLegacyPostTextBytes: cb.maxLegacyPostTextBytes(topic), maxLegacyShoutTextBytes: cb.maxLegacyShoutTextBytes(topic), lamportsPerByte: lpb, estimates: est, wallet: me };
    out(o, [`program   ${o.programId}  ${addrLink(o.programId)}`,
      `board     ${topic}  ${o.boardAddress}` + (board ? `\n          ${board.postCount} posts, creator ${board.creator}, created ${iso(board.createdAt)}, last post #${board.lastPostIndex} at ${iso(board.lastPostAt)}` : "  (not created yet)"),
      `limits    text 1..${cb.MAX_TEXT} B (post on "${topic}" max ${o.maxPostTextBytes} B in one tx); legacy tx <= 1232 B (post <= ${o.maxLegacyPostTextBytes} B, shout <= ${o.maxLegacyShoutTextBytes} B), else v1 tx <= 4096 B`,
      `costs     shout ${sol(est.shout.total)} | post 100 B ${sol(est.post100.total)} | 1000 B ${sol(est.post1000.total)} | 3000 B ${sol(est.post3000.total)} | profile ${sol(est.profile.total)} (post/profile rent is refundable on close for posts)`,
      `photos    media 1..${cb.MAX_MEDIA} B + caption 0..${cb.MAX_CAPTION} B (default ${cb.MEDIA_DEFAULTS.maxSide} px WebP <= ${cb.MEDIA_DEFAULTS.targetBytes} B); one v1 tx up to ${cb.maxFastMediaBytes(topic)} B, else legacy chunks of ${cb.maxLegacyWriteChunk()} B
          3000 B photo ${sol(est.photo3000fast.total)} (${est.photo3000fast.txCount} tx) | 5000 B chunked ${sol(est.photo5000chunked.total)} (${est.photo5000chunked.txCount} txs); rent refundable on close`,
      me ? `wallet    ${me.address}  ${sol(me.balance)}${me.profile ? `  name "${me.profile.name}"` : ""}` : ""].join("\n"));
  },
  async watch() {
    const url = flags.ws || (ON_DEVNET ? "wss://api.devnet.solana.com/" : HKEY ? `wss://mainnet.helius-rpc.com/?api-key=${HKEY}` : "wss://api.mainnet-beta.solana.com/");
    const names = {};
    const nameOf = async (a) => { if (!(a in names)) { try { const p = (await cb.fetchProfiles(conn, [a]))[a]; names[a] = p ? p.name : null; } catch (_) { names[a] = null; } } return names[a]; };
    console.error(`watching chaincom ${flags.topic ? `topic "${flags.topic}"` : "(all topics)"} via logsSubscribe… Ctrl-C to stop`);
    let queue = Promise.resolve(); // print events in arrival order (name lookups are async)
    // conn: with --topic, close / chunk / media-done events are matched to the board via getTransaction on this RPC
    const sub = cb.watch({ url, topic: flags.topic, conn, onOpen: () => console.error("connected"), onError: (e) => console.error("ws error:", e.message),
      onEvent: (ev) => { queue = queue.then(() => show(ev)).catch(() => {}); } });
    async function show(ev) {
      if (flags.json) return console.log(JSON.stringify(ev.bytes ? { ...ev, bytes: ev.bytes.toString("base64") } : ev));
      const t = new Date().toISOString().slice(11, 19);
      if (ev.kind === "post" || ev.kind === "shout") {
        const n = await nameOf(ev.author);
        console.log(`[${t}] ${ev.kind === "post" ? `POST ${ev.topic} #${ev.index}` : `SHOUT ${ev.topic}`}${ev.reply !== null ? ` reply→#${ev.reply}` : ""}  ${n ? `${n} (${short(ev.author)})` : ev.author}\n    ${shownText(ev.text, ev.kind).split("\n").join("\n    ")}`);
      } else if (ev.kind === "media" && ev.author && cb.isPhotoTopic(ev.topic) && (() => { try { return cb.photoTopic(ev.author) === ev.topic; } catch (_) { return false; } })()) {   // the author's own photo board
        const n = await nameOf(ev.author);
        console.log(`[${t}] PROFILE PHOTO  ${n ? `${n} (${short(ev.author)})` : ev.author}  [${ev.mime} ${ev.width}x${ev.height} ${nfmt(ev.mediaLen)} B]  /${ev.topic} No.${ev.index}`);
      } else if (ev.kind === "media") {
        const n = await nameOf(ev.author);
        console.log(`[${t}] PHOTO ${ev.topic} #${ev.index}${ev.reply !== null ? ` reply→#${ev.reply}` : ""}  ${n ? `${n} (${short(ev.author)})` : ev.author}  [${ev.mime} ${ev.width}x${ev.height} ${nfmt(ev.mediaLen)} B, uploading]\n    ${ev.caption.split("\n").join("\n    ")}`);
      } else if (ev.kind === "chunk") console.log(`[${t}] CHUNK #${ev.index} offset ${ev.offset} +${ev.length} B`);
      else if (ev.kind === "media-done") console.log(`[${t}] PHOTO COMPLETE #${ev.index}`);
      else if (ev.kind === "close") console.log(`[${t}] CLOSE #${ev.index}  ${ev.signature}`);
      else if (ev.kind === "profile") console.log(`[${t}] PROFILE "${ev.name}"`);
    }
    process.on("SIGINT", () => { sub.close(); console.error("\nstopped"); process.exit(0); });
    await new Promise(() => {});
  },
  // Encrypted rooms (cbx1:, as on the site). Two kinds: a link room, whose invite link carries its key, and a members-only
  // room, locked to the addresses its creator sets: each member gets the key in a quantum-safe invite, and the room is named
  // by its topic (/r…). Its key is never printed: commands find it in this key file's own invites on /dm-inbox.
  async room() {
    const sub = pos.shift();
    if (!["new", "post", "shout", "read", "add"].includes(sub)) throw new Error('usage: room new [--members <address,...>] | post <room> "<text>" | shout <room> "<text>" | read <room> | add <room> <address>   (room: a link room\'s invite link, or a members-only room\'s /topic)');
    const C = loadCrypto();
    if (sub === "new" && flags.members) return roomNewMembers(C);
    if (sub === "new") {
      // The invite: on mainnet a full link to the site; on devnet or a local RPC only the part from #, to put after the
      // address of a build of the site on that network. The key is only in the fragment, which browsers never send.
      const onSite = cluster === "mainnet-beta";
      const K = C.newRoomKey(), t = await C.roomTopic(K), invite = C.inviteLink(onSite ? SITE : "", t, K);
      K.fill(0);
      return out({ topic: t, invite }, `new link room /${t} (nothing is on chain until its first post)
  invite  ${invite}
  Anyone with this link can read every post in the room, now and later: share it only over a safe channel.${onSite ? "" : `
  To open the room on a ${cluster === "custom" ? "local" : "devnet"} build of the site, add the link after its address.`}
  To lock a room to chosen addresses instead: node cli.js room new --members <address,...>`);
    }
    const room = await openRoom(C, pos.shift());
    // members-only: the room's key to one more address, inside a quantum-safe message (the site shows it as a room invite)
    if (sub === "add") {
      const to = pos.shift() || "";
      if (!isAddress(to)) throw new Error("usage: room add <room> <address>");
      const r = await dmSendText(room.s || (await dmSetup()), to, C.roomInviteText(room.key, flags.name || room.name || ""));
      return out({ ...r, topic: room.topic }, `invited ${to} to /${room.topic}: dm-inbox #${r.index}, quantum-safe (their key ${r.fingerprint})
  deposit ${cost(r, (x) => x - (r.fee || 0))} (comes back: node cli.js close ${r.index} --topic dm-inbox)
  tx      ${txLink(r.signature)}`);
    }
    if (sub === "post" || sub === "shout") {
      const kp = signer(), env = await C.encryptRoom(room.key, room.topic, textArg(), kp.publicKey.toBase58());
      const r = await withCost(kp, () => (sub === "post" ? cb.post : cb.shout)(conn, kp, { topic: room.topic, text: env, replyTo: replyArg() }));
      return out({ ...r, encrypted: true }, sub === "post"
        ? `posted encrypted /${r.topic} #${r.index}${r.boardCreated ? " (board created)" : ""}  cost ${cost(r)} (rent comes back on close)\n  post   ${addrLink(r.post)}\n  tx     ${txLink(r.signature)}`
        : `shouted encrypted on /${r.topic}  cost ${cost(r)}\n  tx     ${txLink(r.signature)}`);
    }
    const board = await cb.fetchBoard(conn, room.topic);
    if (!board) return out({ topic: room.topic, board: null, posts: [] }, `room /${room.topic} has no posts yet`);
    const posts = await cb.fetchPosts(conn, room.topic, { board, count: Number(flags.limit || 20), from: flags.from });
    const profiles = await cb.fetchProfiles(conn, posts.map((p) => p.author));
    const shown = [];
    for (const p of posts) {
      let text = null, encrypted = false;
      if (p.kind === "text" && cb.envelopeKind(p.text) === "room") { encrypted = true; text = await C.decryptRoom(room.key, room.topic, p.text, p.author); }
      shown.push({ index: p.index, author: p.author, name: profiles[p.author] ? profiles[p.author].name : null, createdAt: p.createdAt, replyTo: p.replyTo, encrypted, text,
        body: p.kind === "media" ? `[photo, not encrypted] ${p.caption}` : encrypted ? (text === null ? "[Couldn't decrypt: wrong key or changed bytes]" : text) : `[not encrypted] ${shownText(p.text, "post")}` });
    }
    if (flags.json) return out({ topic: room.topic, posts: shown.map((x) => ({ ...x, body: undefined })) });
    console.log(`encrypted ${room.mo ? "members-only " : ""}room /${room.topic}${room.name ? ` "${room.name}"` : ""}  ${board.postCount} posts`);
    for (const x of shown) console.log(`\n#${x.index}  ${x.name ? `${x.name} (${short(x.author)})` : x.author}  ${iso(x.createdAt)}${x.replyTo !== null ? `  reply→#${x.replyTo}` : ""}\n${indent(x.body)}`);
  },
  // Quantum-safe messages: the key file is the burner. Its messaging key is the one the site makes for the same secret key,
  // so the site and the CLI read the same messages. Format as on the site (cbd2: on /dm-inbox, cbdk2: keys on /dm-keys).
  async dm() {
    const sub = pos.shift();
    if (!["on", "off", "status", "send", "read"].includes(sub)) throw new Error('usage: dm on | off | status | send <address> "<text>" | read [--with <address>]');
    const s = await dmSetup(), { C, kp, me, mine, fp, kb, state } = s;
    const keyPosts = kb.mine.map((p) => "#" + p.index).join(", ");
    if (sub === "status") {
      return out({ address: me, state, fingerprint: fp, keyPosts: kb.mine.map((p) => p.index) }, `${me}
  messages  ${state === "off" ? "off (turn on: node cli.js dm on)" : state === "mismatch" ? `key post ${keyPosts} is not the key this CLI makes for this key file (run dm off, then dm on)` : `on (key post ${keyPosts} on /dm-keys)`}
  your key  ${fp}  (people can compare it with what they see, another way)`);
    }
    if (sub === "on") {
      if (state === "on" || state === "duplicate") return out({ address: me, state, keyPost: kb.mine[0].index, fingerprint: fp }, `messages are already on: key post dm-keys #${kb.mine[0].index}, your key ${fp}`);
      if (state === "mismatch") throw new Error(`key post dm-keys ${keyPosts} is not the key this CLI makes for this key file: run dm off, then dm on`);
      const r = await withCost(kp, () => cb.post(conn, kp, { topic: C.DM_KEYS_TOPIC, text: mine.announcement }));
      return out({ ...r, fingerprint: fp }, `messages on: key post dm-keys #${r.index}, your key ${fp}
  deposit ${cost(r, (x) => x - (r.fee || 0))} (comes back with dm off)
  post    ${addrLink(r.post)}
  tx      ${txLink(r.signature)}`);
    }
    if (sub === "off") {
      if (!kb.mine.length) return out({ address: me, closed: [] }, "messages are already off");
      const closed = [];
      for (const p of kb.mine) { const r = await cb.closePost(conn, kp, { topic: C.DM_KEYS_TOPIC, index: p.index }); closed.push({ index: p.index, refundLamports: r.refundLamports, signature: r.signature }); }
      return out({ address: me, closed }, `messages off: closed ${closed.map((x) => `dm-keys #${x.index} (refunded ${sol(x.refundLamports)})`).join(", ")}
  New messages can't reach this key now; the ones it has stay readable with dm read.`);
    }
    if (sub === "send") {
      const to = pos.shift() || "";
      if (!isAddress(to)) throw new Error('usage: dm send <address> "<text>" (a Solana address; your own for a note to yourself)');
      const r = await dmSendText(s, to, textArg());
      return out(r, `sent ${r.note ? "a note to yourself" : `to ${to}`}: dm-inbox #${r.index}, quantum-safe${r.note ? "" : ` (their key ${r.fingerprint})`}
  deposit ${cost(r, (x) => x - (r.fee || 0))} (comes back: node cli.js close ${r.index} --topic dm-inbox)
  tx      ${txLink(r.signature)}`);
    }
    // read: the newest posts on /dm-inbox, each tried with this key; names for every author there (never only the people
    // you write to, as on the site)
    const board = await cb.fetchBoard(conn, C.DM_TOPIC), limit = Number(flags.limit || 200);
    const posts = board ? await cb.fetchPosts(conn, C.DM_TOPIC, { board, count: limit }) : [];
    const msgs = [];
    for (const p of posts) {
      if (p.kind !== "text" || cb.envelopeKind(p.text) !== "dm2") continue;
      const m = await C.decryptDm2(p.text, mine, p.author);
      if (!m) continue;
      // a room invite carries a room key: shown as its room (topic and name), never as the key or a link
      const inv = m.text ? C.parseRoomInvite(m.text) : null, topic = inv ? await C.roomTopic(inv.key) : null;
      msgs.push({ index: p.index, createdAt: p.createdAt, direction: m.direction, with: m.counterpart, text: inv ? null : m.text, unreadable: !!m.unreadable,
        ...(inv ? { invite: { topic, name: inv.name } } : null) });
    }
    const shown = flags.with ? msgs.filter((m) => m.with === flags.with) : msgs;
    const older = board ? Math.max(0, board.postCount - limit) : 0;
    if (flags.json) return out({ address: me, read: Math.min(limit, board ? board.postCount : 0), olderNotRead: older, messages: shown });
    const profiles = await cb.fetchProfiles(conn, [...new Set(posts.map((p) => p.author))]);
    const who = (a) => (a === me ? "you" : profiles[a] ? `${profiles[a].name} (${short(a)})` : a);
    console.log(`read the newest ${Math.min(limit, board ? board.postCount : 0)} posts on /dm-inbox: ${shown.length} message${shown.length === 1 ? "" : "s"}${flags.with ? ` with ${flags.with}` : ""} for ${me}${older ? `\n(${older} older posts not read: raise --limit)` : ""}`);
    const groups = new Map();
    for (const m of shown) { const k = m.with || "?"; if (!groups.has(k)) groups.set(k, []); groups.get(k).push(m); }
    for (const [k, list] of groups) {
      console.log(`\n${k === me ? "notes to yourself" : k === "?" ? "sent, but not readable here" : `with ${who(k)}`}`);
      for (const m of list.slice().reverse()) {
        const body = m.unreadable ? "(a message you sent that this CLI can't open)"
          : m.invite ? `[room invite] ${m.invite.name || "members-only room"} /${m.invite.topic}\nread it: node cli.js room read /${m.invite.topic}` : m.text;
        console.log(`  #${m.index}  ${iso(m.createdAt)}  ${m.direction === "received" ? "←" : "→"}\n${indent(body)}`);
      }
    }
  },
};

(async () => {
  if (!cmd || flags.help || !commands[cmd]) {
    const lines = fs.readFileSync(__filename, "utf8").split("\n");
    let end = 1; while (end < lines.length && lines[end].startsWith("//")) end++;   // the comment block at the top
    console.log(lines.slice(1, end).map((l) => l.replace(/^\/\/ ?/, "")).join("\n"));
    process.exit(cmd && !flags.help ? 1 : 0);
  }
  if (cmd === "profile") checkProfileArgs();   // refusals before the network check
  if (!(cmd === "room" && pos[0] === "new" && !flags.members)) await checkCluster();   // a link room is made offline
  await commands[cmd]();
  process.exit(0);
})().catch((e) => {
  console.error("error:", errorText(e));
  if (e.logs && e.logs.length) console.error(scrub(e.logs.slice(-4).join("\n")));
  process.exit(1);
});

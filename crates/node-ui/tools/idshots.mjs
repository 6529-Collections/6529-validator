// rc.27's Identity screen (assets/identity.js) rendered from the real
// assets in headless Chrome: a small server serves assets/ and answers
// /api/v1 from tools/fixtures.mjs for the rest of the page, from the fake
// node's chain story for the chain (tools/fakechain.json), and from the
// made-up identity below for the chain's identity routes
// (/api/v1/chain/id/..., the chain API's shapes: GATEWAY-API.md). Every
// wallet, handle and figure here is made up.
//
//   node crates/node-ui/tools/idshots.mjs --out DIR [--only a,b] [--widths 1440,390] [--fold]
//
// Writes DIR/<scenario>.<theme>.<width>.png, the whole page, and
// DIR/report.json with each render's checks: no request off the page's
// origin, no console error, no horizontal scroll, no text under 12 px, no
// style attribute. No window opens; Chrome is killed at the end or on any
// failure, and each page has its own time limit; nothing is fetched from
// the internet. Wallets are a stand-in announced through EIP-6963 inside
// the page: no extension, no network.

import { createServer } from "node:http";
import { spawn } from "node:child_process";
import { readFileSync, writeFileSync, mkdirSync, mkdtempSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname, extname } from "node:path";
import { fileURLToPath } from "node:url";
import { installDom } from "./dom.mjs";

installDom();
const F = await import("./fixtures.mjs");
const C = await import("../assets/chain.js");
const ID = await import("../assets/identity.js");
const HERE = dirname(fileURLToPath(import.meta.url));
const ASSETS = join(HERE, "..", "assets");
const args = process.argv.slice(2);
const arg = (k, d) => (args.includes(k) ? args[args.indexOf(k) + 1] : d);
const OUT = arg("--out", join(tmpdir(), "idshots"));
const ONLY = arg("--only", null);
const WIDTHS = arg("--widths", "1440,390").split(",").map(Number);
const FOLD = args.includes("--fold");
const CHROME = process.env.CHROME || "C:/Program Files/Google/Chrome/Application/chrome.exe";
// one page's whole render, from navigation to its picture
const PAGE_LIMIT_MS = 45000;
mkdirSync(OUT, { recursive: true });

// ---------------------------------------------------------------- the made-up identity
const FAKE = JSON.parse(readFileSync(join(HERE, "fakechain.json"), "utf8"));
const LIVE = FAKE.stories.awards;
const ME = FAKE.account;
const NOW = LIVE.now;
const DAYMS = 86400000;
const Z32 = "0x" + "0".repeat(64);
const NET = LIVE.chain.network_id;
const ASSET = LIVE.chain.currency.asset_id;
export const P = "0x" + "a1c4".repeat(16);
const W2 = "0x5eed00000000000000000000000000000000a1b2";
const W3 = "0x3c9e0000000000000000000000000000000071d4";
const W4 = "0xb04a00000000000000000000000000000000e65f";
const NEW = "0x2e7d000000000000000000000000000000004c19";
// sample_other: another identity, with wallets of its own
const H1 = "0x9c11000000000000000000000000000000005e21";
const H2 = "0x7d20000000000000000000000000000000003a8c";
const DEL = ["0xd31e00000000000000000000000000000000f00d", "0x6c2a0000000000000000000000000000000019e7", "0x48f00000000000000000000000000000000062ab", "0x9a1b000000000000000000000000000000003d55"];
const [ANY, MEMES, LAB, GRAD] = ID.COLLECTIONS.map((c) => c.contract);

function identity(o = {}) {
  const wallets = o.wallets || [ME, W2, W3, W4];
  return {
    principalId: P, kind: "person", status: "active", createdHeight: 3, handle: "handle" in o ? o.handle : "sample_holder",
    anchor: ME, primary: o.primary || W2, primarySource: "delegation", wallets,
    profile: { docCid: "0x01701220" + "7f".repeat(32), version: 2, updatedHeight: 4 },
    rep: { total: "12400", raters: 18 }, nic: { total: "1250", raters: 9 },
    level: "level" in o ? o.level : { level: 42, raw: "362400", rep: "12400", tdh: "350000", tdhDay: 20777 },
    mergedInto: null, legacyId: null,
  };
}
const CATS = [["Builder", 4200, 9], ["Artist", 3100, 7], ["Collector", 2400, 6], ["Community", 1500, 5], ["Educator", 700, 2], ["Memes", 500, 2]];
const totals = () => [
  { matter: "rep", category: { id: "0x" + "ff".repeat(32), name: "ALL" }, total: "12400", raters: 18 },
  ...CATS.map(([name, total, raters], i) => ({ matter: "rep", category: { id: "0x" + String(i + 1).padStart(64, "0"), name }, total: String(total), raters })),
  { matter: "nic", category: { id: Z32, name: null }, total: "1250", raters: 9 },
];
const rec = (o) => ({ scope: "identity", holder: P, collection: ANY, delegate: DEL[0], useCase: 1, allTokens: true, tokenId: Z32, expiry: String(ID.NEVER), expired: false, source: "set", setHeight: 0, ethBlock: 0, logIndex: 0, setBy: ME, ...o });
const delegIdentity = () => [
  rec({ collection: MEMES, delegate: DEL[0], useCase: 2, setHeight: 58010 }),
  rec({ collection: ANY, delegate: DEL[1], useCase: 3, expiry: String(Math.floor(Date.UTC(2027, 5, 30) / 1000)), setHeight: 57990 }),
  rec({ collection: ANY, delegate: W2, useCase: 997, source: "imported", setHeight: 4, setBy: ME, ethBlock: 21000000, logIndex: 7 }),
];
const delegWallet = (w) => (w === W3 ? [
  rec({ scope: "wallet", holder: W3, collection: LAB, delegate: DEL[2], useCase: 1, source: "imported", setHeight: 4, setBy: W3, ethBlock: 20100000, logIndex: 3 }),
  rec({ scope: "wallet", holder: W3, collection: GRAD, delegate: DEL[3], useCase: 5, allTokens: false, tokenId: "0x" + (112).toString(16).padStart(64, "0"), expiry: String(Math.floor(Date.UTC(2026, 2, 1) / 1000)), expired: true, source: "imported", setHeight: 4, setBy: W3 }),
] : []);
const OPS_ROW6 = ["BALANCE_TRANSFER", "IDENTITY_CREATE", "PROFILE_REPLACE", "HANDLE_CLAIM", "NONCE_SKIP", "CAPABILITY_GRANT", "CAPABILITY_REVOKE", "RATING_SET", "IDENTITY_JOIN", "IDENTITY_REMOVE", "DELEGATION_SET", "DELEGATION_REVOKE"];
const ops = (names) => ({ ruleVersion: names === OPS_ROW6 ? 6 : 5, currencyAsset: ASSET, rejoinWaitMs: names === OPS_ROW6 ? DAYMS : null, ops: names.map((name, i) => ({ opType: i + 1, opVersion: 1, name, primaryType: name, body: [], principalZero: false })) });
const membership = (o = {}) => ({ log: { head: Z32, changes: 9000, wallets: 9000 }, import: { fileHash: "0x" + "4f".repeat(32), count: 4096, next: 4096, startMs: NOW - 3 * 3600000, doneHeight: 57001, completed: true, ...o }, daysSaved: [] });
const read = () => ({ at: "head", height: LIVE.chain.head ? LIVE.chain.head.height : 58000, root: Z32, slot: 59400, time: NOW, finalizedHeight: 57845, headHeight: 57850, network: NET });

// A draft as the node builds one (GATEWAY-API.md "Writes"): the typed data
// of the asked operation, its digest as the txId.
const SMALL = (t) => /^uint(8|16|32)$/.test(t);
function typedValue(type, v) {
  if (/^uint\d+$/.test(type)) return SMALL(type) ? Number(v) : String(v);
  if (type === "bytes16" && (v === null || v === undefined)) return "0x" + "0".repeat(32);
  if (type === "string") return String(v ?? "");
  return String(v ?? "").toLowerCase();
}
export function draftOf(req, now = NOW) {
  const spec = ID.OPS[req.opType];
  const valid = Number(req.validForMs || 3600000);
  // as the node drafts: from a minute before now to now plus validForMs,
  // the whole window inside the chain's day (VALIDITY_TOO_LONG otherwise)
  if (valid + 60000 > 86400000) throw new Error(`validForMs ${valid}: the window would pass a day (VALIDITY_TOO_LONG)`);
  const header = { ruleVersion: 6, principal: req.principal || Z32, keyType: 1, keyId: C.addressWord(req.signer), authRef: Z32, nonceLane: 0, nonce: "4", notBefore: String(now - 60000), expiresAt: String(now + valid), ethRefNumber: "0", ethRefHash: Z32, feeMode: 3, sponsorRef: Z32, maxFee: "640000000000000000", maxWork: "120000", tipPerRU: "0" };
  const body = Object.fromEntries(spec.body.map(([n, t]) => [n, typedValue(t, (req.body || {})[n])]));
  const types = { EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }], [spec.primary]: [{ name: "header", type: "TxHeader" }, { name: "body", type: `${spec.primary}Body` }], TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })), [`${spec.primary}Body`]: spec.body.map(([name, type]) => ({ name, type })) };
  const typedData = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: spec.primary, types, message: { header, body } };
  return { txId: C.eip712Digest(typedData), opType: 0, opName: req.opType, opVersion: 1, typedData, unsigned: "0x01", envelope: { networkId: NET, header }, signatures: [{ role: 0, keyType: 1, signer: req.signer }], fee: { maxWork: "120000", worst: "284000000000000000", maxFee: header.maxFee, sizeBytes: 412 }, readAt: 57850 };
}
const HELD = (() => {
  const d = draftOf({ opType: "IDENTITY_JOIN", principal: P, signer: ME, body: { wallet: NEW }, validForMs: ID.JOIN_VALID_MS });
  return { txId: d.txId, principal: P, signer: ME, joining: NEW, unsigned: d.unsigned, typedData: d.typedData, sig: "0x" + "ab".repeat(64) + "1b", until: Number(d.typedData.message.header.expiresAt) };
})();
const TXID = "0x" + "7e51".repeat(16);
const DRAFTED = {};

// ---------------------------------------------------------------- the scenarios
function scenarios() {
  const S = {};
  const base = (o = {}) => ({ path: "/identity", ops: ops(OPS_ROW6), membership: membership(), mine: identity(), ...o });
  S.identity = base({ expect: { has: ".idhero" } });
  S["identity-16"] = base({ mine: identity({ wallets: [ME, W2, W3, W4, ...Array.from({ length: 12 }, (_, i) => "0x" + (0x41 + i).toString(16) + "a0".repeat(18) + (0x10 + i).toString(16))] }), expect: { has: ".idhero" } });
  S["identity-plain"] = base({ mine: { ...identity({ wallets: [ME], primary: ME, handle: null, level: { level: 3, raw: "120", rep: "0", tdh: "120", tdhDay: 20777 } }), rep: { total: "0", raters: 0 }, nic: { total: "0", raters: 0 } }, totals: [], deleg: [], balance: "0", expect: { has: ".idhero" } });
  S.fund = base({ path: "/identity/fund", balance: "0", wallet: true, fill: [["input.v.big", "3"]], walletBalance: "5000000000000000000", expect: { has: ".checkcard" } });
  S["no-identity"] = base({ mine: null, expect: { has: "[data-answer] h1" } });
  S.importing = base({ membership: membership({ next: 2540, completed: false, doneHeight: 0, startMs: NOW - 25 * 60000 }), expect: { has: ".idhero" } });
  S["not-open"] = base({ ops: ops(OPS_ROW6.slice(0, 1)), expect: { has: "[data-answer] h1" } });
  S["add-wallet"] = base({ path: "/identity/wallets/add", wallet: true, fill: [["input.v.mono", NEW]], others: [NEW], expect: { has: ".checkcard" } });
  S["identity-held"] = base({ session: { "validator.identity.join": HELD }, expect: { has: ".idhold" } });
  S["add-wallet-held"] = base({ path: "/identity/wallets/add", wallet: true, session: { "validator.identity.join": HELD }, expect: { has: ".idsteps" } });
  S["add-wallet-refused"] = base({ path: "/identity/wallets/add", wallet: true, fill: [["input.v.mono", NEW]], others: [NEW], draftRefused: { status: 422, body: { read: read(), error: { code: "inadmissible", message: "0x210E REJOIN_WAIT, detail 1" } } }, leftAt: { [NEW]: { leftMs: NOW - 2 * 3600000, from: "0x" + "d4".repeat(32) } }, press: "Sign with", expect: { has: ".fnote.bad" } });
  // the new wallet connected: it signs first, as the joiner
  S["add-wallet-joiner"] = base({ path: "/identity/wallets/add", wallet: true, accounts: [NEW], expect: { has: ".idsteps" } });
  // no identity: this validator's wallet joins the identity of a wallet already in it
  S["no-identity-add"] = base({ mine: null, path: "/identity/wallets/add", wallet: true, accounts: [H1], otherIds: { [H1]: { ...identity({ wallets: [H1, H2], primary: H1, handle: "sample_other" }), principalId: "0x" + "c3".repeat(32), anchor: H1 } }, expect: { has: ".idsteps" } });
  // the identity's balance can't pay the fee: Sign off, and the way to add to it
  S["fee-short"] = base({ path: "/identity/handle", wallet: true, balance: "0", fill: [["input.v", "sample_holder_2"]], handles: { sample_holder_2: { handle: "sample_holder_2", valid: true, available: true, status: "free" } }, expect: { has: "a.idfeeadd" } });
  // a delegation for one wallet only, as on NFTDelegation
  S["delegation-wallet"] = base({ path: "/identity/delegations/add", wallet: true, chip: "Only 0x7a3f…c91e", fill: [["input.v.mono", DEL[1]]], select: "2", expect: { has: ".checkcard" } });
  S["remove-wallet"] = base({ clickFirst: [["button.idwact", "Leave this identity", 0]], wallet: true, expect: { has: ".idwarn" } });
  S["delegation-add"] = base({ path: "/identity/delegations/add", wallet: true, fill: [["input.v.mono", DEL[1]]], chip: "The Memes", select: "2", expect: { has: ".checkcard" } });
  S["fee-rose"] = base({ path: "/identity/delegations/add", wallet: true, fill: [["input.v.mono", DEL[1]]], chip: "The Memes", select: "2", feeRise: true, press: "Sign with", expect: { has: ".bad-card" } });
  S["delegation-signing"] = base({ path: "/identity/delegations/add", wallet: true, fill: [["input.v.mono", DEL[1]]], chip: "The Memes", select: "2", press: "Sign with", expect: { has: ".waitcard" } });
  S["delegation-revoke"] = base({ clickFirst: [["button.idrevoke", "Revoke", 0]], wallet: true, expect: { has: ".kv" } });
  // a first handle, for an identity with none
  S["handle-claim"] = base({ mine: identity({ handle: null }), path: "/identity/handle", wallet: true, fill: [["input.v", "sample_holder"]], handles: { sample_holder: { handle: "sample_holder", valid: true, available: true, status: "free" } }, expect: { has: ".fnote.ok" } });
  S.handle = base({ path: "/identity/handle", wallet: true, fill: [["input.v", "sample_holder_2"]], handles: { sample_holder_2: { handle: "sample_holder_2", valid: true, available: true, status: "free" } }, expect: { has: ".fnote.ok" } });
  S["handle-taken"] = base({ path: "/identity/handle", wallet: true, fill: [["input.v", "sample_other"]], handles: { sample_other: { handle: "sample_other", valid: true, available: false, status: "claimed", principalId: "0x" + "b2".repeat(32) } }, expect: { has: ".fnote.bad" } });
  S.create = base({ mine: null, path: "/identity/create", wallet: true, fill: [["input.v", "sample_holder"]], handles: { sample_holder: { handle: "sample_holder", valid: true, available: true, status: "free" } }, expect: { has: ".checkcard" } });
  S["tx-in-block"] = base({ path: `/identity/tx/${TXID}`, tx: { txId: TXID, status: "in_block", height: 57851, block: Z32, position: 2, opType: 271, result: null }, session: { "validator.identity.sent": { [TXID]: { op: "IDENTITY_JOIN", what: NEW, at: NOW - 30000, until: NOW + 3600000 } } }, expect: { has: "[data-answer] h1" } });
  S["tx-final"] = base({ path: `/identity/tx/${TXID}`, tx: { txId: TXID, status: "final", height: 57851, block: Z32, position: 2, opType: 288, result: { code: "0x0000", name: "OK", detail: 0, feePaid: "284000000000000000", ruUsed: 9000 } }, session: { "validator.identity.sent": { [TXID]: { op: "DELEGATION_SET", what: "Minting / Allowlist for The Memes to 0x6c2a…19e7", at: NOW - 700000, until: NOW + 3000000 } } }, expect: { has: ".step.ok-final" } });
  // Give REP or NIC (0.29.0): another identity, by handle; what this one gives now
  const other = { ...identity({ wallets: [H1, H2], primary: H1, handle: "sample_other", level: { level: 12, raw: "60900", rep: "900", tdh: "60000", tdhDay: 20777 } }), principalId: "0x" + "c3".repeat(32), anchor: H1 };
  const given = (rows) => rows.map(([target, name, value, h]) => ({ rater: P, targetKind: 1, target, matter: name ? "rep" : "nic", category: { id: name ? ID.categoryId(name) : Z32, name: name || null }, value, updatedHeight: h, viaGrant: null }));
  const rateFill = (who, cat, value) => [['input[aria-label="Identity"]', who], ...(cat ? [['input[aria-label="Category"]', cat]] : []), ['input[aria-label="Amount"]', value]];
  S.rate = base({ path: ID.RATE_PATH, wallet: true, byHandle: { sample_other: other }, given: given([[other.principalId, "Artist", 200, 57400], ["0x" + "d9".repeat(32), "Builder", 1200, 56000]]), fill: rateFill("sample_other", "artist", "500"), expect: { has: ".checkcard" } });
  S["rate-over"] = base({ path: ID.RATE_PATH, wallet: true, byHandle: { sample_other: other }, given: given([["0x" + "d9".repeat(32), "Builder", 349800, 56000]]), fill: rateFill("sample_other", "Artist", "500"), expect: { has: ".fnote.bad" } });
  S["rate-nic"] = base({ path: ID.RATE_PATH, wallet: true, chip: "NIC", byHandle: { sample_other: other }, given: given([]), fill: rateFill("sample_other", null, "-25"), expect: { has: ".checkcard" } });
  // rule version 7: the leftover and Move to a wallet; the fee line names who pays
  S["identity-v7"] = base({ rv: 7, leftover: "1250000000000000000", balance: "9400000000000000000", expect: { has: ".idhero" } });
  S.move = base({ rv: 7, path: ID.MOVE_PATH, wallet: true, leftover: "1250000000000000000", feePayer: { kind: "identity", account: P }, fill: [['input[aria-label="Amount"]', "0.5"]], expect: { has: ".checkcard" } });
  S["handle-v7"] = base({ rv: 7, path: "/identity/handle", wallet: true, leftover: "0", feePayer: { kind: "wallet", account: ME }, fill: [["input.v", "sample_holder_2"]], handles: { sample_holder_2: { handle: "sample_holder_2", valid: true, available: true, status: "free" } }, expect: { has: ".checkcard" } });
  S["tx-failed"] = base({ path: `/identity/tx/${TXID}`, tx: { txId: TXID, status: "failed", height: 57851, block: Z32, position: 2, opType: 271, result: { code: "0x210e", name: "REJOIN_WAIT", detail: 1, feePaid: "284000000000000000", ruUsed: 9000 } }, session: { "validator.identity.sent": { [TXID]: { op: "IDENTITY_JOIN", what: NEW, payer: "identity", at: NOW - 60000, until: NOW + 3600000 } } }, leftAt: { [NEW]: { leftMs: NOW - 2 * 3600000, from: "0x" + "d4".repeat(32) } }, expect: { has: ".failcard" } });
  return S;
}

// ---------------------------------------------------------------- the server
const TYPES = { ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".woff2": "font/woff2", ".html": "text/html; charset=utf-8" };
let SC = null;
const env = (data) => ({ read: read(), data });
const notFound = (what) => [404, { read: read(), error: { code: "not_found", message: `no identity has ${what}` } }];
function idRoute(path, method, body) {
  const sc = SC;
  const r = path.replace(/\?.*$/, "").slice("/api/v1/chain/id/".length);
  if (method === "POST" && r === "draft") {
    if (sc.draftRefused) return [sc.draftRefused.status, sc.draftRefused.body];
    const d = draftOf(JSON.parse(body || "{}"));
    if (sc.feePayer) d.feePayer = sc.feePayer;
    // fees that rise between the background draft and Sign's: the same request drafted twice costs more the second time
    if (sc.feeRise) { const k = body || ""; DRAFTED[k] = (DRAFTED[k] || 0) + 1; if (DRAFTED[k] >= 2) { d.typedData.message.header.maxFee = "960000000000000000"; d.fee.maxFee = "960000000000000000"; d.txId = C.eip712Digest(d.typedData); } }
    return [200, env(d)];
  }
  if (method === "POST" && r === "submit") return [200, env({ txId: TXID, accepted: true, eligibleAt: NOW, opType: 271 })];
  if (r === "ops") return [200, env(sc.ops)];
  if (r === "membership") return [200, env(sc.membership)];
  let m;
  if ((m = /^identities\/by-wallet\/(0x[0-9a-f]{40})$/i.exec(r))) {
    const w = m[1].toLowerCase();
    if (sc.mine && sc.mine.wallets.some((x) => x.toLowerCase() === w)) return [200, env(sc.mine)];
    if (sc.otherIds && sc.otherIds[w]) return [200, env(sc.otherIds[w])];
    return notFound(`the wallet ${w}`);
  }
  if ((m = /^ratings\/totals\/(0x[0-9a-f]{64})$/i.exec(r))) return [200, env(sc.totals || totals())];
  if ((m = /^ratings\/by-rater\/(0x[0-9a-f]{64})$/i.exec(r))) { const want = /matter=nic/.test(path) ? "nic" : "rep"; return [200, { ...env((sc.given || []).filter((x) => x.matter === want)), next: null }]; }
  if ((m = /^identities\/by-handle\/([a-z0-9_]+)$/.exec(r))) return sc.byHandle && sc.byHandle[m[1]] ? [200, env(sc.byHandle[m[1]])] : notFound(`the handle ${m[1]}`);
  if ((m = /^delegations\/by-holder\/(0x[0-9a-f]{64})$/i.exec(r))) return [200, { ...env(sc.deleg || delegIdentity()), next: null }];
  if ((m = /^delegations\/by-holder\/(0x[0-9a-f]{40})$/i.exec(r))) return [200, { ...env(sc.deleg ? [] : delegWallet(m[1].toLowerCase())), next: null }];
  if ((m = /^membership\/wallets\/(0x[0-9a-f]{40})$/i.exec(r))) { const l = (sc.leftAt || {})[m[1].toLowerCase()]; return [200, env({ wallet: m[1].toLowerCase(), principalId: null, leftAt: l || null })]; }
  if ((m = /^handles\/([a-z0-9_]+)$/.exec(r))) return [200, env((sc.handles || {})[m[1]] || { handle: m[1], valid: true, available: true, status: "free" })];
  if ((m = /^tx\/(0x[0-9a-f]{64})$/i.exec(r))) return sc.tx ? [200, env(sc.tx)] : [404, { read: read(), error: { code: "not_found", message: "neither a block nor the pool holds it" } }];
  return [404, { read: read(), error: { code: "not_found", message: "no such route" } }];
}
function answer(path, method, body) {
  const sc = SC;
  const st = F.status({ today: Math.floor(NOW / DAYMS), now: Math.floor(NOW / 1000), grantedFor: ME });
  if (LIVE.me && LIVE.me.keys && LIVE.me.keys[0] && st.keys[0]) st.keys[0].key.pubkey = LIVE.me.keys[0].pubkey;
  const json = (v, code = 200) => [code, JSON.stringify(v)];
  if (path.startsWith("/api/v1/chain/id/")) { const [code, v] = idRoute(path, method, body); return json(v, code); }
  if (path === "/api/v1/session") return json({ authenticated: true, csrf: "x", admin: true, reads: true, lan: false, app: false, mode: "node", bind: "127.0.0.1:27183", demo: false, network: "mainnet", chain_id: "6529-validator-2", seat_seed: null, moment_seen: Math.floor(NOW / DAYMS), account: null, data_dir: null });
  if (path === "/api/v1/status") return json(st);
  if (path === "/api/v1/setup") return json({ detected_mode: "home", reason: "", os: "macos", device: "Mac mini", headless: false, cores: 8, ram_gb: 16, disk_free_gb: 412, tier: "GOOD", continent_guess: "EUROPE", own_node_found: false, key_password: false, forget_password: false, configurable: [], settings: null });
  if (path === "/api/v1/network") return json({ cycle_day: Math.floor(NOW / DAYMS), accounts: 29, keys: 31, w: 100, parties: 29, cap_inactive: false, recent: [], continents: [], next_keys: 31, next_accounts: 29 });
  if (path === "/api/v1/keys") return json({ keys: st.keys, grants: [] });
  if (path === "/api/v1/alerts") return json({ alerts: [] });
  if (path === "/api/v1/progress") return json(null);
  // a scenario under rule version 7 (rv): the chain's rules at the next slot
  if (path === "/api/v1/chain") return json(sc.rv ? { ...LIVE.chain, rule_version: sc.rv } : LIVE.chain);
  if (path === "/api/v1/awards") return json(LIVE.awards);
  if (path.startsWith("/api/v1/awards/days")) return json(LIVE.days);
  if (path.startsWith("/api/v1/chain/authorization")) return json(LIVE.auth.holder);
  if (path === "/api/v1/chain/me") return json(LIVE.me);
  if (path.startsWith("/api/v1/chain/account/")) {
    const ident = path.toLowerCase().includes(P.slice(2));
    // rule version 7: the identity's leftover apart from what its wallets hold
    return json({ account: P, kind: "identity", own: false, currency: "$fake6529", available: ident ? sc.balance || "3200000000000000000" : sc.walletBalance || "5000000000000000000", ...(ident && sc.leftover != null ? { holdings: { identity: sc.leftover } } : {}), vesting: "0", validator: null, keys: [], days: [], totals: {}, faults: [], as_of: {} });
  }
  if (path.startsWith("/api/v1/cycles")) return json([]);
  return json({ error: "not here" }, 404);
}
const server = createServer((req, res) => {
  const url = new URL(req.url, "http://x");
  const path = url.pathname + (url.search || "");
  if (url.pathname.startsWith("/api/")) {
    let body = "";
    req.on("data", (d) => { body += d; });
    req.on("end", () => {
      const [code, out] = answer(path, req.method, body);
      res.writeHead(code, { "Content-Type": "application/json" });
      res.end(out);
    });
    return;
  }
  const file = url.pathname.startsWith("/assets/") ? join(ASSETS, url.pathname.slice(8)) : join(ASSETS, "index.html");
  if (!existsSync(file)) { res.writeHead(404); return res.end(); }
  res.writeHead(200, { "Content-Type": TYPES[extname(file)] || "application/octet-stream", "Cache-Control": "no-store" });
  res.end(readFileSync(file));
});

// ---------------------------------------------------------------- Chrome
if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) await shoot();

async function shoot() {
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const ORIGIN = `http://127.0.0.1:${server.address().port}`;
  const profile = mkdtempSync(join(tmpdir(), "idshots-"));
  const chrome = spawn(CHROME, ["--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--hide-scrollbars", "--remote-debugging-port=0", `--user-data-dir=${profile}`, "--disable-extensions", "about:blank"], { windowsHide: true, stdio: ["ignore", "ignore", "pipe"] });
  let finished = false;
  const done = (code) => { if (finished) return; finished = true; try { chrome.kill(); } catch (_) {} server.close(); setTimeout(() => { try { rmSync(profile, { recursive: true, force: true }); } catch (_) {} process.exit(code); }, 500); };
  const hard = setTimeout(() => { console.error("idshots: hard limit"); done(2); }, 20 * 60 * 1000);
  const wsUrl = await new Promise((res, rej) => { let b = ""; const t = setTimeout(() => rej(new Error("Chrome did not start")), 30000); chrome.stderr.on("data", (d) => { b += d; const m = b.match(/DevTools listening on (ws:\/\/\S+)/); if (m) { clearTimeout(t); res(m[1]); } }); }).catch((e) => { console.error(e.message); done(2); });
  const ws = new WebSocket(wsUrl);
  await new Promise((r) => ws.addEventListener("open", r, { once: true }));
  let seq = 0; const waiting = new Map(); const events = [];
  ws.addEventListener("message", (ev) => { const m = JSON.parse(ev.data); if (m.id && waiting.has(m.id)) { const { res, rej } = waiting.get(m.id); waiting.delete(m.id); m.error ? rej(new Error(m.error.message)) : res(m.result); } else if (m.method) events.push(m); });
  const send = (method, params = {}, sessionId, ms = 30000) => { const id = ++seq; ws.send(JSON.stringify({ id, method, params, sessionId })); return new Promise((res, rej) => { waiting.set(id, { res, rej }); setTimeout(() => { if (waiting.has(id)) { waiting.delete(id); rej(new Error(`${method} timed out`)); } }, ms); }); };
  const evalIn = async (sessionId, expression) => (await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }, sessionId)).result.value;
  // The stand-in wallet: MetaMask-named, these accounts; it never answers a
  // signature, so a press shows the wallet open.
  const WALLET = (accounts) => `(() => { const provider = { request: async ({ method }) => method === "eth_requestAccounts" ? ${JSON.stringify(accounts)} : method === "wallet_requestPermissions" ? [] : new Promise(() => {}) };
    const info = { uuid: "mm-stand-in", name: "MetaMask", icon: "data:image/svg+xml;base64,${Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="8" fill="#f6851b"/></svg>').toString("base64")}", rdns: "io.metamask" };
    const announce = () => window.dispatchEvent(new CustomEvent("eip6963:announceProvider", { detail: Object.freeze({ info, provider }) }));
    window.addEventListener("eip6963:requestProvider", announce); announce(); })();`;
  const report = [];
  const all = scenarios();
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  try {
    for (const [name, sc] of Object.entries(all)) {
      if (ONLY && !ONLY.split(",").includes(name)) continue;
      SC = sc;
      for (const theme of ["dark", "light"]) for (const w of WIDTHS) {
        const mobile = w < 761, dpr = mobile ? 2 : 1, hgt = mobile ? 844 : 900;
        for (const k of Object.keys(DRAFTED)) delete DRAFTED[k];
        const { targetId } = await send("Target.createTarget", { url: "about:blank" });
        const one = (async () => {
          const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
          await send("Page.enable", {}, sessionId); await send("Runtime.enable", {}, sessionId); await send("Network.enable", {}, sessionId);
          await send("Emulation.setDeviceMetricsOverride", { width: w, height: hgt, deviceScaleFactor: dpr, mobile }, sessionId);
          await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: theme }] }, sessionId);
          await send("Emulation.setTimezoneOverride", { timezoneId: "UTC" }, sessionId);
          const session = Object.entries(sc.session || {}).map(([k, v]) => `try { sessionStorage.setItem(${JSON.stringify(k)}, ${JSON.stringify(JSON.stringify(v))}); } catch (_) {}`).join("");
          await send("Page.addScriptToEvaluateOnNewDocument", { source: `(() => { const off = ${NOW} - Date.now(); const D = Date; class FD extends D { constructor(...a) { super(...(a.length ? a : [D.now() + off])); } static now() { return D.now() + off; } } window.Date = FD; })();` + (sc.wallet ? WALLET(sc.accounts || [ME, ...(sc.others || [])]) : "") + session }, sessionId);
          const start = events.length;
          await send("Page.navigate", { url: ORIGIN + sc.path }, sessionId);
          await evalIn(sessionId, "new Promise(r => { const go = () => document.fonts.ready.then(() => setTimeout(r, 1400)); if (document.readyState === 'complete') go(); else addEventListener('load', go); })");
          // a press on Identity first (Remove, Revoke), then the wallet
          for (const [sel, text, nth] of sc.clickFirst || []) await evalIn(sessionId, `(async () => { const b = [...document.querySelectorAll(${JSON.stringify(sel)})].filter(x => x.textContent.includes(${JSON.stringify(text)}))[${nth}]; if (b) b.click(); await new Promise(r => setTimeout(r, 900)); })()`);
          if (sc.wallet) {
            await evalIn(sessionId, "(async () => { const b = [...document.querySelectorAll('button.wallet')][0]; if (b) b.click(); await new Promise(r => setTimeout(r, 900)); })()");
            if (sc.chip) await evalIn(sessionId, `(async () => { const b = [...document.querySelectorAll("button.idchip")].find(x => x.textContent === ${JSON.stringify(sc.chip)}); if (b) b.click(); await new Promise(r => setTimeout(r, 400)); })()`);
            if (sc.select) await evalIn(sessionId, `(async () => { const s = document.querySelector("select.v"); if (s) { s.value = ${JSON.stringify(sc.select)}; s.dispatchEvent(new Event("change", { bubbles: true })); } await new Promise(r => setTimeout(r, 400)); })()`);
            for (const [sel, v] of sc.fill || []) await evalIn(sessionId, `(async () => { const i = document.querySelector(${JSON.stringify(sel)}); if (i) { i.value = ${JSON.stringify(v)}; i.dispatchEvent(new Event("input", { bubbles: true })); } await new Promise(r => setTimeout(r, 900)); document.activeElement && document.activeElement.blur(); })()`);
            if (sc.press) await evalIn(sessionId, `(async () => { const b = [...document.querySelectorAll("button")].find((x) => x.textContent.includes(${JSON.stringify(sc.press)}) && !x.disabled); if (b) b.click(); await new Promise(r => setTimeout(r, 1500)); })()`);
          }
          if (sc.expect && sc.expect.has) await evalIn(sessionId, `new Promise(r => { const t0 = Date.now(); const go = () => document.querySelector(${JSON.stringify(sc.expect.has)}) || Date.now() - t0 > 6000 ? setTimeout(r, 300) : setTimeout(go, 100); go(); })`);
          const wrong = sc.expect ? JSON.parse(await evalIn(sessionId, `JSON.stringify({ has: !!document.querySelector(${JSON.stringify(sc.expect.has || "body")}) })`)) : { has: true };
          const checks = JSON.parse(await evalIn(sessionId, `JSON.stringify({ sw: document.documentElement.scrollWidth, styled: document.querySelectorAll('[style]').length,
            wide: [...document.querySelectorAll("body *")].filter(e => e.getClientRects().length && e.getBoundingClientRect().right > ${w} + 1 && ![...e.children].some(c => c.getBoundingClientRect().right > ${w} + 1)).slice(0, 4).map(e => Math.round(e.getBoundingClientRect().right) + " " + e.tagName.toLowerCase() + "." + String(e.className && e.className.baseVal !== undefined ? e.className.baseVal : e.className).replace(/ /g, ".") + " " + (e.textContent || "").slice(0, 24)),
            cut: [...document.querySelectorAll("input.v.mono")].filter(i => i.value && i.scrollWidth > i.clientWidth + 1).map(i => i.value.slice(0, 12) + " " + i.scrollWidth + ">" + i.clientWidth),
            small: [...document.querySelectorAll('body *')].filter(e => e.childElementCount === 0 && e.textContent.trim() && e.getClientRects().length && parseFloat(getComputedStyle(e).fontSize) * (e.ownerSVGElement ? (e.ownerSVGElement.getBoundingClientRect().width / (e.ownerSVGElement.viewBox.baseVal.width || 1)) : 1) < 11.5).map(e => e.textContent.trim().slice(0, 30)).slice(0, 5) })`));
          const offOrigin = events.slice(start).filter((e) => e.method === "Network.requestWillBeSent" && !e.params.request.url.startsWith(ORIGIN) && !e.params.request.url.startsWith("data:")).map((e) => e.params.request.url);
          const errors = events.slice(start).filter((e) => (e.method === "Runtime.exceptionThrown") || (e.method === "Runtime.consoleAPICalled" && e.params.type === "error")).map((e) => JSON.stringify(e.params).slice(0, 300));
          if (FOLD) {
            const first = await send("Page.captureScreenshot", { format: "png", clip: { x: 0, y: 0, width: w, height: hgt, scale: 1 } }, sessionId, 60000);
            writeFileSync(join(OUT, `${name}.${theme}.${w}.fold.png`), Buffer.from(first.data, "base64"));
          }
          await send("Runtime.evaluate", { expression: "document.head.insertAdjacentHTML('beforeend', '<style>.tabbar{position:static!important}</style>'); 0" }, sessionId);
          const height = Math.max(hgt, await evalIn(sessionId, "Math.ceil(document.documentElement.scrollHeight)"));
          await send("Emulation.setDeviceMetricsOverride", { width: w, height, deviceScaleFactor: dpr, mobile }, sessionId);
          await sleep(150);
          const shot = await send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true, clip: { x: 0, y: 0, width: w, height, scale: 1 } }, sessionId, 60000);
          const file = join(OUT, `${name}.${theme}.${w}.png`);
          writeFileSync(file, Buffer.from(shot.data, "base64"));
          const problems = [...(!wrong.has ? [`never showed ${sc.expect.has}`] : []), ...(checks.sw > w ? [`${checks.sw} px wide (${checks.wide.join(", ")})`] : []), ...(checks.small.length ? [`under 12 px: ${checks.small.join(" | ")}`] : []), ...(checks.cut.length ? [`address cut in its field: ${checks.cut.join(" | ")}`] : []), ...(checks.styled ? [`${checks.styled} style attributes`] : []), ...offOrigin.map((x) => `off origin: ${x}`), ...errors.map((x) => `error: ${x}`)];
          report.push({ name, theme, width: w, file, problems });
          console.log(`${problems.length ? "FAIL" : "ok  "} ${file}${problems.length ? "  " + problems.join("; ") : ""}`);
        })();
        const limit = new Promise((_, rej) => setTimeout(() => rej(new Error(`${name} ${theme} ${w}: over ${PAGE_LIMIT_MS} ms`)), PAGE_LIMIT_MS));
        try { await Promise.race([one, limit]); } catch (e) { report.push({ name, theme, width: w, file: null, problems: [e.message] }); console.log(`FAIL ${name} ${theme} ${w}: ${e.message}`); }
        await send("Target.closeTarget", { targetId }).catch(() => {});
      }
    }
  } catch (e) { console.error("idshots failed:", e.message); writeFileSync(join(OUT, "report.json"), JSON.stringify(report, null, 1)); clearTimeout(hard); done(1); }
  writeFileSync(join(OUT, "report.json"), JSON.stringify(report, null, 1));
  clearTimeout(hard);
  done(report.some((r) => r.problems.length) ? 1 : 0);
}

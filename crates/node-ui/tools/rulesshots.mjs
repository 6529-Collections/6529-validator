// Rule version 9's screens (assets/rules.js, assets/cosign.js) rendered
// from the real assets in headless Chrome, as idshots.mjs renders
// Identity's: a small server serves assets/ and answers /api/v1 from
// tools/fixtures.mjs and the fake node's chain story (tools/fakechain.json),
// and the chain's identity routes from the made-up accounts below: an
// identity of four wallets, a shared account of three members under 2 of
// 3, and a node that drafts and reads requests as chain-api policy.rs does
// (its shapes, with a threshold rule's figures). Every wallet and figure
// here is made up.
//
//   node crates/node-ui/tools/rulesshots.mjs --out DIR [--only a,b] [--widths 1440,390] [--fold]
//
// Writes DIR/<scenario>.<theme>.<width>.png and DIR/report.json with each
// render's checks: no request off the page's origin, no console error, no
// horizontal scroll, no text under 12 px, no style attribute. No window
// opens; Chrome is killed at the end or on any failure. Nothing is fetched
// from the internet; the wallet is a stand-in announced through EIP-6963.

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
const K = await import("../assets/cosign.js");
const R = await import("../assets/rules.js");
const HERE = dirname(fileURLToPath(import.meta.url));
const ASSETS = join(HERE, "..", "assets");
const args = process.argv.slice(2);
const arg = (k, d) => (args.includes(k) ? args[args.indexOf(k) + 1] : d);
const OUT = arg("--out", join(tmpdir(), "rulesshots"));
const ONLY = arg("--only", null);
const WIDTHS = arg("--widths", "1440,390").split(",").map(Number);
const FOLD = args.includes("--fold");
// --probe "<expression>": its value on each page, printed (for debugging)
const PROBE = arg("--probe", null);
const CHROME = process.env.CHROME || "C:/Program Files/Google/Chrome/Application/chrome.exe";
const PAGE_LIMIT_MS = 45000;
mkdirSync(OUT, { recursive: true });

// ---------------------------------------------------------------- the made-up accounts
const FAKE = JSON.parse(readFileSync(join(HERE, "fakechain.json"), "utf8"));
const LIVE = FAKE.stories.awards;
const ME = FAKE.account;
const NOW = LIVE.now;
const DAYMS = 86400000;
const Z32 = "0x" + "0".repeat(64);
const NET = LIVE.chain.network_id;
const ASSET = LIVE.chain.currency.asset_id;
const P = "0x" + "a1c4".repeat(16);
const SH = "0x" + "5e3a".repeat(16);
const W2 = "0x5eed00000000000000000000000000000000a1b2";
const W3 = "0x3c9e0000000000000000000000000000000071d4";
const W4 = "0xb04a00000000000000000000000000000000e65f";
const H1 = "0x9c11000000000000000000000000000000005e21";
const OUTSIDE = "0x6c2a0000000000000000000000000000000019e7";
// each wallet's stand-in signature, low s, as the node recovers it here
const sigOf = (a) => "0x" + String(a).slice(2, 10).repeat(8) + "11".repeat(32) + "1b";
const whoSigned = (s) => [ME, W2, W3, W4, H1, OUTSIDE].find((a) => sigOf(a) === String(s).toLowerCase()) || null;

const identity = () => ({ principalId: P, kind: "person", status: "active", createdHeight: 3, handle: "sample_holder", anchor: ME, primary: W2, primarySource: "delegation", wallets: [ME, W2, W3, W4],
  profile: null, rep: { total: "12400", raters: 18 }, nic: { total: "1250", raters: 9 }, level: { level: 42, raw: "362400", rep: "12400", tdh: "350000", tdhDay: 20777 }, mergedInto: null, legacyId: null });
// the node's JSON of a policy over `members`, k for each rule
// (a shared wallet's recovery person, `person`, is the last member and
// its recovery rule alone)
function policyJson(members, ks, bound, person = null) {
  const rules = Object.entries(ks).filter(([cls, k]) => k != null && !(person && cls === "recovery")).map(([cls, k]) => ({ class: cls, tree: R.thresholdTree(k, members.length), direct: true, fewest: Math.min(k, members.length), most: Math.min(k, members.length), alone: k === 1 ? members.map((_, i) => i) : [] }));
  if (person) rules.push({ class: "recovery", tree: { op: "member", member: members.length }, direct: true, fewest: 1, most: 1, alone: [members.length] });
  const all = person ? [...members, person] : members;
  return { version: 1, members: all.map((address, index) => ({ index, address, ...(bound ? { bound: true } : {}) })), rules, recovery: ks.recovery != null || !!person, body: R.policyBody(members, { money: ks.money, policy: ks.policy, recovery: person ? null : ks.recovery ?? null }, person) };
}
const OPS9 = ["BALANCE_TRANSFER", "IDENTITY_CREATE", "PROFILE_REPLACE", "HANDLE_CLAIM", "NONCE_SKIP", "CAPABILITY_GRANT", "CAPABILITY_REVOKE", "RATING_SET", "IDENTITY_JOIN", "IDENTITY_REMOVE", "DELEGATION_SET", "DELEGATION_REVOKE", "POLICY_SET", "RECOVERY_START", "SHARED_CREATE", "POLICY_CANCEL"];
const ops = () => ({ ruleVersion: 9, currencyAsset: ASSET, rejoinWaitMs: DAYMS, maxValidityMs: DAYMS, ops: OPS9.map((name, i) => ({ opType: i + 1, opVersion: 1, name, primaryType: name, body: [], principalZero: false })) });
const membership = () => ({ log: { head: Z32, changes: 9000, wallets: 9000 }, import: { fileHash: "0x" + "4f".repeat(32), count: 4096, next: 4096, startMs: NOW - 3 * 3600000, doneHeight: 57001, completed: true }, daysSaved: [] });
const read = () => ({ at: "head", height: 57850, root: Z32, slot: 59400, time: NOW, finalizedHeight: 57845, headHeight: 57850, network: NET });

function accounts(sc) {
  const idPolicy = sc.idRules ? { policy: policyJson([ME, W2, W3], sc.idRules, true), pending: sc.idPending || null, seq: "1" } : { policy: null, pending: null, seq: null };
  const shared = { account: SH, kind: "shared", status: "active", seq: "0", nowMs: String(NOW), createdHeight: 57001, balance: { asset: ASSET, available: "125000000000000000000" }, nextNonce: "4",
    policy: policyJson([ME, W2, H1], { money: 2, policy: 2, recovery: null }, false, sc.sharedRecovery ? OUTSIDE : null), pending: sc.sharedPending || null };
  const id = { account: P, kind: "identity", status: "active", nowMs: String(NOW), ...idPolicy, wallets: [ME, W2, W3, W4].map((address) => ({ address, proven: address !== W4 })) };
  return { id, shared };
}

// ---------------------------------------------------------------- the fake node's drafts and readings
const DRAFTS = new Map();
const CLASS_OF = { BALANCE_TRANSFER: "money", POLICY_SET: "policy", POLICY_CANCEL: "policy", RECOVERY_START: "recovery", IDENTITY_JOIN: "policy", IDENTITY_REMOVE: "policy", DELEGATION_SET: "money" };
const SMALL = (t) => /^uint(8|16|32)$/.test(t);
function draftOf(req) {
  const spec = K.REQUEST_OPS[req.opType];
  const valid = Number(req.validForMs || 3600000);
  const header = { ruleVersion: 9, principal: req.principal || Z32, keyType: 1, keyId: C.addressWord(req.signer), authRef: Z32, nonceLane: 0, nonce: "4", notBefore: String(NOW - 60000), expiresAt: String(NOW + valid), ethRefNumber: "0", ethRefHash: Z32, feeMode: 3, sponsorRef: Z32, maxFee: "640000000000000000", maxWork: "420000", tipPerRU: "0" };
  const val = (t, v) => (/^uint\d+$/.test(t) ? (SMALL(t) ? Number(v) : String(v)) : t.endsWith("[]") ? v : String(v ?? "").toLowerCase());
  const body = Object.fromEntries(spec.body.map(([n, t]) => [n, val(t, (req.body || {})[n])]));
  const types = { EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }], [spec.primary]: [{ name: "header", type: "TxHeader" }, { name: "body", type: `${spec.primary}Body` }], TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })), [`${spec.primary}Body`]: spec.body.map(([name, type]) => ({ name, type })),
    ...Object.fromEntries(Object.entries(spec.structs || {}).map(([k, v]) => [k, v.map(([name, type]) => ({ name, type }))])) };
  const typedData = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: spec.primary, types, message: { header, body } };
  const unsigned = "0x" + (DRAFTS.size + 1).toString(16).padStart(4, "0") + "ab".repeat(120);
  const txId = C.eip712Digest(typedData);
  DRAFTS.set(unsigned, { req, typedData, txId });
  const payer = req.principal === SH || (SC && SC.poor) ? { kind: "wallet", account: req.signer } : req.principal ? { kind: "identity", account: req.principal } : { kind: "wallet", account: req.signer };
  return { txId, opType: 0, opName: req.opType, opVersion: 1, typedData, unsigned, envelope: { networkId: NET, header }, signatures: [], fee: { maxWork: "420000", worst: "284000000000000000", maxFee: header.maxFee, sizeBytes: 640 }, feePayer: payer, readAt: 57850 };
}
function describeOf(sc, unsigned, sigs) {
  const D = DRAFTS.get(unsigned);
  if (!D) return null;
  const { req, typedData, txId } = D;
  const A = accounts(sc);
  const acct = req.principal === SH ? A.shared : req.principal === P ? A.id : null;
  const e0 = req.signer;
  const joiner = req.opType === "IDENTITY_JOIN" ? req.body.wallet : null;
  const got = sigs.map(whoSigned);
  let rule;
  let complete = false;
  const ok = new Set();
  const rows = got.map((a, i) => {
    if (!a) return { address: null, ok: false, problem: "bad" };
    if (got.indexOf(a) < i) return { address: a, ok: false, problem: "twice" };
    const role = a === e0 ? 0 : a === joiner ? 4 : 2;
    return { address: a, role, ok: true, problem: null };
  });
  rows.filter((r) => r.ok).forEach((r) => ok.add(r.address));
  const cls = CLASS_OF[req.opType];
  if (acct && acct.policy && cls) {
    const pol = acct.policy;
    const r = pol.rules.find((x) => x.class === cls);
    const n = pol.members.length, k = R.thresholdOf(r.tree, n);
    rows.forEach((x) => { if (x.ok && x.role === 2 && !pol.members.some((m) => m.address === x.address)) { x.ok = false; x.problem = "not_member"; ok.delete(x.address); } });
    const signed = pol.members.filter((m) => ok.has(m.address)).map((m) => m.address);
    const s = signed.length;
    complete = s === k && ok.has(e0) && (!joiner || ok.has(joiner));
    rule = { kind: "rule", class: cls, tree: r.tree, members: pol.members.map((m) => ({ ...m, signed: signed.includes(m.address), helps: !signed.includes(m.address) && s < k, entry0: m.address === e0 })), entry0Member: pol.members.some((m) => m.address === e0), meets: s >= k, canComplete: s <= k, fewestMore: s <= k ? k - s : null, fewest: k, most: k, leftOut: [] };
  } else if (acct && !acct.policy && req.opType === "POLICY_SET") {
    const ws = acct.wallets.map((w) => w.address);
    complete = ws.every((w) => ok.has(w));
    rule = { kind: "every", wallets: ws.map((address) => ({ address, signed: ok.has(address) })) };
  } else {
    complete = ok.has(e0);
    rule = { kind: "one", signer: e0 };
  }
  const submit = complete ? [{ role: 0, keyType: 1, sig: sigOf(e0) }, ...[...ok].filter((a) => a !== e0).map((a) => ({ role: a === joiner ? 4 : 2, keyType: 1, sig: sigOf(a) }))] : [];
  let effect = null;
  const sets = () => (req.body && Array.isArray(req.body.members) ? { version: 1, ...R.policyFromBody(req.body), body: req.body } : null);
  if (req.opType === "POLICY_SET") effect = { kind: "policy_set", first: !(acct && acct.policy), atOnce: !!sc.atOnce || !(acct && acct.policy), appliesAtMs: String(NOW + 2 * DAYMS), delayMs: String(2 * DAYMS), replacesWaiting: false, dropsWaiting: false, policy: sets(), fails: null };
  if (req.opType === "RECOVERY_START") effect = { kind: "recovery_start", appliesAtMs: String(NOW + 30 * DAYMS), delayMs: String(30 * DAYMS), replacesWaiting: false, policy: sets(), fails: null };
  if (req.opType === "POLICY_CANCEL") effect = { kind: "policy_cancel", cancels: Number(req.body.kind) === 2 ? "recovery" : "weakening", fails: null };
  if (req.opType === "SHARED_CREATE") effect = { kind: "shared_create", account: R.sharedAccountId(txId), policy: sets(), fails: null };
  if (req.opType === "IDENTITY_REMOVE") effect = { kind: "identity_remove", wallet: req.body.wallet, rulesAfter: acct && acct.policy && acct.policy.members.some((m) => m.address === req.body.wallet) ? acct.policy : null, dropsWaiting: false };
  if (req.opType === "BALANCE_TRANSFER") effect = { kind: "transfer", currency: true, amount: String(req.body.amount), recipientKind: req.body.recipientKind, recipient: req.body.recipient };
  return {
    txId, opType: 0, opName: req.opType, opVersion: 1, typedData, header: typedData.message.header, admission: null,
    principal: { id: req.principal || Z32, kind: acct ? acct.kind : null, status: acct ? "active" : null, handle: acct === A.id ? "sample_holder" : null },
    entry0: e0, joiner, class: cls || null, rule, signatures: rows, complete, submit, room: 15, workOk: true,
    window: { notBefore: String(NOW - 60000), expiresAt: typedData.message.header.expiresAt, nowMs: String(NOW), state: "open" },
    nonce: { lane: 0, nonce: "4", next: "4", state: "ready" },
    fee: { maxFee: typedData.message.header.maxFee, maxWork: "420000", sizeBytes: 640, payer: req.principal === SH ? { kind: "wallet", account: e0 } : { kind: req.principal ? "identity" : "wallet", account: req.principal || e0 } },
    effect, ready: complete,
  };
}
// A request already begun: drafted, signed by the wallets given.
function request(sc, req, signers) {
  const d = draftOf(req);
  const desc = describeOf(sc, d.unsigned, signers.map(sigOf));
  return { txId: d.txId, rec: { unsigned: d.unsigned, sigs: signers.map(sigOf), until: Number(d.typedData.message.header.expiresAt), at: NOW - 600000, what: K.requestTitle(desc, { cur: "$fake6529" }) } };
}
const SEND = { opType: "BALANCE_TRANSFER", principal: SH, signer: ME, body: { assetId: ASSET, amount: "25000000000000000000", recipientKind: 2, recipient: C.addressWord(OUTSIDE), memo: Z32 }, cosigners: [W2], validForMs: 23 * 3600000 };

// ---------------------------------------------------------------- the scenarios
function scenarios() {
  const S = {};
  const base = (o = {}) => ({ path: "/shared", ...o });
  S["shared-list"] = base({ expect: { has: ".txp-list" } });
  S["shared-account"] = base({ path: `/shared/${SH}`, sharedPending: { kind: "weakening", appliesAtMs: String(NOW + 40 * 3600000), policy: policyJson([ME, W2, H1], { money: 1, policy: 2 }) }, expect: { has: ".rulewait" } });
  S["shared-create"] = base({ path: "/shared/create", wallet: true, fill: [["input[aria-label='Member 2']", W2], ["input[aria-label='Member 3']", H1]], press: "Add a recovery person", fill2: [["input[aria-label='Recovery person']", OUTSIDE]], expect: { has: ".checkcard" } });
  S["shared-person"] = base({ path: `/shared/${SH}`, sharedRecovery: true, expect: { has: ".shmembers" } });
  S["shared-send"] = base({ path: `/shared/${SH}/send`, wallet: true, fill: [["input[aria-label='To']", OUTSIDE], ["input[aria-label='Amount']", "25"]], expect: { has: ".checkcard" } });
  S["shared-fund"] = base({ path: `/shared/${SH}/fund`, wallet: true, fill: [["input[aria-label='Amount']", "50"]], expect: { has: ".checkcard" } });
  S["shared-rules"] = base({ path: `/shared/${SH}/rules`, wallet: true, expect: { has: ".checkcard" } });
  S["shared-cancel"] = base({ path: `/shared/${SH}/cancel`, wallet: true, sharedPending: { kind: "weakening", appliesAtMs: String(NOW + 40 * 3600000), policy: policyJson([ME, W2, H1], { money: 1, policy: 2 }) }, expect: { has: ".checkcard" } });
  S["shared-recovery"] = base({ path: `/shared/${SH}/recovery`, wallet: true, accounts: [OUTSIDE], sharedRecovery: true, expect: { has: ".checkcard" } });
  S["sign-paste"] = base({ path: "/transactions/sign", kept: (sc) => [request(sc, SEND, [ME])], expect: { has: "textarea" } });
  S["sign-request"] = base({ path: "kept-request", kept: (sc) => [request(sc, SEND, [ME])], wallet: true, accounts: [W2], expect: { has: ".checkcard" } });
  S["sign-ready"] = base({ path: "kept-request", kept: (sc) => [request(sc, SEND, [ME, W2])], wallet: true, accounts: [W2], expect: { has: ".cossigners" } });
  S["identity-rules"] = base({ path: "/identity", idRules: { money: 2, policy: 2, recovery: 1 }, idPending: { kind: "weakening", appliesAtMs: String(NOW + 30 * 3600000), policy: policyJson([ME, W2, W3], { money: 1, policy: 2, recovery: 1 }, true) }, expect: { has: ".rulesec" } });
  S["identity-none"] = base({ path: "/identity", expect: { has: ".rulesec" } });
  S["identity-first"] = base({ path: "/identity/rules", wallet: true, expect: { has: ".checkcard" } });
  S["identity-remove"] = base({ path: "/identity/rules/remove", idRules: { money: 2, policy: 2 }, wallet: true, chip: "0x3c9e…71d4", expect: { has: ".checkcard" } });
  S["sign-rules"] = base({ path: "kept-request", kept: (sc) => [request(sc, { opType: "POLICY_SET", principal: SH, signer: ME, body: R.policyBody([ME, W2, OUTSIDE], { money: 2, policy: 2, recovery: null }), cosigners: [W2], validForMs: 23 * 3600000 }, [ME])], wallet: true, accounts: [W2], expect: { has: ".cosrules" } });
  S["identity-cancel-poor"] = base({ path: "/identity/rules/cancel", poor: true, idRules: { money: 2, policy: 2 }, idPending: { kind: "weakening", appliesAtMs: String(NOW + 30 * 3600000), policy: policyJson([ME, W2, W3], { money: 1, policy: 1 }, true) }, wallet: true, expect: { has: ".feeshort" } });
  S["identity-add"] = base({ path: "/identity/rules/add", idRules: { money: 2, policy: 2 }, wallet: true, fill: [["input[aria-label='New wallet']", OUTSIDE]], expect: { has: ".checkcard" } });
  return S;
}

// ---------------------------------------------------------------- the server
const TYPES = { ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".woff2": "font/woff2", ".html": "text/html; charset=utf-8" };
let SC = null;
const env = (data) => ({ read: read(), data });
function idRoute(path, method, body) {
  const sc = SC;
  const r = path.replace(/\?.*$/, "").slice("/api/v1/chain/id/".length);
  const A = accounts(sc);
  if (method === "POST" && r === "draft") return [200, env(draftOf(JSON.parse(body || "{}")))];
  if (method === "POST" && r === "describe") {
    const b = JSON.parse(body || "{}");
    const d = describeOf(sc, b.unsigned, (b.signatures || []).map((s) => s.sig));
    return d ? [200, env(d)] : [400, { read: read(), error: { code: "bad_request", message: "unsigned: these bytes are not exactly one transaction" } }];
  }
  if (method === "POST" && r === "submit") return [200, env({ txId: Z32, accepted: true })];
  if (r === "ops") return [200, env(ops())];
  if (r === "membership") return [200, env(membership())];
  let m;
  if ((m = /^identities\/by-wallet\/(0x[0-9a-f]{40})$/i.exec(r))) return [ME, W2, W3, W4].includes(m[1].toLowerCase()) ? [200, env(identity())] : [404, { read: read(), error: { code: "not_found", message: "no identity has that wallet" } }];
  if (/^ratings\/totals\//.test(r)) return [200, env([])];
  if (/^delegations\/by-holder\//.test(r)) return [200, { ...env([]), next: null }];
  if (/^membership\/wallets\//.test(r)) return [200, env({ leftAt: null })];
  if ((m = /^policy\/wallet\/(0x[0-9a-f]{40})$/i.exec(r))) {
    const w = m[1].toLowerCase();
    return [200, env({ wallet: w, proven: w !== W4 && w !== "0x1111111111111111111111111111111111111111", boundTo: [ME, W2, W3, W4].includes(w) ? P : null })];
  }
  if ((m = /^policy\/by-member\/(0x[0-9a-f]{40})$/i.exec(r))) {
    const w = m[1].toLowerCase();
    const inShared = A.shared.policy.members.some((x) => x.address === w);
    return [200, env({ wallet: w, proven: w !== W4 && w !== "0x1111111111111111111111111111111111111111", boundTo: [ME, W2, W3, W4].includes(w) ? P : null, accounts: inShared ? [{ account: SH, kind: "shared", handle: null, member: true, inWaitingChange: false, classes: ["money", "policy"] }] : [] })];
  }
  if ((m = /^policy\/(0x[0-9a-f]{64})$/i.exec(r))) return m[1].toLowerCase() === P ? [200, env(A.id)] : [200, env(A.shared)];
  if ((m = /^shared\/(0x[0-9a-f]{64})$/i.exec(r))) return m[1].toLowerCase() === SH ? [200, env(A.shared)] : [404, { read: read(), error: { code: "not_found", message: "no shared account has that id" } }];
  if (/^tx\//.test(r)) return [404, { read: read(), error: { code: "not_found", message: "neither a block nor the pool holds it" } }];
  return [404, { read: read(), error: { code: "not_found", message: "no such route" } }];
}
function answer(path, method, body) {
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
  if (path === "/api/v1/chain") return json(LIVE.chain);
  if (path === "/api/v1/awards") return json(LIVE.awards);
  if (path.startsWith("/api/v1/awards/days")) return json(LIVE.days);
  if (path.startsWith("/api/v1/chain/authorization")) return json(LIVE.auth.holder);
  if (path === "/api/v1/chain/me") return json(LIVE.me);
  if (path.startsWith("/api/v1/chain/account/")) {
    const a = path.slice("/api/v1/chain/account/".length).replace(/\?.*$/, "").toLowerCase();
    const available = SC && SC.poor && a === ME ? "100000000000000000" : SC && SC.poor && a === W3 ? "0" : "3200000000000000000";
    return json({ account: a, kind: "identity", own: false, currency: "$fake6529", available, vesting: "0", validator: null, keys: [], days: [], totals: {}, faults: [], as_of: {} });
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
  const profile = mkdtempSync(join(tmpdir(), "rulesshots-"));
  const chrome = spawn(CHROME, ["--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--hide-scrollbars", "--remote-debugging-port=0", `--user-data-dir=${profile}`, "--disable-extensions", "about:blank"], { windowsHide: true, stdio: ["ignore", "ignore", "pipe"] });
  let finished = false;
  const done = (code) => { if (finished) return; finished = true; try { chrome.kill(); } catch (_) {} server.close(); setTimeout(() => { try { rmSync(profile, { recursive: true, force: true }); } catch (_) {} process.exit(code); }, 500); };
  const hard = setTimeout(() => { console.error("rulesshots: hard limit"); done(2); }, 20 * 60 * 1000);
  const wsUrl = await new Promise((res, rej) => { let b = ""; const t = setTimeout(() => rej(new Error("Chrome did not start")), 30000); chrome.stderr.on("data", (d) => { b += d; const m = b.match(/DevTools listening on (ws:\/\/\S+)/); if (m) { clearTimeout(t); res(m[1]); } }); }).catch((e) => { console.error(e.message); done(2); });
  const ws = new WebSocket(wsUrl);
  await new Promise((r) => ws.addEventListener("open", r, { once: true }));
  let seq = 0; const waiting = new Map(); const events = [];
  ws.addEventListener("message", (ev) => { const m = JSON.parse(ev.data); if (m.id && waiting.has(m.id)) { const { res, rej } = waiting.get(m.id); waiting.delete(m.id); m.error ? rej(new Error(m.error.message)) : res(m.result); } else if (m.method) events.push(m); });
  const send = (method, params = {}, sessionId, ms = 30000) => { const id = ++seq; ws.send(JSON.stringify({ id, method, params, sessionId })); return new Promise((res, rej) => { waiting.set(id, { res, rej }); setTimeout(() => { if (waiting.has(id)) { waiting.delete(id); rej(new Error(`${method} timed out`)); } }, ms); }); };
  const evalIn = async (sessionId, expression) => (await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }, sessionId)).result.value;
  const WALLET = (accounts) => `(() => { const provider = { request: async ({ method }) => method === "eth_requestAccounts" ? ${JSON.stringify(accounts)} : method === "wallet_requestPermissions" ? [] : new Promise(() => {}) };
    const info = { uuid: "mm-stand-in", name: "MetaMask", icon: "data:image/svg+xml;base64,${Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="8" fill="#f6851b"/></svg>').toString("base64")}", rdns: "io.metamask" };
    const announce = () => window.dispatchEvent(new CustomEvent("eip6963:announceProvider", { detail: Object.freeze({ info, provider }) }));
    window.addEventListener("eip6963:requestProvider", announce); announce(); })();`;
  const report = [];
  const all = scenarios();
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const fillAll = async (sessionId, list) => { for (const [sel, v] of list || []) await evalIn(sessionId, `(async () => { const i = document.querySelector(${JSON.stringify(sel)}); if (i) { i.value = ${JSON.stringify(v)}; i.dispatchEvent(new Event("input", { bubbles: true })); } await new Promise(r => setTimeout(r, 900)); document.activeElement && document.activeElement.blur(); })()`); };
  try {
    for (const [name, sc] of Object.entries(all)) {
      if (ONLY && !ONLY.split(",").includes(name)) continue;
      SC = sc;
      const kept = sc.kept ? sc.kept(sc) : [];
      const path = sc.path === "kept-request" ? `/transactions/sign/${kept[0].txId}` : sc.path;
      const store = { "validator.requests": Object.fromEntries(kept.map((k) => [k.txId, k.rec])) };
      for (const theme of ["dark", "light"]) for (const w of WIDTHS) {
        const mobile = w < 761, dpr = mobile ? 2 : 1, hgt = mobile ? 844 : 900;
        const { targetId } = await send("Target.createTarget", { url: "about:blank" });
        const one = (async () => {
          const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
          await send("Page.enable", {}, sessionId); await send("Runtime.enable", {}, sessionId); await send("Network.enable", {}, sessionId);
          await send("Emulation.setDeviceMetricsOverride", { width: w, height: hgt, deviceScaleFactor: dpr, mobile }, sessionId);
          await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: theme }] }, sessionId);
          await send("Emulation.setTimezoneOverride", { timezoneId: "UTC" }, sessionId);
          const seed = Object.entries(store).map(([k, v]) => `try { localStorage.setItem(${JSON.stringify(k)}, ${JSON.stringify(JSON.stringify(v))}); } catch (_) {}`).join("");
          await send("Page.addScriptToEvaluateOnNewDocument", { source: `(() => { const off = ${NOW} - Date.now(); const D = Date; class FD extends D { constructor(...a) { super(...(a.length ? a : [D.now() + off])); } static now() { return D.now() + off; } } window.Date = FD; })();` + (sc.wallet ? WALLET(sc.accounts || [ME]) : "") + seed }, sessionId);
          const start = events.length;
          await send("Page.navigate", { url: ORIGIN + path }, sessionId);
          await evalIn(sessionId, "new Promise(r => { const go = () => document.fonts.ready.then(() => setTimeout(r, 1600)); if (document.readyState === 'complete') go(); else addEventListener('load', go); })");
          if (sc.wallet) {
            await evalIn(sessionId, "(async () => { const b = [...document.querySelectorAll('button.wallet')][0]; if (b) b.click(); await new Promise(r => setTimeout(r, 1200)); })()");
            if (sc.chip) await evalIn(sessionId, `(async () => { const b = [...document.querySelectorAll("button.idchip")].find(x => x.textContent === ${JSON.stringify(sc.chip)}); if (b) b.click(); await new Promise(r => setTimeout(r, 600)); })()`);
            await fillAll(sessionId, sc.fill);
            if (sc.press) await evalIn(sessionId, `(async () => { const b = [...document.querySelectorAll("button")].find((x) => x.textContent.includes(${JSON.stringify(sc.press)}) && !x.disabled); if (b) b.click(); await new Promise(r => setTimeout(r, 900)); })()`);
            await fillAll(sessionId, sc.fill2);
            await sleep(1500);
          }
          if (sc.expect && sc.expect.has) await evalIn(sessionId, `new Promise(r => { const t0 = Date.now(); const go = () => document.querySelector(${JSON.stringify(sc.expect.has)}) || Date.now() - t0 > 6000 ? setTimeout(r, 300) : setTimeout(go, 100); go(); })`);
          const wrong = sc.expect ? JSON.parse(await evalIn(sessionId, `JSON.stringify({ has: !!document.querySelector(${JSON.stringify(sc.expect.has || "body")}) })`)) : { has: true };
          const checks = JSON.parse(await evalIn(sessionId, `JSON.stringify({ sw: document.documentElement.scrollWidth, styled: document.querySelectorAll('[style]').length,
            wide: [...document.querySelectorAll("body *")].filter(e => e.getClientRects().length && e.getBoundingClientRect().right > ${w} + 1 && ![...e.children].some(c => c.getBoundingClientRect().right > ${w} + 1)).slice(0, 4).map(e => Math.round(e.getBoundingClientRect().right) + " " + e.tagName.toLowerCase() + "." + String(e.className && e.className.baseVal !== undefined ? e.className.baseVal : e.className).replace(/ /g, ".") + " " + (e.textContent || "").slice(0, 24)),
            small: [...document.querySelectorAll('body *')].filter(e => e.childElementCount === 0 && e.textContent.trim() && e.getClientRects().length && parseFloat(getComputedStyle(e).fontSize) < 11.5).map(e => e.textContent.trim().slice(0, 30)).slice(0, 5),
            text: document.querySelector('main') ? document.querySelector('main').innerText.slice(0, 4000) : '' })`));
          const offOrigin = events.slice(start).filter((e) => e.method === "Network.requestWillBeSent" && !e.params.request.url.startsWith(ORIGIN) && !e.params.request.url.startsWith("data:")).map((e) => e.params.request.url);
          const errors = events.slice(start).filter((e) => (e.method === "Runtime.exceptionThrown") || (e.method === "Runtime.consoleAPICalled" && e.params.type === "error")).map((e) => JSON.stringify(e.params).slice(0, 300));
          if (PROBE) console.log("probe", name, w, JSON.stringify(await evalIn(sessionId, PROBE)));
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
          const problems = [...(!wrong.has ? [`never showed ${sc.expect.has}`] : []), ...(checks.sw > w ? [`${checks.sw} px wide (${checks.wide.join(", ")})`] : []), ...(checks.small.length ? [`under 12 px: ${checks.small.join(" | ")}`] : []), ...(checks.styled ? [`${checks.styled} style attributes`] : []), ...offOrigin.map((x) => `off origin: ${x}`), ...errors.map((x) => `error: ${x}`)];
          report.push({ name, theme, width: w, file, problems, text: theme === "dark" ? checks.text : undefined });
          console.log(`${problems.length ? "FAIL" : "ok  "} ${file}${problems.length ? "  " + problems.join("; ") : ""}`);
        })();
        const limit = new Promise((_, rej) => setTimeout(() => rej(new Error(`${name} ${theme} ${w}: over ${PAGE_LIMIT_MS} ms`)), PAGE_LIMIT_MS));
        try { await Promise.race([one, limit]); } catch (e) { report.push({ name, theme, width: w, file: null, problems: [e.message] }); console.log(`FAIL ${name} ${theme} ${w}: ${e.message}`); }
        await send("Target.closeTarget", { targetId }).catch(() => {});
      }
    }
  } catch (e) { console.error("rulesshots failed:", e.message); writeFileSync(join(OUT, "report.json"), JSON.stringify(report, null, 1)); clearTimeout(hard); done(1); }
  writeFileSync(join(OUT, "report.json"), JSON.stringify(report, null, 1));
  clearTimeout(hard);
  done(report.some((r) => r.problems.length) ? 1 : 0);
}

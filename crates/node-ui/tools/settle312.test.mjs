// Results ready (rule version 7, assets/settle.js): the Waves screen lists
// the decisions whose result is due, from this validator's node only, each
// with 6529.io's words, the node's fee and a button that settles it; a
// result one request can't finish says "Continue (n of m)"; a
// result someone else settled first says "Already settled"; and the
// node's draft is checked whole before any wallet sees it, so a draft with
// another primary type, a stray key, a tip or another wallet is refused
// before signing. MetaMask signs the page's own typed data, a passkey the
// page's own digest. The node's answers are chain-api's shapes (api_mode
// waves.rs settlement(), draft.rs, tx_status()), every id and figure made up.
//
//   node --test crates/node-ui/tools/settle312.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf as rawText, all, wordsOf } from "./dom.mjs";

const textOf = (n) => rawText(n).replace(/\s+/g, " ").replace(/ ([,.;])/g, "$1");
const { store } = installDom();
globalThis.location.hostname = "localhost";
globalThis.location.port = "3101";
globalThis.location.origin = "http://localhost:3101";
const L = await import("../assets/lib.js");
const C = await import("../assets/chain.js");
const P256 = await import("../assets/p256.js");
const PK = await import("../assets/passkey.js");
const W = await import("../assets/settle.js");
const T = await import("../assets/transactions.js");

const src = (f) => readFileSync(new URL(f, import.meta.url), "utf8");
const lc = (x) => String(x).toLowerCase();
const Z = "0x" + "0".repeat(64);
const NET = "0x" + "4e".repeat(32);
const NOW = Math.floor(Date.now() / 1000) * 1000;
const ME = "0x7a3f00000000000000000000000000000000c91e";       // this validator's wallet
const OTHER = "0x5eed00000000000000000000000000000000a1b2";
const D1 = "0x" + "d1".repeat(32), D2 = "0x" + "d2".repeat(32);
const WV1 = "0x" + "e1".repeat(32), WV2 = "0x" + "e2".repeat(32);
const SIG = "0x" + "a1".repeat(32) + "11".repeat(32) + "1b";
const UNSIGNED = "0x" + "01" + "ab".repeat(240);
// the chain's base fees: RU and bytes (GET /chain fees.base)
const FEES = { base: [{ resource: 0, kind: "ru", per_unit: "1000000000" }, { resource: 1, kind: "bytes", per_unit: "10000000000" }] };
const CHAIN = { state: "live", rule_version: 9, network_id: NET, currency: { symbol: "$fake6529", asset_id: "0x" + "80".repeat(32), decimals: 18, test: true }, fees: FEES };
const flush = async () => { for (let j = 0; j < 4; j++) { await new Promise((r) => setTimeout(r, 2)); for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); } };

// ---------------------------------------------------------------- the fake node
// A due row as API mode's settlement() writes it.
function dueRow(id, o = {}) {
  const fit = o.fit === undefined ? 27 : o.fit;
  return {
    decisionId: id, counted: true, due: true, status: "published", phase: "open", occurrence: o.occurrence ?? 3, resultTime: NOW - 3600000,
    activeEntries: o.entries ?? 0, count: o.count || null, maxEntriesPerRequest: fit,
    draft: { opType: "SETTLEMENT_REQUEST", principal: null, body: { decisionId: id, occurrence: o.occurrence ?? 3, maxEntries: fit || 1 } },
  };
}
// What the node drafts for a request: its typed data as send.rs
// typed_data writes it, the txId its digest, the fee figures draft.rs gives.
const WORK = "650000";
const WORST = (BigInt(WORK) * 1000000000n + 242n * 10000000000n).toString();
const MOST = ((BigInt(WORST) * 9n) / 4n).toString();
function nodeDraft(ask, o = {}) {
  const f = (list) => list.map(([name, type]) => ({ name, type }));
  const header = {
    ruleVersion: 9, principal: Z, keyType: ask.keyType, keyId: C.addressWord(ask.signer), authRef: Z, nonceLane: ask.nonceLane ?? 0, nonce: "4",
    notBefore: String(NOW - 60000), expiresAt: String(NOW + (ask.validForMs || 3600000)), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z,
    maxFee: ask.maxFee || MOST, maxWork: WORK, tipPerRU: "0", ...(o.header || {}),
  };
  const body = { ...ask.body, ...(o.body || {}) };
  // the same values in another form: a number as a string, hex in capitals,
  // which the chain reads the same and a wallet would show as given
  if (o.loose) { header.nonce = 4; header.keyId = "0x" + header.keyId.slice(2).toUpperCase(); body.decisionId = "0x" + body.decisionId.slice(2).toUpperCase(); }
  const typed = {
    domain: { name: "6529 Network", version: "1", salt: NET },
    primaryType: "SettlementRequest",
    types: { EIP712Domain: f([["name", "string"], ["version", "string"], ["salt", "bytes32"]]), SettlementRequest: f([["header", "TxHeader"], ["body", "SettlementRequestBody"]]), TxHeader: f(C.TX_HEADER), SettlementRequestBody: f(W.SETTLE.body) },
    message: { header, body },
  };
  if (o.change) o.change(typed);
  return { txId: o.txId || C.eip712Digest(typed), opType: 0x0609, opName: "SETTLEMENT_REQUEST", opVersion: 1, typedData: typed, unsigned: UNSIGNED,
    fee: { maxWork: WORK, worst: o.worst || WORST, maxFee: header.maxFee, sizeBytes: 242 }, feePayer: { kind: "wallet", account: ask.signer } };
}
let sent = [], reply = {}, drafts = [];
function serve(o = {}) {
  sent = []; drafts = [];
  reply = {
    "/api/v1/chain": () => [200, CHAIN],
    "/api/v1/chain/me": () => [200, { wallet: ME }],
    "/api/v1/chain/id/decisions/due?at=head": () => [200, { read: {}, data: { at: NOW, count: o.rows.length, decisions: o.rows } }],
    [`/api/v1/chain/id/decisions/${D1}?at=head`]: () => [200, { data: { decisionId: D1, number: 12, waveId: WV1 } }],
    [`/api/v1/chain/id/decisions/${D2}?at=head`]: () => [200, { data: { decisionId: D2, number: 31, waveId: WV2 } }],
    [`/api/v1/chain/id/waves/${WV1}?at=head`]: () => [200, { data: { waveId: WV1, number: 4 } }],
    [`/api/v1/chain/id/waves/${WV2}?at=head`]: () => [200, { data: { waveId: WV2, number: 9 } }],
    [`/api/v1/chain/account/${ME}`]: () => [200, { account: ME, available: "5000000000000000000" }],
    "/api/v1/chain/id/draft": (b) => { const d = nodeDraft(b, o.draft || {}); drafts.push(d); return [200, { read: {}, data: d }]; },
    "/api/v1/chain/id/submit": () => (o.submit ? o.submit() : [200, { read: {}, data: { txId: drafts[drafts.length - 1].txId, accepted: true } }]),
  };
  globalThis.fetch = async (path, init = {}) => {
    const body = init.body ? JSON.parse(init.body) : null;
    sent.push([path, body]);
    const r = reply[path] || (path.startsWith("/api/v1/chain/id/tx/") && o.tx ? () => o.tx(path) : null);
    const [status, out] = r ? r(body) : [404, { error: { code: "not_found", message: "none" } }];
    return { ok: status < 400, status, json: async () => out };
  };
}
// app.js refresh's get, without its timers: every read asked at once.
async function refresh(S) {
  const jobs = [];
  W.settleReads(S, (name, path, ms, apply, onErr) => { jobs.push(L.getJson(path).then(apply, onErr || (() => {}))); }, () => {});
  await Promise.all(jobs);
  await flush();
}
const state = (o = {}) => ({ path: "/waves", session: { admin: true, mode: "node", network: "devnet" }, chain: CHAIN, chainMe: { wallet: ME }, now: () => NOW / 1000, ...o });
const actions = () => { const A = { went: null, rerender() {}, go(p) { A.went = p; }, flash() {}, refresh: async () => {} }; return A; };
function metamask(account) {
  const w = { calls: [], account };
  w.provider = { request: async ({ method, params }) => { w.calls.push([method, params]); if (method === "eth_requestAccounts") return [w.account]; return SIG; } };
  w.info = { name: "MetaMask", uuid: "mm" };
  return w;
}
const connect = (S, w) => Object.assign(W.st(S).conn, { wallet: w, account: lc(w.account), phase: "idle" });
const page = (S, A) => W.settlePage(S, A).main;
const button = (main, text) => all(main, "button").find((x) => textOf(x).includes(text));
const press = (main, text) => { const b = button(main, text); assert.ok(b, `a button ${text}`); assert.ok(!b.hasAttribute("disabled"), `${text} is on`); b.click(); };
const signs = (w) => w.calls.filter(([m]) => m === "eth_signTypedData_v4");
const posts = (p) => sent.filter(([x, b]) => x === p && b);
async function ready(rows, o = {}) {
  serve({ rows, ...o });
  store.clear();
  const S = state(o.state);
  await refresh(S);
  await refresh(S);
  return S;
}

// ---------------------------------------------------------------- the list and the button
test("Results ready: each due result with its wave, 6529.io's words, the node's fee and Settle result", async () => {
  const S = await ready([dueRow(D1), dueRow(D2, { entries: 3 })]);
  const A = actions();
  connect(S, metamask(ME));
  const main = page(S, A);
  const t = textOf(main);
  assert.match(t, /^Waves 2 results are ready\. Your wallet signs each and pays its fee\./);
  assert.match(t, /Pays the fee This validator's wallet, 0x7a3f…c91e Connected in MetaMask\./);
  // 6529.io's second sentence once for the list, word for word
  assert.ok(t.includes(`Results ready ${W.PENDING_WORDS} Decision 12 in wave 4 Result time `), t);
  assert.equal(t.split(W.PENDING_WORDS).length, 2, "said once");
  assert.match(t, /Decision 12 in wave 4 Result time .* · No entries/);
  assert.match(t, /Decision 31 in wave 9 Result time .* · 3 entries/);
  const fee = C.feeAmount(WORST);
  assert.ok(t.includes(`This result is ready. Anyone in the wave can settle it; it costs about ${fee} $fake6529. Settle result`), t);
  // the fee limit is said while the wallet is asked to sign, not before
  assert.doesNotMatch(t, /fee limit/);
  const bs = all(main, "button").filter((b) => textOf(b) === "Settle result");
  assert.equal(bs.length, 2);
  assert.ok(bs.every((b) => !b.hasAttribute("disabled")));
  // the fee is the node's own draft of each next request: the due list's
  // decision and occurrence, as few entries as are left (one for none)
  const probes = posts("/api/v1/chain/id/draft").map(([, b]) => b);
  assert.deepEqual(probes.map((b) => b.body), [{ decisionId: D1, occurrence: 3, maxEntries: 1 }, { decisionId: D2, occurrence: 3, maxEntries: 3 }]);
  assert.ok(probes.every((b) => b.opType === 0x0609 && b.principal === null && b.keyType === 1 && b.signer === ME && b.nonceLane === W.laneOf(b.body.decisionId) && b.validForMs === 600000 && b.maxFee === undefined));
  // only this validator's node is asked: no 6529.io, no other host
  assert.ok(sent.every(([p]) => p.startsWith("/api/v1/")), sent.map(([p]) => p).join(" "));
  assert.ok(!sent.some(([p]) => /6529\.io|legacy/.test(p)));
});

test("the fee is never a figure of the page's own: no draft, no fee and no button", async () => {
  const S = await ready([dueRow(D1)], { draft: {} });
  reply["/api/v1/chain/id/draft"] = () => [503, { error: { code: "unavailable", message: "no chain state yet" } }];
  W.st(S).probes = {};
  await refresh(S);
  connect(S, metamask(ME));
  const t = textOf(page(S, actions()));
  assert.match(t, /This result is ready\. Anyone in the wave can settle it\. Until someone settles it, this decision takes no new entries or votes\./);
  assert.doesNotMatch(t, /costs about/);
  assert.match(t, /Your validator couldn't work out the fee\. It tries again in a minute\./);
  assert.ok(button(page(S, actions()), "Settle result").hasAttribute("disabled"));
  // nothing in settle.js names an amount of its own
  assert.doesNotMatch(src("../assets/settle.js"), /costs about \d|\d+(\.\d+)? \$fake6529/);
});

test("none due, no chain, a page that can only look", async () => {
  let S = await ready([]);
  assert.match(textOf(page(S, actions())), /^Waves No results are waiting\. A result shows here once its time passes, until someone in its wave settles it\.$/);
  S = state({ chain: null });
  assert.match(textOf(page(S, actions())), /This release of the validator doesn't run the 6529 chain\./);
  S = await ready([dueRow(D1)], { state: { session: { admin: false, mode: "node" } } });
  const t = textOf(page(S, actions()));
  assert.match(t, /it can only show things\. Open it from 6529 Validator to settle\./);
  assert.ok(button(page(S, actions()), "Settle result").hasAttribute("disabled"));
  assert.equal(posts("/api/v1/chain/id/draft").length, 0, "a page that can only look drafts nothing");
});

test("Waves is reached from Transactions, served on reload, and goes back to Transactions", () => {
  // the waves family's entry (settle.js txEntries): while the chain runs
  // SETTLEMENT_REQUEST and a result is due
  const ops = { ops: [{ name: "SETTLEMENT_REQUEST" }] };
  const due = { read: {}, data: { at: NOW, count: 1, decisions: [dueRow(D1)] } };
  const S = { path: "/transactions", session: { admin: true, mode: "node" }, chain: CHAIN, chainMe: { wallet: ME }, idv: { ops, tx: {} }, txReads: { "waves.due": due } };
  const main = T.transactionsPage(S, actions(), () => true).main;
  const a = all(main, "a").find((x) => x.getAttribute("href") === "/waves");
  assert.ok(a, "a link to /waves");
  assert.match(textOf(a), /Settle a result A result is ready\. Anyone in the wave can settle one; your wallet signs and pays the fee\./);
  // a chain that doesn't run it, or nothing due: no entry
  for (const T2 of [{ ...S, idv: { ops: { ops: [] }, tx: {} } }, { ...S, txReads: { "waves.due": { data: { decisions: [] } } } }, { ...S, txReads: {} }]) {
    assert.ok(!all(T.transactionsPage(T2, actions(), () => true).main, "a").some((x) => x.getAttribute("href") === "/waves"));
  }
  assert.ok(src("../src/routes.rs").includes('"/waves",'), "the server serves /waves");
  assert.equal(L.backParent("/waves"), "/transactions");
  // compiled into the binary, as every module a page file imports
  const listed = new Set([...src("../src/assets.rs").matchAll(/^\s*"([^"]+)" => "/gm)].map((m) => m[1]));
  assert.ok(listed.has("settle.js"));
  for (const f of [...listed].filter((x) => x.endsWith(".js") && x !== "tdh.js")) {
    for (const m of src(`../assets/${f}`).matchAll(/from "\.\/([^"]+)"/g)) assert.ok(listed.has(m[1]), `${f} imports ${m[1]}, which src/assets.rs doesn't serve`);
  }
  const app = src("../assets/app.js");
  assert.match(app, /if \(isWavesPath\(p\)\) return settlePage\(S, A\);/);
  assert.match(app, /if \(node && isWavesPath\(S\.path\)\) settleReads\(S, get, /);
  // the local API opens the due list, and one decision and one wave by id
  const api = src("../../node-api/src/chain.rs");
  assert.match(api, /\["decisions", "due"\] => true,/);
  assert.match(api, /\["waves" \| "decisions", one\] => id\(one\),/);
  assert.match(api, /\["waves" \| "decisions", \.\.\] => false,/);
});

// ---------------------------------------------------------------- settling with MetaMask
test("Settle result: the page's own typed data, signed in MetaMask, sent, followed to its block", async () => {
  let txState = { status: "pending" };
  const S = await ready([dueRow(D1)], { tx: () => [200, { data: txState }], draft: { loose: true } });
  const A = actions();
  const mm = metamask(ME);
  connect(S, mm);
  press(page(S, A), "Settle result");
  await flush();
  const asks = posts("/api/v1/chain/id/draft").map(([, b]) => b);
  const ask = asks[asks.length - 1];
  assert.deepEqual(ask, { opType: 0x0609, opVersion: 1, principal: null, keyType: 1, signer: ME, nonceLane: W.laneOf(D1), validForMs: 600000, body: { decisionId: D1, occurrence: 3, maxEntries: 1 }, maxFee: MOST });
  // MetaMask signs the page's own copy, whose digest is the node's txId
  const s = signs(mm);
  assert.equal(s.length, 1);
  assert.equal(s[0][1][0], ME);
  const signed = JSON.parse(s[0][1][1]);
  assert.deepEqual(signed, W.pageTyped(ask, drafts[drafts.length - 1].typedData.message.header, CHAIN));
  assert.equal(C.eip712Digest(signed), drafts[drafts.length - 1].txId);
  assert.notDeepEqual(signed, drafts[drafts.length - 1].typedData, "never the node's copy");
  assert.equal(signed.message.header.nonce, "4");
  assert.equal(signed.message.body.decisionId, D1);
  const sub = posts("/api/v1/chain/id/submit");
  assert.equal(sub.length, 1);
  assert.deepEqual(sub[0][1], { unsigned: UNSIGNED, signatures: [{ role: 0, keyType: 1, sig: SIG }] });
  assert.match(textOf(page(S, A)), /Sent\. Waiting for a block…/);
  // in a block: the due list is read again at once
  txState = { status: "in_block", result: { code: "0x0000", feePaid: "640000000000000" } };
  const before = sent.length;
  reply["/api/v1/chain/id/decisions/due?at=head"] = () => [200, { data: { at: NOW, count: 0, decisions: [] } }];
  await refresh(S);
  await refresh(S);
  assert.ok(sent.slice(before).some(([p]) => p === "/api/v1/chain/id/decisions/due?at=head"));
  const t = textOf(page(S, A));
  assert.match(t, /No results are waiting\..* Settled here Decision 12 in wave 4 Settled\. The result is on the chain\./);
});

test("MetaMask on another account, or none: nothing is drafted or signed", async () => {
  const S = await ready([dueRow(D1)]);
  const A = actions();
  const mm = metamask(OTHER);
  connect(S, mm);
  assert.match(textOf(page(S, A)), /MetaMask is on 0x5eed…a1b2\. Switch to 0x7a3f…c91e in MetaMask\./);
  const n = posts("/api/v1/chain/id/draft").length;
  press(page(S, A), "Settle result");
  await flush();
  assert.equal(posts("/api/v1/chain/id/draft").length, n);
  assert.equal(signs(mm).length, 0);
  assert.match(textOf(page(S, A)), /Switch to 0x7a3f…c91e, this validator's wallet, then settle again\./);
});

// ---------------------------------------------------------------- more than one request
test("planOf: one request counts what is left, up to the most the node says fits", () => {
  assert.deepEqual(W.planOf(dueRow(D1, { entries: 0 })), { fit: 27, offered: 27, counted: 0, total: 0, n: 1, m: 1, maxEntries: 1 });
  assert.deepEqual(W.planOf(dueRow(D1, { entries: 27 })), { fit: 27, offered: 27, counted: 0, total: 27, n: 1, m: 1, maxEntries: 27 });
  assert.deepEqual(W.planOf(dueRow(D1, { entries: 50, fit: 20 })), { fit: 20, offered: 20, counted: 0, total: 50, n: 1, m: 3, maxEntries: 20 });
  const two = W.planOf(dueRow(D1, { entries: 50, fit: 20, count: { status: "counting", stage: "scoring", next: 20 } }));
  assert.deepEqual(two, { fit: 20, offered: 20, counted: 20, total: 50, n: 2, m: 3, maxEntries: 20 });
  const last = W.planOf(dueRow(D1, { entries: 50, fit: 20, count: { status: "counting", stage: "scoring", next: 40 } }));
  assert.deepEqual(last, { fit: 20, offered: 20, counted: 40, total: 50, n: 3, m: 3, maxEntries: 10 });
  assert.equal(W.buttonWords(W.planOf(dueRow(D1, { entries: 50, fit: 20 }))), "Settle result");
  assert.equal(W.buttonWords(two), "Continue (2 of 3)");
  assert.equal(W.buttonWords(last), "Continue (3 of 3)");
  // no size from the node: no request
  assert.equal(W.planOf(dueRow(D1, { fit: null })).fit, null);
  // a wallet whose request holds fewer: its own size, never more than offered
  assert.deepEqual(W.planOf(dueRow(D1, { entries: 516, fit: 28 }), 27), { fit: 27, offered: 28, counted: 0, total: 516, n: 1, m: 20, maxEntries: 27 });
  assert.equal(W.planOf(dueRow(D1, { entries: 516, fit: 28 }), 99).fit, 28);
  assert.equal(W.planOf(dueRow(D1, { entries: 516, fit: 28 }), 0).fit, 28);
});

test("Continue (n of m): each request counts its part, the next press continues", async () => {
  let txState = { status: "pending" };
  const S = await ready([dueRow(D1, { entries: 50, fit: 20 })], { tx: () => [200, { data: txState }] });
  const A = actions();
  const mm = metamask(ME);
  connect(S, mm);
  let t = textOf(page(S, A));
  assert.match(t, /50 entries/);
  assert.match(t, /It takes 3 requests\./);
  press(page(S, A), "Settle result");
  await flush();
  assert.deepEqual(posts("/api/v1/chain/id/draft").map(([, b]) => b).pop().body, { decisionId: D1, occurrence: 3, maxEntries: 20 });
  // the first request lands; the node's due list now has 20 counted
  txState = { status: "in_block", result: { code: "0x0000", feePaid: "1" } };
  reply["/api/v1/chain/id/decisions/due?at=head"] = () => [200, { data: { at: NOW, count: 1, decisions: [dueRow(D1, { entries: 50, fit: 20, count: { status: "counting", stage: "scoring", next: 20 } })] } }];
  await refresh(S);
  await refresh(S);
  t = textOf(page(S, A));
  assert.equal(W.st(S).flows[W.rowKey(dueRow(D1))].hold, null, "the sent record held the lane, and it landed");
  assert.match(t, /Counted 20 of 50 entries\./);
  assert.match(t, /Your request counted its part\./);
  press(page(S, A), "Continue (2 of 3)");
  await flush();
  assert.deepEqual(posts("/api/v1/chain/id/draft").map(([, b]) => b).pop().body, { decisionId: D1, occurrence: 3, maxEntries: 20 });
  assert.equal(signs(mm).length, 2);
  assert.equal(posts("/api/v1/chain/id/submit").length, 2);
});

test("a landed request waits for the node's new count before Continue comes back", async () => {
  let txState = { status: "pending" };
  const S = await ready([dueRow(D1, { entries: 50, fit: 20 })], { tx: () => [200, { data: txState }] });
  const A = actions();
  connect(S, metamask(ME));
  press(page(S, A), "Settle result");
  await flush();
  txState = { status: "in_block", result: { code: "0x0000", feePaid: "1" } };
  // the tx read lands, the due list hasn't been read since
  const jobs = [];
  W.settleReads(S, (name, path, ms, apply, onErr) => { if (path.includes("/tx/")) jobs.push(L.getJson(path).then(apply, onErr)); }, () => {});
  await Promise.all(jobs);
  assert.ok(button(page(S, A), "Settle result").hasAttribute("disabled"), "no press on the old count");
});

// ---------------------------------------------------------------- already settled
test("Already settled: someone else's request counted it first (0x261B in its block)", async () => {
  const S = await ready([dueRow(D1)], { tx: () => [200, { data: { status: "failed", result: { code: "0x261b", name: "RESULT_NOT_DUE", detail: 2, feePaid: "420000000000000" } } }] });
  const A = actions();
  connect(S, metamask(ME));
  press(page(S, A), "Settle result");
  await flush();
  reply["/api/v1/chain/id/decisions/due?at=head"] = () => [200, { data: { at: NOW, count: 0, decisions: [] } }];
  await refresh(S);
  await refresh(S);
  const t = textOf(page(S, A));
  assert.match(t, new RegExp(`Settled here Decision 12 in wave 4 Already settled\\. Someone settled it before your request\\. Your request still paid its fee, ${C.feeAmount("420000000000000").replace(".", "\\.")} \\$fake6529\\.`));
});

test("Already settled: the node refuses the request as not due (0x261B), nothing charged, the lane free", async () => {
  const S = await ready([dueRow(D1), dueRow(D2)], { submit: () => [422, { error: { code: "inadmissible", message: "0x261B RESULT_NOT_DUE, detail 0 (txId 0x01)" } }] });
  const A = actions();
  connect(S, metamask(ME));
  press(page(S, A), "Settle result");
  await flush();
  // the refusal frees D1's hold: D2, on the same lane, is on again
  assert.equal(W.laneOf(D1), W.laneOf(D2));
  assert.equal(W.st(S).flows[W.rowKey(dueRow(D1))].hold, null);
  const d2 = all(page(S, A), "li.wv-card").find((li) => li.getAttribute("data-decision") === D2);
  assert.ok(!all(d2, "button")[0].hasAttribute("disabled"), "D2 is on");
  reply["/api/v1/chain/id/decisions/due?at=head"] = () => [200, { data: { at: NOW, count: 0, decisions: [] } }];
  await refresh(S);
  await refresh(S);
  assert.match(textOf(page(S, A)), /Decision 12 in wave 4 Already settled\. Someone settled it before your request\. Nothing was charged\./);
  // a decision the last count closed refuses with 0x2606: the same
  assert.equal(W.NOT_DUE.includes(W.codeOf({ data: { error: { message: "0x2606 DECISION_NOT_OPEN, detail 1" } } })), true);
  assert.equal(W.NOT_DUE.includes(W.codeOf({ data: { error: { message: "0x0217 BUCKET, detail 0" } } })), false);
});

test("another refusal says so plainly; the chain's words wait behind Details", async () => {
  const S = await ready([dueRow(D1)], { submit: () => [422, { error: { code: "inadmissible", message: "0x0301 INSUFFICIENT_BALANCE, detail 0" } }] });
  const A = actions();
  connect(S, metamask(ME));
  press(page(S, A), "Settle result");
  await flush();
  const main = page(S, A);
  assert.match(textOf(main), /Your validator didn't take the request\. Nothing was sent\. Details 0x0301 INSUFFICIENT_BALANCE/);
  assert.ok(all(main, "details").length === 1);
});

// ---------------------------------------------------------------- the draft, checked before signing
const ASK = { opType: 0x0609, opVersion: 1, principal: null, keyType: 1, signer: ME, nonceLane: W.laneOf(D1), validForMs: 600000, body: { decisionId: D1, occurrence: 3, maxEntries: 1 }, maxFee: MOST };
const O = { chain: CHAIN, now: NOW, clock: NOW, mostFee: MOST };
const problems = (d) => W.checkSettleDraft(d, ASK, O).problems;

test("the node's draft as asked passes, and the page's own copy and digest are what is signed", () => {
  const d = nodeDraft(ASK);
  const out = W.checkSettleDraft(d, ASK, O);
  assert.deepEqual(out.problems, []);
  assert.equal(out.txId, lc(d.txId));
  assert.equal(C.eip712Digest(out.typed), lc(d.txId));
  assert.notEqual(out.typed, d.typedData, "the page's own object, not the node's");
});

test("refused before signing: another primary type, a stray key, a tip, another wallet", () => {
  // another primary type: the same fields under another name
  const swapped = nodeDraft(ASK, { change: (t) => { t.primaryType = "VoteRelease"; t.types.VoteRelease = t.types.SettlementRequest; delete t.types.SettlementRequest; } });
  assert.match(problems(swapped)[0], /another kind of change/);
  assert.match(problems(nodeDraft(ASK, { txId: "0x" + "12".repeat(32), change: (t) => { t.primaryType = "BalanceTransfer"; } }))[0], /another kind of change/);
  assert.match(problems({ ...nodeDraft(ASK), opType: 0x060a })[0], /another kind of change/);
  // a stray key: in the body, the header, the message, the types, the domain, the typed data
  for (const change of [
    (t) => { t.message.body.winner = D2; },
    (t) => { t.message.header.extra = "1"; },
    (t) => { t.message.note = "x"; },
    (t) => { t.types.Extra = [{ name: "x", type: "uint8" }]; },
    (t) => { t.types.SettlementRequestBody.push({ name: "winner", type: "bytes32" }); },
    (t) => { t.domain.chainId = 1; },
    (t) => { t.extra = true; },
  ]) assert.ok(problems(nodeDraft(ASK, { change })).length, String(change));
  assert.match(problems(nodeDraft(ASK, { change: (t) => { t.message.body.winner = D2; } }))[0], /carries something you didn't ask for/);
  // a tip
  assert.ok(problems(nodeDraft(ASK, { header: { tipPerRU: "5" } })).includes("it adds a tip"));
  // another wallet signs or pays
  assert.ok(problems(nodeDraft(ASK, { header: { keyId: C.addressWord(OTHER) } })).includes("it acts for another wallet"));
  assert.ok(problems(nodeDraft(ASK, { header: { principal: "0x" + "77".repeat(32) } })).includes("it acts for an identity, not this wallet"));
  assert.ok(problems(nodeDraft(ASK, { header: { keyType: 6 } })).includes("it would be signed by another kind of signer"));
  assert.ok(problems(nodeDraft(ASK, { header: { authRef: "0x" + "66".repeat(32) } })).includes("it would be signed by a key other than your wallet's"));
  assert.ok(problems(nodeDraft(ASK, { header: { feeMode: 2 } })).includes("its fee isn't paid by this wallet"));
  assert.ok(problems(nodeDraft(ASK, { header: { sponsorRef: "0x" + "55".repeat(32) } })).includes("its fee isn't paid by this wallet"));
});

test("refused before signing: the lane, the fee limit, the rules, the network, the window, the ID", () => {
  // the lane: the decision's own, never the node's, and never 0 or a safety lane
  for (const lane of [0, 2, 3, 8, 15, W.SETTLE_LANES.find((l) => l !== W.laneOf(D1))]) {
    assert.ok(problems(nodeDraft(ASK, { header: { nonceLane: lane } })).includes("it would wait in another line than this result's"), String(lane));
  }
  const higher = (BigInt(MOST) + 1n).toString();
  assert.ok(problems(nodeDraft(ASK, { header: { maxFee: higher } })).includes("its fee limit isn't the one shown"));
  assert.ok(W.checkSettleDraft(nodeDraft({ ...ASK, maxFee: higher }), { ...ASK, maxFee: higher }, O).problems.includes("its fee limit is higher than this page showed"));
  // a limit far above the chain's fees, even one the page was shown
  const huge = (BigInt(MOST) * 100n).toString();
  assert.ok(W.checkSettleDraft(nodeDraft({ ...ASK, maxFee: huge }), { ...ASK, maxFee: huge }, { ...O, mostFee: huge }).problems.includes("its fee limit is far above the network's fees"));
  assert.ok(problems(nodeDraft(ASK, { header: { ruleVersion: 8 } })).includes("it is for other rules than the chain's"));
  assert.ok(problems(nodeDraft(ASK, { header: { ethRefNumber: "9" } })).includes("it depends on Ethereum"));
  assert.ok(problems(nodeDraft(ASK, { change: (t) => { t.domain.salt = "0x" + "99".repeat(32); } })).includes("it is for another network"));
  assert.ok(problems(nodeDraft(ASK, { change: (t) => { t.domain.name = "Other"; } })).includes("it isn't for the 6529 network"));
  assert.ok(W.checkSettleDraft(nodeDraft(ASK), ASK, { ...O, mainnet: true }).problems.includes("this validator names another network than the main one"));
  assert.ok(problems(nodeDraft(ASK, { header: { expiresAt: String(NOW + 20 * 3600000) } })).includes("its end time isn't the one asked for"));
  // an hour, the node's default, where ten minutes were asked
  assert.ok(problems(nodeDraft(ASK, { header: { expiresAt: String(NOW + 3600000) } })).includes("its end time isn't the one asked for"));
  assert.ok(problems(nodeDraft(ASK, { header: { notBefore: String(NOW + 3600000) } })).length);
  assert.ok(W.checkSettleDraft(nodeDraft(ASK), ASK, { ...O, clock: NOW + 3600000 }).problems.includes("your validator's clock is more than ten minutes from this computer's"));
  assert.ok(problems(nodeDraft(ASK, { header: { maxWork: "1" } })).includes("its limits don't match your validator's own figures"));
  // the due list's values, every one
  assert.ok(problems(nodeDraft(ASK, { body: { decisionId: D2 } })).includes("it settles another decision"));
  assert.ok(problems(nodeDraft(ASK, { body: { occurrence: 4 } })).includes("it settles another result time"));
  assert.ok(problems(nodeDraft(ASK, { body: { maxEntries: 27 } })).includes("it counts another number of entries"));
  // a txId that isn't the digest of what is signed
  assert.deepEqual(problems(nodeDraft(ASK, { txId: "0x" + "12".repeat(32) })), ["what your wallet would sign isn't this change"]);
  assert.deepEqual(problems(null), ["it isn't a draft"]);
});

test("on the page: a refused draft never reaches MetaMask and nothing is sent", async () => {
  for (const [draft, words] of [
    [{ change: (t) => { t.primaryType = "VoteRelease"; t.types.VoteRelease = t.types.SettlementRequest; delete t.types.SettlementRequest; } }, /it is another kind of change/],
    [{ change: (t) => { t.message.body.winner = D2; } }, /it carries something you didn't ask for/],
    [{ header: { tipPerRU: "5" } }, /it adds a tip/],
    [{ header: { keyId: C.addressWord(OTHER) } }, /it acts for another wallet/],
  ]) {
    const S = await ready([dueRow(D1)], { draft });
    const A = actions();
    const mm = metamask(ME);
    connect(S, mm);
    press(page(S, A), "Settle result");
    await flush();
    assert.equal(signs(mm).length, 0, String(words));
    assert.equal(posts("/api/v1/chain/id/submit").length, 0, String(words));
    const t = textOf(page(S, A));
    assert.match(t, /What your validator prepared isn't what you asked for: /);
    assert.match(t, words);
    assert.match(t, /Nothing was signed\./);
  }
});

test("fees that rose past the limit shown stop the press and show the new figure", async () => {
  const S = await ready([dueRow(D1)], { draft: { worst: (BigInt(MOST) + 5n).toString() } });
  // the probe saw today's figures; the signing draft sees higher ones
  const A = actions();
  const mm = metamask(ME);
  connect(S, mm);
  W.st(S).probes[Object.keys(W.st(S).probes)[0]].worst = WORST;
  press(page(S, A), "Settle result");
  await flush();
  assert.equal(signs(mm).length, 0);
  assert.match(textOf(page(S, A)), /Fees went up\. Settling can now cost up to .* \$fake6529\. Check it, then settle again\./);
});

// ---------------------------------------------------------------- a passkey wallet
// Signs as a browser's platform authenticator does, for rpId localhost on
// port 3101 (wallet.test.mjs's software authenticator).
function authenticator(d, rpId = "localhost") {
  const q = P256.publicOf(d);
  const der = (r, s) => {
    const int = (n) => { let x = [...P256.bytesOf(n)]; while (x.length > 1 && x[0] === 0) x.shift(); if (x[0] & 0x80) x.unshift(0); return [2, x.length, ...x]; };
    const body = [...int(r), ...int(s)];
    return Uint8Array.from([0x30, body.length, ...body]);
  };
  const calls = [];
  const get = async (o) => {
    calls.push(o);
    const ch = new Uint8Array(o.publicKey.challenge);
    const cd = new TextEncoder().encode(`{"type":"webauthn.get","challenge":"${PK.b64url(ch)}","origin":"http://localhost:3101","crossOrigin":false}`);
    const ad = P256.concat(P256.sha256(new TextEncoder().encode(rpId)), [PK.UP | PK.UV], [0, 0, 0, 7]);
    const { r, s } = P256.signRaw(d, P256.concat(ad, P256.sha256(cd)));
    return { rawId: new Uint8Array([9, 9]).buffer, response: { authenticatorData: ad.buffer, clientDataJSON: cd.buffer, signature: der(r, s).buffer } };
  };
  const kd = PK.keyDesc6(q, 1, rpId);
  return { get, calls, kept: { keyType: 6, credentialId: "0909", x: "0x" + q[0].toString(16), y: "0x" + q[1].toString(16), keyAddress: PK.keyAddress(6, kd), rpId, label: "This computer" } };
}

test("a 6529 wallet on this computer settles with its passkey, which approves the page's own digest", async () => {
  const au = authenticator(24681357n);
  const wallet = lc(au.kept.keyAddress);
  serve({ rows: [dueRow(D1)] });
  reply[`/api/v1/chain/account/${wallet}`] = () => [200, { account: wallet, available: "5000000000000000000" }];
  store.clear();
  L.store("6529.wallets.v1", JSON.stringify({ wallets: [{ address: wallet, handle: "keeper", signers: [au.kept] }] }));
  Object.defineProperty(globalThis, "navigator", { value: { userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", credentials: { create: async () => null, get: au.get } }, configurable: true });
  const S = state();
  await refresh(S);
  await refresh(S);
  const A = actions();
  // both wallets can pay; this validator's comes first
  const list = W.payers(S);
  assert.deepEqual(list.map((p) => [p.kind, p.address, p.keyType]), [["validator", ME, 1], ["wallet", wallet, 6]]);
  W.st(S).payer = wallet;
  W.st(S).probes = {};
  await refresh(S);
  let t = textOf(page(S, A));
  // the at-sign built apart, as the repository's content check asks
  const AT = "@";
  assert.match(t, new RegExp(`Pays the fee This validator's wallet, 0x7a3f…c91e ${AT}keeper, 0x[0-9a-f]{4}…[0-9a-f]{4} This computer's passkey approves\\.`));
  press(page(S, A), "Settle result");
  await flush();
  const ask = posts("/api/v1/chain/id/draft").map(([, b]) => b).pop();
  assert.equal(ask.keyType, 6);
  assert.equal(ask.signer, wallet);
  assert.equal(ask.proofBytes, 4 + 35 + 9 + 1 + 4 + 1 + 2 + 4 + 4 + 160);
  const d = drafts[drafts.length - 1];
  // one prompt, whose challenge is the page's own digest of its typed data
  assert.equal(au.calls.length, 1);
  const own = C.eip712Digest(W.pageTyped(ask, d.typedData.message.header, CHAIN));
  assert.equal("0x" + [...new Uint8Array(au.calls[0].publicKey.challenge)].map((x) => x.toString(16).padStart(2, "0")).join(""), own);
  const sub = posts("/api/v1/chain/id/submit");
  assert.equal(sub.length, 1);
  assert.equal(sub[0][1].signatures.length, 1);
  assert.deepEqual([sub[0][1].signatures[0].role, sub[0][1].signatures[0].keyType], [0, 6]);
  assert.match(sub[0][1].signatures[0].proof, /^0x[0-9a-f]+$/);
  t = textOf(page(S, A));
  assert.match(t, /Sent\. Waiting for a block…/);
});

// The node's clock scaled (GET /status clock.scale 2) and 30 minutes ahead
// of this computer, its draft made by its own time: a 6529 wallet's settle
// on the network `net`, the session's network `network`.
async function scaledSettle(net, network) {
  const NODE = NOW + 30 * 60000;
  const chain = { ...CHAIN, network_id: net };
  const au = authenticator(13572468n);
  const wallet = lc(au.kept.keyAddress);
  serve({ rows: [dueRow(D1)], draft: { header: { notBefore: String(NODE - 60000), expiresAt: String(NODE + 600000) }, change: (t) => { t.domain.salt = net; } } });
  reply["/api/v1/chain"] = () => [200, chain];
  reply[`/api/v1/chain/account/${wallet}`] = () => [200, { account: wallet, available: "5000000000000000000" }];
  store.clear();
  L.store("6529.wallets.v1", JSON.stringify({ wallets: [{ address: wallet, handle: "keeper", signers: [au.kept] }] }));
  Object.defineProperty(globalThis, "navigator", { value: { userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", credentials: { create: async () => null, get: au.get } }, configurable: true });
  const S = state({ chain, session: { admin: true, mode: "node", network }, status: { clock: { scale: 2 } }, now: () => NODE / 1000 });
  await refresh(S);
  await refresh(S);
  W.st(S).payer = wallet;
  W.st(S).probes = {};
  await refresh(S);
  const A = actions();
  press(page(S, A), "Settle result");
  await flush();
  return { S, A, au };
}

test("a test network whose node runs its clock faster: its time stands for this computer's clock, and the passkey signs", async () => {
  const { S, A, au } = await scaledSettle(NET, "devnet");
  assert.equal(au.calls.length, 1, textOf(page(S, A)));
  assert.equal(posts("/api/v1/chain/id/submit").length, 1);
  assert.match(textOf(page(S, A)), /Sent\. Waiting for a block…/);
});

test("the main network: a node clock 30 minutes off is refused, however the node says it runs its clock", async () => {
  const { S, A, au } = await scaledSettle(C.MAINNET_NETWORK_ID, "mainnet");
  assert.equal(au.calls.length, 0);
  assert.equal(posts("/api/v1/chain/id/submit").length, 0);
  assert.match(textOf(page(S, A)), /What your validator prepared isn't what you asked for: your validator's clock is more than ten minutes from this computer's\. Nothing was signed\./);
});

// The page's own check passes; the node's time then moves 30 minutes on
// before the one whole check reads it (the test moves it as the page shows
// the signing step), so the whole check alone refuses.
test("this validator's wallet signs only a draft the one whole check passed: its refusal keeps the reason under Details, and MetaMask is never asked", async () => {
  const S = await ready([dueRow(D1)]);
  const A = actions();
  A.rerender = () => { if (Object.values(W.st(S).flows).some((f) => f.phase === "signing")) S.now = () => (NOW + 30 * 60000) / 1000; };
  const mm = metamask(ME);
  connect(S, mm);
  press(page(S, A), "Settle result");
  await flush();
  assert.ok(posts("/api/v1/chain/id/draft").some(([, b]) => b.maxFee === MOST), "the settle was drafted");
  assert.equal(signs(mm).length, 0, "MetaMask is never asked");
  assert.equal(posts("/api/v1/chain/id/submit").length, 0);
  const main = page(S, A);
  assert.match(textOf(main), /This computer's clock is about \d+ minutes off from your validator's\. Set this computer's time, then try again\./);
  assert.equal(all(main, "details").length, 1);
  assert.match(textOf(all(main, "details")[0]), /your validator's clock is more than ten minutes from this computer's/);
});

test("a 6529 wallet protected by MetaMask settles by the Wallet tab's signer, on the page's own typed data", async () => {
  const MM = "0x3c9e0000000000000000000000000000000071d4";
  const wallet = "0x6c2a0000000000000000000000000000000019e7";
  serve({ rows: [dueRow(D1)], draft: { loose: true } });
  reply[`/api/v1/chain/account/${wallet}`] = () => [200, { account: wallet, available: "5000000000000000000" }];
  store.clear();
  L.store("6529.wallets.v1", JSON.stringify({ wallets: [{ address: wallet, handle: null, signers: [{ keyType: 1, keyAddress: MM, label: "MetaMask" }] }] }));
  const mm = metamask(MM);
  globalThis.window.ethereum = mm.provider;
  try {
    const S = state();
    await refresh(S);
    W.st(S).payer = wallet;
    W.st(S).probes = {};
    await refresh(S);
    const A = actions();
    assert.match(textOf(page(S, A)), /Your 6529 wallet, 0x6c2a…19e7 Your wallet app approves\./);
    press(page(S, A), "Settle result");
    await flush();
    const ask = posts("/api/v1/chain/id/draft").map(([, b]) => b).pop();
    assert.deepEqual([ask.keyType, ask.signer, ask.member], [1, wallet, MM]);
    const s = signs(mm);
    assert.equal(s.length, 1);
    assert.equal(s[0][1][0], MM);
    const d = drafts[drafts.length - 1];
    const signed = JSON.parse(s[0][1][1]);
    assert.deepEqual(signed, W.pageTyped(ask, d.typedData.message.header, CHAIN));
    assert.notDeepEqual(signed, d.typedData, "never the node's copy");
    assert.deepEqual(posts("/api/v1/chain/id/submit")[0][1].signatures, [{ role: 0, keyType: 1, sig: SIG }]);
  } finally {
    delete globalThis.window.ethereum;
  }
});

// ---------------------------------------------------------------- the payer's balance
test("a balance below the fee, or none at all, stops before any wallet signs", async () => {
  for (const [answer, words] of [[[200, { account: ME, available: "1" }], /This wallet holds 0\.00 \$fake6529, less than the fee\./], [[404, { error: { code: "not_found", message: "no such account" } }], /less than the fee\./]]) {
    const S = await ready([dueRow(D1)]);
    reply[`/api/v1/chain/account/${ME}`] = () => answer;
    W.st(S).balances = {};
    await refresh(S);
    const A = actions(), mm = metamask(ME);
    connect(S, mm);
    press(page(S, A), "Settle result");
    await flush();
    assert.equal(signs(mm).length, 0, "no signature with a balance below the fee");
    assert.equal(posts("/api/v1/chain/id/submit").length, 0);
    assert.match(textOf(page(S, A)), words);
  }
});

test("a balance this page couldn't read stops with words, not a signature", async () => {
  serve({ rows: [dueRow(D1)] });
  reply[`/api/v1/chain/account/${ME}`] = () => [500, { error: { code: "internal", message: "x" } }];
  store.clear();
  const S = state();
  await refresh(S);
  await refresh(S);
  const A = actions(), mm = metamask(ME);
  connect(S, mm);
  press(page(S, A), "Settle result");
  await flush();
  assert.equal(signs(mm).length, 0);
  assert.equal(posts("/api/v1/chain/id/submit").length, 0);
  assert.ok(textOf(page(S, A)).includes(W.BALANCE_UNREAD));
  assert.equal(W.BALANCE_UNREAD, "Your validator can't read this wallet's balance right now. Nothing was signed. Try again in a moment.");
});

test("a 6529 wallet whose only signers are a recovery code or a session key is never a payer", () => {
  const mem = { wallets: [
    { address: OTHER, signers: [{ keyType: 5, keyAddress: "0x" + "55".repeat(20) }] },
    { address: "0x" + "66".repeat(20), signers: [{ keyType: 2, keyAddress: "0x" + "22".repeat(20) }] },
  ] };
  assert.deepEqual(W.payersOf(state(), mem).map((p) => [p.kind, p.address]), [["validator", ME]]);
  // whatever signer the Wallet tab would name: only a passkey or MetaMask pays
  const named = (keyType) => () => ({ keyType, keyAddress: "0x" + "77".repeat(20) });
  for (const kt of [2, 5, 0, undefined]) assert.deepEqual(W.payersOf(state(), mem, named(kt)).map((p) => p.kind), ["validator"], String(kt));
  for (const kt of [1, 6]) assert.equal(W.payersOf(state(), mem, named(kt)).filter((p) => p.kind === "wallet").length, 2, String(kt));
});

// ---------------------------------------------------------------- more odd drafts
test("more odd drafts are refused: a field type with a third key, __proto__, a hex tip, a nonce past 64 bits", () => {
  assert.deepEqual(problems(nodeDraft(ASK)), []);
  assert.ok(problems(nodeDraft(ASK, { change: (t) => { t.types.SettlementRequestBody[0].note = "x"; } })).includes("it isn't written the way the chain writes this change"));
  const raw = JSON.parse(JSON.stringify(nodeDraft(ASK)).replace('"body":{', '"body":{"__proto__":{"x":1},'));
  assert.ok(problems(raw).length, "__proto__ as an own key");
  assert.ok(problems(nodeDraft(ASK, { header: { tipPerRU: "0x0" } })).includes("it adds a tip"));
  for (const nonce of [(1n << 64n).toString(), ((1n << 64n) - 1n).toString()]) {
    assert.ok(problems(nodeDraft(ASK, { txId: "0x" + "12".repeat(32), header: { nonce } })).includes("its number isn't one the chain takes"), nonce);
  }
  assert.ok(problems(nodeDraft(ASK, { change: (t) => { t.types.EIP712Domain.push({ name: "chainId", type: "uint256" }); t.domain.chainId = 1; } })).length);
  assert.ok(problems(nodeDraft(ASK, { header: { keyType: 2, authRef: "0x" + "44".repeat(32) } })).length >= 2);
  assert.ok(problems(nodeDraft(ASK, { change: (t) => { t.types.SettlementRequestBody.reverse(); } })).length);
  assert.ok(problems(nodeDraft(ASK, { body: { occurrence: "0x3" } })).includes("it settles another result time"));
  // the node's txId in capitals: the page's own lower-case digest is signed
  const caps = nodeDraft(ASK);
  caps.txId = "0x" + caps.txId.slice(2).toUpperCase();
  const out = W.checkSettleDraft(caps, ASK, O);
  assert.deepEqual(out.problems, []);
  assert.equal(out.txId, lc(caps.txId));
});

test("0x2606 in a block reads as Already settled too", async () => {
  const S = await ready([dueRow(D1)], { tx: () => [200, { data: { status: "failed", result: { code: "0x2606", name: "DECISION_NOT_OPEN", detail: 1, feePaid: "7" } } }] });
  const A = actions();
  connect(S, metamask(ME));
  press(page(S, A), "Settle result");
  await flush();
  reply["/api/v1/chain/id/decisions/due?at=head"] = () => [200, { data: { at: NOW, count: 0, decisions: [] } }];
  await refresh(S);
  await refresh(S);
  assert.match(textOf(page(S, A)), /Decision 12 in wave 4 Already settled\. Someone settled it before your request\. Your request still paid its fee/);
});

// ---------------------------------------------------------------- a request sized for its wallet
// A 6529 wallet with rules, signed by MetaMask: the node refuses more than
// `most` entries for its work, in chain-api draft.rs least_max_work's words.
async function walletWithRules(rows, most) {
  const WALLET = "0x6c2a0000000000000000000000000000000019e7", MM = "0x3c9e0000000000000000000000000000000071d4";
  serve({ rows });
  reply[`/api/v1/chain/account/${WALLET}`] = () => [200, { account: WALLET, available: "5000000000000000000" }];
  const base = reply["/api/v1/chain/id/draft"];
  reply["/api/v1/chain/id/draft"] = (b) => (b.signer === WALLET && b.body.maxEntries > most
    ? [400, { error: { code: "bad_request", message: `This transaction needs at least ${6000000 + 196400 * (b.body.maxEntries - most)}, more than the 6000000 a transaction may reserve, so it can't be drafted.` } }]
    : base(b));
  store.clear();
  L.store("6529.wallets.v1", JSON.stringify({ wallets: [{ address: WALLET, handle: null, signers: [{ keyType: 1, keyAddress: MM, label: "MetaMask" }] }] }));
  const mm = metamask(MM);
  globalThis.window.ethereum = mm.provider;
  const S = state();
  await refresh(S);
  W.st(S).payer = WALLET;
  for (let i = 0; i < 12; i++) await refresh(S);
  const asks = () => posts("/api/v1/chain/id/draft").map(([, b]) => b).filter((b) => b.signer === WALLET);
  return { S, mm, WALLET, asks };
}

test("a wallet with rules: a request refused for its work is halved, then sized to the most that drafts", async () => {
  const { S, mm, asks } = await walletWithRules([dueRow(D1, { entries: 40, fit: 28 })], 27);
  try {
    const A = actions();
    // 28 refused, 14 drafts, then between the two until they meet at 27
    assert.deepEqual(asks().map((a) => a.body.maxEntries), [28, 14, 21, 24, 26, 27]);
    const t = textOf(page(S, A));
    assert.match(t, /This wallet's request counts up to 27 entries at a time\./);
    assert.match(t, /It takes 2 requests\./);
    assert.doesNotMatch(t, /tries again in a minute/);
    press(page(S, A), "Settle result");
    await flush();
    assert.equal(asks().pop().body.maxEntries, 27);
    assert.equal(signs(mm).length, 1);
    assert.equal(posts("/api/v1/chain/id/submit").length, 1);
  } finally {
    delete globalThis.window.ethereum;
  }
});

test("a wallet with rules for which one entry is too much work: said so, no retry, no button", async () => {
  const { S, asks } = await walletWithRules([dueRow(D1, { entries: 4, fit: 4 })], 0);
  try {
    assert.deepEqual(asks().map((a) => a.body.maxEntries), [4, 2, 1]);
    const main = page(S, actions());
    const t = textOf(main);
    assert.match(t, /Even one entry is more work than this wallet's request can hold\. Choose another wallet\./);
    assert.doesNotMatch(t, /tries again/);
    assert.ok(button(main, "Settle result").hasAttribute("disabled"));
    await refresh(S);
    assert.equal(asks().length, 3, "asked no more");
  } finally {
    delete globalThis.window.ethereum;
  }
});

test("a draft the node won't make says so, its words behind Details, never 'tries again in a minute'", async () => {
  const S = await ready([dueRow(D1)]);
  reply["/api/v1/chain/id/draft"] = () => [422, { error: { code: "not_admitted", message: "rule version 6 doesn't run operation 0x0609 version 1" } }];
  W.st(S).probes = {};
  await refresh(S);
  connect(S, metamask(ME));
  const main = page(S, actions());
  const t = textOf(main);
  assert.match(t, /Your validator won't prepare this request for this wallet\. Details rule version 6 doesn't run operation 0x0609 version 1/);
  assert.doesNotMatch(t, /tries again in a minute/);
  assert.equal(all(main, "details").length, 1);
  assert.ok(!all(main, "details")[0].hasAttribute("open"), "closed");
});

// ---------------------------------------------------------------- lanes
// D3 is on another lane than D1 and D2, which share one (laneOf).
const D3 = "0x" + "d3".repeat(32);
test("each decision's lane: keccak(id) mod 5 among lanes 1, 4, 5, 6 and 7", () => {
  assert.deepEqual(W.SETTLE_LANES, [1, 4, 5, 6, 7]);
  for (const id of [D1, D2, D3, "0x" + "00".repeat(32), "0x" + "ff".repeat(32)]) {
    const bytes = id.slice(2).match(/../g).map((b) => parseInt(b, 16));
    assert.equal(W.laneOf(id), W.SETTLE_LANES[Number(BigInt("0x" + C.keccak256(bytes)) % 5n)], id);
    assert.equal(W.laneOf("0x" + id.slice(2).toUpperCase()), W.laneOf(id), "case doesn't move it");
  }
  assert.equal(W.laneOf(D1), W.laneOf(D2));
  assert.notEqual(W.laneOf(D1), W.laneOf(D3));
  // no lane another screen or a wallet's rules keep: 0, 2, 3, 8 to 15
  for (const l of [0, 2, 3, 8, 9, 10, 11, 12, 13, 14, 15]) assert.ok(!W.SETTLE_LANES.includes(l), String(l));
});

test("one request of a wallet per lane: a second result on the same lane waits, one on another goes", async () => {
  const S = await ready([dueRow(D1), dueRow(D2), dueRow(D3)], { tx: () => [200, { data: { status: "pending" } }] });
  const A = actions(), mm = metamask(ME);
  connect(S, mm);
  const cards = () => all(page(S, A), "li.wv-card").map((li) => [li.getAttribute("data-decision"), all(li, "button")[0]]);
  cards()[0][1].click();
  await flush();
  const t = textOf(page(S, A));
  assert.match(t, /Sent\. Waiting for a block…/);
  assert.match(t, /This waits for your request for Decision 12 in wave 4 to reach a block\./);
  const [, b2] = cards().find(([id]) => id === D2);
  const [, b3] = cards().find(([id]) => id === D3);
  assert.ok(b2.hasAttribute("disabled"), "the same lane waits");
  assert.ok(!b3.hasAttribute("disabled"), "another lane goes");
  b3.click();
  await flush();
  const lanes = posts("/api/v1/chain/id/draft").map(([, b]) => b).filter((b) => b.maxFee).map((b) => b.nonceLane);
  assert.deepEqual(lanes, [W.laneOf(D1), W.laneOf(D3)]);
  assert.equal(posts("/api/v1/chain/id/submit").length, 2);
  // the waiting row can't be pressed through settle() either
  await W.settle(S, A, dueRow(D2));
  assert.equal(posts("/api/v1/chain/id/submit").length, 2);
});

test("a sent request is kept across a reload: still waiting, its lane still held, then followed to its block", async () => {
  let txState = { status: "pending" };
  const S = await ready([dueRow(D1), dueRow(D2)], { tx: () => [200, { data: txState }] });
  const A = actions();
  connect(S, metamask(ME));
  press(page(S, A), "Settle result");
  await flush();
  // the page loads again: a new state, the same browser
  const S2 = state();
  await refresh(S2);
  await refresh(S2);
  connect(S2, metamask(ME));
  let t = textOf(page(S2, A));
  assert.match(t, /Sent\. Waiting for a block…/);
  assert.match(t, /This waits for your request for Decision 12 in wave 4 to reach a block\./);
  assert.ok(all(page(S2, A), "li.wv-card button").every((b) => b.hasAttribute("disabled")));
  txState = { status: "in_block", result: { code: "0x0000", feePaid: "1" } };
  reply["/api/v1/chain/id/decisions/due?at=head"] = () => [200, { data: { at: NOW, count: 1, decisions: [dueRow(D2)] } }];
  await refresh(S2);
  await refresh(S2);
  t = textOf(page(S2, A));
  assert.match(t, /Settled here Decision 12 in wave 4 Settled\./);
  assert.ok(!button(page(S2, A), "Settle result").hasAttribute("disabled"), "the lane is free");
  assert.equal(L.store("validator.settle.sent"), null, "nothing kept once it landed");
});

// The chain's head at `t` (GET /chain head.time, ms), as the reads give it.
const headAt = (t) => ({ ...CHAIN, head: { height: 59214, slot: 59300, time: t, root: "0x" + "aa".repeat(32) } });

test("a request runs out by the chain's time: held nowhere and the head past its end, then nothing charged and the lane free", async () => {
  const S = await ready([dueRow(D1), dueRow(D2)], { tx: () => [404, { error: { code: "not_found", message: "neither" } }] });
  const A = actions();
  connect(S, metamask(ME));
  press(page(S, A), "Settle result");
  await flush();
  const x = Object.values(W.st(S).sent)[0];
  const held = () => button(page(S, A), "Settle result").hasAttribute("disabled");
  // held nowhere, but the head isn't past its end with the clock room: kept
  reply["/api/v1/chain"] = () => [200, headAt(x.until + W.CLOCK_ROOM_MS)];
  await refresh(S);
  await refresh(S);
  assert.equal(S.chain.head.time, x.until + W.CLOCK_ROOM_MS, "the head as read");
  assert.match(textOf(page(S, A)), /Sent\. Waiting for a block…/);
  assert.ok(held(), "D2's lane is still held");
  // the head past it: run out
  reply["/api/v1/chain"] = () => [200, headAt(x.until + W.CLOCK_ROOM_MS + 1)];
  await refresh(S);
  await refresh(S);
  const t = textOf(page(S, A));
  assert.match(t, /No block took your request before it ran out, so nothing was charged\. Settle it again\./);
  assert.ok(all(page(S, A), "button").filter((b) => textOf(b) === "Settle result").every((b) => !b.hasAttribute("disabled")));
});

test("this browser's clock never runs a request out, and a pending one is held whatever the head says", async () => {
  let tx = [200, { data: { status: "pending" } }];
  const S = await ready([dueRow(D1), dueRow(D2)], { tx: () => tx });
  const A = actions();
  connect(S, metamask(ME));
  press(page(S, A), "Settle result");
  await flush();
  const x = Object.values(W.st(S).sent)[0];
  const real = Date.now;
  try {
    // this browser's clock 11 minutes on (9 minutes of skew, 2 waited), and later a day on
    for (const on of [11 * 60000, 86_399_000]) {
      Date.now = () => real() + on;
      tx = [404, { error: { code: "not_found", message: "neither" } }];
      await refresh(S);
      assert.match(textOf(page(S, A)), /Sent\. Waiting for a block…/, `${on} ms on`);
      assert.doesNotMatch(textOf(page(S, A)), /nothing was charged/);
    }
    // the node still holds it ("pending") with the head long past: still held
    tx = [200, { data: { status: "pending" } }];
    reply["/api/v1/chain"] = () => [200, headAt(x.until + 3600000)];
    await refresh(S);
    await refresh(S);
    assert.match(textOf(page(S, A)), /Sent\. Waiting for a block…/);
    assert.ok(button(page(S, A), "Settle result").hasAttribute("disabled"), "D2 waits");
  } finally {
    Date.now = real;
  }
});

// ---------------------------------------------------------------- the lane is held from the press
test("a second result on the same lane waits while the first is drafted: no second draft goes out", async () => {
  assert.equal(W.laneOf(D1), W.laneOf(D2));
  const S = await ready([dueRow(D1), dueRow(D2), dueRow(D3)]);
  const A = actions();
  connect(S, metamask(ME));
  // the node keeps D1's draft from answering
  const base = reply["/api/v1/chain/id/draft"];
  let answer = null;
  reply["/api/v1/chain/id/draft"] = (b) => (b.maxFee && b.body.decisionId === D1 ? new Promise((res) => { answer = () => res(base(b)); }) : base(b));
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (path, init) => {
    const body = init && init.body ? JSON.parse(init.body) : null;
    const r = reply[path];
    if (path === "/api/v1/chain/id/draft" && r) {
      sent.push([path, body]);
      const [status, out] = await r(body);
      return { ok: status < 400, status, json: async () => out };
    }
    return realFetch(path, init);
  };
  try {
    const cards = () => all(page(S, A), "li.wv-card").map((li) => [li.getAttribute("data-decision"), all(li, "button")[0]]);
    cards().find(([id]) => id === D1)[1].click();
    await flush();
    assert.match(textOf(page(S, A)), /Getting it ready…/);
    const b2 = cards().find(([id]) => id === D2)[1];
    assert.ok(b2.hasAttribute("disabled"), "the same lane waits from the press");
    assert.match(textOf(page(S, A)), /This waits for your request for Decision 12 in wave 4 to reach a block\./);
    b2.click();
    await W.settle(S, A, dueRow(D2));
    await flush();
    const asks = () => posts("/api/v1/chain/id/draft").map(([, b]) => b).filter((b) => b.maxFee);
    assert.deepEqual(asks().map((b) => b.body.decisionId), [D1], "no second draft");
    // another lane isn't held
    assert.ok(!cards().find(([id]) => id === D3)[1].hasAttribute("disabled"));
    answer();
    await flush();
    assert.equal(posts("/api/v1/chain/id/submit").length, 1);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test("a second result on the same lane waits while the first sits in MetaMask, and goes once it is cancelled", async () => {
  const S = await ready([dueRow(D1), dueRow(D2)], { tx: () => [200, { data: { status: "pending" } }] });
  const A = actions();
  const mm = metamask(ME);
  const open = [];
  mm.provider.request = async ({ method, params }) => { mm.calls.push([method, params]); if (method === "eth_requestAccounts") return [mm.account]; return new Promise((res, rej) => open.push({ res, rej })); };
  connect(S, mm);
  const cards = () => all(page(S, A), "li.wv-card").map((li) => [li.getAttribute("data-decision"), all(li, "button")[0]]);
  cards().find(([id]) => id === D1)[1].click();
  await flush();
  assert.match(textOf(page(S, A)), /Waiting for your wallet…/);
  const b2 = cards().find(([id]) => id === D2)[1];
  assert.ok(b2.hasAttribute("disabled"), "held while MetaMask asks");
  b2.click();
  await flush();
  assert.equal(open.length, 1, "one MetaMask ask");
  // cancelled in MetaMask: the lane is free, nothing sent
  open[0].rej(Object.assign(new Error("denied"), { code: 4001 }));
  await flush();
  assert.match(textOf(page(S, A)), /You cancelled\. Nothing was signed\./);
  assert.equal(posts("/api/v1/chain/id/submit").length, 0);
  assert.ok(!cards().find(([id]) => id === D2)[1].hasAttribute("disabled"), "free again");
  cards().find(([id]) => id === D2)[1].click();
  await flush();
  assert.equal(open.length, 2);
  open[1].res(SIG);
  await flush();
  const lanes = posts("/api/v1/chain/id/draft").map(([, b]) => b).filter((b) => b.maxFee).map((b) => b.nonceLane);
  assert.deepEqual(lanes, [W.laneOf(D1), W.laneOf(D2)]);
  assert.equal(posts("/api/v1/chain/id/submit").length, 1, "one request on the lane");
});

test("every stop before the submit frees the lane: a refused draft, a draft problem, fees, the balance", async () => {
  const cases = [
    ["a refused draft", (o) => { o.reply["/api/v1/chain/id/draft"] = (b) => (b.maxFee ? [422, { error: { code: "inadmissible", message: "0x0217 X, detail 0" } }] : o.base(b)); }, /Your validator didn't take the request/],
    ["a draft problem", (o) => { o.reply["/api/v1/chain/id/draft"] = (b) => { const r = o.base(b); if (b.maxFee) r[1].data.typedData.message.header.tipPerRU = "5"; return r; }; }, /it adds a tip/],
    ["fees that rose", (o) => { o.reply["/api/v1/chain/id/draft"] = (b) => { const r = o.base(b); if (b.maxFee) r[1].data.fee.worst = (BigInt(MOST) + 1n).toString(); return r; }; }, /Fees went up/],
    ["the balance", (o) => { o.reply[`/api/v1/chain/account/${ME}`] = () => [200, { account: ME, available: "1" }]; }, /less than the fee/],
  ];
  for (const [name, set, words] of cases) {
    const S = await ready([dueRow(D1), dueRow(D2)]);
    set({ reply, base: reply["/api/v1/chain/id/draft"] });
    W.st(S).balances = {};
    await refresh(S);
    const A = actions();
    connect(S, metamask(ME));
    press(page(S, A), "Settle result");
    await flush();
    const t = textOf(page(S, A));
    assert.match(t, words, name);
    assert.doesNotMatch(t, /This waits for your request/, name);
    assert.ok(all(page(S, A), "li.wv-card button").every((b) => !b.hasAttribute("disabled")), `${name}: both free`);
  }
});

// ---------------------------------------------------------------- odd corners, pinned
test("another wallet's request on the same lane doesn't hold this wallet's", async () => {
  const S = await ready([dueRow(D1), dueRow(D2)]);
  W.st(S).sent["0x" + "ab".repeat(32)] = { key: W.rowKey(dueRow(D1)), payer: OTHER, lane: W.laneOf(D1), at: Date.now(), until: NOW + 600000 };
  W.st(S).flows[W.rowKey(dueRow(D1))] = { phase: "waiting", req: 0, txId: "0x" + "ab".repeat(32) };
  const payer = W.payerOf(S);
  assert.equal(payer.address, ME);
  assert.equal(W.laneHeld(S, dueRow(D2), payer), null);
  W.st(S).sent["0x" + "ac".repeat(32)] = { key: W.rowKey(dueRow(D1)), payer: ME, lane: W.laneOf(D1), at: Date.now(), until: NOW + 600000 };
  assert.equal(W.laneHeld(S, dueRow(D2), payer), W.rowKey(dueRow(D1)));
  // a press under way holds only its own wallet's lane too
  const S2 = await ready([dueRow(D1), dueRow(D2)]);
  W.st(S2).flows[W.rowKey(dueRow(D1))] = { phase: "signing", req: 1, hold: { payer: OTHER, lane: W.laneOf(D1) } };
  assert.equal(W.laneHeld(S2, dueRow(D2), W.payerOf(S2)), null);
  W.st(S2).flows[W.rowKey(dueRow(D1))].hold.payer = ME;
  assert.equal(W.laneHeld(S2, dueRow(D2), W.payerOf(S2)), W.rowKey(dueRow(D1)));
});

test("a kept record on a lane a settle never takes, or a day old, is dropped on load", () => {
  store.clear();
  const ok = { key: `${D1}:3`, payer: ME, lane: W.laneOf(D1), at: Date.now(), until: NOW + 600000 };
  const kept = {
    ["0x" + "01".repeat(32)]: ok,
    ["0x" + "02".repeat(32)]: { ...ok, key: `${D2}:3`, lane: 0 },
    ["0x" + "03".repeat(32)]: { ...ok, key: `${D2}:4`, lane: 8 },
    ["0x" + "04".repeat(32)]: { ...ok, key: `${D2}:5`, lane: 2 },
    ["0x" + "05".repeat(32)]: { ...ok, key: `${D2}:6`, at: Date.now() - 86_400_001 },
    ["0x" + "06".repeat(32)]: { ...ok, key: `${D2}:7`, payer: "nobody" },
    // past its end by this browser's clock, an hour ago: kept, the chain's time decides
    ["0x" + "07".repeat(32)]: { ...ok, key: `${D2}:8`, lane: W.laneOf(D2), until: Date.now() - 3600000 },
  };
  L.store("validator.settle.sent", JSON.stringify(kept));
  const S = state();
  assert.deepEqual(Object.keys(W.st(S).sent).sort(), ["0x" + "01".repeat(32), "0x" + "07".repeat(32)]);
  assert.equal(W.st(S).flows[`${D1}:3`].phase, "waiting");
  store.clear();
});

test("the window's ends: ten minutes from now, two minutes either way", () => {
  const ex = (ms) => problems(nodeDraft(ASK, { header: { expiresAt: String(NOW + ms) } })).includes("its end time isn't the one asked for");
  assert.equal(ex(600000), false);
  assert.equal(ex(600000 - 119000), false);
  assert.equal(ex(600000 - 121000), true, "more than two minutes short");
  assert.equal(ex(600000 + 119000), false);
  assert.equal(ex(600000 + 121000), true, "more than two minutes long");
});

// ---------------------------------------------------------------- the words' budgets
const B = await import("./budgets.mjs");
test("the Waves screen keeps to docs/ui-words.md's budgets with one, two, three and five results", async () => {
  const ids = [D1, D2, D3, "0x" + "d4".repeat(32), "0x" + "d5".repeat(32)];
  const cases = [[dueRow(D1)], [dueRow(D1), dueRow(D2, { entries: 3 })], ids.slice(0, 3).map((id) => dueRow(id, { entries: 30 })), ids.map((id) => dueRow(id, { entries: 30 })), [dueRow(D1, { entries: 50, fit: 20, count: { status: "counting", stage: "scoring", next: 20 } })], []];
  for (const rows of cases) {
    const S = await ready(rows);
    connect(S, metamask(ME));
    const main = page(S, actions());
    const w = wordsOf(main);
    assert.deepEqual(B.budgetProblems("/waves", 0, {}, { ...w, first: 0 }), [], `${rows.length} results: ${JSON.stringify(w)}`);
    for (const b of all(main, "button")) assert.ok(textOf(b).split(" ").length <= 4, textOf(b));
    assert.match(textOf(main.querySelector("h1")), /\.$/);
    if (rows.length > W.SHOWN) assert.match(textOf(main), /2 more results/);
  }
  // no rule version on the screen
  const old = state({ chain: { ...CHAIN, rule_version: 6 } });
  assert.equal(textOf(page(old, actions())), "Waves No results yet. This chain doesn't run waves yet.");
  assert.doesNotMatch(src("../assets/settle.js").replace(/\/\/.*$/gm, ""), /rule version/);
});

// ---------------------------------------------------------------- one lane for every settle client
// The eight vectors every settle client pins (this app, 6529.io's Settle
// button and sender, a settle tool, Desktop): keccak256 of the decision
// id's 32 bytes, mod 5, into [1, 4, 5, 6, 7]. Each lane shows, and hashing
// the id's hex text instead gives another lane on some rows (the last
// column).
test("the eight lane vectors every settle client pins", () => {
  const z = (tail) => "0x" + tail.padStart(64, "0");
  const vectors = [
    [z("0"), 5, 4], [z("1"), 6, 1], ["0x" + "ff".repeat(32), 1, 4], [z("7"), 4, 7], [z("13"), 7, 6],
    ["0x" + "db".repeat(32), 4, 1], ["0x" + "d7".repeat(32), 6, 6], ["0x" + "d3".repeat(32), 7, 4],
  ];
  const lanes = [1, 4, 5, 6, 7];
  const ofText = (id) => lanes[Number(BigInt("0x" + C.keccak256([...new TextEncoder().encode(id)])) % 5n)];
  for (const [id, lane, textLane] of vectors) {
    assert.equal(W.laneOf(id), lane, id);
    assert.equal(W.laneOf("0x" + id.slice(2).toUpperCase()), lane, `${id} in capitals`);
    assert.equal(ofText(id), textLane, `${id}'s hex text`);
  }
  assert.equal("0x" + C.keccak256(new Array(32).fill(0)), "0x290decd9548b62a8d60345a988386fc84ba6bc95484008f6362f93160ef3e563");
  assert.deepEqual([...new Set(vectors.map((v) => v[1]))].sort(), lanes);
  assert.ok(vectors.some(([, lane, textLane]) => lane !== textLane));
});

// ---------------------------------------------------------------- the Wallet tab's checked drafts
// wallet-api.js signs only drafts the one whole check passed (checkedDraft),
// which reads TX_TYPES: a 6529 wallet signs the node's draft of a settle
// once it has passed that check and the page's own.
const WAPI = await import("../assets/wallet-api.js");
const CH = await import("../assets/chain.js");
test("SETTLEMENT_REQUEST's row in chain.js TX_TYPES is chain-tx's schema row, and the page keeps no table of its own", () => {
  assert.deepEqual(CH.TX_TYPES.SETTLEMENT_REQUEST, { op: 0x0609, primary: "SettlementRequest", body: [["decisionId", "bytes32"], ["occurrence", "uint32"], ["maxEntries", "uint16"]] });
  assert.equal(W.SETTLE.body, CH.TX_TYPES.SETTLEMENT_REQUEST.body, "settle.js reads the table's own row");
  assert.doesNotMatch(src("../assets/settle.js"), /primary: "/, "no table of its own");
  assert.doesNotMatch(src("../assets/settle.js"), /registerSettleType|TX_TYPES\[[^\]]*\] =/, "no change to the table at run time");
  const schema = src("../../chain-tx/src/schema.rs");
  assert.match(schema, /0x0609,\s*"SETTLEMENT_REQUEST",\s*Some\("SettlementRequest"\),\s*Some\(vec!\[\("decisionId", bn\(32\)\), \("occurrence", u\(32\)\), \("maxEntries", u\(16\)\)\]\)/);
});

test("the node's draft passes the one whole check before a 6529 wallet signs, with the page's own ID; another ID is refused before any signer", async () => {
  assert.ok(CH.TX_TYPES.SETTLEMENT_REQUEST, "the row is in chain.js TX_TYPES");
  assert.equal(CH.txTypeOf(0x0609, 1).primary, "SettlementRequest");
  assert.equal(WAPI.checkedTyped, undefined, "no side door into the checked drafts");
  assert.doesNotMatch(src("../assets/settle.js"), /checkedTyped\(/);
  const d = nodeDraft(ASK);
  const out = W.checkSettleDraft(d, ASK, O);
  assert.deepEqual(out.problems, []);
  const checked = WAPI.checkedDraft(d, { ...ASK, cosigners: [] }, O);
  assert.equal(WAPI.idOf(checked), out.txId);
  assert.deepEqual(checked.typedData, out.typed, "the page's own typed data");
  assert.throws(() => WAPI.checkedDraft({ ...d, txId: "0x" + "12".repeat(32) }, { ...ASK, cosigners: [] }, O), (e) => e.mismatch === true);
  // a copy the page didn't register is never signed
  await assert.rejects(WAPI.approveDrafts([{ typedData: out.typed, txId: out.txId }], [{ signer: { keyType: 1, keyAddress: ME, ethSign: async () => SIG } }]), (e) => /didn't check that change/.test(e.words));
});

// 0.29.0, the money of rule version 7 on the input screens (assets/
// identity.js, assets/send.js): addresses hold $fake6529 and an identity
// holds what its wallets hold. From rule version 7 the fee line names who
// pays (the draft's feePayer), Fund goes and Move to a wallet takes its
// place while the identity has a leftover, Send sends from any wallet of
// the identity and to a handle as the address the chain names for it.
// Under rule version 6 every screen stays as it was. Every wallet, handle
// and figure is made up.
//
//   node --test crates/node-ui/tools/money29.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf as rawText, all, clearNonces } from "./dom.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.])/g, "$1");

const { tab } = installDom();
const X = await import("../assets/identity.js");
const SD = await import("../assets/send.js");
const C = await import("../assets/chain.js");

const NET = "0x" + "4e".repeat(32);
const Z = "0x" + "0".repeat(64);
const ASSET = "0x" + "80".repeat(32);
const ME = "0x7a3f00000000000000000000000000000000c91e";
const W2 = "0x5eed00000000000000000000000000000000a1b2";
const W3 = "0x3c9e0000000000000000000000000000000071d4";
const OUT = "0x2e7d000000000000000000000000000000004c19";
const OUT2 = "0x91c2000000000000000000000000000000004b2e";
const P = "0x" + "a1c4".repeat(16);
const T = "0x" + "b7e2".repeat(16);
const NOW = 1797000000000;
// this computer's clock, the test's time (the whole draft check reads Date.now)
Date.now = () => NOW;
const E = 10n ** 18n;
// real time too, not only turns: the page drafts a fee on a timer
const settle = async () => { for (let j = 0; j < 3; j++) { await new Promise((r) => setTimeout(r, 2)); for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); } };
const known = (o) => Object.fromEntries(Object.entries(o).map(([k, value]) => [k, { at: Date.now(), value }]));

// ---------------------------------------------------------------- the node's draft
const SMALL = (t) => /^uint(8|16|32)$/.test(t);
function draftOf(req, o = {}) {
  const spec = X.OPS[req.opType];
  const now = o.now || NOW;
  const header = { ruleVersion: o.rv || 7, principal: req.principal || Z, keyType: 1, keyId: C.addressWord(req.signer), authRef: Z, nonceLane: 0, nonce: "4", notBefore: String(now - 60000), expiresAt: String(now + 3600000), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: o.maxFee || "640000000000000000", maxWork: o.maxWork || "185300", tipPerRU: "0" };
  const body = Object.fromEntries(spec.body.map(([n, t]) => [n, /^uint\d+$/.test(t) ? (SMALL(t) ? Number(req.body[n]) : String(req.body[n])) : t === "string" ? String(req.body[n] ?? "") : t === "bytes16" && req.body[n] == null ? "0x" + "0".repeat(32) : String(req.body[n] ?? "").toLowerCase()]));
  const types = { EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }], [spec.primary]: [{ name: "header", type: "TxHeader" }, { name: "body", type: `${spec.primary}Body` }], TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })), [`${spec.primary}Body`]: spec.body.map(([name, type]) => ({ name, type })) };
  const typedData = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: spec.primary, types, message: { header, body } };
  const d = { txId: C.eip712Digest(typedData), typedData, unsigned: "0x01", fee: { maxWork: header.maxWork, worst: o.worst || "284000000000000000", maxFee: header.maxFee, sizeBytes: 412 } };
  if (o.feePayer !== undefined) d.feePayer = o.feePayer;
  return d;
}
let sent = [];
let reply = {};
function serve(extra = {}) {
  sent = [];
  reply = { [`/api/v1/chain/account/${ME}`]: () => [200, { available: "5000000000000000000" }], [`/api/v1/chain/account/${W2}`]: () => [200, { available: "7000000000000000000" }], ...extra };
  globalThis.fetch = async (path, o = {}) => {
    const body = o.body ? JSON.parse(o.body) : null;
    sent.push([path, body]);
    const r = reply[path];
    const [status, out] = r ? r(body) : [404, {}];
    return { ok: status < 400, status, json: async () => out };
  };
}
serve();
const drafts = () => sent.filter(([p]) => p.endsWith("/draft")).map(([, b]) => b);

// ---------------------------------------------------------------- the identity's screens
const CHAIN = (rv) => ({ state: "live", rule_version: rv, network_id: NET, currency: { symbol: "$fake6529", asset_id: ASSET, decimals: 18, test: true }, fees: { base: BASE_FEES } });
const OPS = (rv) => ({ ruleVersion: rv, currencyAsset: ASSET, rejoinWaitMs: 86400000, ops: ["BALANCE_TRANSFER", "IDENTITY_CREATE", "HANDLE_CLAIM", "IDENTITY_JOIN", "IDENTITY_REMOVE", "DELEGATION_SET", "DELEGATION_REVOKE", "RATING_SET"].map((name) => ({ name })) });
const MB = { import: { fileHash: "0x" + "4f".repeat(32), count: 4096, next: 4096, startMs: NOW - 3600000, doneHeight: 900, completed: true } };
const ID = (o = {}) => ({ principalId: P, kind: "person", status: "active", handle: "sample_holder", anchor: ME, primary: W2, primarySource: "delegation", wallets: [ME, W2, W3], rep: { total: "12400", raters: 18 }, nic: { total: "-20", raters: 1 }, level: { level: 42, raw: "362400", rep: "12400", tdh: "350000", tdhDay: 20777 }, ...o });
// the identity's account (GET /chain/account/{principal}): at rule version 7 its leftover apart
const LEFT = (left, total = "15200000000000000000") => ({ available: total, holdings: { identity: left } });
const flowOf = (o) => ({ wallet: null, account: null, phase: "idle", msg: null, req: 0, form: {}, target: null, hold: null, ask: {}, ...o });
function wallet(account) {
  const w = { calls: [], account };
  w.provider = { request: async ({ method, params }) => { w.calls.push([method, params]); if (method === "eth_requestAccounts") return [w.account]; return "0x" + "11".repeat(32) + "22".repeat(32) + "1b"; } };
  w.info = { name: "MetaMask", uuid: "mm" };
  return w;
}
function state(rv, o = {}) {
  return { idPreMs: 0, path: o.path || "/identity", session: { admin: true, mode: "node", network: "devnet" }, chain: CHAIN(rv), chainMe: { wallet: ME }, awards: { account: ME }, now: () => NOW / 1000,
    idv: { ops: OPS(rv), membership: MB, mine: o.mine || ID(), mineFor: ME, balance: "balance" in o ? o.balance : { available: "3200000000000000000" }, tx: {} },
    idf: o.idf || flowOf({ wallet: o.wallet || wallet(o.account || ME), account: o.account || ME, form: o.form || {}, ask: o.ask || {}, target: o.target || null }) };
}
const actions = () => { const A = { went: null, rerender() {}, go(p) { A.went = p; }, flash() {} }; return A; };
const view = (S, A = actions()) => X.identityPage(S, A);
const words = (S) => textOf(view(S).main);
const signOff = (S) => { const b = all(view(S).main, "button").find((x) => textOf(x).includes("Sign with MetaMask")); return !b || b.hasAttribute("disabled"); };
const hrefs = (S) => all(view(S).main, "a").map((a) => a.getAttribute("href"));
const feeText = (S) => { const n = all(view(S).main, "p.idfee").filter((p) => p.getAttribute("data-what") === null)[0]; return n ? textOf(n) : null; };

test("one helper tells rule version 7: GET /chain's rule_version, the rules at the next slot", () => {
  assert.equal(C.rulesV7({ rule_version: 7 }), true);
  assert.equal(C.rulesV7({ rule_version: 8 }), true);
  assert.equal(C.rulesV7({ rule_version: 6 }), false);
  assert.equal(C.rulesV7({}), false);
  assert.equal(C.rulesV7(null), false);
});

test("the fee line: rule version 6 as before; from rule version 7 it names who pays, as the draft says", async () => {
  const handle = (rv, feePayer, o = {}) => {
    serve({ "/api/v1/chain/id/draft": (b) => [200, { read: {}, data: draftOf(b, { feePayer, rv }) }] });
    return state(rv, { path: "/identity/handle", form: { handle: "sample_holder_2" }, ask: known({ "h:sample_holder_2": { available: true, status: "free" } }), ...o });
  };
  const six = handle(6, undefined);
  view(six); await settle();
  assert.equal(feeText(six), "Fee: up to 0.64 $fake6529, from the identity's balance (3.20).");
  const ident = handle(7, { kind: "identity", account: P }, { balance: LEFT("3200000000000000000") });
  view(ident); await settle();
  assert.equal(feeText(ident), "Fee: up to 0.64 $fake6529. Paid from what's left in your identity (3.20).");
  assert.equal(signOff(ident), false);
  const byWallet = handle(7, { kind: "wallet", account: ME }, { balance: LEFT("100000000000000000") });
  view(byWallet); await settle();
  view(byWallet); await settle();
  assert.equal(feeText(byWallet), "Fee: up to 0.64 $fake6529. Paid by wallet 0x7a3f…c91e (5.00).");
  assert.equal(signOff(byWallet), false);
  // a draft that doesn't say: the fee alone, never a guess at the payer
  const silent = handle(7, undefined, { balance: LEFT("0") });
  view(silent); await settle();
  assert.equal(feeText(silent), "Fee: up to 0.64 $fake6529.");
  // the payer can't cover it: said, and Sign stays off
  serve({ "/api/v1/chain/id/draft": (b) => [200, { read: {}, data: draftOf(b, { feePayer: { kind: "wallet", account: ME } }) }], [`/api/v1/chain/account/${ME}`]: () => [200, { available: "100000000000000000" }] });
  const poor = state(7, { path: "/identity/handle", balance: LEFT("0"), form: { handle: "sample_holder_2" }, ask: known({ "h:sample_holder_2": { available: true, status: "free" } }) });
  view(poor); await settle();
  view(poor); await settle();
  assert.match(words(poor), /Fee: up to 0\.64 \$fake6529\. Paid by wallet 0x7a3f…c91e\. 0x7a3f…c91e holds 0\.10 \$fake6529, less than the fee\. Send it a little \$fake6529 from another wallet\./, "how to get some: from another wallet, no button, no link");
  assert.equal(all(view(poor).main, 'a[href^="http"]').length, 0);
  assert.ok(signOff(poor));
  assert.doesNotMatch(words(poor), /Add \$fake6529/, "nothing to add to an identity at rule version 7");
});

test("Identity: Fund at rule version 6; from 7, Move to a wallet only while the leftover is above 0", () => {
  const six = state(6);
  assert.match(words(six), /Balance for fees 3\.20 \$fake6529 Add \$fake6529/);
  assert.ok(hrefs(six).includes("/identity/fund"));
  assert.ok(!hrefs(six).includes(X.MOVE_PATH));
  const left = state(7, { balance: LEFT("3200000000000000000") });
  assert.match(words(left), /Left in the identity 3\.20 \$fake6529 What your identity holds itself, apart from its wallets\. It goes to one of them\. Move to a wallet/);
  assert.ok(hrefs(left).includes(X.MOVE_PATH));
  assert.ok(!hrefs(left).includes("/identity/fund"), "no Fund at rule version 7");
  assert.doesNotMatch(words(left), /Balance for fees|Add \$fake6529/);
  // the leftover is the identity's own part, never the wallets' sum
  const none = state(7, { balance: LEFT("0", "9000000000000000000") });
  assert.ok(!hrefs(none).includes(X.MOVE_PATH));
  assert.ok(!hrefs(none).includes("/identity/fund"));
  assert.doesNotMatch(words(none), /Left in the identity|Move to a wallet|Balance for fees/);
  // under a cent: says so, the one rule Balance uses, never 0.00 or a cent up
  const dust = state(7, { balance: LEFT("9950000000000000") });
  assert.match(words(dust), /Left in the identity under 0\.01 \$fake6529/);
  assert.doesNotMatch(words(dust), /Left in the identity 0\.0/);
  assert.equal(C.centsOrUnder("9950000000000000"), "under 0.01");
  assert.equal(C.centsOrUnder("10000000000000000"), "0.01");
  assert.equal(C.centsOrUnder("0"), "0.00");
  // Fund opened at rule version 7: says why, and nothing to sign
  const fund = state(7, { path: "/identity/fund", balance: LEFT("3200000000000000000") });
  assert.match(words(fund), /^Identities don't hold money; send to one of its wallets\./);
  assert.ok(signOff(fund));
  assert.equal(X.leftoverOf({ available: "5", holdings: { identity: "2" } }), "2");
  assert.equal(X.leftoverOf({ available: "5" }), "5");
  assert.equal(X.leftoverOf({ holdings: { identity: "x" } }), null);
});

test("Identity links to its account page", () => {
  for (const rv of [6, 7]) {
    const a = all(view(state(rv)).main, "a").find((x) => textOf(x) === "Its page on Chain");
    assert.ok(a, `rule version ${rv}`);
    assert.equal(a.getAttribute("href"), `/chain/account/${P}`);
  }
});

test("Move to a wallet, the leftover covering the most fee: the identity pays, and at most the leftover less the draft's maxFee moves", async () => {
  // the node answers its submit with another ID: the page follows its own
  let made = null;
  serve({ "/api/v1/chain/id/draft": (b) => [200, { read: {}, data: (made = draftOf(b, { feePayer: { kind: "identity", account: P } })) }], "/api/v1/chain/id/submit": () => [200, { read: {}, data: { txId: "0x" + "7e".repeat(32), accepted: true } }] });
  const w = wallet(ME);
  // 3.20 left; the reservation now is min(maxFee 0.64, worst 0.284) = 0.284
  // (chain-exec fees.rs cover), but fees can rise before the block and the
  // chain then reserves up to maxFee 0.64: 2.56 is the most that can't fail
  // (29 Nov)
  const at = (form, o = {}) => state(7, { path: X.MOVE_PATH, wallet: w, balance: LEFT("3200000000000000000"), form, ...o });
  const over = at({ amt: "2.57", to: W2 }), fits = at({ amt: "2.56", to: W2 });
  for (const S of [over, fits]) view(S);
  await settle();
  assert.match(words(over), /^Move to a wallet\./);
  assert.match(words(over), /2\.57 plus the fee is more than is left in your identity\. The most you can move is 2\.56\./);
  assert.ok(signOff(over));
  assert.equal(signOff(fits), false);
  assert.match(words(fits), /2\.56 \$fake6529 moves from your identity to its wallet 0x5eed…a1b2\. Fee: up to 0\.64 \$fake6529\. Paid from what's left in your identity/);
  assert.doesNotMatch(words(fits), /If fees rise/, "nothing a rise can stop");
  // Max: the leftover less the most fee
  const mx = at({ to: W2 });
  view(mx); await settle();
  all(view(mx).main, "button").find((b) => textOf(b) === "Max").click();
  assert.equal(mx.idf.form.amt, "2.56");
  assert.equal(X.reserveOf("640000000000000000", "284000000000000000"), 284000000000000000n);
  assert.equal(X.reserveOf("640000000000000000", null), 640000000000000000n);
  // only its wallets
  const away = at({ amt: "1", to: OUT });
  view(away); await settle();
  assert.match(words(away), /Pick one of its wallets\./);
  assert.ok(signOff(away));
  // nothing left, or rule version 6: nothing to sign
  assert.match(words(at({ amt: "1" }, { balance: LEFT("0") })), /Nothing is left in your identity to move\./);
  assert.ok(signOff(at({ amt: "1" }, { balance: LEFT("0") })));
  const six = state(6, { path: X.MOVE_PATH, wallet: w, form: { amt: "1", to: W2 } });
  assert.match(words(six), /Moving to a wallet opens with the chain's next rules\./);
  assert.ok(signOff(six));
  // signed: a transfer from the identity to the wallet's address, then its page
  const A = actions();
  const go = at({ amt: "1", to: W2 });
  view(go, A); await settle();
  all(view(go, A).main, "button").find((b) => textOf(b).includes("Sign with MetaMask") && !b.hasAttribute("disabled")).click();
  await settle();
  assert.deepEqual(drafts().at(-1), { opType: "BALANCE_TRANSFER", principal: P, signer: ME, body: { assetId: ASSET, amount: (1n * E).toString(), recipientKind: 2, recipient: C.addressWord(W2), memo: Z } });
  const id = made.txId.toLowerCase();
  assert.equal(A.went, `/identity/tx/${id}`);
  go.path = `/identity/tx/${id}`;
  go.idv.tx[id] = { txId: id, status: "final", height: 57851 };
  assert.match(words(go), /^Moved to the wallet\./);
});

test("Move to a wallet, the leftover between the reservation and the most fee: the identity pays, the leftover less the reservation moves, and the form says a rise can stop it", async () => {
  serve({ "/api/v1/chain/id/draft": (b) => [200, { read: {}, data: draftOf(b, { feePayer: { kind: "identity", account: P } }) }] });
  const w = wallet(ME);
  // 0.50 left: over the 0.284 reservation, under maxFee 0.64. Leftover less
  // maxFee would strand all of it, so 0.216 moves, said with its risk
  const at = (form) => state(7, { path: X.MOVE_PATH, wallet: w, balance: LEFT("500000000000000000"), form });
  const over = at({ amt: "0.217", to: W2 }), fits = at({ amt: "0.216", to: W2 }), mx = at({ to: W2 });
  for (const S of [over, fits, mx]) view(S);
  await settle();
  assert.match(words(over), /0\.217 plus the fee is more than is left in your identity\. The most you can move is 0\.216\./);
  assert.ok(signOff(over));
  assert.equal(signOff(fits), false);
  assert.match(words(fits), /Amount Left in the identity 0\.50 \$fake6529 Max If fees rise before it's in a block, it may not go through, and its fee is still paid\./);
  assert.equal(X.FEE_RISE_WORDS, "If fees rise before it's in a block, it may not go through, and its fee is still paid.");
  all(view(mx).main, "button").find((b) => textOf(b) === "Max").click();
  assert.equal(mx.idf.form.amt, "0.216");
});

test("Move to a wallet, the leftover short of the reservation: the signing wallet pays all of the fee, and the whole leftover moves", async () => {
  // 0.20 left, under the 0.284 reservation: the chain charges the signing wallet (fees.rs wallet_payer)
  serve({ "/api/v1/chain/id/draft": (b) => [200, { read: {}, data: draftOf(b, { feePayer: { kind: "wallet", account: ME } }) }] });
  const w = wallet(ME);
  const at = (form) => state(7, { path: X.MOVE_PATH, wallet: w, balance: LEFT("200000000000000000"), form });
  const over = at({ amt: "0.21", to: W2 }), all_ = at({ amt: "0.2", to: W2 });
  for (const S of [over, all_]) view(S);
  await settle();
  for (const S of [over, all_]) view(S);
  await settle();
  assert.match(words(over), /0\.21 is more than is left in your identity\. The most you can move is 0\.20\./);
  assert.doesNotMatch(words(all_), /If fees rise/, "the wallet pays: nothing changes");
  assert.ok(signOff(over));
  assert.equal(signOff(all_), false, "the whole leftover");
  assert.match(words(all_), /0\.20 \$fake6529 moves from your identity to its wallet 0x5eed…a1b2\. Fee: up to 0\.64 \$fake6529\. Paid by wallet 0x7a3f…c91e \(5\.00\)\./);
  // that wallet must hold the reservation, else nothing to sign
  serve({ "/api/v1/chain/id/draft": (b) => [200, { read: {}, data: draftOf(b, { feePayer: { kind: "wallet", account: ME } }) }], [`/api/v1/chain/account/${ME}`]: () => [200, { available: "200000000000000000" }] });
  const poor = at({ amt: "0.2", to: W2 });
  view(poor); await settle();
  view(poor); await settle();
  assert.match(words(poor), /0x7a3f…c91e holds 0\.20 \$fake6529, less than the fee\./);
  assert.ok(signOff(poor));
  // the draft not naming a payer: the same rule from the leftover and the reservation
  serve({ "/api/v1/chain/id/draft": (b) => [200, { read: {}, data: draftOf(b) }] });
  const plain = at({ amt: "0.2", to: W2 });
  view(plain); await settle();
  assert.doesNotMatch(words(plain), /is more than is left in your identity/);
  assert.equal(signOff(plain), false);
});

test("Fund stays closed at rule version 7: Transactions lists Move to a wallet in its place while there is a leftover", async () => {
  const TX = await import("../assets/transactions.js");
  const names = (o) => TX.groups("$fake6529", X.hasScreen, o).flatMap((g) => g.entries).map((e) => e.route);
  assert.ok(names({ identity: ID(), v7: false }).includes("/identity/fund"));
  assert.ok(!names({ identity: ID(), v7: false }).includes(X.MOVE_PATH));
  assert.ok(!names({ identity: ID(), v7: true, left: 0n }).includes("/identity/fund"));
  assert.ok(!names({ identity: ID(), v7: true, left: 0n }).includes(X.MOVE_PATH));
  assert.ok(names({ identity: ID(), v7: true, left: 5n }).includes(X.MOVE_PATH));
  assert.ok(!names({ identity: ID(), v7: true, left: 5n }).includes("/identity/fund"));
  // the same words as the records' (records.js INTO_IDENTITY_WORDS)
  const R = await import("../assets/records.js");
  assert.match(words(state(7, { path: "/identity/fund", balance: LEFT("3200000000000000000") })), new RegExp(`^${R.INTO_IDENTITY_WORDS.replace(/[.;']/g, "\$&")}`));
});

// ---------------------------------------------------------------- Send
const TO = "0x91c2000000000000000000000000000000004b2e";
// GET /chain's base fees: a transfer's most well inside what they allow
// for its work and size (the whole draft check refuses a fee limit far above
// them, and fails closed without them)
const BASE_FEES = [{ resource: 0, kind: "ru", per_unit: "1000000000000" }, { resource: 1, kind: "bytes", per_unit: "100000000000" }];
const sendChain = (rv) => ({ state: "live", rule_version: rv, network_id: NET, head: { height: 4710, slot: 4721, time: NOW }, currency: { symbol: "$fake6529", asset_id: ASSET, decimals: 18, test: true }, switch: null, rules: { vest_divisor: 91, vest_dust: E.toString() }, fees: { base: BASE_FEES, transfer_estimate: "284000000000000000", transfer_most: "568000000000000000", transfer_max_work: 185300 } });
const OTHER = (o = {}) => ({ principalId: T, kind: "person", status: "active", handle: "sample_other", anchor: OUT, primary: OUT2, primarySource: "delegation", wallets: [OUT, OUT2], ...o });
function sendState(rv, o = {}) {
  const w = o.wallet || { calls: [], provider: { request: async ({ method }) => (method === "eth_requestAccounts" ? [o.account || ME] : "0x" + "11".repeat(32) + "22".repeat(32) + "1b") }, info: { name: "MetaMask", uuid: "mm" } };
  return { session: { admin: true, mode: "node", network: "devnet" }, chain: sendChain(rv), awards: { account: ME, kind: "address", role: "signer", spendable: "21620810000000000000000", vesting: "0" },
    send: { wallet: w, account: o.account || ME, phase: "idle", to: o.to || "", amt: o.amt || "", addr: {}, msg: null, req: 0, mostSeen: null, checked: null, from: o.from || null, look: o.look || {} } };
}
const sendView = (S, A = actions()) => SD.sendPage(S, A, null);
const sendWords = (S) => textOf(sendView(S).main);
const sendOff = (S) => all(sendView(S).main, "button").find((b) => /Sign in MetaMask/.test(textOf(b))).hasAttribute("disabled");
const MINE = known({ [`id:${ME}`]: ID(), [`bal:${W2}`]: "7000000000000000000", [`bal:${W3}`]: "0" });

test("Send shows the full test handle and the same primary address the wallet checks", () => {
  const to = "@" + "T-test_123";
  const at = (rv, o = {}) => sendState(rv, { to, amt: "10", look: { ...MINE, ...known({
    "h:t-test_123": OTHER({ handle: "t-test_123", ...o }), "h:test_123": OTHER({ handle: "test_123", primary: OUT }),
  }) } });
  assert.ok(sendOff(at(20)));
  const S = at(21);
  S.held = { ask: known({ [`h:${OUT2}`]: { holdsNow: true, usedChain: true }, [`h:${ME}`]: { yourWaitingSends: [] } }) };
  assert.equal(SD.sendModel(S).to, OUT2);
  assert.match(sendWords(S), /Goes to 0x91c2…4b2e, [@]T-test_123's primary wallet\./);
  assert.match(sendWords(S), /recipient ends in 00004b2e/);
  assert.equal(sendOff(S), false);
  for (const other of [{ handle: "test_123" }, { primary: null }, { primary: W2 }, { wallets: [] }, { primary: "0x" + "0".repeat(40) }]) {
    const invalid = at(21, other);
    assert.equal(SD.sendModel(invalid).toOk, false);
    assert.ok(sendOff(invalid));
  }
});

test("Send keeps two recipients distinct after one changes their T- handle", async () => {
  const person = (principalId, handle, primary) =>
    OTHER({ principalId, handle, primary, anchor: primary, wallets: [primary], primarySource: "anchor" });
  const otherId = "0x" + "cc".repeat(32);
  const route = (name) => `/api/v1/chain/id/identities/by-handle/${name}?at=head`;
  let renamed = false;
  serve({
    [route("test_123")]: () => [200, { data: person(otherId, "test_123", OUT) }],
    [route("t-test_123")]: () => renamed ? [404, {}] : [200, { data: person(T, "t-test_123", OUT2) }],
    [route("new_alias")]: () => renamed ? [200, { data: person(T, "new_alias", OUT2) }] : [404, {}],
  });
  const S = sendState(21, { amt: "10", look: { ...MINE } });
  const used = { holdsNow: true, usedChain: true };
  S.held = { ask: known({ [`h:${OUT}`]: used, [`h:${OUT2}`]: used, [`h:${ME}`]: { yourWaitingSends: [] } }) };
  const check = async (name, id, address) => {
    const to = all(sendView(S).main, "textarea").find((el) => el.id === "sendto");
    to.listeners.input[0]({ target: { value: "@" + name } });
    sendView(S);
    await settle();
    const m = SD.sendModel(S);
    assert.equal(m.via?.identity.principalId, id);
    assert.equal(m.to, address);
    const words = sendWords(S);
    assert.ok(words.includes(`@${name}'s wallet.`));
    assert.ok(words.includes(`recipient ends in ${address.slice(-8)}`));
    assert.equal(sendOff(S), false);
  };
  await check("test_123", otherId, OUT);
  await check("T-test_123", T, OUT2);
  renamed = true;
  S.send.look["h:t-test_123"].at = 0; // Refresh the old name on the same form.
  sendView(S);
  await settle();
  const retired = sendWords(S);
  assert.match(retired, /No identity has the handle T-test_123\./);
  assert.doesNotMatch(retired, /recipient ends in/);
  assert.equal(SD.sendModel(S).via, null);
  assert.equal(SD.sendModel(S).toOk, false);
  assert.ok(sendOff(S));
  await check("new_alias", T, OUT2);
  await check("test_123", otherId, OUT);
});

test("Send at rule version 6: from this validator's wallet, to an address, as before", () => {
  const S = sendState(6, { to: TO, amt: "10" });
  const t = sendWords(S);
  assert.doesNotMatch(t, /From /);
  assert.match(t, /Amount In this wallet 21,620\.81/);
  assert.equal(SD.sendModel(S).from, ME);
  // a handle is no address under rule version 6
  assert.deepEqual(SD.sendModel(sendState(6, { to: "sample_other" })).toNote, ["bad", "An address is 0x and 40 characters, digits and a to f."]);
  // a 64-digit account typed in under rule version 6: the address note
  const six = SD.sendModel(sendState(6, { to: P }));
  assert.deepEqual(six.toNote, ["bad", "An address is 0x and 40 characters, digits and a to f."]);
  assert.equal(six.toOk, false);
  // under 7: why money can't go there, by what the node says it is
  // (29 Nov): an identity, a shared wallet, or one it doesn't name
  for (const [kind, said] of [["person", "Identities don't hold money; send to one of its wallets."], ["shared", "A shared wallet can't take money now. Send to a person's wallet."], ["?", "This ID can't take money now. Send to a wallet address instead."], [undefined, "This ID can't take money now. Send to a wallet address instead."]]) {
    const S = sendState(7, { to: P, look: kind === undefined ? {} : known({ [`k:${P}`]: kind }) });
    const m = SD.sendModel(S);
    assert.deepEqual(m.toNote, ["bad", said], String(kind));
    assert.equal(m.toOk, false);
  }
});

test("Send at rule version 7: from any wallet of your identity, its balance and its fee", async () => {
  serve({ "/api/v1/chain/id/draft": (b) => [200, { read: {}, data: draftOf(b, { now: Date.now(), maxFee: "600000000000000000", maxWork: "190000" }) }] });
  // the picker: this validator's wallet first, then the identity's others, each with its balance
  const S = sendState(7, { to: TO, look: MINE });
  assert.match(sendWords(S), /From 0x7a3f…c91e · 21,620\.81 0x5eed…a1b2 · 7\.00 0x3c9e…71d4 · 0\.00/);
  assert.deepEqual(SD.sourceWallets(S), [ME, W2, W3]);
  // another wallet picked while this validator's is connected: switch first
  const pick = sendState(7, { to: TO, amt: "5", from: W2, look: MINE });
  assert.match(sendWords(pick), /^Switch wallets in MetaMask\. You're sending from 0x5eed…a1b2, one of your identity's wallets\./);
  // connected as W2: it sends, against its own balance and the fee its draft names
  const A = actions();
  const S2 = sendState(7, { account: W2, to: TO, amt: "6.5", look: MINE });
  sendView(S2, A); await settle();
  const m = SD.sendModel(S2);
  assert.equal(m.from, W2);
  assert.equal(m.most, 600000000000000000n);
  assert.match(sendWords(S2), /This wallet holds 7\.00\. This needs 7\.10 with the fee at its highest\./);
  assert.ok(sendOff(S2));
  S2.send.amt = "6.4";
  assert.equal(sendOff(S2), false);
  assert.match(sendWords(S2), /Amount In this wallet 7\.00/);
  // signed: drafted through the identity routes for W2, checked, then its page
  // the node answers its submit with another ID: the page follows its own
  let made = null;
  serve({ "/api/v1/chain/id/draft": (b) => [200, { read: {}, data: (made = draftOf(b, { now: Date.now(), maxFee: "600000000000000000", maxWork: "190000" })) }], "/api/v1/chain/id/submit": () => [200, { read: {}, data: { txId: "0x" + "5e".repeat(32), accepted: true } }] });
  all(sendView(S2, A).main, "button").find((b) => /Sign in MetaMask/.test(textOf(b)) && !b.hasAttribute("disabled")).click();
  await settle();
  assert.deepEqual(drafts().at(-1), { opType: "BALANCE_TRANSFER", principal: null, signer: W2, body: { assetId: ASSET, amount: (64n * E / 10n).toString(), recipientKind: 2, recipient: C.addressWord(TO), memo: Z } });
  assert.equal(A.went, `/identity/tx/${made.txId.toLowerCase()}`);
  assert.equal(JSON.parse(tab.getItem("validator.identity.sent"))[made.txId.toLowerCase()].op, "SEND");
  assert.equal(JSON.parse(tab.getItem("validator.identity.sent"))["0x" + "5e".repeat(32)], undefined, "never the ID the node answered");
});

test("Send from another wallet: a draft that differs never reaches the wallet", async () => {
  // a new tab: no change of an earlier test still on its way (pending.js)
  tab.clear(); clearNonces();
  // the node drafts another recipient
  serve({ "/api/v1/chain/id/draft": (b) => [200, { read: {}, data: draftOf({ ...b, body: { ...b.body, recipient: C.addressWord(OUT) } }, { now: Date.now(), maxFee: "600000000000000000", maxWork: "190000" }) }] });
  const w = { calls: [], provider: { request: async ({ method }) => { w.calls.push(method); return method === "eth_requestAccounts" ? [W2] : "0x" + "11".repeat(65); } }, info: { name: "MetaMask", uuid: "mm" } };
  const S = sendState(7, { wallet: w, account: W2, to: TO, amt: "1", look: { ...MINE, ...known({ [`pr:${W2}:${TO}`]: { maxFee: "600000000000000000", maxWork: "190000" } }) } });
  const A = actions();
  all(sendView(S, A).main, "button").find((b) => /Sign in MetaMask/.test(textOf(b)) && !b.hasAttribute("disabled")).click();
  await settle();
  assert.ok(!w.calls.includes("eth_signTypedData_v4"), "the wallet never saw it");
  // one sentence, the reason under Details
  assert.equal(S.send.msg, "Your validator prepared something other than what you asked for. Nothing was signed.");
});

test("Send to a handle at rule version 7: the address it goes to before Sign, which wallet and why", () => {
  const at = (other) => { const S = sendState(7, { to: "@" + "Sample_Other", amt: "10", look: { ...MINE, ...known({ "h:sample_other": other }) } }); return [S, SD.sendModel(S)]; };
  // two wallets, a Primary Address delegation names the second
  const [S, m] = at(OTHER());
  assert.equal(m.to, OUT2);
  assert.match(sendWords(S), /Goes to 0x91c2…4b2e, [@]sample_other's primary wallet\. It has 2 wallets, and its Primary Address delegation names this one\./);
  assert.match(sendWords(S), /recipient ends in 00004b2e/, "the wallet checks the address it goes to");
  assert.match(sendWords(S), /0x91c2…4b2e gets 10\.00 \$fake6529 from 0x7a3f…c91e\./);
  assert.equal(sendOff(S), false);
  // no delegation: the chain's own pick, said so
  const [S2] = at(OTHER({ primary: OUT, primarySource: "anchor" }));
  assert.match(sendWords(S2), /Goes to 0x2e7d…4c19, [@]sample_other's primary wallet\. It has 2 wallets\. With no Primary Address delegation set, the chain counts this one as its primary\./);
  // one wallet
  const [S3] = at(OTHER({ wallets: [OUT], primary: OUT, primarySource: "anchor" }));
  assert.match(sendWords(S3), /Goes to 0x2e7d…4c19, [@]sample_other's wallet\.(?! It has)/);
  // nobody, or still asking: nothing to sign
  const [S4] = at(false);
  assert.match(sendWords(S4), /No identity has the handle sample_other\./);
  assert.ok(sendOff(S4));
  const [S5] = at(undefined);
  assert.ok(sendOff(S5));
  // your own wallet's handle that resolves to the sending wallet
  const [S6] = at(OTHER({ wallets: [ME], primary: ME }));
  assert.match(sendWords(S6), /That's the address you're sending from\./);
  assert.ok(sendOff(S6));
});

// ---------------------------------------------------------------- one change at a time in a nonce's namespace
// Send from another wallet of the identity drafts through the identity
// routes at principal zero, the namespace a merge's Finish from that wallet
// uses too (pending.js). Send from this validator's own wallet drafts
// through /transfers, which takes the lowest nonce no transfer of its own
// holds and can't see a Finish from that wallet: from 0.31.2 it waits
// for one this browser sent, as the identity route does.
test("Send from another wallet and a Finish from it wait for each other; Send from this validator's own wallet waits too", async () => {
  const G = await import("../assets/pending.js");
  const TX = "0x" + "7e".repeat(32);
  const later = () => Date.now() + 3600000;
  const space = (w) => G.nonceSpace({ principal: null, signer: w });
  const signs = (w) => w.calls.filter((c) => c === "eth_signTypedData_v4").length;
  const wallet = (acct) => { const w = { calls: [], provider: { request: async ({ method }) => { w.calls.push(method); return method === "eth_requestAccounts" ? [acct] : "0x" + "11".repeat(32) + "22".repeat(32) + "1b"; } }, info: { name: "MetaMask", uuid: "mm" } }; return w; };
  const press = (S, A) => all(sendView(S, A).main, "button").find((b) => /Sign in MetaMask/.test(textOf(b)) && !b.hasAttribute("disabled")).click();
  const draftOk = (b) => [200, { read: {}, data: draftOf(b, { now: Date.now(), maxFee: "600000000000000000", maxWork: "190000" }) }];
  // a Finish from W2 on its way (as the identity page keeps it): Send from W2 is refused before any draft
  tab.clear(); clearNonces();
  serve({ "/api/v1/chain/id/draft": draftOk });
  const w2 = wallet(W2);
  const S = sendState(7, { wallet: w2, account: W2, to: TO, amt: "1", look: MINE });
  X.rememberChange(S, TX, { op: "IDENTITY_MERGE_STEP", until: later(), space: space(W2) });
  const A = actions();
  sendView(S, A);
  await settle();
  const before = drafts().length;
  press(S, A);
  await settle();
  assert.match(S.send.msg, /^Your last change from this wallet is still waiting for a block\. Sign this one once it's in, or after .+ if it doesn't land\.$/);
  assert.equal(drafts().length, before, "no draft");
  assert.equal(signs(w2), 0, "no wallet asked");
  // once the Finish is in a block, the Send goes
  S.idv = { tx: { [TX]: { txId: TX, status: "in_block", height: 4711 } } };
  S.send.msg = null;
  let made = null;
  serve({ "/api/v1/chain/id/draft": (b) => { const r = draftOk(b); made = r[1].data; return r; }, "/api/v1/chain/id/submit": () => [200, { read: {}, data: { txId: "0x" + "5e".repeat(32), accepted: true } }] });
  press(S, A);
  await settle();
  assert.equal(drafts().at(-1).signer, W2);
  assert.equal(signs(w2), 1);
  // the Send is kept with its namespace, under the ID the page computed: a
  // Finish from W2 now waits for it
  const kept = JSON.parse(tab.getItem("validator.identity.sent"))[made.txId.toLowerCase()];
  assert.equal(kept.space, space(W2));
  assert.match(G.pendingRefusal(S, { principal: null, signer: W2 }), /still waiting for a block/);
  // the same wallet for the identity, or another wallet: not held
  assert.equal(G.pendingRefusal(S, { principal: P, signer: W2 }), null);
  assert.equal(G.pendingRefusal(S, { principal: null, signer: ME }), null);
  // Send from this validator's own wallet: held while an identity change
  // from it is on its way at principal zero, whose number /transfers can't see
  tab.clear(); clearNonces();
  const own = (() => {
    const now = Date.now();
    const t = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: "BalanceTransfer",
      types: { EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }], BalanceTransfer: [{ name: "header", type: "TxHeader" }, { name: "body", type: "BalanceTransferBody" }], TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })), BalanceTransferBody: C.TRANSFER_BODY.map(([name, type]) => ({ name, type })) },
      message: { header: { ruleVersion: 7, principal: Z, keyType: 1, keyId: C.addressWord(ME), authRef: Z, nonceLane: 0, nonce: "4", notBefore: String(now - 60000), expiresAt: String(now + 3600000), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: "568000000000000000", maxWork: "143200", tipPerRU: "0" },
        body: { assetId: ASSET, amount: E.toString(), recipientKind: 2, recipient: C.addressWord(TO), memo: Z } } };
    return { draft_id: "d-own", typed_data: t, tx_id: C.eip712Digest(t), fee: { estimate: "284000000000000000", most: "568000000000000000" }, expires: now + 3600000 };
  })();
  serve({ "/api/v1/transfers/draft": () => [200, own], "/api/v1/transfers": () => [200, { id: own.tx_id }] });
  const me = wallet(ME);
  const O = sendState(7, { wallet: me, account: ME, to: TO, amt: "1", look: MINE });
  X.rememberChange(O, TX, { op: "IDENTITY_MERGE_STEP", until: later(), space: space(ME) });
  press(O, actions());
  await settle();
  assert.ok(sent.some(([p]) => p === "/api/v1/transfers/draft"), "drafted through /transfers");
  assert.match(String(O.send.msg || ""), /still waiting for a block/, "it waits for the Finish");
  assert.equal(signs(me), 0, "no wallet asked");
  assert.ok(!sent.some(([p]) => p === "/api/v1/transfers"), "nothing sent");
  // and its transfer holds nothing for the identity page
  tab.clear(); clearNonces();
  const Q = sendState(7, { wallet: wallet(ME), account: ME, to: TO, amt: "1", look: MINE });
  assert.equal(G.pendingRefusal(Q, { principal: null, signer: ME }), null);
});

test("a Finish that landed while no Identity page was open frees Send from that wallet on the Send page itself", async () => {
  const TX = "0x" + "7e".repeat(32);
  const signs = (w) => w.calls.filter((c) => c === "eth_signTypedData_v4").length;
  const w2 = { calls: [], provider: { request: async ({ method }) => { w2.calls.push(method); return method === "eth_requestAccounts" ? [W2] : "0x" + "11".repeat(32) + "22".repeat(32) + "1b"; } }, info: { name: "MetaMask", uuid: "mm" } };
  const press = (S, A) => all(sendView(S, A).main, "button").find((b) => /Sign in MetaMask/.test(textOf(b)) && !b.hasAttribute("disabled")).click();
  tab.clear(); clearNonces();
  let status = { txId: TX, status: "pooled" };
  serve({
    "/api/v1/chain/id/draft": (b) => [200, { read: {}, data: draftOf(b, { now: Date.now(), maxFee: "600000000000000000", maxWork: "190000" }) }],
    [`/api/v1/chain/id/tx/${TX}`]: () => [200, { read: {}, data: status }],
  });
  const S = sendState(7, { wallet: w2, account: W2, to: TO, amt: "1", look: MINE });
  // a Finish from W2 sent from Identity earlier in this tab
  X.rememberChange(S, TX, { op: "IDENTITY_MERGE_STEP", at: Date.now(), until: Date.now() + 3600000, space: (await import("../assets/pending.js")).nonceSpace({ principal: null, signer: W2 }) });
  const A = actions();
  sendView(S, A);
  await settle();
  const before = drafts().length;
  press(S, A);
  await settle();
  assert.match(S.send.msg, /still waiting for a block/);
  assert.equal(drafts().length, before);
  assert.ok(sent.some(([p]) => p === `/api/v1/chain/id/tx/${TX}`), "the Send page asked the node about it");
  // it lands; asked again after 15 s, the Send goes, with no visit to Identity
  status = { txId: TX, status: "in_block", height: 4711 };
  S.send.msg = null;
  S.now = () => (Date.now() + 16000) / 1000;
  press(S, A);
  await settle();
  press(S, A);
  await settle();
  assert.equal(drafts().at(-1).signer, W2);
  assert.equal(signs(w2), 1);
});

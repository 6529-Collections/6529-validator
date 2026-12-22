// The money screens with a clock that moves, as the app's S.now() does
// (assets/escrow.js timeAnchor): an end counted in days is fixed when the
// days are set, so the body and the fee asked for it stay the same from one
// render to the next and Sign turns on; Hold a payment and Put up a prize
// signed end to end; Pay others' fees the same; and an end set more than
// half an hour ago set again at Sign before any draft.
//
//   node --test crates/node-ui/tools/escrowclock30.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";

installDom();
const X = await import("../assets/escrow.js");
const SP = await import("../assets/sponsor.js");
const C = await import("../assets/chain.js");
const IDS = await import("../assets/ids.js");
const R = await import("../assets/records.js");

const E = 10n ** 18n;
const NOW = 1_800_000_000_000;
const DAY = 86_400_000;
const NET = "0x" + "4e".repeat(32);
const ASSET = "0x805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e";
const ME = "0x7a3f00000000000000000000000000000000c91e";
const PAY = "0x1111000000000000000000000000000000000001";
const W2 = "0x0222000000000000000000000000000000000002";
const DEC = "0x" + "de".repeat(32);
const Z = "0x" + "0".repeat(64);
const TX = "0x" + "77".repeat(32);
const word = (a) => "0x" + "0".repeat(24) + a.slice(2);
const settle = async () => { for (let i = 0; i < 4; i++) { await new Promise((r) => setTimeout(r, 1)); await new Promise((r) => setImmediate(r)); } };

// a clock that moves 3 ms each time it is read, as a real one does between renders
let clock = NOW;
const moving = () => (clock += 3) / 1000;

const OPS = { ruleVersion: 11, currencyAsset: ASSET, ops: [0x0901, 0x0a01, 0x0a02, 0x0b01, 0x0b02, 0x0b03, 0x0b04, 0x0b05].map((opType) => ({ opType, name: { 0x0901: "BALANCE_TRANSFER", 0x0a01: "FEE_SPONSOR_SET", 0x0a02: "FEE_SPONSOR_REVOKE", 0x0b01: "ESCROW_CREATE", 0x0b02: "ESCROW_FUND", 0x0b03: "ESCROW_RELEASE", 0x0b04: "ESCROW_REFUND", 0x0b05: "ESCROW_CANCEL" }[opType] })) };

// the draft API mode gives for a body: its types from the screen's own schema
function typedFor(schema, body) {
  const bodyName = `${schema.primary}Body`;
  const types = {
    EIP712Domain: [["name", "string"], ["version", "string"], ["salt", "bytes32"]].map(([name, type]) => ({ name, type })),
    [schema.primary]: [{ name: "header", type: "TxHeader" }, { name: "body", type: bodyName }],
    TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })),
    [bodyName]: schema.body.map(([name, type]) => ({ name, type })),
    ...Object.fromEntries(Object.entries(schema.structs || {}).map(([n, f]) => [n, f.map(([name, type]) => ({ name, type }))])),
  };
  const header = { ruleVersion: 11, principal: Z, keyType: 1, keyId: word(ME), authRef: Z, nonceLane: 0, nonce: "5", notBefore: String(clock - 60_000), expiresAt: String(clock + X.VALID_MS), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: "500000000000000", maxWork: "230600", tipPerRU: "0" };
  return { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: schema.primary, types, message: { header, body } };
}
const SCHEMAS = { ESCROW_CREATE: X.OPS.ESCROW_CREATE, FEE_SPONSOR_SET: C.TX_TYPES.FEE_SPONSOR_SET };
let sent = [];
function serve(extra = {}) {
  sent = [];
  const answers = {
    "/api/v1/chain/id/ops": () => [200, { data: OPS }],
    [`/api/v1/chain/account/${ME}`]: () => [200, { available: (100n * E).toString() }],
    "/api/v1/address/": () => [200, { signed: true }],
    "/api/v1/chain/id/draft": (b) => {
      const t = typedFor(SCHEMAS[b.opType], b.body);
      return [200, { data: { typedData: t, txId: C.eip712Digest(t), unsigned: "0x01", fee: { maxFee: "500000000000000", worst: "400000000000000", maxWork: "230600" }, feePayer: { kind: "wallet", account: ME } } }];
    },
    "/api/v1/chain/id/submit": () => [200, { data: { txId: TX } }],
    ...extra,
  };
  globalThis.fetch = async (path, o = {}) => {
    const body = o.body ? JSON.parse(o.body) : null;
    sent.push([path, body]);
    const key = Object.keys(answers).find((k) => String(path).startsWith(k));
    const [status, out] = key ? answers[key](body) : [404, {}];
    return { ok: status < 400, status, json: async () => out };
  };
}
function mm() {
  const w = { calls: [] };
  w.provider = { request: async ({ method }) => { w.calls.push(method); if (method === "eth_requestAccounts") return [ME]; return "0x" + "11".repeat(32) + "22".repeat(32) + "1b"; } };
  w.info = { name: "MetaMask", uuid: "mm" };
  return w;
}
const pageState = (path) => ({ path, session: { admin: true }, now: moving, escPreMs: 0, chain: { rule_version: 11, network_id: NET, currency: { symbol: "$fake6529" } },
  esc: { wallet: mm(), account: ME, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: null } });
const actions = () => { const A = { went: null, rerender() {}, go(p) { A.went = p; }, flash() {} }; return A; };
const drafts = () => sent.filter(([p]) => p === "/api/v1/chain/id/draft").map(([, b]) => b);
const signButton = (v) => all(v.main, "button").find((b) => /^Sign with MetaMask$/.test(textOf(b)));

test("Hold a payment with a moving clock: the deadline is fixed when the days are set, the fee settles once, and Sign turns on and signs", async () => {
  clock = NOW;
  serve();
  const S = pageState("/escrow/new");
  const A = actions();
  const draw = async (n = 6) => { for (let i = 0; i < n; i++) { X.escrowPage(S, A); await settle(); } return X.escrowPage(S, A); };
  await draw(1);
  Object.assign(S.esc.form, { payees: [{ payee: PAY, amount: "5" }], controller: "you", days: "30" });
  let v = await draw();
  assert.match(textOf(v.main), /Fee: about 0\.00040 \$fake6529, at most 0\.00050/);
  assert.ok(signButton(v) && signButton(v).getAttribute("disabled") === null, "Sign is on");
  assert.equal(drafts().length, 1, "one fee draft, however many renders");
  // the deadline: 30 days from the minute the days were set
  const at = S.esc.form.daysAt;
  assert.equal(at, Math.floor(at / 60_000) * 60_000);
  assert.ok(at <= clock && clock - at < 60_000 + 1000);
  assert.equal(Number(drafts()[0].body.deadline), at + 30 * DAY);
  // other days: a new anchor, a new fee
  S.esc.form.days = "31";
  v = await draw();
  assert.equal(Number(drafts().pop().body.deadline), S.esc.form.daysAt + 31 * DAY);
  // signed: the draft is the body the fee was asked for
  const at31 = S.esc.form.daysAt;
  signButton(v).click();
  await settle();
  const d = drafts().pop();
  assert.equal(Number(d.body.deadline), at31 + 31 * DAY);
  assert.equal(S.esc.wallet.calls.filter((c) => c === "eth_signTypedData_v4").length, 1);
  // a new escrow's own page, by the ID its create gives it
  assert.equal(A.went, `/escrow/${IDS.escrowIdOf(TX)}`);
});

test("Hold a payment: a deadline set more than half an hour ago is set again at Sign, and the holder checks it first", async () => {
  clock = NOW;
  serve();
  const S = pageState("/escrow/new");
  const A = actions();
  const draw = async (n = 6) => { for (let i = 0; i < n; i++) { X.escrowPage(S, A); await settle(); } return X.escrowPage(S, A); };
  await draw(1);
  Object.assign(S.esc.form, { payees: [{ payee: PAY, amount: "5" }], controller: "you", days: "30" });
  const v = await draw();
  const first = S.esc.form.daysAt;
  // the clock jumps 40 minutes with no render, then Sign: no draft, the new end said
  clock += 40 * 60_000;
  const before = drafts().length;
  signButton(v).click();
  await settle();
  assert.equal(drafts().length, before, "nothing drafted");
  assert.match(S.esc.msg, /the end date moved on with the clock\. Check it, then sign again\./);
  assert.ok(S.esc.form.daysAt >= first + 40 * 60_000 - 60_000);
  assert.equal(S.esc.wallet.calls.filter((c) => c === "eth_signTypedData_v4").length, 0);
  // and while idle the page sets it again by itself once it is half an hour old
  clock += 31 * 60_000;
  X.escrowPage(S, A);
  assert.ok(S.esc.form.daysAt > first + 70 * 60_000 - 60_000);
});

test("the deadline stays inside the chain's 350 days from a draft's start", () => {
  const f = { payees: [{ payee: PAY, amount: "5" }], controller: "you", days: "350" };
  const at = NOW - 30_000;
  const c = X.checkHeld(f, { funder: ME, now: NOW, at, assetId: ASSET });
  assert.equal(c.deadline, at + X.MAX_ESCROW_MS - 600_000);
  assert.equal(X.checkHeld({ ...f, days: "30" }, { funder: ME, now: NOW, at, assetId: ASSET }).deadline, at + 30 * DAY);
  // the anchor: to the minute below; the same while the days don't change and it is under half an hour old
  const g = { days: "30" };
  assert.equal(X.timeAnchor(g, "days", NOW + 59_999), NOW);
  assert.equal(X.timeAnchor(g, "days", NOW + 20 * 60_000), NOW);
  assert.equal(X.timeAnchor(g, "days", NOW + 31 * 60_000, false), NOW, "not while the wallet is open");
  assert.equal(X.timeAnchor(g, "days", NOW + 31 * 60_000), NOW + 31 * 60_000);
  g.days = "7";
  assert.equal(X.timeAnchor(g, "days", NOW + 32 * 60_000 + 5), NOW + 32 * 60_000);
});

test("Put up a prize with a moving clock: signed end to end", async () => {
  clock = NOW;
  const dec = { decisionId: DEC, kind: "rank", status: "published", nextResultTime: String(NOW + 2 * DAY), config: { firstResult: String(NOW + 2 * DAY), gaps: [String(DAY)], rolling: true, scheduleEnd: "0" } };
  serve({ [`/api/v1/chain/id/decisions/${DEC}`]: () => [200, { data: dec }] });
  const S = pageState("/escrow/prize");
  const A = actions();
  const draw = async (n = 6) => { for (let i = 0; i < n; i++) { X.escrowPage(S, A); await settle(); } return X.escrowPage(S, A); };
  await draw(1);
  Object.assign(S.esc.form, { decision: DEC, places: [{ rank: "1", amount: "20" }], extraDays: "0" });
  const v = await draw();
  assert.ok(signButton(v) && signButton(v).getAttribute("disabled") === null, `Sign is on: ${textOf(v.main).slice(0, 400)}`);
  // (a timer of the page before may still draft once; this page's drafts are the prize's)
  assert.equal(drafts().filter((x) => x.body.template === 2).length, 1);
  signButton(v).click();
  await settle();
  const d = drafts().pop();
  assert.equal(d.body.decisionId, DEC);
  assert.equal(Number(d.body.resultTime), NOW + 2 * DAY);
  assert.equal(Number(d.body.deadline), NOW + 2 * DAY + X.SETTLE_MARGIN_MS);
  assert.equal(S.esc.wallet.calls.filter((c) => c === "eth_signTypedData_v4").length, 1);
  assert.equal(A.went, `/escrow/${IDS.escrowIdOf(TX)}`);
});

test("Pay others' fees with a moving clock: the end is fixed when the days are set, and Sign turns on and signs", async () => {
  clock = NOW;
  serve();
  const S = pageState("/sponsor/new");
  const A = actions();
  const draw = async (n = 6) => { for (let i = 0; i < n; i++) { SP.sponsorPage(S, A); await settle(); } return SP.sponsorPage(S, A); };
  await draw(1);
  Object.assign(S.esc.form, { who: [{ to: W2 }], total: "5" });
  const v = await draw();
  assert.ok(signButton(v) && signButton(v).getAttribute("disabled") === null, "Sign is on");
  assert.equal(drafts().length, 1, "one fee draft, however many renders");
  assert.equal(Number(drafts()[0].body.expiresAt), S.esc.form.daysAt + 30 * DAY);
  signButton(v).click();
  await settle();
  assert.equal(S.esc.wallet.calls.filter((c) => c === "eth_signTypedData_v4").length, 1);
  assert.equal(A.went, `/chain/tx/${TX}`);
});

// ---------------------------------------------------------------- a new escrow's ID (H2)
test("an escrow's and a sponsorship's IDs from the transaction that set them up, as chain-tx's ids.rs makes them", () => {
  // the escrow vectors, from the reference and escrow.py's object_id
  assert.equal(IDS.escrowIdOf("0x" + "11".repeat(32)), "0x02a9e02337cda369a2cdfe133e8a9b14a5f7e9d496e99fc39bf858243f9c4c0f");
  assert.equal(IDS.escrowIdOf("0x" + "21".repeat(32)), "0x8a2762e455b0cdd83eacb564cdc85b447b8163c860d21d81ceb4e90c0298705e");
  assert.equal(IDS.allowanceIdOf("0x" + "11".repeat(32)), "0xa746eef88f176a03c8a556dd9e7a42935b61b317eb81d1b45a0b24ac3179951f");
  assert.equal(IDS.escrowIdOf("0x" + "11".repeat(32).toUpperCase()), IDS.escrowIdOf("0x" + "11".repeat(32)));
  assert.equal(IDS.escrowIdOf("0x12"), null);
  // the record of a create that went through links to what it set up; one that failed doesn't
  const ctx = { unit: "$fake6529", mine: () => false, name: () => null };
  const t = (kind, ok) => ({ id: TX, kind, from: ME, to: null, amount: null, asset: null, own: null, state: "final", block: { height: 9 }, result: { ok } });
  assert.deepEqual(R.txRecord(t("0x0b01", true), ctx).made, { label: "Escrow", href: `/escrow/${IDS.escrowIdOf(TX)}`, words: "Open this escrow", id: IDS.escrowIdOf(TX) });
  assert.equal(R.txRecord(t("0x0a01", true), ctx).made.href, `/sponsor/${IDS.allowanceIdOf(TX)}`);
  assert.equal(R.txRecord(t("0x0b01", false), ctx).made, null);
  assert.equal(R.txRecord(t("0x0b02", true), ctx).made, null);
});

test("a new escrow's page: on its way while its create waits, the node's words if it failed, and the escrow from the node once a block holds it", async () => {
  clock = NOW;
  const EID = IDS.escrowIdOf(TX);
  let tx = { id: TX, kind: "0x0b01", state: "waiting_for_block" }, esc = null;
  serve({
    [`/api/v1/chain/tx/${TX}`]: () => [200, tx],
    [`/api/v1/chain/id/escrows/${EID}`]: () => (esc ? [200, { data: esc }] : [404, {}]),
  });
  const S = pageState(`/escrow/${EID}`);
  S.esc.made = { [EID]: TX };
  const A = actions();
  const draw = async (n = 3) => { for (let i = 0; i < n; i++) { X.escrowPage(S, A); await settle(); } return X.escrowPage(S, A); };
  let words = textOf((await draw()).main);
  assert.match(words, /Your escrow is on its way\./);
  assert.match(words, new RegExp(`Escrow ID ${EID}`));
  // it failed in its block: the node's words, plainly
  tx = { id: TX, kind: "0x0b01", state: "failed", result: { ok: false, words: "The deadline has passed." } };
  S.esc.ask = {};
  words = textOf((await draw()).main);
  assert.match(words, /No escrow was set up\. The chain refused it in its block: The deadline has passed\. Its fee was charged, and nothing else left your wallet\./);
  // never sent
  tx = { id: TX, kind: "0x0b01", state: "expired" };
  S.esc.ask = {};
  assert.match(textOf((await draw()).main), /No escrow was set up\. No block took it before it expired\. Nothing left your wallet\./);
  // in a block: the escrow as the node gives it, never from this page's state
  esc = { escrowId: EID, template: "controlled", funder: ME, controller: { kind: "address", account: ME }, target: (5n * E).toString(), funded: (5n * E).toString(),
    status: "active", deadline: String(NOW + 30 * DAY), refundTo: ME, payouts: [{ rank: 0, payee: PAY, amount: (5n * E).toString() }], result: null };
  S.esc.ask = {};
  words = textOf((await draw()).main);
  assert.match(words, /Funded\. 5\.00 of 5\.00 \$fake6529 in\./);
  assert.ok(!/on its way/.test(words));
});

// ---------------------------------------------------------------- the header's own limits (M1)
test("a draft's header is held to the fee and work the screen showed, the wallet's usual order and the chain's rules", () => {
  const body = { allowanceId: "0x" + "a1".repeat(32) };
  const base = () => { clock = NOW; const t = typedFor(C.TX_TYPES.FEE_SPONSOR_REVOKE, body); t.message.header.maxWork = "87000"; return t; };
  const opts = (t, o = {}) => ({ op: "FEE_SPONSOR_REVOKE", say: SP.REVOKE_SAY, body, principal: null, signer: ME, networkId: NET, txId: C.eip712Digest(t), maxFee: "500000000000000",
    mostFee: "500000000000000", maxWork: "87000", ruleVersion: 11, now: NOW, ...o });
  const with_ = (f, o = {}) => { const t = base(); f(t); return X.checkEscrowDraft(t, opts(t, o)); };
  assert.deepEqual(with_(() => {}), []);
  // the draft must say its fee limit; the header's is its own answer, never above the figure shown
  assert.deepEqual(with_(() => {}, { maxFee: null }), ["its fee limit isn't the one shown"]);
  assert.deepEqual(with_((t) => { t.message.header.maxFee = "600000000000000"; }, { maxFee: "600000000000000" }), ["its fee limit is higher than the page shows"]);
  assert.deepEqual(with_(() => {}, { mostFee: null }), ["its fee limit is higher than the page shows"]);
  // no more work than the fee shown was asked for
  assert.deepEqual(with_((t) => { t.message.header.maxWork = "87001"; }), ["it allows more work than the change needs"]);
  assert.deepEqual(with_(() => {}, { maxWork: null }), ["it allows more work than the change needs"]);
  // the wallet's usual order, and the rules the chain says it runs
  assert.deepEqual(with_((t) => { t.message.header.nonceLane = 2; }), ["it isn't numbered in this wallet's usual order"]);
  assert.deepEqual(with_((t) => { t.message.header.ruleVersion = 12; }), ["it is for other rules than the chain's"]);
  assert.deepEqual(with_(() => {}, { ruleVersion: null }), ["it is for other rules than the chain's"]);
});

test("Sign: a draft that doesn't say its fee limit, or claims more work than its fee was asked for, never reaches the wallet", async () => {
  for (const [bad, why] of [[(d) => { delete d.fee; }, /its fee limit isn't the one shown/], [(d) => { d.typedData.message.header.maxWork = "300000"; d.txId = C.eip712Digest(d.typedData); }, /went up since its fee was shown, so the fee is being worked out again/]]) {
    clock = NOW;
    let probe = true;
    serve({
      "/api/v1/chain/id/draft": (b) => {
        const t = typedFor(SCHEMAS[b.opType], b.body);
        const d = { typedData: t, txId: C.eip712Digest(t), unsigned: "0x01", fee: { maxFee: "500000000000000", worst: "400000000000000", maxWork: "230600" }, feePayer: { kind: "wallet", account: ME } };
        if (!probe) bad(d);
        probe = false;
        return [200, { data: d }];
      },
    });
    const S = pageState("/escrow/new");
    const A = actions();
    const draw = async (n = 6) => { for (let i = 0; i < n; i++) { X.escrowPage(S, A); await settle(); } return X.escrowPage(S, A); };
    await draw(1);
    Object.assign(S.esc.form, { payees: [{ payee: PAY, amount: "5" }], controller: "you", days: "30" });
    const v = await draw();
    signButton(v).click();
    await settle();
    assert.match(S.esc.msg || "", why);
    assert.equal(S.esc.wallet.calls.filter((c) => c === "eth_signTypedData_v4").length, 0, String(why));
  }
});

// ---------------------------------------------------------------- a second look before the wallet (signScreen's confirm)
test("signScreen's confirm: Sign shows the screen's card first; yes signs, no goes back, and a change asks again", async () => {
  const L = await import("../assets/lib.js");
  clock = NOW;
  serve();
  SCHEMAS.FEE_SPONSOR_REVOKE = C.TX_TYPES.FEE_SPONSOR_REVOKE;
  const S = pageState("/sponsor/x");
  const A = actions();
  let key = "k1";
  const build = () => ({ ok: true, fields: L.h("div.card", "fields"), warnings: [], amount: null, payer: ME, what: null,
    spec: () => ({ op: "FEE_SPONSOR_REVOKE", principal: null, signer: ME, body: { allowanceId: "0x" + "a1".repeat(32) }, say: SP.REVOKE_SAY }), check: () => [],
    confirm: { key, card: (yes, no) => L.h("div.card.confirmcard", L.h("p", "Is this the right address?"), L.btn("Yes, sign", { on: yes }), L.btn("Change them", { on: no })) } });
  const draw = async (n = 4) => { for (let i = 0; i < n; i++) { X.signScreen(S, A, [L.h("h1", "Test.")], build); await settle(); } return X.signScreen(S, A, [L.h("h1", "Test.")], build); };
  const press = (v, label) => all(v.main || v, "button").find((b) => label.test(textOf(b))).click();
  const wrap = (v) => ({ main: v });
  let v = wrap(await draw());
  press(v, /^Sign with MetaMask$/);
  v = wrap(await draw(1));
  assert.match(textOf(v.main), /Is this the right address\?/);
  assert.equal(drafts().length, 1, "only the fee's draft: nothing drafted to sign yet");
  // no: back to the form
  press(v, /^Change them$/);
  v = wrap(await draw(1));
  assert.ok(!/Is this the right address\?/.test(textOf(v.main)));
  // yes: signed
  press(v, /^Sign with MetaMask$/);
  v = wrap(await draw(1));
  press(v, /^Yes, sign$/);
  await settle();
  assert.equal(S.esc.wallet.calls.filter((c) => c === "eth_signTypedData_v4").length, 1);
  // what it asks about changes: it asks again
  key = "k2";
  S.esc.phase = "idle";
  v = wrap(await draw());
  press(v, /^Sign with MetaMask$/);
  v = wrap(await draw(1));
  assert.match(textOf(v.main), /Is this the right address\?/);
});

// ---------------------------------------------------------------- signScreen reads the one table
test("signScreen drafts only an operation chain.js's table holds, at the version the screen names", async () => {
  const L = await import("../assets/lib.js");
  clock = NOW;
  serve();
  SCHEMAS.FEE_SPONSOR_REVOKE = C.TX_TYPES.FEE_SPONSOR_REVOKE;
  const run = async (spec) => {
    const S = pageState("/sponsor/x");
    const A = actions();
    const build = () => ({ ok: true, fields: L.h("div.card", "fields"), warnings: [], amount: null, payer: ME, what: null, spec: () => spec, check: () => [] });
    const draw = async (n = 4) => { for (let i = 0; i < n; i++) { X.signScreen(S, A, [L.h("h1", "Test.")], build); await settle(); } return X.signScreen(S, A, [L.h("h1", "Test.")], build); };
    return { S, v: await draw(), draw };
  };
  const body = { allowanceId: "0x" + "a1".repeat(32) };
  const signOf = (v) => all(v.main || v, "button").find((b) => /^Sign with MetaMask$/.test(textOf(b)));
  // the table's operation, no version named: drafted as before, with no
  // opVersion in the request, its fee and check table shown, Sign on
  sent = [];
  const known = await run({ op: "FEE_SPONSOR_REVOKE", principal: null, signer: ME, body, say: SP.REVOKE_SAY });
  assert.ok(drafts().length >= 1);
  assert.ok(drafts().every((b) => b.opType === "FEE_SPONSOR_REVOKE" && !("opVersion" in b)));
  assert.doesNotMatch(textOf(known.v.main || known.v), /doesn't sign that kind of change/);
  assert.match(textOf(known.v.main || known.v), /Fee: about /);
  assert.ok(all(known.v.main || known.v, ".checkcard").length > 0);
  assert.equal(signOf(known.v).hasAttribute("disabled"), false);
  const cardsOf = (v) => all(v.main || v, ".walletcard");
  assert.equal(cardsOf(known.v).length, 2, "the phone's card and the wide screen's");
  for (const c of cardsOf(known.v)) assert.match(textOf(c), /This wallet signs\./);
  // a version the table doesn't hold, or an operation it doesn't: as the
  // screen draws, it says so where the fee goes, shows no check table, the
  // wallet card says nothing about signing, and Sign stays off; nothing is
  // drafted or signed
  for (const spec of [{ op: "FEE_SPONSOR_REVOKE", opVersion: 2, principal: null, signer: ME, body }, { op: "FEE_SPONSOR_NOPE", principal: null, signer: ME, body }]) {
    sent = [];
    const { S, v, draw } = await run(spec);
    const tx = textOf(v.main || v);
    assert.match(tx, new RegExp(X.NO_TYPE.replace(/[.']/g, "\\$&")), JSON.stringify(spec));
    assert.equal(all(v.main || v, "[data-notype]").length, 1);
    assert.doesNotMatch(tx, /Fee: /, "no fee line, waiting or not");
    assert.doesNotMatch(tx, /Nothing changes until you sign/);
    assert.equal(all(v.main || v, ".checkcard").length, 0, "no check table");
    assert.equal(cardsOf(v).length, 2);
    for (const c of cardsOf(v)) {
      assert.doesNotMatch(textOf(c), /sign/i, "the wallet card says nothing about signing");
      assert.equal(all(c, ".wline").length, 0);
    }
    assert.equal(signOf(v).hasAttribute("disabled"), true, "Sign is off");
    assert.equal(drafts().length, 0, JSON.stringify(spec));
    // a browser fires nothing on a disabled button; start() refuses even so
    signOf(v).click();
    await settle();
    await draw(1);
    assert.equal(drafts().length, 0, JSON.stringify(spec));
    assert.equal(S.esc.wallet.calls.filter((c) => c === "eth_signTypedData_v4").length, 0);
  }
});

// ---------------------------------------------------------------- a wallet's escrows (H2, GET /v1/escrows/for)
test("/escrow lists the connected wallet's escrows from the node's list, with its part in each, and older ones further back", async () => {
  clock = NOW;
  const E1 = "0x" + "e1".repeat(32), E2 = "0x" + "e2".repeat(32);
  const row = (id, o = {}) => ({ escrowId: id, roles: ["funder", "refund"], template: "controlled", status: "funding", assetId: ASSET, funded: (2n * E).toString(), target: (5n * E).toString(), deadline: String(NOW + 30 * DAY), resultTime: null, decisionId: null, ...o });
  serve({
    [`/api/v1/chain/id/escrows/for/${ME}?at=head&after=c1`]: () => [200, { data: { address: ME, identity: null, escrows: [row(E2, { roles: ["payee"], template: "prize", status: "active" })], complete: true, asOf: {} }, next: null }],
    [`/api/v1/chain/id/escrows/for/${ME}`]: () => [200, { data: { address: ME, identity: null, escrows: [row(E1)], complete: false, asOf: {} }, next: "c1" }],
  });
  const S = pageState("/escrow");
  const A = actions();
  const draw = async (n = 3) => { for (let i = 0; i < n; i++) { X.escrowPage(S, A); await settle(); } return X.escrowPage(S, A); };
  let v = await draw();
  let words = textOf(v.main);
  assert.match(words, /Escrows of 0x7a3f…c91e/);
  assert.match(words, /Held payment Being funded\. 2\.00 of 5\.00 \$fake6529 in\. Deadline .+\. You put money in, it comes back to you\./);
  assert.match(words, /an older escrow may be missing here\./);
  assert.ok(all(v.main, "a").some((a) => a.getAttribute("href") === `/escrow/${E1}`));
  all(v.main, "button").find((b) => /^Look further back$/.test(textOf(b))).click();
  v = await draw();
  words = textOf(v.main);
  assert.match(words, /Prize Funded\. 2\.00 of 5\.00 \$fake6529 in\. Deadline .+\. It pays you\./);
  assert.ok(!all(v.main, "button").some((b) => /Look further back/.test(textOf(b))), "no page after the last");
  // the shape checked; a node without the list says so
  // a row this page can't read is left out, not the whole list (Low 4)
  const odd = X.escrowsOf({ data: { escrows: [row(E1), { ...row(E2), status: "paused" }, { escrowId: E2, roles: ["boss"] }] } });
  assert.deepEqual([odd.list.map((e) => e.id), odd.skipped], [[E1], 2]);
  assert.equal(X.escrowsOf({ data: {} }), "?");
  serve({});
  const T = pageState("/escrow");
  assert.match(textOf((await (async () => { for (let i = 0; i < 3; i++) { X.escrowPage(T, A); await settle(); } return X.escrowPage(T, A); })()).main), /This validator doesn't list escrows yet\. Open one by its ID\./);
});

// ---------------------------------------------------------------- money paid out of escrow is final (M2)
test("Hold a payment to an address that never signed: a warning, then the address in full before the wallet; a change asks again", async () => {
  clock = NOW;
  serve({ "/api/v1/address/": () => [200, { signed: false }] });
  const S = pageState("/escrow/new");
  const A = actions();
  const draw = async (n = 6) => { for (let i = 0; i < n; i++) { X.escrowPage(S, A); await settle(); } return X.escrowPage(S, A); };
  await draw(1);
  Object.assign(S.esc.form, { payees: [{ payee: PAY, amount: "5" }], controller: "you", days: "30" });
  let v = await draw();
  assert.match(textOf(v.main), /Some of these addresses haven't signed anything on the 6529 chain\./);
  signButton(v).click();
  v = await draw(1);
  let words = textOf(v.main);
  assert.match(words, /Is this the right address\?/);
  assert.match(words, /0x 1111 0000 0000 0000 0000 0000 0000 0000 0000 0001/);
  assert.equal(drafts().filter((d) => d.body && d.body.template === 1).length, 1, "only the fee's draft: nothing drafted to sign");
  all(v.main, "button").find((b) => /^Change it$/.test(textOf(b))).click();
  v = await draw(1);
  assert.ok(!/Is this the right address\?/.test(textOf(v.main)));
  signButton(v).click();
  v = await draw(1);
  all(v.main, "button").find((b) => /^Yes, sign with MetaMask$/.test(textOf(b))).click();
  await settle();
  assert.equal(S.esc.wallet.calls.filter((c) => c === "eth_signTypedData_v4").length, 1);
});

test("Release of a held payment to a payee that never signed: its address in full again before the wallet", async () => {
  clock = NOW;
  const EID = "0x" + "e9".repeat(32);
  const esc = { escrowId: EID, template: "controlled", funder: W2, controller: { kind: "address", account: ME }, target: (5n * E).toString(), funded: (5n * E).toString(),
    status: "active", deadline: String(NOW + 30 * DAY), refundTo: W2, payouts: [{ rank: 0, payee: PAY, amount: (5n * E).toString() }], result: null };
  SCHEMAS.ESCROW_RELEASE = X.OPS.ESCROW_RELEASE;
  serve({ "/api/v1/address/": () => [200, { signed: false }], [`/api/v1/chain/id/escrows/${EID}`]: () => [200, { data: esc }] });
  const S = pageState(`/escrow/${EID}/release`);
  const A = actions();
  const draw = async (n = 6) => { for (let i = 0; i < n; i++) { X.escrowPage(S, A); await settle(); } return X.escrowPage(S, A); };
  let v = await draw();
  let words = textOf(v.main);
  assert.match(words, /Each payee is paid at once: 5\.00 \$fake6529 to 0x1111…0001\./);
  assert.match(words, /Some payees haven't signed anything on the 6529 chain\./);
  signButton(v).click();
  v = await draw(1);
  assert.match(textOf(v.main), /Is this the right address\?.*0x 1111 0000 0000 0000 0000 0000 0000 0000 0000 0001/);
  assert.equal(S.esc.wallet.calls.filter((c) => c === "eth_signTypedData_v4").length, 0);
});

// ---------------------------------------------------------------- what to check in the wallet (M3)
test("Hold a payment's wallet table: the controller, the deadline, and each payout as the wallet writes it", async () => {
  clock = NOW;
  serve();
  const S = pageState("/escrow/new");
  const A = actions();
  const draw = async (n = 6) => { for (let i = 0; i < n; i++) { X.escrowPage(S, A); await settle(); } return X.escrowPage(S, A); };
  await draw(1);
  Object.assign(S.esc.form, { payees: [{ payee: PAY, amount: "5" }, { payee: W2, amount: "1.5" }], controller: "you", days: "30" });
  const v = await draw();
  const words = textOf(v.main);
  assert.match(words, /controller ends 0000c91e this wallet releases it/);
  assert.match(words, new RegExp(`deadline ${S.esc.form.daysAt + 30 * DAY} the last day to release it`));
  // payees ascending, as the body has them: W2 (0x0222…) before PAY (0x1111…)
  assert.match(words, /payee ends 00000002 payee 1 amount 1500000000000000000 1\.5 \$fake6529 to payee 1, written with 18 decimal places/);
  assert.match(words, /payee ends 00000001 payee 2 amount 5000000000000000000 5 \$fake6529 to payee 2, written with 18 decimal places/);
  assert.ok(!/payouts 2/.test(words), "no count in place of the rows");
});

// ---------------------------------------------------------------- the escrow Lows
test("L2: a row's problem shows under that row, with an empty row above it", () => {
  const c = X.checkHeld({ payees: [{ payee: "", amount: "" }, { payee: "0x12", amount: "5" }], controller: "you", days: "30" }, { funder: ME, now: NOW, assetId: ASSET });
  assert.equal(c.problems.payee1, "An address is 0x and 40 letters or digits.");
  assert.equal(c.problems.payee0, undefined);
  const q = X.checkPrize({ decision: DEC, resultTime: String(NOW + 2 * DAY), places: [{ rank: "1", amount: "" }, { rank: "40", amount: "5" }], extraDays: "0" }, { funder: ME, now: NOW, assetId: ASSET });
  assert.equal(q.problems.rank1, "A place from 1st to 16th.");
});

test("L1: a chosen result time that comes too close is said, never swapped, and Sign waits for another", async () => {
  clock = NOW;
  const dec = { decisionId: DEC, kind: "rank", status: "published", nextResultTime: String(NOW + 2 * DAY), config: { firstResult: String(NOW + 2 * DAY), gaps: [String(DAY)], rolling: true, scheduleEnd: "0" } };
  serve({ [`/api/v1/chain/id/decisions/${DEC}`]: () => [200, { data: dec }] });
  const S = pageState("/escrow/prize");
  const A = actions();
  const draw = async (n = 6) => { for (let i = 0; i < n; i++) { X.escrowPage(S, A); await settle(); } return X.escrowPage(S, A); };
  await draw(1);
  Object.assign(S.esc.form, { decision: DEC, places: [{ rank: "1", amount: "20" }], extraDays: "0" });
  let v = await draw();
  assert.equal(S.esc.form.resultTime, String(NOW + 2 * DAY));
  // the clock reaches half a minute before it: said, kept, Sign off
  clock = NOW + 2 * DAY - 30_000;
  v = await draw();
  assert.equal(S.esc.form.resultTime, String(NOW + 2 * DAY), "never swapped for the next");
  assert.match(textOf(v.main), /is under a minute away now, too soon for a prize\. Choose another result time\./);
  assert.notEqual(signButton(v).getAttribute("disabled"), null);
  // another chosen: Sign on
  S.esc.form.resultTime = String(NOW + 3 * DAY);
  v = await draw();
  assert.ok(!/too soon for a prize/.test(textOf(v.main)));
  assert.equal(signButton(v).getAttribute("disabled"), null);
});

test("L5: without a wallet an escrow's page offers to connect one there, never Release", async () => {
  clock = NOW;
  const EID = "0x" + "ea".repeat(32);
  const esc = { escrowId: EID, template: "controlled", funder: W2, controller: { kind: "address", account: ME }, target: (5n * E).toString(), funded: (5n * E).toString(),
    status: "active", deadline: String(NOW + 30 * DAY), refundTo: W2, payouts: [{ rank: 0, payee: PAY, amount: (5n * E).toString() }], result: null };
  serve({ [`/api/v1/chain/id/escrows/${EID}`]: () => [200, { data: esc }] });
  const S = pageState(`/escrow/${EID}`);
  S.esc.wallet = null;
  S.esc.account = null;
  const A = actions();
  const draw = async (n = 3) => { for (let i = 0; i < n; i++) { X.escrowPage(S, A); await settle(); } return X.escrowPage(S, A); };
  let v = await draw();
  assert.ok(!all(v.main, "a").some((a) => a.getAttribute("href") === `/escrow/${EID}/release`), "no link to Release");
  all(v.main, "button").find((b) => /^Connect a wallet to act on it$/.test(textOf(b))).click();
  v = await draw(1);
  assert.match(textOf(v.main), /No wallet in this browser\.|Wallets in this browser/);
});

// ---------------------------------------------------------------- the second review round
test("M1: a prize's refund address that never signed is shown in full before the wallet, as a held payment's", async () => {
  clock = NOW;
  const dec = { decisionId: DEC, kind: "rank", status: "published", nextResultTime: String(NOW + 2 * DAY), config: { firstResult: String(NOW + 2 * DAY), gaps: [String(DAY)], rolling: true, scheduleEnd: "0" } };
  serve({ [`/api/v1/chain/id/decisions/${DEC}`]: () => [200, { data: dec }], "/api/v1/address/": () => [200, { signed: false }] });
  const S = pageState("/escrow/prize");
  const A = actions();
  const draw = async (n = 6) => { for (let i = 0; i < n; i++) { X.escrowPage(S, A); await settle(); } return X.escrowPage(S, A); };
  await draw(1);
  Object.assign(S.esc.form, { decision: DEC, places: [{ rank: "1", amount: "20" }], extraDays: "0", refundTo: PAY });
  let v = await draw();
  signButton(v).click();
  v = await draw(1);
  assert.match(textOf(v.main), /Is this the right address\?.*0x 1111 0000 0000 0000 0000 0000 0000 0000 0000 0001/);
  assert.equal(S.esc.wallet.calls.filter((c) => c === "eth_signTypedData_v4").length, 0, "never reached the wallet");
  all(v.main, "button").find((b) => /^Yes, sign with MetaMask$/.test(textOf(b))).click();
  await settle();
  assert.equal(S.esc.wallet.calls.filter((c) => c === "eth_signTypedData_v4").length, 1);
});

test("Low 1: a work limit that grew since the fee was shown: the fee is asked again, then the change signs", async () => {
  clock = NOW;
  let work = "230600";
  serve({
    "/api/v1/chain/id/draft": (b) => {
      const t = typedFor(SCHEMAS[b.opType], b.body);
      t.message.header.maxWork = work;
      return [200, { data: { typedData: t, txId: C.eip712Digest(t), unsigned: "0x01", fee: { maxFee: "500000000000000", worst: "400000000000000", maxWork: work }, feePayer: { kind: "wallet", account: ME } } }];
    },
  });
  const S = pageState("/escrow/new");
  const A = actions();
  const draw = async (n = 6) => { for (let i = 0; i < n; i++) { X.escrowPage(S, A); await settle(); } return X.escrowPage(S, A); };
  await draw(1);
  Object.assign(S.esc.form, { payees: [{ payee: PAY, amount: "5" }], controller: "you", days: "30" });
  let v = await draw();
  work = "250000";
  signButton(v).click();
  await settle();
  assert.match(S.esc.msg, /The work this change can take went up since its fee was shown/);
  assert.equal(S.esc.pre, null, "the fee is asked again");
  v = await draw();
  assert.equal(S.esc.pre.maxWork, "250000");
  signButton(v).click();
  await settle();
  assert.equal(S.esc.wallet.calls.filter((c) => c === "eth_signTypedData_v4").length, 1);
});

test("Low 2: another decision drops the time chosen for the last one", async () => {
  clock = NOW;
  const DEC2 = "0x" + "df".repeat(32);
  const dec = (id, first) => ({ decisionId: id, kind: "rank", status: "published", nextResultTime: String(first), config: { firstResult: String(first), gaps: [String(DAY)], rolling: true, scheduleEnd: "0" } });
  serve({ [`/api/v1/chain/id/decisions/${DEC}`]: () => [200, { data: dec(DEC, NOW + 2 * DAY) }], [`/api/v1/chain/id/decisions/${DEC2}`]: () => [200, { data: dec(DEC2, NOW + 5 * DAY + 7) }] });
  const S = pageState("/escrow/prize");
  const A = actions();
  const draw = async (n = 6) => { for (let i = 0; i < n; i++) { X.escrowPage(S, A); await settle(); } return X.escrowPage(S, A); };
  await draw(1);
  Object.assign(S.esc.form, { decision: DEC, places: [{ rank: "1", amount: "20" }], extraDays: "0" });
  await draw();
  assert.equal(S.esc.form.resultTime, String(NOW + 2 * DAY));
  S.esc.form.decision = DEC2;
  const v = await draw();
  assert.equal(S.esc.form.resultTime, String(NOW + 5 * DAY + 7), "the new decision's own first time");
  assert.ok(!/too soon for a prize/.test(textOf(v.main)));
});

test("Low 3: after a reload, a new escrow still waiting for its block is still on its way", async () => {
  clock = NOW;
  const EID = IDS.escrowIdOf(TX);
  serve({ [`/api/v1/chain/tx/${TX}`]: () => [200, { id: TX, kind: "0x0b01", state: "waiting_for_block" }], [`/api/v1/chain/id/escrows/${EID}`]: () => [404, {}] });
  window.sessionStorage.setItem("validator.escrow.made", JSON.stringify({ [EID]: TX }));
  const S = pageState(`/escrow/${EID}`);
  const A = actions();
  let v;
  for (let i = 0; i < 3; i++) { X.escrowPage(S, A); await settle(); }
  v = X.escrowPage(S, A);
  assert.match(textOf(v.main), /Your escrow is on its way\./);
  assert.ok(!/may have ended and been removed/.test(textOf(v.main)));
  window.sessionStorage.removeItem("validator.escrow.made");
});

// ---------------------------------------------------------------- done once in a block (txstate.js)
test("a new escrow's page: done once its create is in a block, with the note; one only a block off the chain holds waits for a later block", async () => {
  clock = NOW;
  const EID = IDS.escrowIdOf(TX);
  let tx = { id: TX, kind: "0x0b01", state: "in_block", block: { height: 9, root: "0x" + "3b".repeat(32), final: false }, result: null };
  serve({ [`/api/v1/chain/tx/${TX}`]: () => [200, tx] });
  const S = pageState(`/escrow/${EID}`);
  S.esc.made = { [EID]: TX };
  const A = actions();
  const draw = async (n = 3) => { for (let i = 0; i < n; i++) { X.escrowPage(S, A); await settle(); } return X.escrowPage(S, A); };
  // its result not recorded: only that its block is in
  assert.match(textOf((await draw()).main), /Escrow\. Its block is in\. Reading the escrow from the chain…/);
  tx = { ...tx, result: { ok: true } };
  S.esc.ask = {};
  assert.match(textOf((await draw()).main), /Done\. Final in a few minutes\. Reading the escrow from the chain…/);
  tx = { id: TX, kind: "0x0b01", state: "final", block: { height: 9, root: "0x" + "3b".repeat(32), final: true }, result: { ok: true } };
  S.esc.ask = {};
  const fin = textOf((await draw()).main);
  assert.match(fin, /Done\. Reading the escrow from the chain…/);
  assert.doesNotMatch(fin, /Final in a few minutes/);
  // another page that saw it only in a block off the chain
  tx = { id: TX, kind: "0x0b01", state: "waiting_for_block", block: { height: 9, root: "0x" + "3c".repeat(32), final: false } };
  const S2 = pageState(`/escrow/${EID}`);
  S2.esc.made = { [EID]: TX };
  const draw2 = async (n = 3) => { for (let i = 0; i < n; i++) { X.escrowPage(S2, A); await settle(); } return X.escrowPage(S2, A); };
  assert.match(textOf((await draw2()).main), /Waiting for a block\. The block it was in wasn't kept\. It can still go into a later block\./);
});

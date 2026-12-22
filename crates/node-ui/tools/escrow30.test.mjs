// Escrow's screens (assets/escrow.js, rule version 11): the input checked
// field by field before any draft, the draft checked against it before
// any wallet sees it, who may do what to an escrow, the words of each
// refusal, the Transactions page's entries, and the pages themselves.
//
//   node --test crates/node-ui/tools/escrow30.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";

installDom();
const X = await import("../assets/escrow.js");
const C = await import("../assets/chain.js");
const T = await import("../assets/transactions.js");
const R = await import("../assets/records.js");

const src = (f) => readFileSync(new URL(f, import.meta.url), "utf8");
const ESCROW_SRC = src("../assets/escrow.js");
const ROUTES_RS = src("../src/routes.rs");
const PAGES = new Set([...ROUTES_RS.slice(ROUTES_RS.indexOf("pub const PAGES"), ROUTES_RS.indexOf("];", ROUTES_RS.indexOf("pub const PAGES"))).matchAll(/"(\/[^"]*)"/g)].map((m) => m[1]));

const E = 10n ** 18n;
const NOW = 1_800_000_000_000;
const DAY = 86_400_000;
const ME = "0x6daa00000000000000000000000000000000dad1";
const PAY1 = "0x1111000000000000000000000000000000000001";
const PAY2 = "0x0222000000000000000000000000000000000002";
const OTHER = "0x5e8400000000000000000000000000000000f134";
const ASSET = "0x805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e";
const ID = "0x" + "ab".repeat(31) + "01";
const DEC = "0x" + "de".repeat(32);
const ESC = "0x" + "e5".repeat(32);
const NET = "0x" + "4e".repeat(32);
const ZERO32 = "0x" + "0".repeat(64);
const ZERO20 = "0x" + "0".repeat(40);
const word = (a) => "0x" + "0".repeat(24) + a.slice(2);

// ---------------------------------------------------------------- the routes
test("routes: the escrow pages, and each action on an escrow, by its ID", () => {
  assert.deepEqual(X.escrowRoute("/escrow"), { page: "/escrow" });
  assert.deepEqual(X.escrowRoute("/escrow/new"), { page: "/escrow/new" });
  assert.deepEqual(X.escrowRoute(`/escrow/${ESC}`), { id: ESC, action: null });
  assert.deepEqual(X.escrowRoute(`/escrow/${ESC.toUpperCase().replace("0X", "0x")}/fund`), { id: ESC, action: "fund" });
  for (const a of X.ACTIONS) assert.equal(X.escrowRoute(`/escrow/${ESC}/${a}`).action, a);
  for (const p of ["/escrow/0x12", `/escrow/${ESC}/pay`, "/escrows", `/escrow/${ESC}/fund/x`]) assert.equal(X.isEscrowPath(p), false, p);
  // every fixed page this module links to is one the server serves
  for (const p of ["/escrow", "/escrow/new", "/escrow/prize"]) assert.ok(PAGES.has(p), p);
  // and the server serves an escrow's page and its actions by pattern (routes.rs is_page)
  assert.match(ROUTES_RS, /strip_prefix\("\/escrow\/"\)/);
  assert.match(ROUTES_RS, /\["", "fund", "release", "refund", "cancel"\]/);
});

// ---------------------------------------------------------------- the bodies
test("a held payment's body: payees ascending, amounts as decimal strings, zero refund address for the funder", () => {
  const b = X.createBody({ kind: X.KIND.HELD, assetId: ASSET, payouts: [{ payee: PAY1, amount: 3n * E }, { payee: PAY2, amount: E }], initial: 2n * E, controllerKind: X.CONTROLLER.ADDRESS, controller: ME, deadline: NOW + 30 * DAY });
  assert.deepEqual(b, {
    template: 1, assetId: ASSET, target: (4n * E).toString(), initialAmount: (2n * E).toString(), controllerKind: 2, controller: word(ME),
    decisionId: ZERO32, resultTime: "0", deadline: String(NOW + 30 * DAY), refundTo: ZERO20,
    payouts: [{ rank: 0, payee: PAY2, amount: E.toString() }, { rank: 0, payee: PAY1, amount: (3n * E).toString() }],
  });
  const p = X.createBody({ kind: X.KIND.PRIZE, assetId: ASSET, payouts: [{ rank: 2, amount: E }, { rank: 1, amount: 2n * E }], decisionId: DEC, resultTime: NOW + DAY, deadline: NOW + 8 * DAY, refundTo: OTHER });
  assert.equal(p.template, 2);
  assert.equal(p.controllerKind, 0);
  assert.equal(p.controller, ZERO32);
  assert.deepEqual(p.payouts.map((x) => [x.rank, x.payee]), [[1, ZERO20], [2, ZERO20]]);
  assert.equal(p.initialAmount, p.target, "a prize is funded in full unless less is asked");
  assert.deepEqual(X.fundBody(ESC, 5n), { escrowId: ESC, amount: "5" });
});

// ---------------------------------------------------------------- the input, checked
const held = (o = {}) => ({ payees: [{ payee: PAY1, amount: "10" }, { payee: PAY2, amount: "5" }], controller: "you", days: "30", ...o });
const heldOpts = { funder: ME, now: NOW, assetId: ASSET };
test("a held payment: each field's own words before any draft, and the body once all pass", () => {
  const ok = X.checkHeld(held(), heldOpts);
  assert.equal(ok.ok, true);
  assert.equal(ok.total, 15n * E);
  assert.equal(ok.deadline, NOW + 30 * DAY);
  assert.equal(ok.body.initialAmount, (15n * E).toString(), "the total unless less is put in");
  const bad = (f, key) => X.checkHeld(held(f), heldOpts).problems[key];
  assert.equal(bad({ payees: [] }, "payees"), "Add at least one payee.");
  assert.equal(bad({ payees: [{ payee: "0x12", amount: "1" }] }, "payee0"), "An address is 0x and 40 letters or digits.");
  assert.equal(bad({ payees: [{ payee: PAY1, amount: "1" }, { payee: PAY1, amount: "2" }] }, "payee1"), "Each payee once.");
  assert.equal(bad({ payees: [{ payee: ZERO20, amount: "1" }] }, "payee0"), "That's the zero address. Nothing sent there can be spent.");
  assert.equal(bad({ payees: [{ payee: PAY1, amount: "0" }] }, "amount0"), "Enter more than 0.");
  assert.equal(bad({ initial: "16" }, "initial"), "You can't put in more than the total.");
  assert.equal(X.checkHeld(held({ initial: "4" }), heldOpts).body.initialAmount, (4n * E).toString());
  assert.equal(bad({ days: "0" }, "days"), "Between 1 and 350 days.");
  assert.equal(bad({ days: "351" }, "days"), "Between 1 and 350 days.");
  assert.equal(bad({ days: "2.5" }, "days"), "Between 1 and 350 days.");
  assert.equal(bad({ refundTo: ME }, "refundTo"), "The money already comes back to you. Leave this empty, or name another address.");
  assert.equal(bad({ controller: "other", controllerAddress: "nope" }, "controller"), "Enter a wallet address, or an identity's 64-digit ID.");
  const many = Array.from({ length: 17 }, (_, i) => ({ payee: "0x" + (i + 1).toString(16).padStart(40, "0"), amount: "1" }));
  assert.equal(bad({ payees: many }, "payees"), "At most 16 payees.");
  // another wallet or an identity controls it
  const other = X.checkHeld(held({ controller: "other", controllerAddress: OTHER }), heldOpts);
  assert.deepEqual([other.controllerKind, other.body.controller], [X.CONTROLLER.ADDRESS, word(OTHER)]);
  const ident = X.checkHeld(held({ controller: "other", controllerAddress: ID }), heldOpts);
  assert.deepEqual([ident.controllerKind, ident.body.controller], [X.CONTROLLER.IDENTITY, ID]);
  // a problem blocks the body
  assert.equal(X.checkHeld(held({ days: "0" }), heldOpts).body, null);
});

test("a prize: the decision, a result time still to come, places once each, and the least deadline", () => {
  const f = { decision: DEC, resultTime: String(NOW + 2 * DAY), places: [{ rank: "1", amount: "20" }, { rank: "2", amount: "10" }], extraDays: "0" };
  const ok = X.checkPrize(f, heldOpts);
  assert.equal(ok.ok, true);
  assert.equal(ok.deadline, NOW + 2 * DAY + X.SETTLE_MARGIN_MS, "7 days after the result time, so there's time to count it");
  assert.equal(ok.body.decisionId, DEC);
  const bad = (g, key) => X.checkPrize({ ...f, ...g }, heldOpts).problems[key];
  assert.equal(bad({ decision: "0x12" }, "decision"), "Enter the decision's 64-digit ID.");
  assert.equal(bad({ resultTime: String(NOW - 1) }, "resultTime"), "Choose a result time still to come.");
  assert.equal(bad({ places: [{ rank: "1", amount: "1" }, { rank: "1", amount: "2" }] }, "rank1"), "Each place once.");
  assert.equal(bad({ places: [{ rank: "17", amount: "1" }] }, "rank0"), "A place from 1st to 16th.");
  assert.equal(bad({ extraDays: "-1" }, "extraDays"), "Whole days, 0 or more.");
  assert.equal(bad({ extraDays: "400" }, "extraDays"), "The deadline can be at most 350 days from now.");
});

test("a decision's result times: its series, rolling or not, up to its end", () => {
  const cfg = { firstResult: String(NOW), gaps: [String(DAY), String(2 * DAY)], rolling: true, scheduleEnd: "0" };
  assert.deepEqual(X.resultTimes(cfg, 0, 5), [NOW, NOW + DAY, NOW + 3 * DAY, NOW + 4 * DAY, NOW + 6 * DAY]);
  assert.deepEqual(X.resultTimes({ ...cfg, rolling: false }, 0, 9), [NOW, NOW + DAY, NOW + 3 * DAY]);
  assert.deepEqual(X.resultTimes({ ...cfg, scheduleEnd: String(NOW + 3 * DAY) }, 0, 9), [NOW, NOW + DAY, NOW + 3 * DAY]);
  assert.deepEqual(X.resultTimes(cfg, NOW + 2 * DAY, 2), [NOW + 3 * DAY, NOW + 4 * DAY]);
  assert.deepEqual(X.resultTimes({ firstResult: "0", gaps: [] }, 0), [], "a leaderboard has none");
});

test("a prize on a decision: why it can never pay, a time off its schedule, and a count still to send", () => {
  const dec = (o = {}) => ({ kind: "rank", status: "published", nextResultTime: NOW + DAY, config: { firstResult: String(NOW + DAY), gaps: [String(DAY)], rolling: true, scheduleEnd: "0" }, ...o });
  assert.match(X.prizeCheck(null).why, /isn't on the chain/);
  assert.match(X.prizeCheck(dec({ kind: "approve" }), NOW + DAY, NOW).why, /approval vote/);
  assert.match(X.prizeCheck(dec({ config: { firstResult: "0", gaps: [] } }), NOW + DAY, NOW).why, /no result times/);
  assert.match(X.prizeCheck(dec({ status: "ended" }), NOW + DAY, NOW).why, /closed/);
  assert.deepEqual(X.prizeCheck(dec(), NOW + 2 * DAY, NOW), { why: null, scheduled: true, behind: false });
  assert.deepEqual(X.prizeCheck(dec(), NOW + 2 * DAY + 5, NOW), { why: null, scheduled: false, behind: false });
  // the result before it is due and not counted
  assert.deepEqual(X.prizeCheck(dec(), NOW + 2 * DAY, NOW + DAY + 5), { why: null, scheduled: true, behind: true });
});

// ---------------------------------------------------------------- who may do what
const escrow = (o = {}) => ({
  escrowId: ESC, template: "controlled", funder: ME, controller: { kind: "address", account: OTHER }, target: (15n * E).toString(), funded: (5n * E).toString(),
  status: "funding", deadline: NOW + DAY, refundTo: ME, payouts: [{ rank: 0, payee: PAY1, amount: (15n * E).toString() }], ...o,
});
const may = (e, acct, mine = null, now = NOW) => Object.fromEntries(Object.entries(X.actionsFor(e, acct, mine, now)).map(([k, v]) => [k, v.ok]));
test("who may do what: by status, template, signer and the deadline, as the chain decides it", () => {
  assert.deepEqual(may(escrow(), ME), { fund: true, release: false, refund: false, cancel: true }, "the funder while it's being funded");
  assert.deepEqual(may(escrow(), OTHER), { fund: false, release: false, refund: false, cancel: false }, "the controller can't cancel while it's being funded");
  const active = escrow({ status: "active", funded: (15n * E).toString() });
  assert.deepEqual(may(active, OTHER), { fund: false, release: true, refund: false, cancel: true }, "the controller once it's funded");
  assert.deepEqual(may(active, ME), { fund: false, release: false, refund: false, cancel: false }, "the funder can't take back a funded held payment");
  assert.deepEqual(may(active, OTHER, null, NOW + DAY), { fund: false, release: false, refund: true, cancel: false }, "past the deadline: only back");
  assert.deepEqual(may(active, PAY1, null, NOW + DAY), { fund: false, release: false, refund: true, cancel: false }, "anyone sends it back");
  // an identity controls it: its wallet signs with the identity
  const byId = escrow({ status: "active", funded: (15n * E).toString(), controller: { kind: "identity", account: ID } });
  const a = X.actionsFor(byId, PAY2, ID, NOW);
  assert.deepEqual([a.release.ok, a.release.principal, a.cancel.principal], [true, ID, ID]);
  assert.equal(X.actionsFor(byId, PAY2, null, NOW).release.ok, false);
  // a prize: nobody cancels it once funded; anyone pays it out once its result is counted
  const prize = (state) => escrow({ template: "prize", controller: null, status: "active", funded: (15n * E).toString(), result: { state, decisionId: DEC, time: NOW } });
  assert.deepEqual(may(prize("open"), ME), { fund: false, release: false, refund: false, cancel: false });
  assert.deepEqual(may(prize("decided"), PAY2), { fund: false, release: true, refund: false, cancel: false });
  assert.deepEqual(may(prize("decided"), PAY2, null, NOW + 3 * DAY), { fund: false, release: true, refund: false, cancel: false }, "after the deadline too");
  assert.deepEqual(may(prize("not_decided"), PAY2), { fund: false, release: false, refund: true, cancel: false });
  assert.deepEqual(may(prize("never"), PAY2), { fund: false, release: false, refund: true, cancel: false });
  // ended: nothing
  for (const st of ["released", "refunded", "cancelled"]) assert.deepEqual(may(escrow({ status: st }), ME), { fund: false, release: false, refund: false, cancel: false }, st);
  assert.match(X.actionsFor(escrow({ status: "released" }), ME, null, NOW).fund.why, /paid out/);
});

test("the chain's refusals of an escrow, in the page's words, never a code", () => {
  const e = (name) => ({ data: { error: { code: "refused", message: `0x2b01 ${name}: x` } } });
  assert.equal(X.escrowRefusal(e("ESCROW_PAST_DEADLINE")), "The deadline has passed. Send it back instead; anyone can. Nothing was changed.");
  for (const n of ["ESCROW_TERMINAL", "OVERBOOKED", "ESCROW_NOT_FUNDED", "ESCROW_NOT_DUE", "ESCROW_CONDITION_UNMET", "ESCROW_ASSET_RETIRED", "NOT_AUTHORIZED_FOR_OBJECT"]) {
    const w = X.escrowRefusal(e(n));
    assert.ok(!/0x|_/.test(w), `${n}: ${w}`);
  }
});

// ---------------------------------------------------------------- the draft, checked
function typed(op, body, o = {}) {
  const spec = X.OPS[op];
  const bodyName = `${spec.primary}Body`;
  const types = {
    EIP712Domain: [["name", "string"], ["version", "string"], ["salt", "bytes32"]].map(([name, type]) => ({ name, type })),
    [spec.primary]: [{ name: "header", type: "TxHeader" }, { name: "body", type: bodyName }],
    TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })),
    [bodyName]: spec.body.map(([name, type]) => ({ name, type })),
    ...Object.fromEntries(Object.entries(spec.structs || {}).map(([k, v]) => [k, v.map(([name, type]) => ({ name, type }))])),
  };
  const header = { ruleVersion: 11, principal: o.principal || ZERO32, keyType: 1, keyId: word(ME), authRef: ZERO32, nonceLane: 0, nonce: "3", notBefore: String(NOW - 60_000), expiresAt: String(NOW + X.VALID_MS), ethRefNumber: "0", ethRefHash: ZERO32, feeMode: 3, sponsorRef: ZERO32, maxFee: "500000000000000", maxWork: "230600", tipPerRU: "0", ...(o.header || {}) };
  return { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: spec.primary, types, message: { header, body } };
}
const opts = (op, body, t, o = {}) => ({ op, body, principal: null, signer: ME, networkId: NET, txId: C.eip712Digest(t), maxFee: "500000000000000", now: NOW, ...o });
test("the draft is checked field by field, the payouts item by item, before any wallet sees it", () => {
  const body = X.checkHeld(held(), heldOpts).body;
  const good = typed("ESCROW_CREATE", body);
  assert.deepEqual(X.checkEscrowDraft(good, opts("ESCROW_CREATE", body, good)), []);
  const with_ = (f) => { const t = JSON.parse(JSON.stringify(good)); f(t); return X.checkEscrowDraft(t, opts("ESCROW_CREATE", body, t)); };
  assert.deepEqual(with_((t) => { t.message.body.payouts[0].payee = OTHER; }), ["the payouts aren't the ones you chose"]);
  assert.deepEqual(with_((t) => { t.message.body.payouts[1].amount = "1"; }), ["the payouts aren't the ones you chose"]);
  assert.deepEqual(with_((t) => { t.message.body.payouts.pop(); }), ["the payouts aren't the ones you chose"]);
  assert.deepEqual(with_((t) => { t.message.body.payouts[0].extra = "1"; }), ["the payouts aren't the ones you chose"]);
  assert.deepEqual(with_((t) => { t.message.body.refundTo = OTHER; }), ["where it comes back to isn't the one you chose"]);
  assert.deepEqual(with_((t) => { t.message.body.deadline = String(NOW + 400 * DAY); }), ["the deadline isn't the one you chose"]);
  assert.deepEqual(with_((t) => { t.message.body.controller = word(PAY1); }), ["the controller isn't the one you chose"]);
  assert.deepEqual(with_((t) => { t.types.EscrowPayout[1].type = "bytes32"; }), ["its EscrowPayout type isn't the chain's"]);
  assert.deepEqual(with_((t) => { t.types.Extra = []; }), ["it defines other types: Extra"]);
  assert.deepEqual(with_((t) => { t.message.header.sponsorRef = "0x" + "11".repeat(32); }), ["its fee is paid by someone else"]);
  assert.deepEqual(with_((t) => { t.message.header.tipPerRU = "5"; }), ["it adds a tip"]);
  assert.deepEqual(with_((t) => { t.message.header.principal = ID; }), ["it is for an identity, not this wallet"]);
  assert.deepEqual(with_((t) => { t.message.header.keyId = word(OTHER); }), ["its signer isn't the connected wallet"]);
  assert.deepEqual(with_((t) => { t.domain.salt = "0x" + "11".repeat(32); }), ["its domain is for another network"]);
  // a changed message whose txId is still the old digest
  const t2 = JSON.parse(JSON.stringify(good));
  assert.deepEqual(X.checkEscrowDraft(t2, opts("ESCROW_CREATE", body, t2, { txId: "0x" + "00".repeat(32) })), ["its ID isn't the digest your wallet signs"]);
  // the fee limit the page showed
  assert.deepEqual(X.checkEscrowDraft(good, opts("ESCROW_CREATE", body, good, { maxFee: "1" })), ["its fee limit isn't the one shown"]);
  // an action on an escrow, signed for an identity
  const rel = typed("ESCROW_RELEASE", X.idBody(ESC), { principal: ID });
  assert.deepEqual(X.checkEscrowDraft(rel, opts("ESCROW_RELEASE", X.idBody(ESC), rel, { principal: ID })), []);
  assert.deepEqual(X.checkEscrowDraft(rel, opts("ESCROW_RELEASE", X.idBody("0x" + "e6".repeat(32)), rel, { principal: ID })), ["the escrow isn't the one you chose"]);
  const fund = typed("ESCROW_FUND", X.fundBody(ESC, 5n * E));
  assert.deepEqual(X.checkEscrowDraft(fund, opts("ESCROW_FUND", X.fundBody(ESC, 5n * E), fund)), []);
  assert.deepEqual(X.checkEscrowDraft(fund, opts("ESCROW_FUND", X.fundBody(ESC, 6n * E), fund)), ["the amount isn't the one you chose"]);
  assert.deepEqual(X.checkEscrowDraft(fund, opts("ESCROW_NOPE", {}, fund)), ["this page doesn't sign that kind of change"]);
});

test("the escrow operations' types are chain.js's one table's, by name or by code", () => {
  for (const [k, x] of Object.entries(X.OPS)) {
    assert.equal(x, C.TX_TYPES[k], `${k} is the table's entry`);
    assert.equal(X.typeOfOp(k), x, `${k} by name`);
    assert.equal(X.typeOfOp(x.op), x, `${k} by code`);
    assert.equal(X.typeOfOp(k, 1), x, `${k} at opVersion 1`);
    assert.equal(X.typeOfOp(k, 2), null, `${k} has no opVersion 2`);
  }
  assert.equal(X.typeOfOp("constructor"), null);
  assert.equal(X.typeOfOp("ESCROW_NOPE"), null);
  // the check reads the same entry by code, and refuses a version the table doesn't hold
  const fund = typed("ESCROW_FUND", X.fundBody(ESC, 5n * E));
  assert.deepEqual(X.checkEscrowDraft(fund, opts(0x0b02, X.fundBody(ESC, 5n * E), fund)), []);
  assert.deepEqual(X.checkEscrowDraft(fund, opts(0x0b02, X.fundBody(ESC, 6n * E), fund)), ["the amount isn't the one you chose"]);
  assert.deepEqual(X.checkEscrowDraft(fund, opts("ESCROW_FUND", X.fundBody(ESC, 5n * E), fund, { opVersion: 2 })), ["this page doesn't sign that kind of change"]);
  // another module's words, given, are the ones shown
  assert.deepEqual(X.checkEscrowDraft(fund, opts("ESCROW_FUND", X.fundBody(ESC, 6n * E), fund, { say: { amount: "the sum" } })), ["the sum isn't the one you chose"]);
  // the table's entries carry no screen's words
  for (const x of Object.values(C.TX_TYPES)) assert.equal(x.say, undefined);
});

test("the draft's types are chain-tx's schema's, field by field", () => {
  const SCHEMA = src("../../chain-tx/src/schema.rs");
  // an operation's schema row, from its name to the end of its row
  const row = (name) => SCHEMA.slice(SCHEMA.indexOf(`"${name}",`), SCHEMA.indexOf("Form::Envelope", SCHEMA.indexOf(`"${name}",`)));
  const names = (name) => [...row(name).matchAll(/\("([a-zA-Z]+)", /g)].map((m) => m[1]);
  if (!SCHEMA.includes('"ESCROW_CREATE",')) return; // a tree without escrow's code: nothing to compare
  for (const op of Object.keys(X.OPS)) assert.deepEqual(names(op), X.OPS[op].body.map(([n]) => n), op);
  assert.match(SCHEMA, /s\.insert\("EscrowPayout", vec!\[\("rank", u\(8\)\), \("payee", Ty::Address\), \("amount", u\(128\)\)\]\);/);
});

// ---------------------------------------------------------------- the Transactions page and the records
test("the Transactions page lists escrow in Money, after Send, each opening its own screen", () => {
// What /ops lists from rule version 11: the money screens' operations
const OPS11 = { ops: ["ESCROW_CREATE", "ESCROW_FUND", "ESCROW_RELEASE", "ESCROW_REFUND", "ESCROW_CANCEL", "PENDING_CLAIM", "FEE_SPONSOR_SET", "FEE_SPONSOR_REVOKE"].map((name) => ({ name })) };
  const money = T.groups("$fake6529", undefined, { ops: OPS11 }).find((g) => g.key === "money");
  assert.deepEqual(money.entries.map((e) => e.route), [T.SEND_PATH, "/escrow/new", "/escrow/prize", "/escrow", "/claim", "/sponsor/new", "/sponsor"]);
  assert.equal(T.SEND_PATH, "/transactions/send");
  for (const e of money.entries.slice(1)) {
    assert.ok(PAGES.has(e.route), e.route);
    assert.ok(!/0x[0-9a-f]{4}|escrow_|ESCROW/.test(e.line + e.name), e.name);
  }
  // a screen the page doesn't have isn't listed
  assert.equal(T.groups("$fake6529", () => false, { ops: OPS11 }).find((g) => g.key === "money").entries.length, 1);
});

test("each escrow transaction has a record in plain words", () => {
  const ctx = { unit: "$fake6529", mine: () => false, name: () => null };
  const t = (kind) => ({ kind, from: ME, to: null, amount: null, asset: null, own: null, state: "final", block: { height: 9 }, result: { ok: true } });
  const said = (kind) => R.sentence(R.txRecord(t(kind), ctx), ctx);
  assert.equal(said("0x0b01"), "0x6daa…dad1 set up an escrow.");
  assert.equal(said("0x0b03"), "0x6daa…dad1 paid out an escrow.");
  assert.equal(said("0x0b04"), "0x6daa…dad1 sent an escrow's money back.");
});

// ---------------------------------------------------------------- the copy
test("the copy: plain words, no codes, no banned words, no exclamation marks", () => {
  // the source without its comments: what the page can show, and its code
  const code = ESCROW_SRC.split("\n").filter((l) => !/^\s*\/\//.test(l)).join("\n");
  assert.ok(!/\b(seamlessly|effortlessly|robust|leverage|unlock|empower|elevate|journey|dive in|simply|just|easily|coming soon)\b/i.test(code));
  // no sentence ends with an exclamation mark
  assert.ok(!/[a-z]!["`]/.test(code));
  // every refusal's words: no code, no field name
  for (const k of ["ESCROW_TERMINAL", "OVERBOOKED", "ESCROW_NOT_DUE", "ESCROW_CONDITION_UNMET"]) {
    const w = X.escrowRefusal({ data: { error: { message: `0x2b01 ${k}` } } });
    assert.ok(!/\b(principal|nonce|body|escrowId|0x)\b/i.test(w), w);
  }
});

// ---------------------------------------------------------------- the pages
function app(S) {
  const A = { rerender() {}, go(p) { S.went = p; }, flash() {} };
  return A;
}
function stubFetch(answers) {
  globalThis.fetch = async (path) => {
    const key = Object.keys(answers).find((k) => String(path).startsWith(k));
    const a = key ? answers[key] : { status: 404, body: null };
    return { status: a.status, json: async () => a.body };
  };
}
const settle = () => new Promise((r) => setTimeout(r, 5));
test("an escrow's page: its status and terms, and only the actions the connected wallet may take", async () => {
  stubFetch({
    "/api/v1/chain/id/ops": { status: 200, body: { data: { currencyAsset: ASSET, ops: [{ name: "ESCROW_CREATE" }] } } },
    [`/api/v1/chain/id/escrows/${ESC}`]: { status: 200, body: { data: escrow({ status: "active", funded: (15n * E).toString() }) } },
    [`/api/v1/chain/id/identities/by-wallet/`]: { status: 404, body: null },
  });
  const S = { path: `/escrow/${ESC}`, session: { admin: true }, chain: { network_id: NET, currency: { symbol: "$fake6529" } }, now: () => NOW / 1000 };
  const A = app(S);
  X.escrowPage(S, A);
  await settle();
  X.escrowPage(S, A);
  await settle();
  let v = X.escrowPage(S, A);
  let words = textOf(v.main);
  assert.match(words, /Held payment\./);
  assert.match(words, /Funded\. 15\.00 of 15\.00 \$fake6529 in\./);
  assert.ok(!words.includes("Release"), "no wallet connected: no release");
  // the controller's wallet connected: Release and Cancel, never Add or Send back
  S.esc.account = OTHER;
  await settle();
  v = X.escrowPage(S, A);
  await settle();
  v = X.escrowPage(S, A);
  const links = all(v.main, "a").map((a) => a.getAttribute("href"));
  assert.ok(links.includes(`/escrow/${ESC}/release`) && links.includes(`/escrow/${ESC}/cancel`), links.join(" "));
  assert.ok(!links.includes(`/escrow/${ESC}/fund`) && !links.includes(`/escrow/${ESC}/refund`), links.join(" "));
});

test("before the chain runs escrow, its screens say so and sign nothing", async () => {
  stubFetch({ "/api/v1/chain/id/ops": { status: 200, body: { data: { currencyAsset: ASSET, ops: [{ name: "BALANCE_TRANSFER" }] } } } });
  const S = { path: "/escrow/new", session: { admin: true }, chain: { network_id: NET }, now: () => NOW / 1000 };
  const A = app(S);
  X.escrowPage(S, A);
  await settle();
  const v = X.escrowPage(S, A);
  assert.match(textOf(v.main), /The chain doesn't run escrow yet, so nothing can be signed here\./);
  assert.equal(all(v.main, "button").filter((b) => /Sign/.test(textOf(b))).length, 0);
});

test("an identity as a held payment's controller: a person's, never a shared wallet's", () => {
  assert.equal(X.controllerProblem("person"), null);
  assert.equal(X.controllerProblem("shared").why, "A shared wallet can't control an escrow yet. Name a wallet, or a person's identity.");
  assert.equal(X.controllerProblem(null).why, "No identity on the chain has that ID.");
  assert.equal(X.controllerProblem(undefined).wait, true, "still reading: Sign waits");
  assert.match(X.controllerProblem("?").why, /didn't say/);
});

test("a prize's fee words: higher than a held payment's, and why", () => {
  // the chain's own currency, and the most said once (L5)
  assert.equal(X.prizeFeeWords("$fake6529"), "A prize's fee is higher than a held payment's: it pays now for the chain's later work to pay the prize out. At today's lowest fees, it can be up to 0.045 $fake6529.");
  assert.match(X.prizeFeeWords("$6529"), /up to 0\.045 \$6529\.$/);
  assert.match(ESCROW_SRC, /noteOf\("dim", prizeFeeWords\(cur\)\)/);
});

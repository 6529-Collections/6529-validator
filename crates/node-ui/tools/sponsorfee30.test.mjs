// Fees that just work (assets/sponsorfee.js, P61 "Fee sponsors", fee mode
// 1): which sponsorship covers a wallet's operation, the draft's fields and
// header, the refusals that set a sponsorship aside, and escrow's screens
// drafting in mode 1 by default with "Pay the fee myself" beside it.
//
//   node --test crates/node-ui/tools/sponsorfee30.test.mjs

import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all, clearNonces } from "./dom.mjs";

installDom();
// each case its own browser: no number an earlier case's change holds
beforeEach(() => clearNonces());
const F = await import("../assets/sponsorfee.js");
const X = await import("../assets/escrow.js");
const C = await import("../assets/chain.js");

const E = 10n ** 18n;
const NOW = 1_800_000_000_000;
Date.now = () => NOW;
// GET /chain's base fees, at the transfer figures below (about 0.000284 a
// transfer): the whole draft check holds a fee limit to them, and fails
// closed without them. This computer's clock is the test's time (the check
// reads Date.now).
const SEND_BASE = [{ resource: 0, kind: "ru", per_unit: "2000000000" }, { resource: 1, kind: "bytes", per_unit: "1000000" }];
const DAY = 86_400_000;
const NET = "0x" + "4e".repeat(32);
const ASSET = "0x805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e";
const ME = "0x6daa00000000000000000000000000000000dad1";
const SP = "0x5e8400000000000000000000000000000000f134";
const OTHER = "0x1111000000000000000000000000000000000001";
const ID = "0x" + "ab".repeat(31) + "01";
const ESC = "0x" + "e5".repeat(32);
const AL = "0x" + "a1".repeat(32), AL2 = "0x" + "a2".repeat(32);
const Z = "0x" + "0".repeat(64);
const word = (a) => "0x" + "0".repeat(24) + a.slice(2);
// a few more turns than the screens once took: the number a press signs is
// held as one across tabs (pending.js reserveAt) before the wallet opens
const settle = async () => { for (let i = 0; i < 12; i++) { await new Promise((r) => setTimeout(r, 1)); await new Promise((r) => setImmediate(r)); } };

// GET /v1/sponsors/for/{address}'s data, as the node serves it
const allowance = (o = {}) => ({ allowanceId: AL, sponsor: SP, beneficiaries: [{ kind: "address", value: ME }], ops: [{ code: "0x0B02", name: "ESCROW_FUND" }],
  perActionCap: (E / 10n).toString(), perBeneficiaryCap: "0", totalCap: (5n * E).toString(), perBeneficiaryDayCap: "0", perBeneficiaryDayFailCap: "0",
  flags: 0, expiresAt: String(NOW + 10 * DAY), left: (2n * E).toString(), uses: [], covers: ["0x0B02"], slot: 0, via: "address", ...o });
const covering = (list, identity = null) => ({ data: { address: ME, identity, allowances: list, complete: true, asOf: {} }, next: null });
const OPS = { ruleVersion: 11, currencyAsset: ASSET, ops: [{ opType: 0x0b01, name: "ESCROW_CREATE" }, { opType: 0x0b02, name: "ESCROW_FUND" }, { opType: 0x0a01, name: "FEE_SPONSOR_SET" }, { opType: 0x0903, name: "PENDING_CLAIM" }] };

test("which sponsorship covers an operation: live, with something left, for this wallet or the identity it acts for, the most left first", () => {
  const d = F.coversOf(covering([allowance(), allowance({ allowanceId: AL2, left: (3n * E).toString() }), allowance({ allowanceId: "0x" + "a3".repeat(32), covers: ["0x0901"] })]));
  assert.equal(F.pickCover(d, "0x0b02", null, NOW).allowanceId, AL2, "the most left");
  assert.equal(F.pickCover(d, "0x0b02", null, NOW, { [AL2]: "x" }).allowanceId, AL, "not one set aside here");
  assert.equal(F.pickCover(d, "0x0b02", null, NOW + 11 * DAY), null, "ended");
  assert.equal(F.pickCover(F.coversOf(covering([allowance({ left: "0" })])), "0x0b02", null, NOW), null, "nothing left");
  // an identity beneficiary covers a transaction for that identity only
  const viaId = F.coversOf(covering([allowance({ via: "identity" })], ID));
  assert.equal(F.pickCover(viaId, "0x0b02", null, NOW), null, "the wallet for itself");
  assert.equal(F.pickCover(viaId, "0x0b02", ID, NOW).allowanceId, AL, "the wallet for its identity");
  assert.equal(F.coversOf({ data: {} }), "?");
});

test("the screen's sponsorship: none for an operation no sponsorship may pay; the holder's choice to pay; the draft's fields and header", () => {
  const S = { spfee: { ask: { [`for:${ME}`]: { at: Date.now(), value: F.coversOf(covering([allowance()])) }, [`who:${SP}`]: { at: Date.now(), value: "sample_sp" } }, own: {}, bad: {} } };
  const A = { rerender() {} };
  const c = F.coverFor(S, A, { wallet: ME, spec: { op: "ESCROW_FUND", principal: null }, ops: OPS, now: NOW });
  assert.deepEqual([c.use, c.allowanceId, c.name, c.paysFailures], [true, AL, "@sample_sp", false]); // scrub-check: allow(at-handle)
  assert.deepEqual(F.coverFields(c), { feeMode: 1, sponsorRef: AL });
  assert.deepEqual(F.coverFee(c), { mode: 1, ref: AL });
  assert.equal(F.coverFor(S, A, { wallet: ME, spec: { op: "FEE_SPONSOR_SET" }, ops: OPS, now: NOW }), null, "a sponsorship's own setting: mode 3 only");
  assert.equal(F.coverFor(S, A, { wallet: ME, spec: { op: "PENDING_CLAIM" }, ops: OPS, now: NOW }), null, "a claim: mode 3 only");
  // "Pay the fee myself"
  S.spfee.own[c.key] = true;
  const own = F.coverFor(S, A, { wallet: ME, spec: { op: "ESCROW_FUND", principal: null }, ops: OPS, now: NOW });
  assert.equal(own.use, false);
  assert.deepEqual(F.coverFields(own), {});
  assert.deepEqual(F.coverFee(own), { mode: 3, ref: Z });
  assert.deepEqual(F.coverFee(null), { mode: 3, ref: Z });
});

test("refusals of the sponsorship set it aside with the node's words; any other refusal doesn't", () => {
  const S = {};
  const c = { use: true, allowanceId: AL, name: "@x" };
  const e = (m) => ({ data: { error: { code: "inadmissible", message: m } } });
  assert.equal(F.coverRefused(S, c, e("0x0307 SPONSOR_CAP, detail 786432: It has too little left for this.")), "It has too little left for this.");
  assert.equal(S.spfee.bad[AL], "It has too little left for this.");
  assert.ok(F.coverRefused({}, c, e("0x0305 FEE_UNCOVERED, detail 0: The wallet can't cover a failure.")));
  assert.equal(F.coverRefused({}, c, e("0x0305 FEE_UNCOVERED, detail 786432: short")), null, "mode 2's sponsor short: not this");
  assert.equal(F.coverRefused({}, c, e("0x2B01 ESCROW_TERMINAL, detail 0: ended")), null);
  assert.equal(F.coverRefused({}, { ...c, use: false }, e("0x0307 SPONSOR_CAP, detail 0: x")), null);
});

// ---------------------------------------------------------------- escrow's screens
function typedFund(body, fee) {
  const types = {
    EIP712Domain: [["name", "string"], ["version", "string"], ["salt", "bytes32"]].map(([name, type]) => ({ name, type })),
    EscrowFund: [{ name: "header", type: "TxHeader" }, { name: "body", type: "EscrowFundBody" }],
    TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })),
    EscrowFundBody: X.OPS.ESCROW_FUND.body.map(([name, type]) => ({ name, type })),
  };
  const header = { ruleVersion: 11, principal: Z, keyType: 1, keyId: word(ME), authRef: Z, nonceLane: 0, nonce: "3", notBefore: String(NOW - 60_000), expiresAt: String(NOW + X.VALID_MS),
    ethRefNumber: "0", ethRefHash: Z, feeMode: fee.mode, sponsorRef: fee.ref, maxFee: "500000000000000", maxWork: "250000", tipPerRU: "0" };
  return { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: "EscrowFund", types, message: { header, body } };
}
let sent = [];
function serve(answers) {
  sent = [];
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
const escrowRead = { escrowId: ESC, template: "controlled", funder: ME, controller: { kind: "address", account: OTHER }, target: (15n * E).toString(), funded: (5n * E).toString(),
  status: "funding", deadline: String(NOW + DAY), refundTo: ME, payouts: [{ rank: 0, payee: OTHER, amount: (15n * E).toString() }], result: null };

test("escrow's screen drafts in fee mode 1 where a sponsorship covers it, says whose, and the holder can pay the fee instead", async () => {
  let refuse = false, payerFlag = false;
  serve({
    "/api/v1/chain/id/ops": () => [200, { data: OPS }],
    [`/api/v1/chain/id/escrows/${ESC}`]: () => [200, { data: escrowRead }],
    [`/api/v1/chain/id/sponsors/for/${ME}`]: () => [200, covering([allowance()])],
    [`/api/v1/chain/id/identities/by-wallet/${SP}`]: () => [200, { data: { handle: "sample_sp" } }],
    [`/api/v1/chain/account/${ME}`]: () => [200, { available: (100n * E).toString() }],
    "/api/v1/chain/id/draft": (b) => {
      if (refuse && b.feeMode === 1) return [422, { error: { code: "inadmissible", message: "0x0308 SPONSOR_NOT_ELIGIBLE, detail 786432: It doesn't pay for this wallet today." } }];
      const t = typedFund(b.body, { mode: b.feeMode || 3, ref: b.sponsorRef || Z });
      // who pays, as API mode's draft says it (feePayer)
      const feePayer = b.feeMode === 1 ? { kind: "sponsor", mode: 1, account: SP, allowanceId: b.sponsorRef, paysFailure: payerFlag, failurePayer: null } : { kind: "wallet", account: ME };
      return [200, { data: { typedData: t, txId: C.eip712Digest(t), unsigned: "0x01", fee: { maxFee: "500000000000000", worst: "400000000000000", maxWork: "250000" }, feePayer } }];
    },
    "/api/v1/chain/id/submit": () => [200, { data: { txId: "0x" + "77".repeat(32) } }],
  });
  const S = { path: `/escrow/${ESC}/fund`, session: { admin: true }, now: () => NOW / 1000, escPreMs: 0, chain: { rule_version: 11, network_id: NET, currency: { symbol: "$fake6529" } },
    esc: { wallet: mm(), account: ME, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: null } };
  const A = { went: null, rerender() {}, go(p) { A.went = p; }, flash() {} };
  const draw = async (n = 4) => { for (let i = 0; i < n; i++) { X.escrowPage(S, A); await settle(); } return X.escrowPage(S, A); };
  await draw(2);
  S.esc.form.amount = "2";
  let v = await draw();
  let words = textOf(v.main);
  assert.match(words, /Fee paid by @sample_sp's sponsorship\./); // scrub-check: allow(at-handle)
  assert.match(words, /If it fails, you pay its fee\./);
  assert.ok(!/Paid by this wallet/.test(words));
  assert.match(words, /feeMode 1 the fee is paid by @sample_sp's sponsorship/); // scrub-check: allow(at-handle)
  let d = sent.filter(([p]) => p === "/api/v1/chain/id/draft").map(([, b]) => b).pop();
  assert.deepEqual([d.feeMode, d.sponsorRef], [1, AL]);
  // the node's payer says the sponsorship pays failures, which the screen didn't say: never signed
  payerFlag = true;
  all(v.main, "button").find((b) => /^Sign with MetaMask$/.test(textOf(b))).click();
  await settle();
  assert.match(S.esc.msg, /its sponsorship isn't the one shown\. Nothing was changed\./);
  assert.equal(S.esc.wallet.calls.filter((c) => c === "eth_signTypedData_v4").length, 0);
  // and the sponsorship is set aside for this page, saying why: the next draft is the wallet's own
  v = await draw();
  assert.match(textOf(v.main), /@sample_sp's sponsorship can't pay for this now: This validator named another payer for its fee\. You pay the fee\./);
  assert.equal(sent.filter(([p]) => p === "/api/v1/chain/id/draft").map(([, b]) => b).pop().feeMode, undefined);
  // a new page (nothing set aside), the node's payer as shown
  S.spfee.bad = {};
  payerFlag = false;
  v = await draw();
  // signed in mode 1: the draft check holds the header to the sponsorship
  all(v.main, "button").find((b) => /^Sign with MetaMask$/.test(textOf(b))).click();
  await settle();
  assert.equal(A.went, `/chain/tx/0x${"77".repeat(32)}`);
  assert.equal(S.esc.wallet.calls.filter((c) => c === "eth_signTypedData_v4").length, 1);
  // "Pay the fee myself": drafted in mode 3, paid by this wallet
  S.path = `/escrow/${ESC}/fund`;
  S.esc.form.amount = "2";
  v = await draw();
  all(v.main, "button").find((b) => /^Pay the fee myself$/.test(textOf(b))).click();
  v = await draw();
  words = textOf(v.main);
  assert.match(words, /Paid by this wallet/);
  assert.match(words, /You pay the fee\. Let @sample_sp's sponsorship pay it/); // scrub-check: allow(at-handle)
  d = sent.filter(([p]) => p === "/api/v1/chain/id/draft").map(([, b]) => b).pop();
  assert.equal(d.feeMode, undefined);
  // and back; then the node refuses the sponsorship: set aside, the signer's fee, the node's words
  all(v.main, "button").find((b) => /^Let @sample_sp's sponsorship pay it$/.test(textOf(b))).click(); // scrub-check: allow(at-handle)
  refuse = true;
  v = await draw(6);
  words = textOf(v.main);
  assert.match(words, /@sample_sp's sponsorship can't pay for this now: It doesn't pay for this wallet today\. You pay the fee\./);
  assert.match(words, /Paid by this wallet/);
  d = sent.filter(([p]) => p === "/api/v1/chain/id/draft").map(([, b]) => b).pop();
  assert.equal(d.feeMode, undefined, "drafted again with the signer's own fee");
});

test("a draft that names another sponsorship, or none, than the screen shows is refused before the wallet", () => {
  const body = X.fundBody(ESC, 2n * E);
  const good = typedFund(body, { mode: 1, ref: AL });
  const o = (t, fee) => ({ op: "ESCROW_FUND", body, principal: null, signer: ME, networkId: NET, txId: C.eip712Digest(t), maxFee: "500000000000000", now: NOW, fee });
  assert.deepEqual(X.checkEscrowDraft(good, o(good, { mode: 1, ref: AL })), []);
  const other = typedFund(body, { mode: 1, ref: AL2 });
  assert.deepEqual(X.checkEscrowDraft(other, o(other, { mode: 1, ref: AL })), ["its fee isn't paid by the sponsorship shown"]);
  const plain = typedFund(body, { mode: 3, ref: Z });
  assert.deepEqual(X.checkEscrowDraft(plain, o(plain, { mode: 1, ref: AL })), ["its fee isn't paid by the sponsorship shown"]);
  assert.deepEqual(X.checkEscrowDraft(good, o(good, undefined)), ["its fee is paid by someone else"], "a sponsorship the screen didn't show");
});

test("the copy: plain words, no codes, no banned words, no exclamation marks; the module is served", async () => {
  const { readFileSync } = await import("node:fs");
  const src = (f) => readFileSync(new URL(f, import.meta.url), "utf8");
  const code = src("../assets/sponsorfee.js").split("\n").filter((l) => !/^\s*\/\//.test(l)).join("\n");
  assert.ok(!/\b(seamlessly|effortlessly|robust|leverage|unlock|empower|elevate|journey|dive in|simply|just|easily|coming soon)\b/i.test(code));
  assert.ok(!/[a-z]!["`]/.test(code));
  assert.match(src("../src/assets.rs"), /"sponsorfee\.js" =>/);
});

test("the local API's refusal (Refusal { code, detail, words }) sets a sponsorship aside too, and a code can stand for /ops", () => {
  const S = {};
  const c = { use: true, allowanceId: AL, name: "@x" };
  assert.equal(F.coverRefused(S, c, { status: 409, data: { code: "0x0308", detail: 0, words: "It doesn't pay for this wallet." } }), "It doesn't pay for this wallet.");
  assert.equal(F.coverRefused({}, c, { status: 409, data: { code: "0x0305", detail: 0, words: "The wallet can't cover a failure." } }), "The wallet can't cover a failure.");
  assert.equal(F.coverRefused({}, c, { status: 409, data: { code: "0x1007", detail: 0, words: "Too little." } }), null);
  const T = { spfee: { ask: { [`for:${ME}`]: { at: Date.now(), value: F.coversOf({ data: { allowances: [{ ...allowance(), covers: ["0x0901"] }] } }) }, [`who:${SP}`]: { at: Date.now(), value: null } }, own: {}, bad: {} } };
  const cv = F.coverFor(T, { rerender() {} }, { wallet: ME, spec: { op: "BALANCE_TRANSFER", principal: null }, code: "0x0901", now: NOW });
  assert.deepEqual([cv.use, cv.name], [true, "0x5e84…f134"]);
});

// ---------------------------------------------------------------- Send (send.js)
const SEND = await import("../assets/send.js");
const TO = "0x91c2000000000000000000000000000000004b2e";
const P7 = "0x" + "7a".repeat(32);
// the held read (held.js): the recipient has used the chain, so nothing waits
const heldRead = (address) => ({ address, usedChain: true, holdsNow: true, waitingForYou: [], yourWaitingSends: [], counts: { asSender: 0, asRecipient: 0, limit: 64 }, minPendingAmount: E.toString(), pendingExpiryMs: String(30 * DAY), claimMaxItems: 16 });
const sendChain = (o = {}) => ({ state: "live", reason: null, proposes: true, start_day: 20774, network_id: NET, rule_version: 11, head: { height: 4710, slot: 4721, time: NOW }, currency: { symbol: "$fake6529", asset_id: ASSET, decimals: 18, test: true }, switch: null, rules: { vest_divisor: 91, vest_dust: E.toString() },
  fees: { base: SEND_BASE, transfer_estimate: "284000000000000", transfer_most: "568000000000000", transfer_max_work: "143200" }, ...o });
// Send's own draft (POST /api/v1/transfers/draft) as the node's send.rs
// gives it: in fee mode 1 its header names the allowance, its bound and fee
// carry the sponsorship's checks, and `sponsor` says whose
function transferDraft(o = {}) {
  const mode = o.mode || 3, most = o.most || (mode === 1 ? "640000000000000" : "568000000000000");
  const t = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: "BalanceTransfer",
    types: { EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }],
      BalanceTransfer: [{ name: "header", type: "TxHeader" }, { name: "body", type: "BalanceTransferBody" }],
      TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })), BalanceTransferBody: C.TRANSFER_BODY.map(([name, type]) => ({ name, type })) },
    message: { header: { ruleVersion: 11, principal: Z, keyType: 1, keyId: C.addressWord(ME), authRef: Z, nonceLane: 0, nonce: "3",
      notBefore: String(NOW - 60_000), expiresAt: String(NOW + 3_600_000), ethRefNumber: "0", ethRefHash: Z, feeMode: mode, sponsorRef: o.ref || Z,
      maxFee: most, maxWork: o.work || (mode === 1 ? String(143_200 + F.SPONSOR_BOUND) : "143200"), tipPerRU: "0" },
    body: { assetId: ASSET, amount: (10n * E).toString(), recipientKind: 2, recipient: C.addressWord(TO), memo: Z } } };
  return { draft_id: "d-3", typed_data: t, tx_id: C.eip712Digest(t), fee: { estimate: "300000000000000", most }, expires: NOW + 3_600_000, replaces: null,
    sponsor: "sponsor" in o ? o.sponsor : mode === 1 ? { allowance_id: o.ref, sponsor: SP, pays_failure: true } : null };
}
// a sponsorship of this wallet's transfers, by its address, paying failures too
const forTransfers = (o = {}) => allowance({ covers: ["0x0901"], ops: [{ code: "0x0901", name: "BALANCE_TRANSFER" }], flags: 1, slot: undefined, via: undefined, addressSlot: 0, identitySlot: null, ...o });
function sendRig(o = {}) {
  let refuse = o.refuse || null;
  serve({
    [`/api/v1/chain/id/sponsors/for/${ME}`]: () => [200, covering(o.list || [forTransfers()])],
    [`/api/v1/chain/id/identities/by-wallet/${SP}`]: () => [200, { data: { handle: "sample_sp" } }],
    [`/api/v1/chain/id/held/${TO}`]: () => [200, { data: heldRead(TO) }],
    [`/api/v1/chain/id/held/${ME}`]: () => [200, { data: heldRead(ME) }],
    [`/api/v1/address/${TO}`]: () => [200, { own: false, last_sent: NOW - DAY, signed: true }],
    "/api/v1/transfers/draft": (b) => {
      if (refuse && b.fee_mode === 1) return [409, refuse];
      // the page's probe (1 base unit, fee mode 1) answers as the node does; a case's own draft only for the transfer
      const pays = o.pays === false && b.fee_mode === 1 ? { sponsor: { allowance_id: b.sponsor_ref, sponsor: SP, pays_failure: false } } : {};
      return [200, transferDraft({ mode: b.fee_mode || 3, ref: b.sponsor_ref, ...pays, ...(o.draft && b.amount !== "1" ? o.draft(b) : {}) })];
    },
    "/api/v1/transfers": () => [200, { id: P7 }],
  });
  const S = { session: { admin: true, mode: "node", network: "devnet" }, now: () => NOW / 1000, chain: sendChain(o.chain), awards: { account: ME, kind: "address", role: "signer", spendable: (o.spend || 500n * E).toString(), vesting: "0" },
    send: { wallet: mm(), account: ME, phase: "idle", to: TO, amt: "10", addr: {}, msg: null, req: 0, mostSeen: null, checked: null } };
  const A = { went: null, rerender() {}, go(p) { A.went = p; }, flash() {} };
  const draw = async (n = 4) => { for (let i = 0; i < n; i++) { SEND.sendPage(S, A, null); await settle(); } return SEND.sendPage(S, A, null); };
  const press = async (label) => { const v = await draw(); all(v.main, "button").find((b) => label.test(textOf(b))).click(); await settle(); };
  const drafts = () => sent.filter(([p]) => p === "/api/v1/transfers/draft").map(([, b]) => b);
  return { S, A, draw, press, drafts, refuseWith: (r) => { refuse = r; } };
}

test("Send at rule version 11: a sponsorship of this wallet's transfers pays the fee in fee mode 1, says whose, and the wallet needs only the amount", async () => {
  // the wallet holds exactly the amount: only a sponsorship that pays failures too lets it send
  const R = sendRig({ spend: 10n * E });
  let v = await R.draw();
  let words = textOf(v.main);
  assert.match(words, /Fee paid by @sample_sp's sponsorship\./); // scrub-check: allow(at-handle)
  assert.ok(!/If it fails, you pay its fee\./.test(words), "it pays failures too");
  assert.ok(all(v.main, "button").some((b) => /^Pay the fee myself$/.test(textOf(b))));
  const m = SEND.sendModel(R.S);
  assert.deepEqual([m.amt, m.feeShare, m.amtNote], [10n * E, 0n, null]);
  // the most is /chain's figure over the larger bound, rounded up to the cent; the bound /chain's plus the sponsorship's checks
  assert.equal(m.most, F.coverMost(568000000000000n, "143200"));
  assert.equal(m.maxWork, String(143_200 + F.SPONSOR_BOUND));
  // the wallet card says three things, the third the fee mode
  all(v.main, "button").find((b) => /^Sign in MetaMask$/.test(textOf(b))).click();
  await settle();
  const d = R.drafts().pop();
  assert.deepEqual([d.fee_mode, d.sponsor_ref, d.feeMode], [1, AL, undefined]);
  assert.equal(R.S.send.wallet.calls.filter((c) => c === "eth_signTypedData_v4").length, 1);
  assert.equal(R.A.went, `/awards/send/${P7}`);
});

test("Send: the check card names the fee mode, and Pay the fee myself drafts in mode 3", async () => {
  const R = sendRig();
  let v = await R.draw();
  // the card before Sign: three things, the fee mode last
  let words = textOf(v.main);
  assert.match(words, /Four things to check in MetaMask/);
  assert.match(words, /feeMode reads 1 ?: the fee is paid by @sample_sp's sponsorship\./); // scrub-check: allow(at-handle)
  all(v.main, "button").find((b) => /^Pay the fee myself$/.test(textOf(b))).click();
  v = await R.draw();
  words = textOf(v.main);
  assert.match(words, /You pay the fee\. Let @sample_sp's sponsorship pay it/); // scrub-check: allow(at-handle)
  assert.match(words, /Two things to check in MetaMask/);
  assert.equal(SEND.sendModel(R.S).cover, null);
  await R.press(/^Sign in MetaMask$/);
  const d = R.drafts().pop();
  assert.deepEqual([d.fee_mode, d.sponsor_ref], [undefined, undefined]);
  assert.equal(R.A.went, `/awards/send/${P7}`);
  // with too little for the fee, the holder's own fee is short; the sponsorship's isn't
  const T = sendRig({ spend: 10n * E });
  await T.draw();
  assert.equal(SEND.sendModel(T.S).amtNote, null);
  all((await T.draw()).main, "button").find((b) => /^Pay the fee myself$/.test(textOf(b))).click();
  await T.draw();
  assert.match(SEND.sendModel(T.S).amtNote, /^This wallet holds 10\.00\. This needs .+ with the fee at its highest\.$/);
});

test("Send: a sponsorship the node refuses is set aside with its words, and Sign pays the fee from the wallet", async () => {
  const R = sendRig({ refuse: { code: "0x0308", detail: 0, words: "It doesn't pay for this wallet today." } });
  // the probe draft is refused before the page ever says the sponsorship pays
  const v = await R.draw();
  assert.match(textOf(v.main), /@sample_sp's sponsorship can't pay for this now: It doesn't pay for this wallet today\. You pay the fee\./);
  assert.ok(!/Fee paid by/.test(textOf(v.main)));
  assert.deepEqual(R.drafts().map((d) => [d.amount, d.fee_mode, d.sponsor_ref]), [["1", 1, AL]], "one probe, fee mode 1 naming the allowance");
  await R.press(/^Sign in MetaMask$/);
  assert.equal(R.drafts().pop().fee_mode, undefined);
  assert.equal(R.A.went, `/awards/send/${P7}`);
  // a sponsorship that doesn't pay failures: the wallet holds the fee too, and says why
  const T = sendRig({ spend: 10n * E, list: [forTransfers({ flags: 0 })], pays: false });
  const w = textOf((await T.draw()).main);
  assert.match(w, /If it fails, you pay its fee\./);
  assert.match(SEND.sendModel(T.S).amtNote, /so it can pay the fee at its highest if the transfer fails\.$/);
});

test("Send: a sponsored draft that names another sponsorship, none, or a larger bound never reaches the wallet", async () => {
  const cases = [
    // the whole draft check reads the fee mode and the sponsorship asked
    // (the reason under Details is its own); the payer the node names after
    [{ draft: () => ({ ref: AL2 }) }, /its fee isn't paid the way you chose/],
    [{ draft: () => ({ mode: 3, ref: Z, sponsor: null }) }, /its fee isn't paid the way you chose/],
    [{ draft: () => ({ sponsor: { allowance_id: AL, sponsor: SP, pays_failure: false } }) }, /its sponsorship isn't the one shown/],
    [{ draft: () => ({ work: String(143_200 + F.SPONSOR_BOUND + 1) }) }, /its limits don't match your validator's own figures/],
  ];
  for (const [o, why] of cases) {
    const R = sendRig(o);
    await R.press(/^Sign in MetaMask$/);
    // the whole draft check's one sentence, the reason under Details
    assert.equal(R.S.send.msg, "Your validator prepared something other than what you asked for. Nothing was signed.", String(why));
    assert.match(R.S.send.why || "", why);
    assert.equal(R.S.send.wallet.calls.filter((c) => c === "eth_signTypedData_v4").length, 0, String(why));
  }
  // a fee above the page's sponsored figure, the chain's base fees up too
  // (the whole check refuses a fee far above them): fees went up, shown
  // first, then signed
  const UP = [{ resource: 0, kind: "ru", per_unit: "20000000000" }, { resource: 1, kind: "bytes", per_unit: "10000000" }];
  const R = sendRig({ chain: { fees: { base: UP, transfer_estimate: "284000000000000", transfer_most: "568000000000000", transfer_max_work: "143200" } }, draft: () => ({ most: (2n * 10n ** 16n).toString() }) });
  await R.press(/^Sign in MetaMask$/);
  assert.match(R.S.send.msg, /^Fees went up while you filled this in\./);
  assert.equal(SEND.sendModel(R.S).most, 2n * 10n ** 16n);
  await R.press(/^Sign in MetaMask$/);
  assert.equal(R.A.went, `/awards/send/${P7}`);
  // and the check itself: mode 1 with the allowance shown, nothing else
  const t = transferDraft({ mode: 1, ref: AL }).typed_data;
  const o = { networkId: NET, assetId: ASSET, from: ME, to: TO, amount: (10n * E).toString(), mostFee: "10000000000000000", now: NOW, ruleVersion: 11, maxWork: String(143_200 + F.SPONSOR_BOUND) };
  assert.deepEqual(C.checkTransferDraft(t, { ...o, fee: { mode: 1, ref: AL } }), []);
  assert.deepEqual(C.checkTransferDraft(t, o), ["its fee isn't paid by this wallet"]);
});

test("Send before rule version 11, or with no sponsorship of transfers: nothing asked or shown, the wallet pays as before", async () => {
  const R = sendRig({ chain: { rule_version: 10 } });
  let v = await R.draw();
  assert.ok(!sent.some(([p]) => /sponsors\/for/.test(p)), "not asked");
  assert.ok(!/sponsorship/.test(textOf(v.main)));
  // a sponsorship of other operations, or of the identity only, doesn't pay a wallet's own transfer
  for (const list of [[allowance({ addressSlot: 0, identitySlot: null, slot: undefined, via: undefined })], [forTransfers({ addressSlot: null, identitySlot: 0 })]]) {
    const T = sendRig({ list });
    v = await T.draw();
    assert.ok(!/sponsorship/.test(textOf(v.main)));
    await T.press(/^Sign in MetaMask$/);
    assert.equal(T.drafts().pop().fee_mode, undefined);
  }
});

test("the covering read's slots: the address slot pays the wallet for itself, either pays it for its identity", () => {
  const d = F.coversOf(covering([forTransfers({ addressSlot: null, identitySlot: 1 }), forTransfers({ allowanceId: AL2, addressSlot: 0, identitySlot: 2, left: "1" })], ID));
  assert.equal(F.pickCover(d, "0x0901", null, NOW).allowanceId, AL2, "principal zero: the address slot only");
  assert.equal(F.pickCover(d, "0x0901", ID, NOW).allowanceId, AL, "for its identity: either, the most left first");
  assert.deepEqual(F.coversOf(covering([forTransfers({ addressSlot: null, identitySlot: null })])).allowances, [], "neither: not listed");
  // the most a sponsored transfer's fee can be: over the larger bound, rounded up to the cent
  assert.equal(F.coverMost(568000000000000n, "143200"), 10n ** 16n);
  assert.equal(F.coverMost(10n ** 16n, "185300"), 2n * 10n ** 16n);
  assert.equal(F.coverMost(null, "185300"), null);
  assert.equal(F.coverMost(1n, "0"), null);
});

test("Send's transfer page: a fee a sponsorship paid says whose", () => {
  const t = { id: P7, dir: "out", counterparty: TO, amount: (10n * E).toString(), fee: "300000000000000", max_fee: "640000000000000", height: 4712, time: NOW, final_time: NOW + 600_000, final_eta: null, result_recorded: true };
  const page = (row) => { const S = { session: { admin: true }, now: () => NOW / 1000, chain: sendChain(), awards: { account: ME, kind: "address", role: "signer", spendable: (500n * E).toString(), vesting: "0" }, sendTx: { [P7]: row } }; return textOf(SEND.sendPage(S, { rerender() {}, go() {} }, P7).main); };
  assert.match(page({ ...t, state: "final", fee_paid_by: { mode: 1, sponsor: SP, allowance_id: AL } }), /Fee paid by 0x5e84…f134 ?'s sponsorship/);
  assert.ok(!/Fee paid by/.test(page({ ...t, state: "final", fee_paid_by: null })));
  assert.match(page({ ...t, state: "failed", fee_paid_by: { mode: 1, sponsor: SP, allowance_id: AL } }), /It failed in block 4,712\. Its 0\.00030 fee was paid by 0x5e84…f134 ?'s sponsorship\. Nothing else moved\./);
});

test("who pays, as the node says: the sponsorship shown, in mode 1, paying a failure as the screen said; none where none was shown", () => {
  const c = { use: true, allowanceId: AL, paysFailures: false, sponsor: SP };
  const api = (o) => ({ feePayer: { kind: "sponsor", mode: 1, account: SP, allowanceId: AL, paysFailure: false, ...o } });
  assert.equal(F.coverPayerProblem(c, api({})), null);
  // the sponsor the screen names, on either route (SHOULD 1)
  assert.equal(F.coverPayerProblem(c, api({ account: OTHER })), "its sponsorship isn't the one shown");
  assert.equal(F.coverPayerProblem(c, api({ account: SP.toUpperCase().replace("0X", "0x") })), null, "the same address in capitals");
  assert.equal(F.coverPayerProblem(c, { sponsor: { allowance_id: AL, sponsor: OTHER, pays_failure: false } }), "its sponsorship isn't the one shown");
  assert.equal(F.coverPayerProblem(c, api({ allowanceId: AL2 })), "its sponsorship isn't the one shown");
  assert.equal(F.coverPayerProblem(c, api({ paysFailure: true })), "its sponsorship isn't the one shown");
  assert.equal(F.coverPayerProblem(c, api({ mode: 2 })), "its sponsorship isn't the one shown");
  assert.equal(F.coverPayerProblem(c, { feePayer: { kind: "wallet", account: ME } }), "its sponsorship isn't the one shown");
  assert.equal(F.coverPayerProblem(c, {}), "its sponsorship isn't the one shown", "the node didn't say");
  // the local transfer draft's `sponsor`
  assert.equal(F.coverPayerProblem(c, { sponsor: { allowance_id: AL, sponsor: SP, pays_failure: false } }), null);
  assert.equal(F.coverPayerProblem(c, { sponsor: { allowance_id: AL, sponsor: SP, pays_failure: true } }), "its sponsorship isn't the one shown");
  // no sponsorship shown: one the node names anyway is refused
  assert.equal(F.coverPayerProblem(null, { feePayer: { kind: "wallet", account: ME } }), null);
  assert.equal(F.coverPayerProblem({ use: false, allowanceId: AL }, { sponsor: null }), null);
  assert.equal(F.coverPayerProblem(null, api({})), "its fee is paid by a sponsorship this page didn't show");
});

test("Send: until the node passes the sponsorship (a fee-mode-1 probe draft), the page says it is checking it and Sign stays off", async () => {
  let answer = null;
  serve({});
  const inner = globalThis.fetch;
  const R = sendRig();
  const base = globalThis.fetch;
  // the probe hangs until the test lets it answer
  globalThis.fetch = (path, o = {}) => {
    const b = o.body ? JSON.parse(o.body) : null;
    if (path === "/api/v1/transfers/draft" && b && b.amount === "1") return new Promise((resolve) => { answer = () => resolve(base(path, o)); });
    return base(path, o);
  };
  let v = await R.draw();
  assert.match(textOf(v.main), /Checking @sample_sp's sponsorship…/); // scrub-check: allow(at-handle)
  assert.ok(!/Fee paid by/.test(textOf(v.main)));
  const sign = all(v.main, "button").find((b) => /^Sign in MetaMask$/.test(textOf(b)));
  assert.notEqual(sign.getAttribute("disabled"), null, "Sign waits for the check");
  assert.equal(SEND.sendModel(R.S).ready, false);
  answer();
  v = await R.draw();
  assert.match(textOf(v.main), /Fee paid by @sample_sp's sponsorship\./); // scrub-check: allow(at-handle)
  assert.equal(SEND.sendModel(R.S).ready, true);
  globalThis.fetch = inner;
});

test("Send: /chain's sponsored transfer figures, where the node gives them, are the most and the work a sponsored draft may carry", async () => {
  const R = sendRig({ chain: { fees: { base: SEND_BASE, transfer_estimate: "284000000000000", transfer_most: "568000000000000", transfer_max_work: "143200", transfer_sponsored: { max_work: 170000, most: "9000000000000000" } } } });
  await R.draw();
  const m = SEND.sendModel(R.S);
  assert.deepEqual([m.most, m.maxWork], [9000000000000000n, "170000"]);
  // a draft past them never reaches the wallet
  const T = sendRig({ chain: { fees: { base: SEND_BASE, transfer_estimate: "284000000000000", transfer_most: "568000000000000", transfer_max_work: "143200", transfer_sponsored: { max_work: 160000, most: "9000000000000000" } } } });
  await T.press(/^Sign in MetaMask$/);
  assert.match(T.S.send.why || "", /its limits don't match your validator's own figures/);
  assert.equal(T.S.send.wallet.calls.filter((c) => c === "eth_signTypedData_v4").length, 0);
});

test("the page's own figure for a sponsorship's work is its parts: three reads, and a SponsorUse record at the state price", async () => {
  const { readFileSync } = await import("node:fs");
  const src = (f) => readFileSync(new URL(f, import.meta.url), "utf8");
  // chain-tx's work/sponsor.rs: sponsorWork(1) is three reads, 11,100 at the first chain's prices; sponsorState(1) a 156-byte record
  assert.match(src("../../chain-tx/src/work/sponsor/tests.rs"), /\(sponsor_work\(1, p\), sponsor_work\(2, p\), sponsor_work\(3, p\)\), \(11_100, 7_400, 0\)/);
  assert.match(src("../../chain-tx/src/work/sponsor.rs"), /pub const USE_RECORD: u64 = 156;/);
  assert.match(src("../../chain-tx/src/work/sponsor.rs"), /1 => 3 \* read\(p\),/);
  // the first chain's stateRuPerByte
  assert.match(src("../../chain-tx/src/rules.rs"), /state_ru_per_byte: 50,/);
  assert.equal(F.SPONSOR_BOUND, 11_100 + 156 * 50);
});

// ---------------------------------------------------------------- the node files' review
test("Send: the probe passes, then the transfer's own draft refuses the sponsorship: its words, nothing signed, and Sign again drafts in mode 3", async () => {
  const R = sendRig();
  let v = await R.draw();
  assert.match(textOf(v.main), /Fee paid by @sample_sp's sponsorship\./); // scrub-check: allow(at-handle)
  R.refuseWith({ code: "0x0307", detail: 0, words: "It would pass one of its limits." });
  await R.press(/^Sign in MetaMask$/);
  assert.equal(R.S.send.msg, "@sample_sp's sponsorship can't pay for this: It would pass one of its limits. Nothing was sent. Sign again to pay the fee yourself."); // scrub-check: allow(at-handle)
  assert.equal(R.S.send.wallet.calls.filter((c) => c === "eth_signTypedData_v4").length, 0);
  v = await R.draw();
  assert.match(textOf(v.main), /@sample_sp's sponsorship can't pay for this now: It would pass one of its limits\. You pay the fee\./);
  await R.press(/^Sign in MetaMask$/);
  const d = R.drafts().pop();
  assert.deepEqual([d.amount, d.fee_mode, d.sponsor_ref], [(10n * E).toString(), undefined, undefined], "mode 3");
  assert.equal(R.S.send.wallet.calls.filter((c) => c === "eth_signTypedData_v4").length, 1);
});

test("Send: a probe whose draft names another sponsor sets the sponsorship aside and says so; the card names the sponsorship's last characters", async () => {
  const R = sendRig();
  // the probe's draft names another sponsor
  const base = globalThis.fetch;
  globalThis.fetch = async (path, o = {}) => {
    const r = await base(path, o);
    const b = o.body ? JSON.parse(o.body) : null;
    if (path === "/api/v1/transfers/draft" && b && b.amount === "1") { const j = await r.json(); j.sponsor = { ...j.sponsor, sponsor: OTHER }; return { ok: true, status: 200, json: async () => j }; }
    return r;
  };
  const v = await R.draw();
  assert.match(textOf(v.main), /@sample_sp's sponsorship can't pay for this now: This validator named another payer for its fee\. You pay the fee\./);
  globalThis.fetch = base;
  const T = sendRig();
  const w = textOf((await T.draw()).main);
  assert.match(w, /sponsorRef ends in a1a1 ?: that sponsorship\./);
});

function fundRig(o = {}) {
  serve({
    "/api/v1/chain/id/ops": () => [200, { data: OPS }],
    [`/api/v1/chain/id/escrows/${ESC}`]: () => [200, { data: escrowRead }],
    [`/api/v1/chain/id/sponsors/for/${ME}`]: () => [200, covering([allowance()])],
    [`/api/v1/chain/id/identities/by-wallet/${SP}`]: () => [200, { data: { handle: "sample_sp" } }],
    [`/api/v1/chain/account/${ME}`]: () => [200, { available: (o.balance || 100n * E).toString() }],
    "/api/v1/chain/id/draft": (b) => {
      const t = typedFund(b.body, { mode: b.feeMode || 3, ref: b.sponsorRef || Z });
      const feePayer = b.feeMode === 1 ? { kind: "sponsor", mode: 1, account: o.account || SP, allowanceId: b.sponsorRef, paysFailure: false, failurePayer: null } : { kind: "wallet", account: ME };
      return [200, { data: { typedData: t, txId: C.eip712Digest(t), unsigned: "0x01", fee: { maxFee: "500000000000000", worst: "400000000000000", maxWork: "250000" }, feePayer } }];
    },
  });
  const S = { path: `/escrow/${ESC}/fund`, session: { admin: true }, now: () => NOW / 1000, escPreMs: 0, chain: { rule_version: 11, network_id: NET, currency: { symbol: "$fake6529" } },
    esc: { wallet: mm(), account: ME, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: null } };
  const A = { went: null, rerender() {}, go(p) { A.went = p; }, flash() {} };
  const draw = async (n = 6) => { for (let i = 0; i < n; i++) { X.escrowPage(S, A); await settle(); } return X.escrowPage(S, A); };
  return { S, A, draw };
}

test("signScreen: a pre-draft whose node names another payer sets the sponsorship aside before Sign is offered", async () => {
  const R = fundRig({ account: OTHER });
  await R.draw(2);
  R.S.esc.form.amount = "2";
  const v = await R.draw();
  const words = textOf(v.main);
  assert.match(words, /@sample_sp's sponsorship can't pay for this now: This validator named another payer for its fee\. You pay the fee\./);
  assert.ok(!/Fee paid by @sample_sp/.test(words));
  const d = sent.filter(([p]) => p === "/api/v1/chain/id/draft").map(([, b]) => b).pop();
  assert.equal(d.feeMode, undefined, "drafted again with the signer's own fee");
});

test("signScreen: a sponsorship that doesn't pay failures still needs the fee's most in the wallet", async () => {
  const R = fundRig({ balance: 2n * E });
  await R.draw(2);
  R.S.esc.form.amount = "2";
  const v = await R.draw();
  assert.match(textOf(v.main), /Fee paid by @sample_sp's sponsorship\./); // scrub-check: allow(at-handle)
  assert.match(textOf(v.main), /This wallet holds 2\.00 \$fake6529, less than this needs\./);
});

test("Send: a draft at Sign naming another sponsor sets the sponsorship aside and forgets its probe, so Sign again is the wallet's own fee (N8)", async () => {
  const R = sendRig({ draft: (b) => (b.fee_mode === 1 ? { sponsor: { allowance_id: AL, sponsor: OTHER, pays_failure: true } } : {}) });
  let v = await R.draw();
  assert.match(textOf(v.main), /Fee paid by @sample_sp's sponsorship\./, "the probe passed"); // scrub-check: allow(at-handle)
  await R.press(/^Sign in MetaMask$/);
  assert.equal(R.S.send.msg, "Your validator prepared something other than what you asked for. Nothing was signed.");
  assert.match(R.S.send.why, /its sponsorship isn't the one shown/);
  assert.equal(R.S.send.wallet.calls.filter((c) => c === "eth_signTypedData_v4").length, 0);
  v = await R.draw();
  assert.match(textOf(v.main), /@sample_sp's sponsorship can't pay for this now: This validator named another payer for its fee\. You pay the fee\./);
  await R.press(/^Sign in MetaMask$/);
  assert.equal(R.drafts().pop().fee_mode, undefined, "mode 3");
  assert.equal(R.S.send.wallet.calls.filter((c) => c === "eth_signTypedData_v4").length, 1);
});

test("Send: a draft at Sign in another fee mode, or naming another allowance, sets the sponsorship aside too, though the whole check refused it first", async () => {
  for (const o of [{ ref: AL2 }, { mode: 3, ref: Z, sponsor: null }]) {
    clearNonces();
    const R = sendRig({ draft: (b) => (b.fee_mode === 1 ? o : {}) });
    let v = await R.draw();
    assert.match(textOf(v.main), /Fee paid by @sample_sp's sponsorship\./, "the probe passed"); // scrub-check: allow(at-handle)
    await R.press(/^Sign in MetaMask$/);
    assert.equal(R.S.send.msg, "Your validator prepared something other than what you asked for. Nothing was signed.");
    assert.match(R.S.send.why, /its fee isn't paid the way you chose/);
    v = await R.draw();
    assert.match(textOf(v.main), /@sample_sp's sponsorship can't pay for this now: This validator named another payer for its fee\. You pay the fee\./, JSON.stringify(o));
    await R.press(/^Sign in MetaMask$/);
    assert.equal(R.drafts().pop().fee_mode, undefined, "mode 3");
    assert.equal(R.S.send.wallet.calls.filter((c) => c === "eth_signTypedData_v4").length, 1, `${R.S.send.msg} / ${R.S.send.why}`);
  }
});

test("a second sponsorship used after the first was set aside says so", () => {
  const S = { spfee: { ask: { [`for:${ME}`]: { at: Date.now(), value: F.coversOf(covering([allowance({ left: (3n * E).toString() }), allowance({ allowanceId: AL2, left: E.toString() })])) }, [`who:${SP}`]: { at: Date.now(), value: "sample_sp" } }, own: {}, bad: { [AL]: "It would pass one of its limits." } } };
  const c = F.coverFor(S, { rerender() {} }, { wallet: ME, spec: { op: "ESCROW_FUND", principal: null }, ops: OPS, now: NOW });
  assert.deepEqual([c.use, c.allowanceId, c.asideFrom], [true, AL2, { name: "@sample_sp", why: "It would pass one of its limits." }]); // scrub-check: allow(at-handle)
  assert.match(textOf(F.coverLine(S, { rerender() {} }, c)), /@sample_sp's sponsorship was set aside: It would pass one of its limits\./);
});

// Pay several people at once (assets/batch.js, rule version 18): a pasted
// list read line by line, each row checked before any draft, each
// payment's "arrives at once" or "waits until", the batch's waiting
// limits, the draft checked output by output before any wallet sees it,
// the Transactions page's entry, the records, and the page itself.
//
//   node --test crates/node-ui/tools/batch30.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";

installDom();
const B = await import("../assets/batch.js");
const X = await import("../assets/escrow.js");
const C = await import("../assets/chain.js");
const T = await import("../assets/transactions.js");
const R = await import("../assets/records.js");
const I = await import("../assets/identity.js");

const src = (f) => readFileSync(new URL(f, import.meta.url), "utf8");
const BATCH_SRC = src("../assets/batch.js");
const ROUTES_RS = src("../src/routes.rs");
const PAGES = new Set([...ROUTES_RS.slice(ROUTES_RS.indexOf("pub const PAGES"), ROUTES_RS.indexOf("];", ROUTES_RS.indexOf("pub const PAGES"))).matchAll(/"(\/[^"]*)"/g)].map((m) => m[1]));

const E = 10n ** 18n;
const NOW = 1_800_000_000_000;
const DAY = 86_400_000;
const ME = "0x6daa00000000000000000000000000000000dad1";
const PAY1 = "0x1111000000000000000000000000000000000001";
const PAY2 = "0x0222000000000000000000000000000000000002";
const PAY3 = "0x3333000000000000000000000000000000000003";
const ASSET = "0x805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e";
const NET = "0x" + "4e".repeat(32);
const ZERO32 = "0x" + "0".repeat(64);
const word = (a) => "0x" + "0".repeat(24) + a.slice(2);
// A handle's identity as the node gives it: sample_payee's primary wallet is PAY3.
const ALICE = { principalId: "0x" + "a1".repeat(32), primary: PAY3, primarySource: "anchor", wallets: [PAY3], handle: "sample_payee" };
const look = (hd) => (hd === "sample_payee" ? ALICE : hd === "sample_nobody" ? null : hd === "sample_slow" ? undefined : "?");

// ---------------------------------------------------------------- the route
test("the route: /pay, which the server serves", () => {
  assert.equal(B.isBatchPath("/pay"), true);
  assert.equal(B.isBatchPath("/pay/x"), false);
  assert.ok(PAGES.has("/pay"));
});

// ---------------------------------------------------------------- a pasted list
test("a pasted list: one payment a line, by comma, semicolon, tab or spaces; no thousands commas; never more than 32", () => {
  const L = B.parseList(`${PAY1}, 25\n\n@sample_payee 1250.50\n${PAY2};3\n${PAY3}\t0.5\n`);
  assert.deepEqual(L.problems, []);
  assert.deepEqual(L.rows.map((r) => [r.to, r.amount, r.line]), [[PAY1, "25", 1], ["@sample_payee", "1250.50", 3], [PAY2, "3", 4], [PAY3, "0.5", 5]]);
  // "1,500" could be a separator or fifteen hundred: refused, never guessed
  assert.deepEqual(B.parseList(`${PAY1}, 1,500`).problems, [{ line: 1, why: "Write the amount without commas: 1500, not 1,500." }]);
  const bad = B.parseList(`${PAY1}\n${PAY2}, 1`);
  assert.deepEqual(bad.problems, [{ line: 1, why: "Write an address or a handle, then its amount." }]);
  assert.equal(bad.rows.length, 1);
  const many = B.parseList(Array.from({ length: 40 }, (_, i) => `0x${String(i + 1).padStart(40, "0")}, 1`).join("\n"));
  assert.equal(many.rows.length, 0, "refused whole, never cut");
  assert.deepEqual(many.problems, [{ line: null, why: "This list has 40. One batch pays at most 32: split it into two batches." }]);
});

// ---------------------------------------------------------------- the rows, checked
test("a row's recipient: an address with its letters' case right, never the zero address, or a handle's primary wallet", () => {
  assert.deepEqual(B.recipientOf(PAY1, look), { to: PAY1 });
  assert.match(B.recipientOf("0x12", look).why, /0x and 40 characters/);
  assert.match(B.recipientOf("0x" + "0".repeat(40), look).why, /zero address/);
  const mixed = "0x1111000000000000000000000000000000000001".replace("1111", "1a1A");
  assert.match(B.recipientOf(mixed, look).why, /case is wrong/);
  assert.deepEqual(B.recipientOf("@sample_payee", look), { to: PAY3, via: { handle: "sample_payee", identity: ALICE } });
  assert.deepEqual(B.recipientOf("Sample_Payee", look).to, PAY3, "the @ is optional, the case doesn't matter");
  assert.equal(B.recipientOf("@sample_nobody", look).why, "No identity has the handle sample_nobody.");
  assert.deepEqual(B.recipientOf("@sample_slow", look), { wait: true });
  assert.match(B.recipientOf("@sample_whoever", look).why, /didn't say where that handle goes/);
  assert.match(B.recipientOf("a b", look).why, /A handle is 3 to 15/);
});

const opts = { sender: ME, look, assetId: ASSET };
test("the rows: each address once, never this wallet, an amount of at least the smallest unit; sorted for the chain", () => {
  const c = B.checkBatch([{ to: PAY1, amount: "10" }, { to: "@sample_payee", amount: "2.5" }, { to: PAY2, amount: "5" }, { to: "", amount: "" }], opts);
  assert.equal(c.ok, true);
  assert.equal(c.total, 175n * E / 10n);
  assert.deepEqual(c.sorted.map((x) => x.to), [PAY2, PAY1, PAY3], "address order");
  assert.deepEqual(c.body, { assetId: ASSET, outputs: [{ to: PAY2, amount: (5n * E).toString() }, { to: PAY1, amount: (10n * E).toString() }, { to: PAY3, amount: (25n * E / 10n).toString() }] });
  // the same address twice, once by its handle
  const twice = B.checkBatch([{ to: PAY3, amount: "1" }, { to: "@sample_payee", amount: "2" }], opts);
  assert.equal(twice.ok, false);
  assert.match(twice.problems.to1, /Payment 1 already pays 0x3333…0003\. Each address once/);
  // the sending wallet, in either case
  assert.match(B.checkBatch([{ to: ME.toUpperCase().replace("0X", "0x"), amount: "1" }], opts).problems.to0, /That's this wallet/);
  // amounts: under the smallest unit, nothing, not a number
  const amts = B.checkBatch([{ to: PAY1, amount: "0.0000000000000000001" }, { to: PAY2, amount: "0" }, { to: PAY3, amount: "1.2.3" }], opts);
  assert.match(amts.problems.amount0, /the smallest amount is 0\.000000000000000001/);
  assert.equal(amts.problems.amount1, "Enter more than 0.");
  assert.ok(amts.problems.amount2);
  assert.equal(B.checkBatch([{ to: "", amount: "" }], opts).problems.rows, "Add at least one payment.");
  // a handle still being read: not ready, and no problem said
  const slow = B.checkBatch([{ to: "@sample_slow", amount: "1" }], opts);
  assert.equal(slow.ok, false);
  assert.equal(slow.wait, true);
  assert.deepEqual(slow.problems, {});
  // more than one transaction can move
  assert.match(B.checkBatch([{ to: PAY1, amount: "20000000000" }, { to: PAY2, amount: "1000000001" }], opts).problems.rows, /more than one transaction can move/);
  // 33 rows
  const rows = Array.from({ length: 33 }, (_, i) => ({ to: `0x${String(i + 1).padStart(40, "0")}`, amount: "1" }));
  assert.equal(B.checkBatch(rows, opts).problems.rows, "At most 32 payments in one batch.");
});

// ---------------------------------------------------------------- arrives at once, or waits
const facts = (o = {}) => ({ address: "", usedChain: false, holdsNow: true, waitingForYou: [], yourWaitingSends: [], counts: { asSender: 0, asRecipient: 0, limit: 64, recipientLimit: 64 }, minPending: E.toString(), expiryMs: 30 * DAY, claimMax: 16, ...o });
test("each payment: at once to an address that has used the chain or under the least held, else it waits until a date", () => {
  const F = { [PAY1]: facts({ usedChain: true }), [PAY2]: facts(), [PAY3]: facts(), [ME]: facts() };
  const outs = [{ to: PAY1, amount: 5n * E }, { to: PAY2, amount: 5n * E }, { to: PAY3, amount: E / 2n }, null];
  const r = B.holdsOf(outs, (a) => F[a], ME, NOW, "$fake6529");
  assert.deepEqual(r.each.map((x) => x && x.state), ["at_once", "waits", "at_once", null]);
  assert.equal(r.each[0].words, "Arrives at once.");
  assert.equal(r.each[1].until, NOW + 30 * DAY);
  assert.match(r.each[1].words, /^Waits for them to claim it until .+\. If they don't, it comes back to you\.$/);
  assert.match(r.each[2].words, /under 1 \$fake6529 never waits/);
  assert.equal(r.waiting, 1);
  assert.equal(r.block, false);
  // still asking: Sign stays off
  assert.equal(B.holdsOf(outs, (a) => (a === PAY2 ? undefined : F[a]), ME, NOW, "$fake6529").block, true);
  // the node didn't say: told, not blocked
  const unk = B.holdsOf([{ to: PAY2, amount: E }], (a) => (a === PAY2 ? "?" : F[a]), ME, NOW, "$fake6529");
  assert.equal(unk.each[0].state, "unknown");
  assert.equal(unk.block, false);
});

test("the waiting limits: an address that can't take one more, and this wallet's 64 across the whole batch", () => {
  const full = { [PAY2]: facts({ counts: { asSender: 0, asRecipient: 64, limit: 64, recipientLimit: 64 } }), [ME]: facts() };
  const r = B.holdsOf([{ to: PAY2, amount: E }], (a) => full[a], ME, NOW, "$fake6529");
  assert.equal(r.each[0].state, "full");
  assert.equal(r.block, true);
  // 62 waiting already: two new ones fit, three don't
  const me = facts({ counts: { asSender: 62, asRecipient: 0, limit: 64, recipientLimit: 64 } });
  const fresh = (n) => Array.from({ length: n }, (_, i) => ({ to: `0x${String(i + 1).padStart(40, "0")}`, amount: E }));
  assert.equal(B.holdsOf(fresh(2), (a) => (a === ME ? me : facts()), ME, NOW, "$fake6529").block, false);
  const over = B.holdsOf(fresh(3), (a) => (a === ME ? me : facts()), ME, NOW, "$fake6529");
  assert.equal(over.block, true);
  assert.match(over.why, /This wallet can have 64 payments waiting to be claimed, and has 62\. This batch would add 3; only 2 fit\./);
});

test("the wallet's own read (M4): when it doesn't come, a batch whose payments may wait stays unsigned", () => {
  const recipients = { [PAY2]: facts(), [PAY1]: facts({ usedChain: true }) };
  for (const me of [null, "?"]) {
    const r = B.holdsOf([{ to: PAY2, amount: E }], (a) => (a === ME ? me : recipients[a]), ME, NOW, "$fake6529");
    assert.equal(r.block, true, String(me));
    assert.match(r.why, /didn't say how many payments this wallet already has waiting to be claimed, so it can't tell whether this batch fits\. Try again in a minute\./);
  }
  // payments that all arrive at once don't need it
  assert.equal(B.holdsOf([{ to: PAY1, amount: E }], (a) => (a === ME ? "?" : recipients[a]), ME, NOW, "$fake6529").block, false);
  // an address the node didn't say counts as one that may wait: 63 waiting already, one sure and one may
  const me = facts({ counts: { asSender: 63, asRecipient: 0, limit: 64, recipientLimit: 64 } });
  const r = B.holdsOf([{ to: PAY2, amount: E }, { to: PAY3, amount: E }], (a) => (a === ME ? me : a === PAY3 ? "?" : facts()), ME, NOW, "$fake6529");
  assert.equal(r.block, true);
  assert.match(r.why, /This batch could add 2; only 1 fits\./);
});

test("who this wallet has paid before (H1): a payment of it still waiting there, or this validator's own last transfer", () => {
  const outs = [{ to: PAY1, amount: E }, { to: PAY2, amount: E }, null, { to: PAY3, amount: E }];
  const mine = facts({ yourWaitingSends: [{ pendingId: "0x" + "9".repeat(64), recipient: PAY3, amount: "1", expiresAt: NOW + DAY, sentAt: NOW, txId: null }] });
  const info = { [PAY1]: { last_sent: NOW - 3 * DAY, signed: true }, [PAY2]: { last_sent: null, signed: false } };
  const own = B.paidBefore(outs, (a) => (a === ME ? mine : undefined), (a) => info[a], ME, true);
  assert.deepEqual(own.map((x) => x && x.before), [true, false, null, true]);
  assert.match(own[0].note[1], /^You sent to this address on /);
  assert.equal(own[1].note[1], "You haven't sent to this address before.");
  assert.equal(own[3].note[1], "A payment from this wallet already waits for this address.");
  // another wallet: only what waits; the rest the page can't see
  const other = B.paidBefore(outs, (a) => (a === ME ? mine : undefined), () => { throw new Error("not read"); }, ME, false);
  assert.deepEqual(other.map((x) => x && x.before), [false, false, null, true]);
  // still reading
  assert.equal(B.paidBefore(outs, () => undefined, () => undefined, ME, true)[0].before, undefined);
});

// ---------------------------------------------------------------- the draft, checked
function typed(body, o = {}) {
  const S = B.BATCH_TYPE;
  const types = {
    EIP712Domain: [["name", "string"], ["version", "string"], ["salt", "bytes32"]].map(([name, type]) => ({ name, type })),
    BatchTransfer: [{ name: "header", type: "TxHeader" }, { name: "body", type: "BatchTransferBody" }],
    TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })),
    BatchTransferBody: S.body.map(([name, type]) => ({ name, type })),
    BatchOutput: S.structs.BatchOutput.map(([name, type]) => ({ name, type })),
  };
  const header = { ruleVersion: 18, principal: ZERO32, keyType: 1, keyId: word(ME), authRef: ZERO32, nonceLane: 0, nonce: "3", notBefore: String(NOW - 60_000), expiresAt: String(NOW + X.VALID_MS), ethRefNumber: "0", ethRefHash: ZERO32, feeMode: 3, sponsorRef: ZERO32, maxFee: "500000000000000", maxWork: "300000", tipPerRU: "0", ...(o.header || {}) };
  return { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: "BatchTransfer", types, message: { header, body } };
}
const draftOpts = (body, t, o = {}) => ({ op: "BATCH_TRANSFER", say: B.BATCH_SAY, body, principal: null, signer: ME, networkId: NET, txId: C.eip712Digest(t), maxFee: "500000000000000", now: NOW, ...o });
test("the draft is checked output by output against the rows before any wallet sees it", () => {
  const body = B.checkBatch([{ to: PAY1, amount: "10" }, { to: PAY2, amount: "5" }], opts).body;
  const good = typed(body);
  assert.deepEqual(X.checkEscrowDraft(good, draftOpts(body, good)), []);
  const with_ = (f) => { const t = JSON.parse(JSON.stringify(good)); f(t); return X.checkEscrowDraft(t, draftOpts(body, t)); };
  assert.deepEqual(with_((t) => { t.message.body.outputs[1].amount = (11n * E).toString(); }), ["the payments aren't the ones you chose"]);
  assert.deepEqual(with_((t) => { t.message.body.outputs[0].to = PAY3; }), ["the payments aren't the ones you chose"]);
  assert.deepEqual(with_((t) => { t.message.body.outputs.reverse(); }), ["the payments aren't the ones you chose"], "another order");
  assert.deepEqual(with_((t) => { t.message.body.outputs.push({ to: PAY3, amount: "1" }); }), ["the payments aren't the ones you chose"], "one more");
  assert.deepEqual(with_((t) => { t.message.body.outputs.pop(); }), ["the payments aren't the ones you chose"], "one fewer");
  assert.deepEqual(with_((t) => { t.message.body.assetId = "0x" + "11".repeat(32); }), ["the currency isn't the one you chose"]);
  assert.deepEqual(with_((t) => { t.message.body.outputs[0].memo = "x"; }), ["the payments aren't the ones you chose"], "a field the type doesn't name");
  assert.ok(with_((t) => { t.message.header.keyId = word(PAY1); }).includes("its signer isn't the connected wallet"));
  assert.ok(with_((t) => { t.message.header.tipPerRU = "1"; }).includes("it adds a tip"));
  assert.ok(with_((t) => { t.types.BatchOutput = [{ name: "to", type: "address" }]; }).includes("its BatchOutput type isn't the chain's"));
  // a sponsorship pays (mode 1): its ref, and nothing else
  const ref = "0x" + "5b".repeat(32);
  const spon = typed(body, { header: { feeMode: 1, sponsorRef: ref } });
  assert.deepEqual(X.checkEscrowDraft(spon, draftOpts(body, spon, { fee: { mode: 1, ref } })), []);
  assert.ok(X.checkEscrowDraft(spon, draftOpts(body, spon)).includes("its fee is paid by someone else"));
});

// ---------------------------------------------------------------- the Transactions page
test("the Transactions page lists it in Money, right after Send, only once the chain runs it", () => {
  const open = { ops: { ops: [{ name: "BATCH_TRANSFER" }] } };
  const money = (has, o) => T.groups("$fake6529", has, o).find((x) => x.key === "money").entries;
  assert.equal(money((p) => p === "/pay", open)[1].route, "/pay");
  assert.equal(money((p) => p === "/pay", open)[1].name, "Pay several people at once");
  assert.equal(money((p) => p === "/pay", {}).length, 1, "not before /ops lists it");
  assert.equal(money((p) => p === "/pay", { ops: { ops: [{ name: "BALANCE_TRANSFER" }] } }).length, 1, "nor where the chain doesn't run it");
  assert.equal(money(() => false, open).length, 1, "nor without its screen");
});

// ---------------------------------------------------------------- records
const ctx = { unit: "$fake6529", mine: (a) => a === ME, name: () => null };
test("records: the batch in one sentence, each recipient's row one of its payments, and each payment's claim", () => {
  const view = { id: "0x" + "77".repeat(32), kind: "0x0909", from: ME, state: "final", result: { ok: true }, block: { height: 9 },
    op: { type: "batch_transfer", asset: ASSET, outputs: [{ recipient: PAY2, amount: (5n * E).toString() }, { recipient: PAY1, amount: (1245n * E).toString() }], total: (1250n * E).toString() },
    held_outputs: [{ until: NOW + 30 * DAY, state: "waiting", at: null }, null] };
  assert.equal(R.sentence(R.txRecord(view, ctx), ctx), "You paid 2 people 1,250.00 $fake6529 in total.");
  assert.equal(R.txRecord(view, ctx).label, "Batch payment");
  const lines = R.batchPayments(view, ctx);
  assert.deepEqual(lines.map((l) => [l.who.acct, l.amount]), [[PAY2, "5.00 $fake6529"], [PAY1, "1,245.00 $fake6529"]]);
  assert.match(lines[0].held, /^Waiting to be claimed until /);
  assert.equal(lines[1].held, null, "landed at once");
  // a block's row: no op, the type's own words
  assert.equal(R.sentence(R.txRecord({ ...view, op: null }, ctx), ctx), "You paid several people at once.");
  // a recipient's row of the account's list
  const row = { id: view.id, dir: "in", counterparty: ME, amount: (120n * E).toString(), state: "final", result_recorded: true, height: 9, time: NOW, batch_of: 7 };
  const other = { ...ctx, mine: (a) => a === PAY1 };
  assert.equal(R.sentence(R.transferRecord(row, PAY1, other), other), "0x6daa…dad1 paid you 120.00 $fake6529 (one of 7 payments in one transaction).");
  // where the node doesn't know whether the batch's payments waited: said once
  assert.equal(R.txRecord({ ...view, held_unknown: true }, ctx).held, "This validator doesn't know whether any of its payments waited for a claim.");
  assert.equal(R.txRecord(view, ctx).held, null);
  // a plain transfer's row stays a transfer's
  assert.equal(R.sentence(R.transferRecord({ ...row, batch_of: undefined }, PAY1, other), other), "0x6daa…dad1 sent 120.00 $fake6529 to you.");
  // a batch of one payment is still a batch payment, as its page says
  const one = R.transferRecord({ ...row, batch_of: 1 }, PAY1, other);
  assert.equal(one.label, "Batch payment");
  assert.equal(R.sentence(one, other), "0x6daa…dad1 paid you 120.00 $fake6529 (one payment in one transaction).");
});

test("an account's Transfers list: a batch's one fee on its first row, \"–\" on the rest", async () => {
  const { actions } = await import("./fixtures.mjs");
  const Ex = await import("../assets/explorer.js");
  const FAKE = JSON.parse(readFileSync(new URL("./fakechain.json", import.meta.url), "utf8"));
  const STORY = FAKE.stories.awards, XA = STORY.explorer;
  const a = XA.account.validator.account;
  const id = "0x" + "77".repeat(32);
  const row = (to, amt) => ({ id, dir: "out", counterparty: to, amount: (amt * E).toString(), fee: "4900000000000000", max_fee: "9000000000000000", state: "final", height: 9, time: NOW, final_time: NOW, final_eta: null, safe: true, error: null, result_recorded: true, held: null, batch_of: 2 });
  const rows = [row(PAY2, 5n), row(PAY1, 10n)];
  const S = { path: `/chain/account/${a}`, search: "", chain: STORY.chain, awards: STORY.awards, chainMe: STORY.me };
  const get = (name, url, ms, ok, bad) => {
    const p = new URL(url, "http://x").pathname;
    if (p === `/api/v1/chain/account/${a}/transfers`) return ok({ transfers: JSON.parse(JSON.stringify(rows)), more: false });
    if (p === `/api/v1/chain/account/${a}`) return ok(JSON.parse(JSON.stringify(XA.account.validator)));
    if (p === "/api/v1/chain") return ok(STORY.chain);
    bad({ status: 404 });
  };
  Ex.explorerReads(S, get);
  Ex.explorerReads(S, get);
  const v = Ex.explorerPage(S, actions());
  const tr = all(v.main, "section.exsec").find((x) => /^Transfers/.test(textOf(all(x, "h2")[0])));
  const fees = all(tr, "tr").slice(1).map((r) => textOf(all(r, "td")[3]).trim());
  assert.deepEqual(fees, ["0.0049", "–"], "each payment its own row, the one fee once");
  assert.match(textOf(tr), /paid 0x0222…0002 5\.00 \$fake6529 \(one of 2 payments in one transaction\)/);
});

// ---------------------------------------------------------------- the copy
test("the copy: plain words, no codes, no banned words, no exclamation marks", () => {
  const code = BATCH_SRC.split("\n").filter((l) => !/^\s*\/\//.test(l)).join("\n");
  assert.ok(!/\b(seamlessly|effortlessly|robust|leverage|unlock|empower|elevate|journey|dive in|simply|just|easily|coming soon)\b/i.test(code));
  assert.ok(!/[a-z]!["`]/.test(code));
  // the screen never names an op code or a field to the person
  const shown = B.batchEntries(() => true, { ops: [{ name: "BATCH_TRANSFER" }] }).map((e) => `${e.name} ${e.line}`).join(" ");
  assert.ok(shown.length > 0);
  for (const w of ["0x0909", "BATCH_TRANSFER", "nonce", "principal", "output"]) assert.ok(!shown.includes(w), w);
});

// ---------------------------------------------------------------- the page
function app(S) { return { rerender() {}, go(p) { S.went = p; }, flash() {} }; }
// the paths asked since the last stubFetch
let fetched = [];
function stubFetch(answers) {
  fetched = [];
  globalThis.fetch = async (path) => {
    fetched.push(String(path));
    const key = Object.keys(answers).find((k) => String(path).startsWith(k));
    const a = key ? answers[key] : { status: 404, body: null };
    return { status: a.status, ok: a.status < 300, json: async () => a.body };
  };
}
const settle = () => new Promise((r) => setTimeout(r, 5));
const heldBody = (o = {}) => ({ data: { address: "", usedChain: false, holdsNow: true, waitingForYou: [], yourWaitingSends: [], counts: { asSender: 0, asRecipient: 0, limit: 64, recipientLimit: 64 }, minPendingAmount: E.toString(), pendingExpiryMs: String(30 * DAY), claimMaxItems: 16, ...o } });
test("before the chain runs batch payments, the screen says so and signs nothing", async () => {
  stubFetch({ "/api/v1/chain/id/ops": { status: 200, body: { data: { currencyAsset: ASSET, ops: [{ name: "BALANCE_TRANSFER" }] } } } });
  const S = { path: "/pay", session: { admin: true }, chain: { network_id: NET }, now: () => NOW / 1000 };
  const A = app(S);
  B.batchPage(S, A);
  await settle();
  const v = B.batchPage(S, A);
  assert.match(textOf(v.main), /The chain doesn't take payments to several people at once yet\./);
  assert.equal(all(v.main, "button").filter((b) => /Sign/.test(textOf(b))).length, 0);
  assert.ok(all(v.main, "a").some((a) => a.getAttribute("href") === "/transactions/send" && /^Send$/.test(textOf(a).trim())), "a way to Send");
});

const buttons = (v, re) => all(v.main, "button").filter((b) => re.test(textOf(b)));
test("the screen: each row's words, the total, the fee, the new addresses asked about, and Sign only once all is right", async () => {
  stubFetch({
    "/api/v1/chain/id/ops": { status: 200, body: { data: { currencyAsset: ASSET, ops: [{ name: "BATCH_TRANSFER", opType: 0x0909 }] } } },
    "/api/v1/chain/id/identities/by-handle/sample_payee": { status: 200, body: { data: ALICE } },
    [`/api/v1/chain/id/held/${PAY1}`]: { status: 200, body: heldBody({ usedChain: true }) },
    [`/api/v1/chain/id/held/${PAY2}`]: { status: 200, body: heldBody() },
    [`/api/v1/chain/id/held/${PAY3}`]: { status: 200, body: heldBody() },
    [`/api/v1/chain/id/held/${ME}`]: { status: 200, body: heldBody({ usedChain: true }) },
    // this validator's own wallet sent to PAY1 before, not to the others
    [`/api/v1/address/${PAY1}`]: { status: 200, body: { last_sent: NOW - 2 * DAY, signed: true, own: false } },
    "/api/v1/address/": { status: 200, body: { last_sent: null, signed: false, own: false } },
    "/api/v1/chain/account/": { status: 200, body: { available: (1000n * E).toString() } },
    "/api/v1/chain/id/sponsors/for/": { status: 200, body: { data: { identity: null, allowances: [] } } },
    "/api/v1/chain/id/draft": { status: 200, body: { data: { fee: { maxFee: "500000000000000", worst: "300000000000000" } } } },
  });
  const S = { path: "/pay", session: { admin: true }, awards: { account: ME }, chain: { network_id: NET, rule_version: 18, currency: { symbol: "$fake6529" } }, now: () => NOW / 1000, escPreMs: 0,
    esc: { wallet: { info: { name: "Rabby" }, provider: { request: async () => [] } }, account: ME, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: null } };
  const A = app(S);
  const draw = async (n = 4) => { for (let i = 0; i < n; i++) { B.batchPage(S, A); await settle(); } return B.batchPage(S, A); };
  await draw();
  S.esc.form.rows = [{ to: PAY1, amount: "10" }, { to: "@sample_payee", amount: "2.5" }, { to: PAY2, amount: "5" }];
  const first = B.batchPage(S, A);
  assert.match(textOf(first.main), /Checking that handle…/, "while the handle is read");
  let v = await draw(6);
  let words = textOf(v.main);
  assert.match(words, /Arrives at once\./);
  assert.match(words, /Goes to .*@sample_payee's wallet\./);
  assert.match(words, /You sent to this address on /);
  assert.match(words, /Waits for them to claim it until /);
  assert.match(words, /3 payments, 17\.50 \$fake6529 in all\./);
  // nothing asked on the form: Sign asks, before the wallet opens (H1)
  assert.doesNotMatch(words, /Are these the right addresses\?/);
  assert.match(words, /You pay 3 people 17\.50 \$fake6529 in all, in one transaction\. 1 arrives at once\. 2 wait to be claimed until .+, and come back to you if not\. If one can't be paid, none is, and the fee is still charged\./);
  assert.match(words, /Fee: about /);
  assert.equal(buttons(v, /Sign with Rabby/)[0].getAttribute("disabled"), null, "Sign on");
  // the table names each payment as the page has it, in the chain's order (M2)
  assert.match(textOf(v.main), /Payment 3 on this page: 5\.00 \$fake6529 to 0x0222…0002/);
  assert.match(textOf(v.main), /3 payments, below, in address order/);
  // Sign: the two new addresses in full, where Sign was, before any wallet opens
  buttons(v, /Sign with Rabby/)[0].click();
  v = B.batchPage(S, A);
  words = textOf(v.main);
  assert.match(words, /Are these the right addresses\? This wallet hasn't sent to them before\./);
  assert.equal(buttons(v, /Sign with Rabby/).length, 0, "the card stands where Sign was");
  const full = all(v.main, "p").filter((x) => x.getAttribute("data-full") !== null).map((x) => textOf(x));
  // in the page's order, each under its payment's number and amount
  assert.deepEqual(full, ["0x 3333 0000 0000 0000 0000 0000 0000 0000 0000 0003", "0x 0222 0000 0000 0000 0000 0000 0000 0000 0000 0002"]);
  const pays = all(v.main, "p").filter((x) => x.getAttribute("data-pay") !== null).map((x) => textOf(x));
  assert.deepEqual(pays, ["Payment 2 · 2.50 $fake6529", "Payment 3 · 5.00 $fake6529"]);
  // Change them: back to the form, nothing drafted
  const drafted = () => fetched.filter((x) => x === "/api/v1/chain/id/draft").length;
  const d0 = drafted();
  buttons(v, /^Change them$/)[0].click();
  v = B.batchPage(S, A);
  assert.doesNotMatch(textOf(v.main), /Are these the right addresses\?/);
  assert.equal(drafted(), d0, "nothing drafted");
  // Yes: the wallet's turn (here the node's answer isn't a draft, so it stops there)
  buttons(v, /Sign with Rabby/)[0].click();
  buttons(B.batchPage(S, A), /^Yes, sign in Rabby$/)[0].click();
  v = await draw(4);
  assert.match(S.esc.msg, /never reached Rabby: it isn't a draft\./);
  // the same payments again: Sign doesn't ask twice
  buttons(v, /Sign with Rabby/)[0].click();
  assert.doesNotMatch(textOf(B.batchPage(S, A).main), /Are these the right addresses\?/);
  await draw(4);
  // any change to the payments asks again
  S.esc.form.rows[2].amount = "6";
  v = await draw(4);
  buttons(v, /Sign with Rabby/)[0].click();
  assert.match(textOf(B.batchPage(S, A).main), /Are these the right addresses\?/);
  buttons(B.batchPage(S, A), /^Change them$/)[0].click();
  // the same address twice: its row says so, and Sign is off
  S.esc.form.rows.push({ to: PAY3, amount: "1" });
  const w = await draw(4);
  assert.match(textOf(w.main), /Payment 2 already pays 0x3333…0003\./);
  assert.notEqual(buttons(w, /Sign with Rabby/)[0].getAttribute("disabled"), null, "Sign off while a row is wrong");
  // the words people read: no account, no profile (the owner's terms)
  assert.doesNotMatch(textOf(w.main), /\baccount\b|\bprofile\b/i);
});

test("the summary (H2): a payment whose address the node didn't say is counted, never said to arrive at once", async () => {
  stubFetch({
    "/api/v1/chain/id/ops": { status: 200, body: { data: { currencyAsset: ASSET, ops: [{ name: "BATCH_TRANSFER", opType: 0x0909 }] } } },
    [`/api/v1/chain/id/held/${PAY1}`]: { status: 200, body: heldBody({ usedChain: true }) },
    [`/api/v1/chain/id/held/${PAY2}`]: { status: 503, body: null },
    [`/api/v1/chain/id/held/${ME}`]: { status: 200, body: heldBody({ usedChain: true }) },
    "/api/v1/chain/account/": { status: 200, body: { available: (1000n * E).toString() } },
    "/api/v1/chain/id/sponsors/for/": { status: 200, body: { data: { identity: null, allowances: [] } } },
    "/api/v1/chain/id/draft": { status: 200, body: { data: { fee: { maxFee: "500000000000000", worst: "300000000000000" } } } },
  });
  const S = { path: "/pay", session: { admin: true }, chain: { network_id: NET, rule_version: 18, currency: { symbol: "$fake6529" } }, now: () => NOW / 1000, escPreMs: 0,
    esc: { wallet: { info: { name: "Rabby" }, provider: { request: async () => [] } }, account: ME, phase: "idle", msg: null, req: 0, form: { rows: [{ to: PAY1, amount: "10" }, { to: PAY2, amount: "5" }] }, ask: {}, pre: null, at: "/pay" } };
  const A = app(S);
  for (let i = 0; i < 8; i++) { B.batchPage(S, A); await settle(); }
  const words = textOf(B.batchPage(S, A).main);
  assert.doesNotMatch(words, /Each arrives at once/);
  assert.match(words, /1 arrives at once\. 1 may wait to be claimed: this validator didn't say whether that address has used the 6529 chain\./);
});

test("while the wallet is open (M1): nothing on the form changes, and the table shows the draft the wallet was sent", async () => {
  stubFetch({
    "/api/v1/chain/id/ops": { status: 200, body: { data: { currencyAsset: ASSET, ops: [{ name: "BATCH_TRANSFER", opType: 0x0909 }] } } },
    "/api/v1/chain/id/held/": { status: 200, body: heldBody({ usedChain: true }) },
  });
  // the draft differs from the form, so a table drawn from the form can't pass
  const body = B.batchBody(ASSET, [{ to: PAY1, amount: 10n * E }, { to: PAY2, amount: 5n * E }]);
  const S = { path: "/pay", session: { admin: true }, chain: { network_id: NET, rule_version: 18, currency: { symbol: "$fake6529" } }, now: () => NOW / 1000,
    esc: { wallet: { info: { name: "Rabby" }, provider: { request: async () => [] } }, account: ME, phase: "signing", msg: null, req: 1, at: "/pay",
      form: { rows: [{ to: PAY1, amount: "10" }], paste: "", pasting: true, pasted: null }, ask: {}, pre: null, draft: { typedData: typed(body) } } };
  const A = app(S);
  for (let i = 0; i < 4; i++) { B.batchPage(S, A); await settle(); }
  const v = B.batchPage(S, A);
  for (const re of [/^Remove$/, /^Add a payment$/, /^Use this list$/, /^Close$/]) {
    for (const b of buttons(v, re)) assert.notEqual(b.getAttribute("disabled"), null, String(re));
  }
  // one row on the form, so no Remove; the rest are there and off
  assert.ok(buttons(v, /^Add a payment$/).length && buttons(v, /^Use this list$/).length);
  assert.notEqual(all(v.main, "textarea")[0].getAttribute("readonly"), null, "the list can't be edited");
  const words = textOf(v.main);
  assert.match(words, /2 payments, below, in address order/);
  assert.match(words, /A payment: 5\.00 \$fake6529 to 0x0222…0002/);
});

test("while the wallet is open (L1): a held read that fails doesn't take the check table away", async () => {
  stubFetch({
    "/api/v1/chain/id/ops": { status: 200, body: { data: { currencyAsset: ASSET, ops: [{ name: "BATCH_TRANSFER", opType: 0x0909 }] } } },
    "/api/v1/chain/id/held/": { status: 500, body: null },
  });
  const body = B.batchBody(ASSET, [{ to: PAY1, amount: 10n * E }, { to: PAY2, amount: 5n * E }]);
  const S = { path: "/pay", session: { admin: true }, chain: { network_id: NET, rule_version: 18, currency: { symbol: "$fake6529" } }, now: () => NOW / 1000,
    esc: { wallet: { info: { name: "Rabby" }, provider: { request: async () => [] } }, account: ME, phase: "signing", msg: null, req: 1, at: "/pay",
      form: { rows: [{ to: PAY1, amount: "10" }, { to: PAY2, amount: "5" }], paste: "", pasting: false, pasted: null }, ask: {}, pre: null, draft: { typedData: typed(body) } } };
  const A = app(S);
  for (let i = 0; i < 4; i++) { B.batchPage(S, A); await settle(); }
  const words = textOf(B.batchPage(S, A).main);
  assert.match(words, /2 payments, below, in address order/);
  assert.match(words, /Payment 2 on this page: 5\.00 \$fake6529 to 0x0222…0002/);
});

test("a pasted list (M3) replaces the payments only when every line is right, and says which aren't", async () => {
  stubFetch({ "/api/v1/chain/id/ops": { status: 200, body: { data: { currencyAsset: ASSET, ops: [{ name: "BATCH_TRANSFER", opType: 0x0909 }] } } } });
  const S = { path: "/pay", session: { admin: true }, chain: { network_id: NET, rule_version: 18, currency: { symbol: "$fake6529" } }, now: () => NOW / 1000,
    esc: { wallet: { info: { name: "Rabby" }, provider: { request: async () => [] } }, account: ME, phase: "idle", msg: null, req: 0, at: "/pay",
      form: { rows: [{ to: PAY1, amount: "10" }], paste: `${PAY2}, 5\n${PAY3}\nx`, pasting: true, pasted: null }, ask: {}, pre: null } };
  const A = app(S);
  B.batchPage(S, A);
  await settle();
  buttons(B.batchPage(S, A), /^Use this list$/)[0].click();
  const v = B.batchPage(S, A);
  assert.deepEqual(S.esc.form.rows, [{ to: PAY1, amount: "10" }], "the payments as they were");
  assert.equal(S.esc.form.pasting, true, "the list stays open");
  assert.match(textOf(v.main), /Line 2: Write an address or a handle, then its amount\. Line 3: Write an address or a handle, then its amount\. Nothing was changed\./);
  S.esc.form.paste = `${PAY2}, 5\n${PAY3}, 2`;
  buttons(B.batchPage(S, A), /^Use this list$/)[0].click();
  assert.deepEqual(S.esc.form.rows, [{ to: PAY2, amount: "5" }, { to: PAY3, amount: "2" }]);
  assert.equal(S.esc.form.pasting, false);
});

// The page's answers, with each POST's body kept: the draft returns a
// typed draft for the rows asked, the submit its txId.
function stubSign(answers, posts) {
  globalThis.fetch = async (path, init) => {
    if (init && init.method === "POST") posts.push({ path: String(path), body: JSON.parse(init.body) });
    const key = Object.keys(answers).find((k) => String(path).startsWith(k));
    const a = key ? answers[key] : { status: 404, body: null };
    const body = typeof a.body === "function" ? a.body(init && init.body ? JSON.parse(init.body) : null) : a.body;
    return { status: a.status, ok: a.status < 300, json: async () => body };
  };
}
const answersFor = (now) => ({
  "/api/v1/chain/id/ops": { status: 200, body: { data: { currencyAsset: ASSET, ruleVersion: 18, ops: [{ name: "BATCH_TRANSFER", opType: 0x0909 }] } } },
  [`/api/v1/chain/id/held/${PAY1}`]: { status: 200, body: heldBody({ usedChain: true }) },
  [`/api/v1/chain/id/held/${PAY2}`]: { status: 200, body: heldBody() },
  [`/api/v1/chain/id/held/${ME}`]: { status: 200, body: heldBody({ usedChain: true }) },
  "/api/v1/chain/account/": { status: 200, body: { available: (1000n * E).toString() } },
  "/api/v1/chain/id/sponsors/for/": { status: 200, body: { data: { identity: null, allowances: [] } } },
  // the node drafts exactly what it was asked, its window from `now`
  "/api/v1/chain/id/draft": { status: 200, body: (req) => {
    const t = typed(req.body, { header: { notBefore: String(now() - 60_000), expiresAt: String(now() + X.VALID_MS) } });
    return { data: { typedData: t, txId: C.eip712Digest(t), unsigned: "0xunsigned", fee: { maxFee: "500000000000000", worst: "300000000000000", maxWork: "300000" } } };
  } },
  "/api/v1/chain/id/submit": { status: 200, body: (req) => ({ data: { txId: "0x" + "7a".repeat(32), echo: req } }) },
});

// The moving clock guards the trap the escrow screens fell into: a body
// that held a time taken at each redraw re-keyed the fee's draft every
// time, so Sign never turned on. /pay's body holds no time, so this can't
// fail today; it fails the day someone puts one in.
test("a moving clock: the payments' draft is asked once, and Sign turns on", async () => {
  let clock = NOW;
  const posts = [];
  stubSign(answersFor(() => clock), posts);
  const S = { path: "/pay", session: { admin: true }, chain: { network_id: NET, rule_version: 18, currency: { symbol: "$fake6529" } }, now: () => { clock += 1500; return clock / 1000; }, escPreMs: 0,
    esc: { wallet: { info: { name: "Rabby" }, provider: { request: async () => [] } }, account: ME, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: null } };
  const A = app(S);
  const draw = async (n) => { for (let i = 0; i < n; i++) { B.batchPage(S, A); await settle(); } return B.batchPage(S, A); };
  await draw(3);
  S.esc.form.rows = [{ to: PAY1, amount: "10" }, { to: PAY2, amount: "5" }];
  await draw(6);
  const v = await draw(6);
  const drafts = posts.filter((x) => x.path.endsWith("/draft"));
  assert.equal(drafts.length, 1, "one draft for the fee, however the clock moves");
  assert.ok(!JSON.stringify(drafts[0].body.body).includes(String(Math.floor(clock / 1000))), "no clock value in the body");
  const sign = all(v.main, "button").find((b) => /Sign with Rabby/.test(textOf(b)));
  assert.equal(sign.getAttribute("disabled"), null, "Sign on");
});

test("end to end: Sign drafts, checks the draft against the rows, the wallet signs, and the page follows the transaction", async () => {
  let clock = NOW;
  const posts = [];
  stubSign(answersFor(() => clock), posts);
  const signed = [];
  const SIG = "0x" + "ab".repeat(64) + "1b";
  const S = { path: "/pay", session: { admin: true }, chain: { network_id: NET, rule_version: 18, currency: { symbol: "$fake6529" } }, now: () => { clock += 500; return clock / 1000; }, escPreMs: 0,
    esc: { wallet: { info: { name: "Rabby" }, provider: { request: async (r) => { signed.push(r); return SIG; } } }, account: ME, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: null } };
  const A = app(S);
  const draw = async (n) => { for (let i = 0; i < n; i++) { B.batchPage(S, A); await settle(); } return B.batchPage(S, A); };
  await draw(3);
  S.esc.form.rows = [{ to: PAY1, amount: "10" }, { to: PAY2, amount: "5" }];
  await draw(6);
  const v = await draw(4);
  // the table the wallet's request is read against: each payment's address and amount
  const words = textOf(v.main);
  assert.match(words, /Payment 2 on this page: 5\.00 \$fake6529 to 0x0222…0002/);
  assert.match(words, /Payment 1 on this page, written with 18 decimal places/);
  const sign = all(v.main, "button").find((b) => /Sign with Rabby/.test(textOf(b)));
  sign.click();
  buttons(B.batchPage(S, A), /^Yes, sign in Rabby$/)[0].click();
  for (let i = 0; i < 10 && !S.went; i++) await settle();
  assert.equal(S.went, `/chain/tx/0x${"7a".repeat(32)}`, "the page follows the transaction");
  // the wallet saw the draft the node made for exactly these rows
  assert.equal(signed.length, 1);
  assert.equal(signed[0].method, "eth_signTypedData_v4");
  const td = JSON.parse(signed[0].params[1]);
  assert.deepEqual(td.message.body.outputs, [{ to: PAY2, amount: (5n * E).toString() }, { to: PAY1, amount: (10n * E).toString() }]);
  // and the submit carried its signature
  const sub = posts.find((x) => x.path.endsWith("/submit"));
  assert.deepEqual(sub.body, { unsigned: "0xunsigned", signatures: [{ role: 0, keyType: 1, sig: I.normalizeSig(SIG) }] });
});

// A /pay page whose node drafts with `answers` (answersFor's unless
// changed) and whose wallet records each request it is asked.
function payPage(answers, clock) {
  const posts = [], signed = [];
  stubSign(answers, posts);
  const S = { path: "/pay", session: { admin: true }, chain: { network_id: NET, rule_version: 18, currency: { symbol: "$fake6529" } }, now: () => clock() / 1000, escPreMs: 0,
    esc: { wallet: { info: { name: "Rabby" }, provider: { request: async (r) => { signed.push(r); return "0x" + "ab".repeat(65); } } }, account: ME, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: null } };
  const A = app(S);
  const draw = async (n) => { for (let i = 0; i < n; i++) { B.batchPage(S, A); await settle(); } return B.batchPage(S, A); };
  return { S, A, draw, posts, signed };
}

test("Sign's card (H1): a payment changed while it is up takes it away, and Sign is back", async () => {
  const clock = () => NOW;
  const { S, A, draw, signed } = payPage(answersFor(clock), clock);
  await draw(3);
  S.esc.form.rows = [{ to: PAY1, amount: "10" }, { to: PAY2, amount: "5" }];
  let v = await draw(6);
  buttons(v, /Sign with Rabby/)[0].click();
  v = B.batchPage(S, A);
  assert.match(textOf(v.main), /Are these the right addresses\?/);
  // an amount changed on the form while the card is up
  S.esc.form.rows[1].amount = "6";
  v = await draw(4);
  assert.doesNotMatch(textOf(v.main), /Are these the right addresses\?/, "the card is gone");
  const sign = buttons(v, /Sign with Rabby/)[0];
  assert.ok(sign && sign.getAttribute("disabled") === null, "Sign is back, and on");
  assert.equal(signed.length, 0, "the wallet was never asked");
  // Sign asks again, for the payments as they are now
  sign.click();
  v = B.batchPage(S, A);
  assert.match(textOf(v.main), /Are these the right addresses\?/);
  assert.match(textOf(v.main), /Payment 2 · 6\.00 \$fake6529/);
});

test("end to end: a draft at Sign that claims more work than the fee shown never reaches the wallet", async () => {
  const clock = () => NOW;
  const answers = answersFor(clock);
  // the first draft (the fee shown) asks for the header's 300,000; the one at Sign for more
  let n = 0;
  answers["/api/v1/chain/id/draft"] = { status: 200, body: (req) => {
    n += 1;
    const work = n === 1 ? "300000" : "400000";
    const t = typed(req.body, { header: { notBefore: String(NOW - 60_000), expiresAt: String(NOW + X.VALID_MS), maxWork: work } });
    return { data: { typedData: t, txId: C.eip712Digest(t), unsigned: "0xunsigned", fee: { maxFee: "500000000000000", worst: "300000000000000", maxWork: work } } };
  } };
  const { S, A, draw, posts, signed } = payPage(answers, clock);
  await draw(3);
  S.esc.form.rows = [{ to: PAY1, amount: "10" }, { to: PAY2, amount: "5" }];
  const v = await draw(6);
  buttons(v, /Sign with Rabby/)[0].click();
  buttons(B.batchPage(S, A), /^Yes, sign in Rabby$/)[0].click();
  for (let i = 0; i < 6; i++) await settle();
  assert.ok(n >= 2, "drafted again at Sign");
  assert.equal(signed.length, 0, "the wallet never saw it");
  // the fee is worked out again before anything is signed (escrow.js signScreen)
  assert.match(S.esc.msg, /^The work this change can take went up since its fee was shown, so the fee is being worked out again\. Check it, then sign again\. Nothing was changed\.$/);
  assert.equal(posts.filter((x) => x.path.endsWith("/submit")).length, 0);
});

test("end to end: a draft for other payments never reaches the wallet", async () => {
  let clock = NOW;
  const posts = [];
  const answers = answersFor(() => clock);
  // the node drafts one payment's amount wrong
  answers["/api/v1/chain/id/draft"] = { status: 200, body: (req) => {
    const body = JSON.parse(JSON.stringify(req.body));
    body.outputs[0].amount = (6n * E).toString();
    const t = typed(body, { header: { notBefore: String(clock - 60_000), expiresAt: String(clock + X.VALID_MS) } });
    return { data: { typedData: t, txId: C.eip712Digest(t), unsigned: "0xunsigned", fee: { maxFee: "500000000000000", worst: "300000000000000", maxWork: "300000" } } };
  } };
  stubSign(answers, posts);
  const signed = [];
  const S = { path: "/pay", session: { admin: true }, chain: { network_id: NET, rule_version: 18, currency: { symbol: "$fake6529" } }, now: () => clock / 1000, escPreMs: 0,
    esc: { wallet: { info: { name: "Rabby" }, provider: { request: async (r) => { signed.push(r); return "0x" + "ab".repeat(65); } } }, account: ME, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: null } };
  const A = app(S);
  const draw = async (n) => { for (let i = 0; i < n; i++) { B.batchPage(S, A); await settle(); } return B.batchPage(S, A); };
  await draw(3);
  S.esc.form.rows = [{ to: PAY1, amount: "10" }, { to: PAY2, amount: "5" }];
  await draw(6);
  const v = await draw(4);
  const sign = all(v.main, "button").find((b) => /Sign with Rabby/.test(textOf(b)));
  sign.click();
  buttons(B.batchPage(S, A), /^Yes, sign in Rabby$/)[0].click();
  for (let i = 0; i < 6; i++) await settle();
  assert.equal(signed.length, 0, "the wallet never saw it");
  assert.match(S.esc.msg, /prepared a different change from the one you asked for, so it never reached Rabby: the payments aren't the ones you chose\. Nothing was changed\./);
  assert.equal(posts.filter((x) => x.path.endsWith("/submit")).length, 0);
});

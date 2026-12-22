// The fee sponsors' screens (assets/sponsor.js, rule version 11): who an
// allowance pays for, what for and within which limits, checked field by
// field before any draft; its body as the chain orders it; the draft
// checked against it before any wallet sees it; a wallet's sponsorships,
// one sponsorship's page, and ending one.
//
//   node --test crates/node-ui/tools/sponsor30.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";

installDom();
const SP = await import("../assets/sponsor.js");
const X = await import("../assets/escrow.js");
const C = await import("../assets/chain.js");
const T = await import("../assets/transactions.js");
const R = await import("../assets/records.js");

const src = (f) => readFileSync(new URL(f, import.meta.url), "utf8");
const ROUTES_RS = src("../src/routes.rs");
const PAGES = new Set([...ROUTES_RS.slice(ROUTES_RS.indexOf("pub const PAGES"), ROUTES_RS.indexOf("];", ROUTES_RS.indexOf("pub const PAGES"))).matchAll(/"(\/[^"]*)"/g)].map((m) => m[1]));

const E = 10n ** 18n;
const NOW = 1_800_000_000_000;
const DAY = 86_400_000;
const NET = "0x" + "4e".repeat(32);
const ASSET = "0x805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e";
const ME = "0x7a3f00000000000000000000000000000000c91e";
const W1 = "0x1111000000000000000000000000000000000001";
const W2 = "0x0222000000000000000000000000000000000002";
const P1 = "0x" + "ab".repeat(31) + "01";
const AL = "0x" + "a1".repeat(32);
const Z = "0x" + "0".repeat(64);
const word = (a) => "0x" + "0".repeat(24) + a.slice(2);
const settle = async () => { for (let i = 0; i < 4; i++) { await new Promise((r) => setTimeout(r, 1)); await new Promise((r) => setImmediate(r)); } };

const OPS = { ruleVersion: 11, currencyAsset: ASSET, ops: [0x0901, 0x0903, 0x0905, 0x0102, 0x010d, 0x010e, 0x0a01, 0x0a02, 0x0606, 0x0b01, 0x7777].map((opType) => ({ opType, name: { 0x0a01: "FEE_SPONSOR_SET", 0x0901: "BALANCE_TRANSFER" }[opType] || `OP_${opType}` })) };
const ID1 = { principalId: P1, kind: "person", status: "active", handle: "sample_one" };
const look = (o = {}) => (key) => (key in o ? o[key] : key === `id:${P1}` || key === "h:sample_one" ? ID1 : null);

// ---------------------------------------------------------------- the routes
test("routes: a wallet's sponsorships, a new one, one by its ID, and ending it", () => {
  assert.deepEqual(SP.sponsorRoute("/sponsor"), { page: "/sponsor" });
  assert.deepEqual(SP.sponsorRoute("/sponsor/new"), { page: "/sponsor/new" });
  assert.deepEqual(SP.sponsorRoute(`/sponsor/${AL.toUpperCase().replace("0X", "0x")}`), { id: AL, end: false });
  assert.deepEqual(SP.sponsorRoute(`/sponsor/${AL}/end`), { id: AL, end: true });
  for (const p of ["/sponsor/0x12", `/sponsor/${AL}/fund`, "/sponsors"]) assert.equal(SP.isSponsorPath(p), false, p);
  for (const p of ["/sponsor", "/sponsor/new"]) assert.ok(PAGES.has(p), p);
  assert.match(ROUTES_RS, /strip_prefix\("\/sponsor\/"\)/);
  assert.match(ROUTES_RS, /\["", "end"\]/);
  assert.match(src("../src/assets.rs"), /"sponsor\.js" =>/);
  assert.match(src("../../node-api/src/chain.rs"), /\n    "sponsors",\n/);
});

// ---------------------------------------------------------------- what it can pay for
test("what an allowance can pay for: what the chain runs, less what it never sponsors, in plain words", () => {
  const xs = SP.sponsorable(OPS);
  assert.deepEqual(xs.map((x) => x.code), ["0x0102", "0x0606", "0x0901", "0x0b01"]);
  assert.deepEqual(xs.map((x) => x.words), ["edit their identity", "vote on a submission", "make a transfer", "set up an escrow"]);
  assert.deepEqual(xs.map((x) => x.area), ["Identity", "Decisions", "Money", "Money"]);
  // the claims, keeping and leaving an identity, and the sponsors' own never; a type with no words never
  for (const c of ["0x0903", "0x0905", "0x010d", "0x010e", "0x0a01", "0x0a02", "0x7777"]) assert.ok(!xs.some((x) => x.code === c), c);
  assert.deepEqual(SP.sponsorable(null), []);
});

// ---------------------------------------------------------------- who it pays for
test("who it pays for: a wallet, an identity by its ID or handle, each checked", () => {
  assert.deepEqual(SP.beneficiary(W1, ME, look()), { member: { kind: 2, value: word(W1) }, words: "a wallet" });
  assert.deepEqual(SP.beneficiary(P1, ME, look()), { member: { kind: 1, value: P1 }, words: "@sample_one's identity" }); // scrub-check: allow(at-handle)
  assert.deepEqual(SP.beneficiary("@Sample_One", ME, look()).member, { kind: 1, value: P1 }); // scrub-check: allow(at-handle)
  assert.equal(SP.beneficiary(ME, ME, look()).why, "That's this wallet. It pays its own fees already.");
  assert.equal(SP.beneficiary("0x" + "0".repeat(40), ME, look()).why, "That's the zero address. Nothing signs from it.");
  assert.equal(SP.beneficiary("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD", ME, look()).why, "One letter's case is wrong. Check the address where you copied it.");
  assert.equal(SP.beneficiary("0x" + "cd".repeat(32), ME, look()).why, "No identity on the chain has that ID.");
  assert.equal(SP.beneficiary("nobody_here", ME, look()).why, "No identity has the handle nobody_here.");
  assert.equal(SP.beneficiary(P1, ME, look({ [`id:${P1}`]: undefined })).wait, true);
  assert.match(SP.beneficiary(P1, ME, look({ [`id:${P1}`]: { ...ID1, status: "merged" } })).why, /can't sign transactions now/);
  assert.equal(SP.beneficiary(P1, ME, look({ [`id:${P1}`]: { ...ID1, kind: "shared", status: "held" } })).words, "@sample_one's shared wallet"); // scrub-check: allow(at-handle)
  assert.match(SP.beneficiary("hi", ME, look()).why, /^Enter a wallet address, an identity's 64-digit ID, or a handle\.$/);
});

// ---------------------------------------------------------------- the form
const form = (o = {}) => ({ who: [{ to: W2 }, { to: "@sample_one" }, { to: W1 }], ops: new Set(["0x0901", "0x0606"]), total: "5", perAction: "0.10", perPerson: "", perDay: "", failures: true, failCap: "0.05", tips: false, days: "30", ...o }); // scrub-check: allow(at-handle)
const opts = { sponsor: ME, now: NOW, choices: ["0x0102", "0x0606", "0x0901", "0x0b01"], look: look() };

test("the form: the defaults make a body the chain takes, in its order", () => {
  const c = SP.checkSponsor(form(), opts);
  assert.equal(c.ok, true, JSON.stringify(c.problems));
  assert.deepEqual(c.body, {
    // identities (kind 1) before wallets (kind 2), each kind by its value
    beneficiaries: [{ kind: 1, value: P1 }, { kind: 2, value: word(W2) }, { kind: 2, value: word(W1) }],
    ops: [0x0606, 0x0901],
    perActionCap: (E / 10n).toString(), perBeneficiaryCap: "0", totalCap: (5n * E).toString(), perBeneficiaryDayCap: "0",
    perBeneficiaryDayFailCap: (E / 20n).toString(), flags: 1, expiresAt: String(NOW + 30 * DAY),
  });
  // failures off: flags 0 and no fail cap
  assert.deepEqual([SP.checkSponsor(form({ failures: false }), opts).body.flags, SP.checkSponsor(form({ failures: false }), opts).body.perBeneficiaryDayFailCap], [0, "0"]);
  // tips need a daily most for each person, then flags 5
  assert.equal(SP.checkSponsor(form({ tips: true }), opts).problems.perDay, "With tips paid, set a most for each person each day.");
  assert.equal(SP.checkSponsor(form({ tips: true, perDay: "0.25" }), opts).body.flags, 5);
  assert.equal(SP.checkSponsor(form({ tips: true, failures: false, perDay: "1" }), opts).problems.tips, "Tips are paid only together with failed transactions.");
  // a year at most, kept inside the chain's year from the draft's start
  assert.equal(SP.checkSponsor(form({ days: "365" }), opts).expiresAt, NOW + SP.MAX_SPONSOR_MS - 600_000);
});

test("the form: each field's own words before any draft", () => {
  const P = (o) => SP.checkSponsor(form(o), opts).problems;
  assert.equal(P({ total: "" }).total, "Enter an amount.");
  assert.equal(P({ perAction: "6" }).perAction, "At most the amount set aside.");
  assert.equal(P({ perPerson: "9" }).perPerson, "At most the amount set aside.");
  assert.equal(P({ failCap: "" }).failCap, "Set the most for failed transactions, or don't pay for them.");
  assert.equal(P({ days: "0" }).days, "Between 1 and 365 days.");
  assert.equal(P({ days: "366" }).days, "Between 1 and 365 days.");
  assert.equal(P({ ops: new Set() }).ops, "Choose at least one kind of transaction.");
  assert.equal(P({ ops: new Set(["0x0a01"]) }).ops, "Choose at least one kind of transaction.", "a kind it can't pay for is never chosen");
  assert.equal(P({ who: [{ to: W1 }, { to: W1.toUpperCase().replace("0X", "0x") }] }).who1, "Each one once.");
  assert.equal(P({ who: Array.from({ length: 9 }, (_, i) => ({ to: "0x" + String(i + 1).padStart(40, "0") })) }).who, "At most 8.");
  assert.equal(P({ who: [] }).who, "Add at least one wallet or identity to pay for.");
  // still reading an identity: no problem shown, nothing drafted
  const c = SP.checkSponsor(form({ who: [{ to: P1 }] }), { ...opts, look: look({ [`id:${P1}`]: undefined }) });
  assert.deepEqual([c.ok, c.wait], [false, true]);
});

// ---------------------------------------------------------------- the draft, checked
function typed(schema, body) {
  const bodyName = `${schema.primary}Body`;
  const types = {
    EIP712Domain: [["name", "string"], ["version", "string"], ["salt", "bytes32"]].map(([name, type]) => ({ name, type })),
    [schema.primary]: [{ name: "header", type: "TxHeader" }, { name: "body", type: bodyName }],
    TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })),
    [bodyName]: schema.body.map(([name, type]) => ({ name, type })),
    ...Object.fromEntries(Object.entries(schema.structs || {}).map(([n, f]) => [n, f.map(([name, type]) => ({ name, type }))])),
  };
  const header = { ruleVersion: 11, principal: Z, keyType: 1, keyId: word(ME), authRef: Z, nonceLane: 0, nonce: "5", notBefore: String(NOW - 60_000), expiresAt: String(NOW + X.VALID_MS), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: "500000000000000", maxWork: "87000", tipPerRU: "0" };
  return { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: schema.primary, types, message: { header, body } };
}
const checkOpts = (op, say, body, t) => ({ op, say, body, principal: null, signer: ME, networkId: NET, txId: C.eip712Digest(t), maxFee: "500000000000000", now: NOW });

test("the draft is checked field by field, the people it pays for one by one, before any wallet sees it", () => {
  const body = SP.checkSponsor(form(), opts).body;
  const good = typed(C.TX_TYPES.FEE_SPONSOR_SET, body);
  assert.deepEqual(X.checkEscrowDraft(good, checkOpts("FEE_SPONSOR_SET", SP.SET_SAY, body, good)), []);
  const with_ = (f) => { const t = JSON.parse(JSON.stringify(good)); f(t); return X.checkEscrowDraft(t, checkOpts("FEE_SPONSOR_SET", SP.SET_SAY, body, t)); };
  assert.deepEqual(with_((t) => { t.message.body.beneficiaries[1].value = word(ME); }), ["the people it pays for aren't the ones you chose"]);
  assert.deepEqual(with_((t) => { t.message.body.beneficiaries.reverse(); }), ["the people it pays for aren't the ones you chose"]);
  assert.deepEqual(with_((t) => { t.message.body.ops.push(0x0102); }), ["the kinds of transaction it pays for aren't the ones you chose"]);
  assert.deepEqual(with_((t) => { t.message.body.totalCap = "1"; }), ["the amount set aside isn't the one you chose"]);
  assert.deepEqual(with_((t) => { t.message.body.flags = 5; }), ["what it pays for failures and tips isn't the one you chose"]);
  assert.deepEqual(with_((t) => { t.types.Member[0].type = "uint16"; }), ["its Member type isn't the chain's"]);
  assert.deepEqual(with_((t) => { t.types.Extra = []; }), ["it defines other types: Extra"]);
  assert.deepEqual(with_((t) => { t.message.header.feeMode = 1; }), ["its fee is paid by someone else"]);
  // ending one: its ID
  const rb = { allowanceId: AL };
  const rt = typed(C.TX_TYPES.FEE_SPONSOR_REVOKE, rb);
  assert.deepEqual(X.checkEscrowDraft(rt, checkOpts("FEE_SPONSOR_REVOKE", SP.REVOKE_SAY, rb, rt)), []);
  assert.deepEqual(X.checkEscrowDraft(rt, checkOpts("FEE_SPONSOR_REVOKE", SP.REVOKE_SAY, { allowanceId: "0x" + "a2".repeat(32) }, rt)), ["the sponsorship it ends isn't the one you chose"]);
});

test("the draft's types are chain-tx's schema's, field by field", () => {
  const SCHEMA = src("../../chain-tx/src/schema.rs");
  assert.match(SCHEMA, /s\.insert\("Member", vec!\[\("kind", u\(8\)\), \("value", bn\(32\)\)\]\);/);
  const at = SCHEMA.indexOf('"FEE_SPONSOR_SET"');
  const row = SCHEMA.slice(at, SCHEMA.indexOf("Form::Envelope", at));
  if (!row.includes('"perBeneficiaryCap"')) return; // a tree before the sponsors' code: P40's old body
  assert.deepEqual([...row.matchAll(/\("([a-zA-Z]+)", /g)].map((m) => m[1]), C.TX_TYPES.FEE_SPONSOR_SET.body.map(([n]) => n));
});

// ---------------------------------------------------------------- reads, entries, records, copy
const allowance = (o = {}) => ({ allowanceId: AL, sponsor: ME, beneficiaries: [{ kind: "identity", value: P1 }, { kind: "address", value: word(W1) }], ops: [{ code: "0x0901", name: "BALANCE_TRANSFER" }],
  perActionCap: (E / 10n).toString(), perBeneficiaryCap: "0", totalCap: (5n * E).toString(), perBeneficiaryDayCap: (E / 4n).toString(), perBeneficiaryDayFailCap: (E / 20n).toString(),
  flags: 1, expiresAt: String(NOW + 20 * DAY), left: (5n * E / 2n).toString(), uses: [{ slot: 0, spent: (E / 100n).toString(), daySpent: "0", dayFailures: 0 }], ...o });

test("a sponsorship as the node gives it: its shape checked", () => {
  const a = SP.allowanceOf(allowance());
  assert.equal(a.allowanceId, AL);
  assert.deepEqual(a.who, [{ kind: "identity", value: P1 }, { kind: "address", value: word(W1) }]);
  assert.deepEqual(a.ops, ["0x0901"]);
  assert.equal(SP.allowanceOf(allowance({ left: 5 })), null, "an amount as a number");
  assert.equal(SP.allowanceOf(allowance({ beneficiaries: [{ kind: "group", value: P1 }] })), null);
  assert.equal(SP.allowanceOf(null), null);
});

test("the Transactions page lists the fee sponsors' screens in Money, and records name both in plain words", () => {
  const ops = { ops: [{ name: "FEE_SPONSOR_SET" }, { name: "FEE_SPONSOR_REVOKE" }] };
  const money = T.groups("$fake6529", undefined, { ops }).find((g) => g.key === "money");
  const es = money.entries.filter((e) => e.route.startsWith("/sponsor"));
  assert.deepEqual(es.map((e) => [e.route, e.name]), [["/sponsor/new", "Pay others' fees"], ["/sponsor", "Your sponsorships"]]);
  for (const e of es) assert.ok(/\bsigns\b/.test(e.line) && e.line.length <= 110, e.line);
  const ctx = { unit: "$fake6529", mine: () => false, name: () => null };
  const t = (kind) => ({ kind, from: ME, to: null, amount: null, asset: null, own: null, state: "final", block: { height: 9 }, result: { ok: true } });
  assert.equal(R.sentence(R.txRecord(t("0x0a01"), ctx), ctx), "0x7a3f…c91e set which fees to pay for others.");
  assert.equal(R.sentence(R.txRecord(t("0x0a02"), ctx), ctx), "0x7a3f…c91e stopped paying fees for others.");
  assert.equal(R.askWords("0x0102"), "edit their identity");
  // a rating with proxy TDH, as an allowance lists it: they hold it
  assert.equal(R.askWords("0x0804"), "give a rating with proxy TDH they hold");
  assert.equal(R.askWords("0x010e"), null, "words that need the transaction itself");
});

test("the copy: plain words, no codes, no banned words, no exclamation marks", () => {
  const code = src("../assets/sponsor.js").split("\n").filter((l) => !/^\s*\/\//.test(l)).join("\n");
  assert.ok(!/\b(seamlessly|effortlessly|robust|leverage|unlock|empower|elevate|journey|dive in|simply|just|easily|coming soon)\b/i.test(code));
  assert.ok(!/[a-z]!["`]/.test(code));
  const shown = [...code.matchAll(/"([A-Z][^"]{12,})"|`([A-Z][^`]{12,})`/g)].map((m) => m[1] || m[2]);
  for (const w of shown) assert.ok(!/\b(principal|nonce|allowance|beneficiar|SPONSOR_|0x0)/i.test(w), w);
});

// ---------------------------------------------------------------- the pages
function mm() {
  const w = { calls: [] };
  w.provider = { request: async ({ method }) => { w.calls.push(method); if (method === "eth_requestAccounts") return [ME]; return "0x" + "11".repeat(32) + "22".repeat(32) + "1b"; } };
  w.info = { name: "MetaMask", uuid: "mm" };
  return w;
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
const actions = () => { const A = { went: null, rerender() {}, go(p) { A.went = p; }, flash() {} }; return A; };
const pageState = (path, o = {}) => ({ path, session: { admin: true }, now: () => NOW / 1000, escPreMs: 0, chain: { rule_version: 11, network_id: NET, currency: { symbol: "$fake6529" } }, esc: { wallet: mm(), account: ME, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: null }, ...o });
const draftOf = (b) => { const schema = b.opType === "FEE_SPONSOR_SET" ? C.TX_TYPES.FEE_SPONSOR_SET : C.TX_TYPES.FEE_SPONSOR_REVOKE; const t = typed(schema, b.body); return [200, { data: { typedData: t, txId: C.eip712Digest(t), unsigned: "0x01", fee: { maxFee: "500000000000000", worst: "400000000000000", maxWork: "87000" } } }]; };
const draw = async (S, A, n = 3) => { let v; for (let i = 0; i < n; i++) { v = SP.sponsorPage(S, A); await settle(); } return SP.sponsorPage(S, A); };

test("before the chain runs fee sponsors, its screens say so and sign nothing", async () => {
  serve({ "/api/v1/chain/id/ops": () => [200, { data: { ...OPS, ops: [{ opType: 0x0901, name: "BALANCE_TRANSFER" }] } }] });
  const S = pageState("/sponsor/new");
  const v = await draw(S, actions());
  assert.match(textOf(v.main), /The chain doesn't run fee sponsors yet, so nothing can be signed here\./);
  assert.equal(all(v.main, "button").filter((b) => /Sign/.test(textOf(b))).length, 0);
});

test("a new sponsorship: the form, what will happen, the fee, and the draft exactly as asked", async () => {
  serve({
    "/api/v1/chain/id/ops": () => [200, { data: OPS }],
    "/api/v1/chain/id/identities/by-handle/sample_one": () => [200, { data: ID1 }],
    [`/api/v1/chain/account/${ME}`]: () => [200, { available: (100n * E).toString() }],
    "/api/v1/chain/id/draft": draftOf,
    "/api/v1/chain/id/submit": () => [200, { data: { txId: "0x" + "77".repeat(32) } }],
  });
  // a clock that moves 3 ms a read, as the app's does (H1)
  let tick = 0;
  const S = pageState("/sponsor/new", { now: () => (NOW + 3 * tick++) / 1000 });
  const A = actions();
  await draw(S, A, 1);
  Object.assign(S.esc.form, { who: [{ to: W2 }, { to: "@sample_one" }], total: "5" }); // scrub-check: allow(at-handle)
  const v = await draw(S, A);
  const words = textOf(v.main);
  assert.match(words, /Pay others' fees\./);
  assert.match(words, /You pay their fees only: nobody you list can move your money\./);
  assert.match(words, /@sample_one's identity/);
  assert.match(words, /make a transfer/);
  assert.match(words, /A failed transaction still costs its fee\./);
  assert.match(words, /5\.00 \$fake6529 leaves this wallet now to pay the fees of 2 wallets and identities, up to 0\.10 \$fake6529 a transaction, until .+\./);
  assert.match(words, /Fee: about 0\.00040 \$fake6529, at most 0\.00050\. Paid by this wallet/);
  // the check table (M3): each beneficiary, each kind of
  // transaction and every cap, in the order the wallet lists the body
  const body = all(all(all(v.main, "table.idchecktab")[0], "tbody")[0], "tr");
  const rows = body.map((r) => [textOf(all(r, ".idfield")[0]), textOf(all(r, "td")[0]), textOf(all(r, "td")[1])]);
  assert.deepEqual(rows.map((r) => r[0]).slice(0, 14), ["beneficiaries", "kind", "value", "kind", "value", "ops", "ops", "perActionCap", "perBeneficiaryCap", "totalCap", "perBeneficiaryDayCap", "perBeneficiaryDayFailCap", "flags", "expiresAt"]);
  const at = (i) => `${rows[i][1]} | ${rows[i][2]}`;
  assert.equal(rows[0][2], "the 2 wallets and identities you listed, each below");
  assert.match(at(1), /^kind 1 \| an identity$/);
  assert.match(at(2), new RegExp(`^value ends ${P1.slice(-8)} \\| @sample_one's identity$`)); // scrub-check: allow(at-handle)
  assert.match(at(3), /^kind 2 \| a wallet$/);
  assert.match(at(4), new RegExp(`^value ends ${W2.slice(-8).toLowerCase()} \\| the wallet ${W2.slice(0, 6).toLowerCase()}…${W2.slice(-4).toLowerCase()}$`));
  assert.equal(at(5), "ops | the 1 kind of transaction you chose, below as its number");
  assert.equal(at(6), "ops 2305 | when they make a transfer");
  assert.equal(at(7), "perActionCap 100000000000000000 | 0.10 $fake6529 for one transaction");
  assert.equal(at(8), "perBeneficiaryCap 0 | 0: no most for each person");
  assert.equal(at(9), "totalCap 5000000000000000000 | 5.00 $fake6529 set aside");
  assert.equal(at(10), "perBeneficiaryDayCap 0 | 0: no most for each person each day");
  assert.equal(at(11), "perBeneficiaryDayFailCap 50000000000000000 | 0.05 $fake6529 of failed transactions for each person each day");
  assert.equal(at(12), "flags 1 | failed transactions paid");
  const sign = all(v.main, "button").find((b) => /^Sign with MetaMask$/.test(textOf(b)));
  assert.ok(sign && sign.getAttribute("disabled") === null, "Sign is on");
  sign.click();
  await settle();
  const d = sent.filter(([p]) => p === "/api/v1/chain/id/draft").map(([, b]) => b).pop();
  assert.equal(d.opType, "FEE_SPONSOR_SET");
  assert.equal(d.principal, null);
  assert.deepEqual(d.body.beneficiaries, [{ kind: 1, value: P1 }, { kind: 2, value: word(W2) }]);
  assert.deepEqual(d.body.ops, [0x0901]);
  assert.equal(d.body.flags, 1);
  assert.equal(S.esc.wallet.calls.filter((c) => c === "eth_signTypedData_v4").length, 1);
  assert.equal(A.went, `/chain/tx/0x${"77".repeat(32)}`);
});

test("a wallet's sponsorships, one sponsorship's page, and ending it from the wallet that set it up", async () => {
  serve({
    "/api/v1/chain/id/ops": () => [200, { data: OPS }],
    [`/api/v1/chain/id/sponsors/by-sponsor/${ME}`]: () => [200, { data: [allowance()] }],
    [`/api/v1/chain/id/sponsors/${AL}`]: () => [200, { data: allowance() }],
    [`/api/v1/chain/id/identities/${P1}`]: () => [200, { data: ID1 }],
    [`/api/v1/chain/account/${ME}`]: () => [200, { available: (100n * E).toString() }],
    "/api/v1/chain/id/draft": draftOf,
    "/api/v1/chain/id/submit": () => [200, { data: { txId: "0x" + "78".repeat(32) } }],
  });
  const A = actions();
  let S = pageState("/sponsor");
  let v = await draw(S, A);
  assert.match(textOf(v.main), /2\.50 of 5\.00 \$fake6529 left/);
  assert.match(textOf(v.main), /2 wallets and identities, 1 kind of transaction\. Ends /);
  assert.ok(all(v.main, "a").some((a) => a.getAttribute("href") === `/sponsor/${AL}`));
  S.path = `/sponsor/${AL}`;
  v = await draw(S, A);
  let words = textOf(v.main);
  assert.match(words, /2\.50 of 5\.00 \$fake6529 left\. It pays until /);
  assert.match(words, /Pays for @sample_one ?, 0x1111…0001/); // scrub-check: allow(at-handle)
  assert.match(words, /When they make a transfer/);
  assert.match(words, /Most for each person No limit/);
  assert.match(words, /Failed transactions Paid, up to 0\.05 \$fake6529 a day for each person; after 3 in a day it stops for them until midnight UTC/);
  assert.ok(all(v.main, "a").some((a) => a.getAttribute("href") === `/sponsor/${AL}/end`), "the sponsor's wallet can end it");
  // ending it: another wallet can't
  S.path = `/sponsor/${AL}/end`;
  S.esc.account = W1;
  v = await draw(S, A);
  assert.match(textOf(v.main), /Only the wallet that set it up can end it\. Connect 0x7a3f…c91e\./);
  // the sponsor's wallet: what comes back, then the draft of its ID
  S.esc.account = ME;
  v = await draw(S, A);
  words = textOf(v.main);
  assert.match(words, /2\.50 \$fake6529 comes back to this wallet at once, and it pays no more fees\. Fees it already paid stay paid\./);
  all(v.main, "button").find((b) => /^Sign with MetaMask$/.test(textOf(b))).click();
  await settle();
  const d = sent.filter(([p]) => p === "/api/v1/chain/id/draft").map(([, b]) => b).pop();
  assert.deepEqual(d, { opType: "FEE_SPONSOR_REVOKE", principal: null, signer: ME, body: { allowanceId: AL } });
  assert.equal(A.went, `/chain/tx/0x${"78".repeat(32)}`);
  // a node that doesn't list sponsorships yet
  serve({ "/api/v1/chain/id/ops": () => [200, { data: OPS }] });
  S = pageState("/sponsor");
  v = await draw(S, A);
  assert.match(textOf(v.main), /This validator doesn't list sponsorships yet\./);
});

test("records: who paid a fee a sponsor paid (fee_paid_by), never guessed where the node doesn't know", () => {
  const ctx = { unit: "$fake6529", mine: () => false, name: () => null };
  const t = (extra) => ({ kind: "0x0101", from: W1, to: null, amount: null, asset: null, own: null, state: "final", fee: "3000000000000000", block: { height: 9 }, result: { ok: true }, ...extra });
  const one = R.txRecord(t({ fee_paid_by: { mode: 1, sponsor: ME, allowance_id: AL } }), ctx);
  assert.equal(one.fee.by.who[0].acct, ME);
  assert.equal(one.fee.by.words, "From a sponsorship it set up.");
  assert.equal(one.fee.by.allowance, AL);
  const two = R.txRecord(t({ fee_paid_by: { mode: 2, sponsor: ME, allowance_id: null } }), ctx);
  assert.equal(two.fee.by.words, "It signed for this transaction's fee.");
  assert.equal(R.txRecord(t({ fee_paid_by: null }), ctx).fee.by, undefined, "the sender's side paid");
  assert.equal(R.txRecord(t({}), ctx).fee.by, undefined, "the node doesn't know");
  // a /transfers row passes it on, and leaves it out where the row does
  const row = { id: "0x" + "77".repeat(32), dir: "out", counterparty: W2, amount: E.toString(), fee: "3000000000000000", max_fee: "6000000000000000", state: "final", height: 9, time: NOW };
  assert.equal(R.transferRecord({ ...row, fee_paid_by: { mode: 1, sponsor: ME, allowance_id: AL } }, W1, ctx).fee.by.who[0].acct, ME);
  assert.equal(R.transferRecord(row, W1, ctx).fee.by, undefined);
});

test("a wallet's sponsorships as the node pages them: older ones further back, and a note where its records start late", async () => {
  assert.deepEqual(SP.pageOf({ data: { sponsor: ME, allowances: [], complete: false, asOf: {} }, next: "c1" }), { list: [], complete: false, next: "c1" });
  assert.equal(SP.pageOf({ data: { allowances: [{ nope: 1 }] } }), "?");
  const older = { ...allowance(), allowanceId: "0x" + "a2".repeat(32) };
  serve({
    "/api/v1/chain/id/ops": () => [200, { data: OPS }],
    [`/api/v1/chain/id/sponsors/by-sponsor/${ME}?after=c1`]: () => [200, { data: { sponsor: ME, allowances: [older], complete: true, asOf: {} }, next: null }],
    [`/api/v1/chain/id/sponsors/by-sponsor/${ME}`]: () => [200, { data: { sponsor: ME, allowances: [], complete: false, asOf: {} }, next: "c1" }],
  });
  const S = pageState("/sponsor");
  const A = actions();
  let v = await draw(S, A);
  assert.match(textOf(v.main), /No sponsorship of 0x7a3f…c91e among its latest transactions\./);
  assert.match(textOf(v.main), /an older one may be missing here\./);
  all(v.main, "button").find((b) => /^Look further back$/.test(textOf(b))).click();
  v = await draw(S, A);
  assert.ok(all(v.main, "a").some((a) => a.getAttribute("href") === `/sponsor/0x${"a2".repeat(32)}`), "the older page's sponsorship");
  assert.ok(!all(v.main, "button").some((b) => /Look further back/.test(textOf(b))), "no page after the last");
});

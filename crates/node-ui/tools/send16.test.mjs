// rc.16, Send (assets/send.js): the form's checks as the holder types, the
// draft checked against what the page showed before any wallet sees it,
// the wallet's answers, what happens when the node doesn't answer after
// the wallet signed, and each state after signing. The node's answers are
// API-SAMPLES.md's shapes (sections 1, 5, 6, 7).
//
//   node --test crates/node-ui/tools/send16.test.mjs

import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all, clearNonces } from "./dom.mjs";

const { tab } = installDom();
const X = await import("../assets/send.js");
const C = await import("../assets/chain.js");
const G = await import("../assets/pending.js");
// Each test its own tab: a transfer one test sent is kept with its number
// while it is on its way, and a later draft on that number is refused.
// A transfer this tab sent earlier, still on its way, on the drafts' number
// 3: the only kind a draft may say it takes the place of (the whole draft check).
// Each state() made after it starts with it in its memory (S.gateSent), as
// pending.js noteSent keeps it, so it holds where storage is off too.
let here = {};
const sentHere = (txId, nonce = "3") => { here[txId] = { op: "SEND", at: Date.now() - 60000, until: Date.now() + 3000000, space: G.nonceSpace({ principal: null, signer: ME, lane: 0 }), nonce }; };
beforeEach(() => { tab.clear(); clearNonces(); here = {}; });

const E = 10n ** 18n;
const NET = "0x" + "4e".repeat(32);
const ASSET = "0x805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e";
const ME = "0x7a3f00000000000000000000000000000000c91e";
const OTHER = "0x3d70000000000000000000000000000000011af0";
const TO = "0x91c2000000000000000000000000000000004b2e";
const Z = "0x" + "0".repeat(64);
const NOW = 1797000000000;
const settle = async () => { for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); };

// GET /chain (section 1), as the sample gives it, with this test's network and asset
// GET /chain's base fees: a transfer's most, 0.568, well inside what they
// allow for its work and size (the whole draft check refuses a fee limit far
// above them, and fails closed without them or without a rule version)
const BASE_FEES = [{ resource: 0, kind: "ru", per_unit: "1000000000000" }, { resource: 1, kind: "bytes", per_unit: "100000000000" }];
const chain = (o = {}) => ({ state: "live", reason: null, proposes: true, proposes_why: null, start_day: 20774, network_id: NET, registry_domain: "0x" + "ab".repeat(32), head: { height: 4710, slot: 4721, time: NOW }, rule_version: 1, currency: { symbol: "$fake6529", asset_id: ASSET, decimals: 18, test: true }, switch: null, rules: { vest_divisor: 91, vest_dust: E.toString() }, fees: { base: BASE_FEES, transfer_estimate: "284000000000000000", transfer_most: "568000000000000000" }, ...o });
// the one sentence for a draft that isn't what was asked
const SENTENCE = "Your validator prepared something other than what you asked for. Nothing was signed.";
const awards = () => ({ account: ME, kind: "address", role: "signer", spendable: "21620810000000000000000", vesting: "247518650000000000000000" });
function wallet(sign = () => "0x" + "ab".repeat(65)) {
  const w = { calls: [] };
  w.provider = { request: async ({ method, params }) => { w.calls.push(method); if (method === "eth_requestAccounts") return [ME]; return sign(params); } };
  w.info = { name: "MetaMask", uuid: "mm" };
  return w;
}
function state(o = {}) {
  return { gateSent: { ...here }, session: { admin: true, mode: "node", network: o.network || "devnet" }, chain: chain(o.chain), awards: awards(), send: { wallet: o.wallet || wallet(), account: o.account || ME, phase: o.phase || "idle", to: o.to || "", amt: o.amt || "", addr: o.addr || {}, msg: null, req: 0, mostSeen: null, checked: o.checked || null } };
}
const actions = () => { const A = { went: null, rerender() {}, go(p) { A.went = p; }, flash() {} }; return A; };
const view = (S, id = null) => textOf(X.sendPage(S, actions(), id).main);
const pressSign = (S, A = actions()) => { [...all(X.sendPage(S, A, null).main, "button")].find((b) => /Sign in MetaMask/.test(textOf(b))).click(); return A; };

// POST /transfers/draft (section 6), as the sample gives it
function draft(change = (x) => x, fee = { estimate: "284000000000000000", most: "568000000000000000" }) {
  const now = Date.now();
  const t = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: "BalanceTransfer",
    types: { EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }], BalanceTransfer: [{ name: "header", type: "TxHeader" }, { name: "body", type: "BalanceTransferBody" }], TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })), BalanceTransferBody: C.TRANSFER_BODY.map(([name, type]) => ({ name, type })) },
    message: { header: { ruleVersion: 1, principal: Z, keyType: 1, keyId: C.addressWord(ME), authRef: Z, nonceLane: 0, nonce: "3", notBefore: String(now - 60000), expiresAt: String(now + 3600000), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: "568000000000000000", maxWork: "143200", tipPerRU: "0" },
      body: { assetId: ASSET, amount: (10000n * E).toString(), recipientKind: 2, recipient: C.addressWord(TO), memo: Z } } };
  change(t);
  // tx_id is the EIP-712 digest the wallet signs (P28 7.2; API-SAMPLES section 6)
  return { draft_id: "d-01JC9R6K", typed_data: t, tx_id: C.eip712Digest(t), fee, expires: now + 3600000 };
}
let sent = [];
let reply = {};
globalThis.fetch = async (path, o = {}) => {
  sent.push([path, o.body ? JSON.parse(o.body) : null]);
  const r = reply[path.replace(/\/0x[0-9a-fA-F]+$/, "/<a>")];
  if (r && r.throws) throw new TypeError("Failed to fetch");
  const [status, body] = r ? r() : [404, {}];
  return { ok: status < 400, status, json: async () => body };
};

test("the form checks the address and the amount as the holder types", () => {
  const m = (o) => X.sendModel(state(o));
  assert.deepEqual(m({ to: "0x12" }).toNote, ["bad", "An address is 0x and 40 characters, digits and a to f."]);
  assert.deepEqual(m({ to: ME }).toNote, ["bad", "That's the address you're sending from."]);
  assert.equal(m({ to: "0x" + "0".repeat(40) }).toNote[0], "bad", "the zero address");
  // EIP-55: one letter in the wrong case is a typo
  assert.equal(m({ to: "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed" }).toOk, true);
  assert.deepEqual(m({ to: "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD" }).toNote, ["bad", "One letter's case is wrong. Check the address where you copied it."]);
  assert.deepEqual(m({ to: TO, addr: { [TO]: { own: false, last_sent: NOW - 2 * 86400000, signed: true } } }).toNote[0], "ok");
  assert.match(m({ to: TO, addr: { [TO]: { own: false, last_sent: null, signed: false } } }).toNote[1], /If it's a contract wallet, it can't send this on\./);
  assert.equal(m({ to: TO, addr: { [TO]: { own: false, last_sent: null, signed: true } } }).toNote[1], "You haven't sent to this address before.");
  assert.match(m({ to: TO, amt: "21,620.81" }).amtNote, /This needs 21,621\.38 with the fee at its highest\./);
  assert.equal(m({ to: TO, amt: "10,000" }).ready, true);
});

test("the ready form: the cost as about and at most, and the check card in both places", () => {
  const S = state({ to: TO, amt: "10000", addr: { [TO]: { own: false, last_sent: null, signed: true } } });
  const v = X.sendPage(S, actions(), null);
  const t = textOf(v.main);
  assert.match(t, /A transfer can't be undone, and it's final in about 10 minutes\./);
  assert.match(t, /Fee About 0\.28, at most 0\.57/);
  assert.match(t, /You pay About 10,000\.28/, "rounded as the fee is: 10,000.00 and about 0.28");
  assert.match(t, /In this wallet after About 11,620\.52/);
  // what the wallet holds is its balance, by the Amount field too (15 Nov)
  assert.match(t, /Amount In this wallet 21,620\.81/);
  assert.doesNotMatch(t, /\bavailable\b/i, "one word on the form: Balance");
  assert.match(t, /recipient ends in 00004b2e/);
  for (const slot of ["phone-only", "wide-only"]) {
    const box = [...all(v.main, "div")].find((d) => (d.getAttribute("class") || "").split(" ").includes(slot));
    assert.equal([...all(box, ".checkcard")].length, 1, `${slot} holds one check card`);
  }
  const grid = [...all(v.main, "div")].find((d) => (d.getAttribute("class") || "").split(" ").includes("sendgrid"));
  assert.deepEqual([...grid.children].map((c) => c.getAttribute("class")), ["sghead", "side", "sgbody"], "on a phone the wallet comes before the form");
});

test("the most shown rounds up, never below what the wallet signs", () => {
  for (const [most, shown] of [["354800000000000000", "0.36"], ["350000000000000000", "0.35"]]) {
    const S = state({ to: TO, amt: "10000", chain: { fees: { base: BASE_FEES, transfer_estimate: "280000000000000000", transfer_most: most } } });
    const t = view(S);
    assert.ok(t.includes(`Fee About 0.28, at most ${shown}`), `${most}: ${t.slice(t.indexOf("Fee"), t.indexOf("Fee") + 40)}`);
  }
});

test("the card shows the exact number the wallet prints, decimals and all", () => {
  const card = (amt) => {
    const S = state({ to: TO, amt, addr: { [TO]: { own: false, last_sent: null, signed: true } } });
    return textOf([...all(X.sendPage(S, actions(), null).main, ".checkcard")][0]);
  };
  assert.match(card("12.5"), /amount reads: 12 ?500000000000000000.*That's 12\.5 \$fake6529, written with all 18 of its decimal places\./);
  assert.match(card("0.5"), /amount reads: ?500000000000000000.*That's 0\.5 \$fake6529/);
  assert.match(card("0.000000000000000001"), /amount reads: ?1 ?That's 0\.000000000000000001 \$fake6529/);
  assert.match(card("10000"), /amount reads: 10000 ?000000000000000000/);
});

test("while the wallet is open, the card shows the checked draft and the fields are locked", () => {
  const S = state({ to: TO, amt: "10000", phase: "signing", checked: { amount: 10000n * E, to: TO } });
  const v = X.sendPage(S, actions(), null);
  assert.equal([...all(v.main, ".checkcard")].length, 2, "the card stays");
  for (const f of [...all(v.main, "textarea"), ...all(v.main, "input")]) assert.ok(f.getAttribute("disabled") !== null, `${f.getAttribute("id")} is locked`);
  assert.match(textOf(v.main), /Waiting for MetaMask/);
  // the waiting card in each slot: first on a phone, under the form when wide
  const slots = [".waitfirst", ".wide-only"].map((c) => [...all(v.main, c)].find((d) => all(d, ".waitcard").length));
  assert.ok(slots.every(Boolean), "a phone and a wide window each have the waiting card, with Cancel");
  for (const d of slots) assert.match(textOf(d), /Cancel/);
});

test("once the draft is back, the most shown is the draft's own maxFee, on the card and the fee line", async () => {
  // a draft whose limit is below the chain's figure (0.568 here)
  let release;
  reply = { "/api/v1/transfers/draft": () => [200, draft((t) => { t.message.header.maxFee = "355000000000000000"; })] };
  const w = wallet(() => new Promise((r) => { release = r; }));
  const S = state({ wallet: w, to: TO, amt: "10000" });
  pressSign(S);
  await settle();
  assert.equal(S.send.phase, "signing");
  const t = view(S);
  assert.match(t, /Fee About 0\.28, at most 0\.355(?!\d)/, "once the draft is back, the signed limit exactly, one figure on the line and the card");
  assert.match(t, /The most it can cost is 0\.355 \$fake6529, and it should cost about 0\.28\. Your wallet shows the most as ?maxFee ?, written with all 18 of its decimal places\./, "the card's limit exactly as the wallet signs it, the expected fee beside it, and the wallet's own label for the limit");
  assert.match(t, /You pay for the work the transfer uses, at the fee when a block takes it: about 0\.28 now\. "At most" is the limit you sign\. It is set high so the transfer still goes through if fees climb for a few minutes first\. You never pay more than the limit\./);
  release("0x" + "ab".repeat(65));
  await settle();
});

test("fees that rose past the signed most: refused before a block, in plain words, and nothing paid", () => {
  const words = "Fees rose past the most you signed for. Nothing was sent. Sign again for the new fee.";
  const S = state();
  S.sendTx = { "0xa3d90b": { id: "0xa3d90b", dir: "out", counterparty: TO, amount: (10000n * E).toString(), fee: null, max_fee: "355000000000000000", state: "refused", height: null, time: NOW, final_time: null, final_eta: null, error: { code: "0x0305", detail: 13, words } } };
  const t = view(S, "0xa3d90b");
  assert.match(t, /Nothing was sent\./);
  assert.ok(t.includes(words));
  assert.match(t, /No fee was paid/);
});

test("waiting, but dropped by the validator's queue: the page says so plainly, and offers to send it again", () => {
  // GET /transfers/<id>: the node keeps it waiting until the chain's time
  // ends it, with why its queue let it go (chain-api's say_left)
  const row = (error) => ({ id: "0xa3d90b", dir: "out", counterparty: TO, amount: (10000n * E).toString(), fee: null, max_fee: "568000000000000000", state: "waiting_for_block", height: null, time: NOW, final_time: null, final_eta: null, error });
  const at = (error) => { const S = state(); S.sendTx = { "0xa3d90b": row(error) }; return view(S, "0xa3d90b"); };
  const priced = at({ code: "0x0305", detail: 0x010d0000, words: "Fees rose past the most it was signed for before a block took it." });
  assert.match(priced, /This transfer was dropped\. ?Fees rose past the most it was signed for before a block took it\./);
  assert.match(priced, /No fee was paid, and your \$fake6529 didn't move\./);
  assert.match(priced, /Send again/);
  assert.doesNotMatch(priced, /waiting for a block|on its way/i, "never waiting");
  const expired = at({ code: "0x0303", detail: 0, words: "No block took it within its hour." });
  assert.match(expired, /This transfer expired\. ?No block took it within its hour\./);
  assert.doesNotMatch(expired, /waiting for a block/i);
  // with no words it is waiting, as before
  assert.match(at(null), /It's waiting for a block, which usually takes under a minute\./);
});

test("a draft that is exactly the transfer goes to the wallet, and the signed one to the node", async () => {
  sent = [];
  const d = draft();
  reply = { "/api/v1/transfers/draft": () => [200, d], "/api/v1/transfers": () => [200, { id: d.tx_id }], "/api/v1/address/<a>": () => [200, { own: false, last_sent: null, signed: true }] };
  const w = wallet();
  const A = pressSign(state({ wallet: w, to: TO, amt: "10000" }));
  await settle();
  assert.deepEqual(w.calls, ["eth_signTypedData_v4"]);
  assert.deepEqual(sent.find(([p]) => p === "/api/v1/transfers")[1], { draft_id: "d-01JC9R6K", signature: "0x" + "ab".repeat(65) });
  assert.equal(A.went, `/awards/send/${d.tx_id}`);
});

test("a fee limit above what the page showed never reaches the wallet; the new one shows first", async () => {
  // maxFee 50 with the draft's own fee.most saying 50: the page compares with its own 0.57
  const big = (50n * E).toString();
  reply = { "/api/v1/transfers/draft": () => [200, draft((t) => { t.message.header.maxFee = big; }, { estimate: big, most: big })] };
  const w = wallet();
  const S = state({ wallet: w, to: TO, amt: "10000" });
  pressSign(S);
  await settle();
  assert.deepEqual(w.calls, [], "the wallet was never asked");
  assert.match(S.send.msg, /Fees went up while you filled this in\. The fee can now be as much as 50\.00\. Check it, then sign again\./);
  assert.equal(S.send.mostSeen, 50n * E, "the page now shows the new highest fee");
  // a draft whose fee.most agrees with the page but whose maxFee is above it
  reply = { "/api/v1/transfers/draft": () => [200, draft((t) => { t.message.header.maxFee = big; })] };
  const w2 = wallet();
  const S2 = state({ wallet: w2, to: TO, amt: "10000" });
  pressSign(S2);
  await settle();
  assert.deepEqual(w2.calls, []);
  assert.equal(S2.send.msg, SENTENCE, "one sentence, the reason under Details");
});

test("a draft that isn't the transfer asked for never reaches the wallet", async () => {
  reply = { "/api/v1/transfers/draft": () => [200, draft((t) => { t.message.body.recipient = C.addressWord(OTHER); })] };
  const w = wallet();
  const S = state({ wallet: w, to: TO, amt: "10000" });
  pressSign(S);
  await settle();
  assert.deepEqual(w.calls, []);
  assert.equal(S.send.msg, SENTENCE);
});

test("the wallet's cancel, and the node's refusal with its code, say nothing was sent", async () => {
  reply = { "/api/v1/transfers/draft": () => [200, draft()] };
  const S = state({ wallet: wallet(() => { throw Object.assign(new Error("User rejected"), { code: 4001 }); }), to: TO, amt: "10000" });
  pressSign(S);
  await settle();
  assert.equal(S.send.msg, "You cancelled in MetaMask. Nothing was sent.");
  reply = { "/api/v1/transfers/draft": () => [200, draft()], "/api/v1/transfers": () => [409, { code: "0x0305", detail: 13, words: "Fees rose past the most you signed for. Nothing was sent. Sign again for the new fee." }] };
  const S2 = state({ to: TO, amt: "10000" });
  pressSign(S2);
  await settle();
  assert.equal(S2.send.msg, "Fees rose past the most you signed for. Nothing was sent. Sign again for the new fee.");
});

test("signed, then no answer: it may have gone out, so the page follows it until it expires", async () => {
  for (const [name, r] of [["a network error", Object.assign(() => [0, {}], { throws: true })], ["a 500", () => [500, {}]], ["a 504", () => [504, {}]]]) {
    window.sessionStorage.clear(); clearNonces(); // each case its own tab: an earlier case's transfer holds number 3 while on its way
    const d = draft();
    reply = { "/api/v1/transfers/draft": () => [200, d], "/api/v1/transfers": r };
    const S = state({ to: TO, amt: "10000" });
    const A = pressSign(S);
    await settle();
    assert.equal(A.went, `/awards/send/${d.tx_id}`, name);
    assert.equal(S.send.amt, "", `${name}: the form is cleared, so one more press can't send it twice`);
    assert.ok(!/Nothing was sent/.test(S.send.msg || ""), name);
    S.sendTx = { [d.tx_id]: null };
    assert.equal(S.sendCheck[d.tx_id].until, Number(d.typed_data.message.header.expiresAt), "followed until the signed expiry");
    assert.match(view(S, d.tx_id), /Your transfer hasn't shown up yet\. ?It can still go out until \d\d:\d\d.*Don't send it again before then\./);
    // 3 minutes on, it is still inside its hour: never "didn't go out"
    S.sendCheck[d.tx_id].at = Date.now() - 200000;
    assert.ok(!/didn't go out/.test(view(S, d.tx_id)), `${name}: not before it expires`);
    // past its expiry and the margin, nothing can take it any more
    S.sendCheck[d.tx_id] = { at: Date.now() - 4000000, until: Date.now() - 200000 };
    assert.match(view(S, d.tx_id), /This transfer didn't go out\..*It expired at \d\d:\d\d.*without reaching a block, so nothing was sent and no fee was paid/);
  }
  // a reload keeps the follow: the tab's sessionStorage holds it (a browser
  // of its own: no earlier case's transfer holds its number)
  clearNonces();
  const tab = new Map();
  globalThis.window.sessionStorage = { getItem: (k) => (tab.has(k) ? tab.get(k) : null), setItem: (k, v) => tab.set(k, String(v)), removeItem: (k) => tab.delete(k) };
  const d = draft();
  reply = { "/api/v1/transfers/draft": () => [200, d], "/api/v1/transfers": () => [502, null] };
  pressSign(state({ to: TO, amt: "10000" }));
  await settle();
  const reloaded = state(); // a fresh page: nothing in memory
  reloaded.sendTx = { [d.tx_id]: null };
  assert.match(view(reloaded, d.tx_id), /Your transfer hasn't shown up yet\. ?It can still go out until \d\d:\d\d/, "after a reload");
  // and while the node can't be asked at all, the page still says it
  reloaded.sendTx = {};
  assert.match(view(reloaded, d.tx_id), /Your transfer hasn't shown up yet/, "the node down");
  // past the window with the node unasked (a reload, or the node down): never "didn't go out"
  const late = state();
  late.sendCheck = { [d.tx_id]: { at: Date.now() - 4000000, until: Date.now() - 200000 } };
  for (const sendTx of [{}, { [d.tx_id]: undefined }]) {
    late.sendTx = sendTx;
    const tl = view(late, d.tx_id);
    assert.ok(!/didn't go out|no fee was paid|Back to Send/.test(tl), "unasked, no claim");
    assert.match(tl, /This validator hasn't answered yet\. ?The transfer expired at \d\d:\d\d UTC\. This page says whether it went out once the validator answers\./);
  }
  // the node's own answer (404) is what says it didn't
  late.sendTx = { [d.tx_id]: null };
  assert.match(view(late, d.tx_id), /This transfer didn't go out\./);
  reloaded.sendTx = { [d.tx_id]: null };
  // storage that throws leaves the page working from memory
  globalThis.window.sessionStorage = { getItem() { throw new Error("off"); }, setItem() { throw new Error("off"); } };
  assert.match(view(reloaded, d.tx_id), /No such transfer here/);
  delete globalThis.window.sessionStorage;
  // an older record with only the time asked: the longest a draft lasts
  const S = state();
  S.sendTx = { "0xa3d90b": null };
  S.sendCheck = { "0xa3d90b": Date.now() - 200000 };
  assert.match(view(S, "0xa3d90b"), /Your transfer hasn't shown up yet/);
});

test("a tx_id that isn't the draft's digest, or a draft this page can't read, never reaches the wallet", async () => {
  const bodies = [
    ["another tx_id", () => ({ ...draft(), tx_id: "0x" + "de".repeat(32) })],
    ["no tx_id", () => { const b = draft(); delete b.tx_id; return b; }],
    ["a null body", () => null],
    ["no typed data", () => { const b = draft(); b.typed_data = null; return b; }],
    ["no header", () => { const b = draft(); delete b.typed_data.message.header; return b; }],
    ["a fee that isn't a number", () => draft(undefined, { estimate: "x", most: "lots" })],
  ];
  for (const [name, body] of bodies) {
    const b = body();
    reply = { "/api/v1/transfers/draft": () => [200, b] };
    const w = wallet();
    const S = state({ wallet: w, to: TO, amt: "10000" });
    pressSign(S);
    await settle();
    assert.deepEqual(w.calls, [], name);
    assert.equal(S.send.phase, "idle", `${name}: the page isn't left locked`);
    assert.equal(S.send.msg, SENTENCE, name);
  }
});

test("the rules a draft is for: the node's rule_version, and nothing signed when the node doesn't say it", async () => {
  const sw = { currency: { symbol: "$6529", asset_id: ASSET, decimals: 18, test: false }, switch: { day: 20819, date: "2027-01-01", to_symbol: "$6529" } };
  const cases = [["rule version 2 from the node", { ...sw, rule_version: 2 }, 2, true], ["rule version 1 when the node says 2", { ...sw, rule_version: 2 }, 1, false],
    ["after the switch, the node silent", { ...sw, rule_version: null }, 2, false], ["after the switch, the node silent, rule version 1", { ...sw, rule_version: null }, 1, false], ["before the switch, the node silent", { rule_version: null }, 2, false]];
  for (const [name, chainO, rv, ok] of cases) {
    tab.clear(); clearNonces(); // each case its own tab: an earlier case's transfer holds number 3 while on its way
    reply = { "/api/v1/transfers/draft": () => [200, draft((t) => { t.message.header.ruleVersion = rv; })], "/api/v1/transfers": () => [200, { id: "0x01" }] };
    const w = wallet();
    pressSign(state({ wallet: w, to: TO, amt: "10000", chain: chainO }));
    await settle();
    assert.equal(w.calls.length, ok ? 1 : 0, name);
  }
  // the work a draft may claim is the node's figure
  reply = { "/api/v1/transfers/draft": () => [200, draft((t) => { t.message.header.maxWork = "190000"; })], "/api/v1/transfers": () => [200, { id: "0x01" }] };
  for (const [maxWork, ok] of [[undefined, false], [200000, true]]) {
    tab.clear(); clearNonces(); // each case its own tab: an earlier case's transfer holds number 3 while on its way
    const w = wallet();
    const fees = { ...chain().fees, transfer_max_work: maxWork };
    pressSign(state({ wallet: w, to: TO, amt: "10000", chain: { fees } }));
    await settle();
    assert.equal(w.calls.length, ok ? 1 : 0, `maxWork 190,000 against ${maxWork}`);
  }
});

test("a validator that doesn't answer a draft in time (503) says to try again, and nothing was sent", async () => {
  reply = { "/api/v1/transfers/draft": () => [503, { error: "the chain engine didn't answer" }] };
  const w = wallet();
  const S = state({ wallet: w, to: TO, amt: "10000" });
  pressSign(S);
  await settle();
  assert.deepEqual(w.calls, []);
  assert.equal(S.send.phase, "idle");
  assert.equal(S.send.msg, "This validator didn't answer in time. Nothing was sent. Try again in a minute.");
});

test("the wrong wallet, the app's window and a page that can only show", () => {
  const t = view(state({ account: OTHER }));
  assert.match(t, /Switch wallets in MetaMask\./);
  assert.match(t, /In MetaMask, switch to 0x7a3f…c91e ?, then connect again\./);
  globalThis.window.ipc = { postMessage() {} };
  const S = state();
  S.session.app = true;
  assert.match(view(S), /Send from your browser/);
  delete globalThis.window.ipc;
  const ro = state();
  ro.session.admin = false;
  assert.match(view(ro), /can only show things/);
});

test("after signing: on its way, final, failed and refused", () => {
  // GET /transfers/<id> (section 4), as the sample gives it
  const base = { id: "0xa3d90b", dir: "out", counterparty: TO, amount: (10000n * E).toString(), fee: null, max_fee: "568000000000000000", state: "in_block", height: null, time: NOW, final_time: null, final_eta: null, error: null };
  const at = (t, o) => { const S = state(o); S.sendTx = { "0xa3d90b": { ...base, ...t } }; return view(S, "0xa3d90b"); };
  assert.match(at({ state: "waiting_for_block" }), /It's waiting for a block, which usually takes under a minute\./);
  assert.match(at({ state: "waiting_for_block" }, { chain: { state: "no_peers" } }), /No other validator is connected, so it waits here\./);
  const inb = at({ state: "in_block", height: 4709, fee: "284000000000000000", final_eta: NOW + 600000 });
  assert.match(inb, /Send Done 10,000\.00 \$fake6529 sent\. 0x91c2…4b2e has it\. Final at about /);
  assert.ok(!/can't be undone/.test(inb));
  assert.match(inb, /Signed From 0x7a3f…c91e/);
  const fin = at({ state: "final", height: 4709, fee: "284000000000000000", final_time: NOW + 590000 });
  assert.match(fin, /10,000\.00 \$fake6529 sent\./);
  const failed = at({ state: "failed", height: 4709, fee: "220100000000000000", error: { code: "0x1007", detail: 0, words: "A transfer of 15,000.00 from this wallet, sent from another computer, went first. It left 6,620.59, less than 10,000.00." } });
  assert.match(failed, /The transfer failed\./);
  assert.match(failed, /It failed in block 4,709 and paid its 0\.22 fee, as every transfer in a block does\. Nothing else moved\. Your balance is 21,620\.81\./);
  const refused = at({ state: "refused", error: { code: "draft_expired", detail: 0, words: "This was ready to sign for an hour and wasn't signed, so it lapsed. Nothing was sent." } });
  assert.match(refused, /No fee was paid/);
  // Send again starts from the failed transfer
  const S = state(); S.sendTx = { "0xa3d90b": { ...base, state: "failed", height: 4709, fee: "220100000000000000", error: { code: "0x1007", words: "x" } } };
  const A = actions();
  [...all(X.sendPage(S, A, "0xa3d90b").main, "button")].find((b) => /Send again/.test(textOf(b))).click();
  assert.equal(A.went, "/transactions/send");
  assert.equal(S.send.to, TO);
  assert.equal(S.send.amt, "10,000");
  // with less left to spend than the old amount, it starts from Max
  const S2 = state(); S2.awards.spendable = "6620370000000000000000";
  S2.sendTx = S.sendTx;
  const A2 = actions();
  [...all(X.sendPage(S2, A2, "0xa3d90b").main, "button")].find((b) => /Send again/.test(textOf(b))).click();
  assert.equal(S2.send.amt, "6,619.802", "6,620.37 less the highest fee, 0.568");
  assert.equal(X.sendModel(S2).amt, 6619802n * E / 1000n, "and the form takes it as it is");
});

test("nothing to spend yet: the awards are vesting, and the first part to spend arrives at a time in the holder's own zone", () => {
  const u = (x) => (BigInt(Math.round(x * 100)) * E / 100n).toString();
  const zero = (o = {}) => { const S = state({}); S.awards = { ...S.awards, spendable: "0", vesting: u(13402.11), ...o }; return textOf(X.sendPage(S, actions(), null).main); };
  // the node's next payout: the amount and its time
  const t = zero({ next_payout: { day: 20779, date: "2026-11-22", time: 20779 * 86400000 + 240000, amount: u(147.28), first_day: 20778, last_day: 20778, expected: false } });
  assert.match(t, /Nothing to send yet\./);
  assert.match(t, /Your awards are vesting\. The first 147\.28 becomes available Sun 22 Nov after 00:04.UTC\./);
  assert.match(t, /Nothing to do\. It arrives by itself\./);
  assert.match(t, /Balance/);
  assert.ok(!/Sign in|Wallets in this browser|To\b.*Amount/.test(t), "no form to fill with nothing to send");
  // off the roster: the walk's estimate, rounded, with no time
  assert.match(zero({ next_payout: { day: 20781, date: "2026-11-24", time: 0, amount: u(2650.11), first_day: 20774, last_day: 20780, expected: true } }), /Your awards are vesting\. Your first \$fake6529, about 2,650, is expected to be available around Tue 24 Nov\./);
  // nothing vesting yet: the chain authorization's first day to spend
  const S = state({});
  S.awards = { ...S.awards, spendable: "0", vesting: "0", next_payout: null };
  S.chainAuth = { first_spendable_day: 20779 };
  assert.match(textOf(X.sendPage(S, actions(), null).main), /Awards vest before you can send them\. The first becomes available Sun 22 Nov after 00:04.UTC\./);
  S.chainAuth = null;
  const none = textOf(X.sendPage(S, actions(), null).main);
  assert.match(none, /Your validator hasn't earned an award yet\./);
  assert.ok(!/It arrives by itself/.test(none), "no first amount for 'it' to mean");
});

test("nothing to spend yet under vestRule 2: the node's amount with its schedule, the day alone from an older node", () => {
  const u = (x) => (BigInt(Math.round(x * 100)) * E / 100n).toString();
  const rv3 = { rule_version: 3, rules: { vest_divisor: 90, vest_dust: E.toString(), vest_rule: 2 } };
  const np = { day: 20779, date: "2026-11-22", time: 20779 * 86400000 + 240000, amount: u(147.28), first_day: 20778, last_day: 20778, expected: false };
  const zero = (o) => { const S = state({ chain: rv3 }); S.awards = { ...S.awards, spendable: "0", vesting: u(13402.11), next_payout: np, ...o }; return textOf(X.sendPage(S, actions(), null).main); };
  // a node that gives the schedule: its next payout is vestRule 2's
  assert.match(zero({ projection: { from_day: 20778, released: [u(147.28)] } }), /Your awards are vesting\. The first 147\.28 becomes available Sun 22 Nov after 00:04.UTC\./);
  // an older node: its amount is rule version 1's, so the day alone
  const old = zero({});
  assert.match(old, /Your awards are vesting\. Your first \$fake6529 becomes available Sun 22 Nov after 00:04.UTC\./);
  assert.doesNotMatch(old, /147\.28/);
  const away = zero({ next_payout: { ...np, day: 20781, date: "2026-11-24", time: 0, first_day: 20774, last_day: 20780, expected: true } });
  assert.match(away, /Your awards are vesting\. Your first \$fake6529 is expected to be available around Tue 24 Nov\./);
  assert.doesNotMatch(away, /about/);
});

test("rc.16: Send for a validator not on the chain names the next update, with no button to sign", async () => {
  const Q = await import("../assets/chainauth.js");
  const was = Q.chainSigning();
  Q.setChainSigning(false);
  try {
    const S = state({});
    S.awards = { ...S.awards, role: "watcher" };
    const t = view(S);
    assert.match(t, /Nothing to send yet\./);
    assert.match(t, /Your validator joins the 6529 chain with the next update, and earns \$fake6529 from then on\./);
    assert.match(t, /Nothing to do\./);
    assert.match(t, /Balance/);
    assert.ok(!/Authorize for the chain/.test(t));
  } finally { Q.setChainSigning(was); }
});

test("Send off (rc.16 may ship so): no form anywhere, and every way in says it opens with the next update", async () => {
  X.setSendOpen(false);
  const W = await import("../assets/account.js");
  try {
    const t = view(state({}));
    assert.match(t, /Sending isn't open yet\./);
    assert.match(t, /Sending \$fake6529 opens with the next update\. Your awards still vest and reach you each day\./);
    assert.match(t, /Nothing to do\./);
    assert.ok(!/Sign in|Wallets in this browser|To\b.*Amount/.test(t), "no form");
    // Account, by the balance: no Send button, one line in its place
    const S = { session: { admin: true, mode: "node", network: "devnet" }, chain: chain(), awards: { ...awards(), next_payout: null, today: { day: 20797, date: "2026-12-10", blocks: 0, votes: 10, estimate: "0", settles_at: 0 }, totals: { earned: "0", released: "0", fees_earned: "0", received: "0", sent: "0", fees_paid: "0", forfeited: "0" }, roster: { on: true } }, awardsDays: { account: ME, days: [] }, transfers: { transfers: [], more: false } };
    const v = W.accountPage(S, null);
    const a = textOf(v.main);
    assert.ok(![...all(v.main, "a")].some((x) => x.getAttribute("href") === "/transactions/send" || x.getAttribute("href") === "/awards/send"), "no way to the form");
    assert.match(a, /Sending \$fake6529 opens with the next update\./);
  } finally { X.setSendOpen(true); }
});

test("a transfer that takes the place of an earlier one says so before the wallet opens, and a resend doesn't", async () => {
  const EARLIER = "0x" + "e1".repeat(32);
  const OTHER_TO = "0x51aa00000000000000000000000000000000e2c0";
  const replaces = { tx_id: EARLIER, to: OTHER_TO, amount: (5000n * E).toString() };
  sentHere(EARLIER);
  sent = [];
  let d = { ...draft(), replaces };
  reply = { "/api/v1/transfers/draft": () => [200, d], "/api/v1/transfers": () => [200, { id: d.tx_id }], "/api/v1/address/<a>": () => [200, { own: false, last_sent: null, signed: true }] };
  const w = wallet();
  const S = state({ wallet: w, to: TO, amt: "10000" });
  const A = pressSign(S);
  await settle();
  assert.deepEqual(w.calls, [], "the wallet doesn't open");
  const t = view(S);
  assert.match(t, /This transfer takes the place of an earlier one\./);
  assert.match(t, /Your transfer of 5,000\.00 \$fake6529 to 0x51aa…e2c0 hasn't gone through\. Only one of the two can, so sign this one only if you no longer need that one\./);
  assert.ok(!/Nothing is sent until you sign\./.test(t), "the notice stands in for the plain sign row");
  // signing again drafts again and goes on only for the same earlier payment
  pressSign(S, A);
  await settle();
  assert.deepEqual(w.calls, ["eth_signTypedData_v4"]);
  assert.equal(sent.filter(([p]) => p === "/api/v1/transfers/draft").length, 2);
  assert.equal(A.went, `/awards/send/${d.tx_id}`);
  assert.equal(S.send.replacing, null);
  assert.equal(S.send.replaceOk, null, "used once");
  // a second draft that replaces another payment shows its own notice (a
  // new tab, which sent that payment on the same number)
  tab.clear(); clearNonces();
  here = {};
  sentHere("0x" + "e2".repeat(32));
  const w2 = wallet();
  const S2 = state({ wallet: w2, to: TO, amt: "10000" });
  pressSign(S2);
  await settle();
  d = { ...draft(), replaces: { ...replaces, tx_id: "0x" + "e2".repeat(32), amount: (7000n * E).toString() } };
  [...all(X.sendPage(S2, actions(), null).main, "button")].find((b) => /Sign in MetaMask/.test(textOf(b))).click();
  await settle();
  assert.deepEqual(w2.calls, []);
  assert.match(view(S2), /Your transfer of 7,000\.00 \$fake6529/);
  // Not now, or a change in the form, takes the notice away
  [...all(X.sendPage(S2, actions(), null).main, "button")].find((b) => textOf(b) === "Not now").click();
  assert.ok(!/takes the place/.test(view(S2)));
  S2.send.replacing = { tx_id: "x", to: OTHER_TO, amount: "1", forTo: TO.toLowerCase(), forAmt: 10000n * E };
  S2.send.amt = "9000";
  assert.ok(!/takes the place/.test(view(S2)), "another amount is another payment");
  // the same payment sent again (any case in the address): no notice
  tab.clear(); clearNonces();
  here = {};
  sentHere(EARLIER);
  const w3 = wallet();
  d = { ...draft(), replaces: { tx_id: EARLIER, to: TO.toUpperCase().replace("0X", "0x"), amount: (10000n * E).toString() } };
  pressSign(state({ wallet: w3, to: TO, amt: "10000" }));
  await settle();
  assert.deepEqual(w3.calls, ["eth_signTypedData_v4"]);
  // replaces null, absent or unreadable: no notice
  for (const r of [null, undefined, { tx_id: EARLIER }, { tx_id: EARLIER, to: OTHER_TO, amount: "not a number" }]) assert.equal(X.replaced({ replaces: r }, { to: TO, amt: 10000n * E }), null);
});

test("replaced: another transfer went through in its place, so this one never will", () => {
  const S = state();
  S.sendTx = { "0xa3d90c": { id: "0xa3d90c", dir: "out", counterparty: TO, amount: (10000n * E).toString(), fee: null, max_fee: "568000000000000000", state: "replaced", height: null, time: NOW, final_time: null, final_eta: null, error: null } };
  const t = view(S, "0xa3d90c");
  assert.match(t, /Nothing was sent\./);
  assert.match(t, /Another transfer from your wallet went through in its place, so this one never will\./);
  assert.match(t, /No fee was paid, and your \$fake6529 didn't move\./);
  assert.match(t, /Send again/);
});

test("a final transfer rebuilt from stored blocks claims neither that it went through nor a fee", () => {
  const S = state();
  S.sendTx = { "0xa3d90d": { id: "0xa3d90d", dir: "out", counterparty: TO, amount: (10000n * E).toString(), fee: null, max_fee: "568000000000000000", state: "final", height: 4709, time: NOW, final_time: NOW + 590000, final_eta: null, error: null, result_recorded: false } };
  const t = view(S, "0xa3d90d");
  assert.match(t, /This transfer is in a final block\./);
  assert.match(t, /This computer rebuilt its records from stored blocks, so it lost this transfer's result and fee\./);
  assert.match(t, /Nothing to do\. Your balance is right either way\./);
  assert.match(t, /Fee\s*Not kept/);
  assert.doesNotMatch(t, /sent\.|has it|at most/);
  // recorded, as every row but a rebuilt one is
  S.sendTx["0xa3d90d"] = { ...S.sendTx["0xa3d90d"], fee: "284000000000000000", result_recorded: true };
  assert.match(view(S, "0xa3d90d"), /10,000\.00 \$fake6529 sent\./);
});

test("the same transfer still waiting on another nonce says both can go through, before the wallet opens", async () => {
  const EARLIER = "0x" + "e4".repeat(32);
  const dup = { tx_id: EARLIER, to: TO, amount: (10000n * E).toString() };
  sent = [];
  const d = { ...draft(), replaces: null, duplicate_of: dup };
  reply = { "/api/v1/transfers/draft": () => [200, d], "/api/v1/transfers": () => [200, { id: d.tx_id }], "/api/v1/address/<a>": () => [200, { own: false, last_sent: null, signed: true }] };
  const w = wallet();
  const S = state({ wallet: w, to: TO, amt: "10000" });
  const A = pressSign(S);
  await settle();
  assert.deepEqual(w.calls, [], "the wallet doesn't open");
  const t = view(S);
  assert.match(t, /The same transfer is still waiting\./);
  assert.match(t, /Your transfer of 10,000\.00 \$fake6529 to 0x91c2…4b2e hasn't gone through yet\. Both can go through, so sign this one only if you mean to send it twice\./);
  const see = [...all(X.sendPage(S, actions(), null).main, "a")].find((x) => /See the waiting transfer/.test(textOf(x)));
  assert.ok(see && see.getAttribute("href") === `/awards/send/${EARLIER}`, "a way to the earlier one");
  // Sign again: drafted afresh, and on for the same earlier transfer
  pressSign(S, A);
  await settle();
  assert.deepEqual(w.calls, ["eth_signTypedData_v4"]);
  assert.equal(A.went, `/awards/send/${d.tx_id}`);
  // unreadable: no notice
  for (const r of [null, { tx_id: "0x12", to: TO, amount: "1" }, { tx_id: EARLIER, to: TO, amount: "x" }, { tx_id: EARLIER, amount: "1" }]) assert.equal(X.duplicated({ duplicate_of: r }), null);
});

test("a final transfer whose final time the node doesn't know reads final, with no time", () => {
  const S = state();
  S.sendTx = { "0xa3d90e": { id: "0xa3d90e", dir: "out", counterparty: TO, amount: (10000n * E).toString(), fee: "284000000000000000", max_fee: "568000000000000000", state: "final", height: 4709, time: NOW, final_time: null, final_eta: null, error: null, result_recorded: true } };
  const t = view(S, "0xa3d90e");
  assert.match(t, /10,000\.00 \$fake6529 sent\./);
  assert.match(t, /has it\./);
  assert.doesNotMatch(t, /It's final/);
  assert.doesNotMatch(t, /became final at|NaN|Invalid/);
});

test("in a block with no estimate: late when the block is old, never a time in the past", () => {
  const S = state();
  const row = (o) => ({ id: "0xa3d90f", dir: "out", counterparty: TO, amount: (10000n * E).toString(), fee: "284000000000000000", max_fee: "568000000000000000", state: "in_block", height: 4709, final_time: null, error: null, result_recorded: true, ...o });
  S.sendTx = { "0xa3d90f": row({ time: Date.now() - 30 * 60000, final_eta: null }) };
  const late = view(S, "0xa3d90f");
  assert.match(late, /Send Done 10,000\.00 \$fake6529 sent\. 0x91c2…4b2e has it\. Becoming final is taking longer than usual\./);
  assert.doesNotMatch(late, /About \d|in about 10 minutes/);
  S.sendTx = { "0xa3d90f": row({ time: Date.now() - 2 * 60000, final_eta: null }) };
  assert.match(view(S, "0xa3d90f"), /has it\. Final in a few minutes\./);
  S.sendTx = { "0xa3d90f": row({ time: Date.now() - 2 * 60000, final_eta: Date.now() + 8 * 60000 }) };
  assert.match(view(S, "0xa3d90f"), /has it\. Final at about /);
});

test("both: the same transfer waiting and one it takes the place of, the duplicate first, and the wallet only after both", async () => {
  const HELD = "0x" + "e4".repeat(32), DROPPED = "0x" + "e1".repeat(32);
  const OTHER_TO = "0x51aa00000000000000000000000000000000e2c0";
  const both = { duplicate_of: { tx_id: HELD, to: TO, amount: (10000n * E).toString() }, replaces: { tx_id: DROPPED, to: OTHER_TO, amount: (5000n * E).toString() } };
  sentHere(DROPPED);
  sent = [];
  let d = { ...draft(), ...both };
  reply = { "/api/v1/transfers/draft": () => [200, d], "/api/v1/transfers": () => [200, { id: d.tx_id }], "/api/v1/address/<a>": () => [200, { own: false, last_sent: null, signed: true }] };
  const w = wallet();
  const S = state({ wallet: w, to: TO, amt: "10000" });
  const A = pressSign(S);
  await settle();
  assert.deepEqual(w.calls, [], "the wallet doesn't open");
  const t = view(S);
  const dup = t.indexOf("The same transfer is still waiting."), rep = t.indexOf("This transfer also takes the place of an earlier one.");
  assert.ok(dup >= 0 && rep > dup, "the duplicate first, then the replace notice");
  // stacked, each notice names its pair
  assert.match(t, /Your transfer of 10,000\.00 \$fake6529 to 0x91c2…4b2e hasn't gone through yet\. This one and that one can both go through, so sign only if you mean to send it twice\./);
  assert.match(t, /Your transfer of 5,000\.00 \$fake6529 to 0x51aa…e2c0 hasn't gone through\. Only this one or that one can, so sign only if you no longer need the 5,000\.00\./);
  assert.doesNotMatch(t, /the two|See the earlier one/);
  // the safe button first: the waiting transfer's page
  const first = [...all(X.sendPage(S, actions(), null).main, ".btns")].pop();
  assert.match(textOf(first), /^See the waiting transfer\s*Sign in MetaMask\s*Not now$/);
  assert.equal([...all(X.sendPage(S, actions(), null).main, "button")].filter((b) => /Sign in MetaMask/.test(textOf(b))).length, 1, "one Sign for both");
  // the book changed: the next draft names only the dropped one, so the page stops again on that alone
  d = { ...draft(), replaces: both.replaces, duplicate_of: null };
  pressSign(S, A);
  await settle();
  assert.deepEqual(w.calls, [], "a changed set of notices stops the wallet again");
  const t2 = view(S);
  assert.match(t2, /This transfer takes the place of an earlier one\./);
  assert.doesNotMatch(t2, /The same transfer is still waiting/);
  // the same set again: on to the wallet
  pressSign(S, A);
  await settle();
  assert.deepEqual(w.calls, ["eth_signTypedData_v4"]);
  // and with both unchanged on the second draft, one more Sign is enough
  // (a new tab, which sent the dropped one on the same number)
  tab.clear(); clearNonces();
  here = {};
  sentHere(DROPPED);
  sent = [];
  d = { ...draft(), ...both };
  const w2 = wallet();
  const S2 = state({ wallet: w2, to: TO, amt: "10000" });
  const A2 = pressSign(S2);
  await settle();
  pressSign(S2, A2);
  await settle();
  assert.deepEqual(w2.calls, ["eth_signTypedData_v4"]);
  assert.equal(sent.filter(([p]) => p === "/api/v1/transfers/draft").length, 2);
  assert.equal(X.notices({ ...both }, { to: TO, amt: 10000n * E }).key, `duplicate:${HELD},replaces:${DROPPED}`);
});

test("visual round: a notice comes before the check card on a phone, and replaced is calm with Back to Balance first", async () => {
  const d = { ...draft(), replaces: null, duplicate_of: { tx_id: "0x" + "e4".repeat(32), to: TO, amount: (10000n * E).toString() } };
  reply = { "/api/v1/transfers/draft": () => [200, d], "/api/v1/address/<a>": () => [200, { own: false, last_sent: null, signed: true }] };
  const S = state({ to: TO, amt: "10000" });
  pressSign(S);
  await settle();
  const main = X.sendPage(S, actions(), null).main;
  // (dom.mjs matches simple selectors only: walk the phone-only slots)
  assert.equal([...all(main, ".phone-only")].flatMap((c) => [...all(c, ".checkcard")]).length, 0, "no check card on a phone while the notice asks");
  assert.equal([...all(main, ".wide-only")].flatMap((c) => [...all(c, ".checkcard")]).length, 1, "the wide window keeps it at the right");
  assert.equal([...all(main, ".replacecard")].length, 1);
  assert.ok(!/\byou\b/.test(all(main, ".replacecard")[0].className), "the notice isn't the check card's blue");
  // replaced
  const R = state();
  R.sendTx = { "0xa3d90c": { id: "0xa3d90c", dir: "out", counterparty: TO, amount: (10000n * E).toString(), fee: null, max_fee: "568000000000000000", state: "replaced", height: null, time: NOW, final_time: null, final_eta: null, error: null } };
  const rm = X.sendPage(R, actions(), "0xa3d90c").main;
  assert.equal([...all(rm, ".bad-card")].length, 0, "not the failure card");
  const row = [...all(rm, ".btns")].pop();
  assert.match(textOf(row), /^Back to Balance\s*Send again$/);
  assert.match(row.children[0].className, /btn-primary/);
  assert.match(row.children[1].className, /btn-ghost/);
});

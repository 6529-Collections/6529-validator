// Proxy TDH's screens through Identity's change flow (assets/identity.js
// with assets/ptdh.js): each screen's fields, checks and words, the fee
// and the wallet's lines before Sign, and the draft checked field by field
// (GrantScope and PtdhGrantee included) before any wallet sees it; the
// Identity section and the Transactions group. Every identity, wallet,
// wave and figure is made up.
//
//   node --test crates/node-ui/tools/ptdhflow30.test.mjs

import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf as rawText, all, clearNonces } from "./dom.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.])/g, "$1");
const CSS = readFileSync(new URL("../assets/app.css", import.meta.url), "utf8");

installDom();
// each case its own browser: no number an earlier case's change holds
beforeEach(() => clearNonces());
const X = await import("../assets/identity.js");
const C = await import("../assets/chain.js");
// The ID a sent change is followed by: the digest of the typed data the
// wallet signed (the page's own), whatever the node answers.
const signedId = (w) => C.eip712Digest(JSON.parse(w.calls.filter(([m]) => m === "eth_signTypedData_v4").at(-1)[1][1])).toLowerCase();
const T = await import("../assets/ptdh.js");
const { OVER_MS } = await import("../assets/pending.js");
const TX = await import("../assets/transactions.js");

const NET = "0x" + "4e".repeat(32);
const Z = "0x" + "0".repeat(64);
const ME = "0x7a3f00000000000000000000000000000000c91e";
const W2 = "0x5eed00000000000000000000000000000000a1b2";
const W3 = "0x3c9e0000000000000000000000000000000071d4";
const OUT = "0x2e7d000000000000000000000000000000004c19";
const LOOSE = "0x9b0e000000000000000000000000000000002f37";
const P = "0x" + "a1c4".repeat(16);
const PO = "0x" + "b7e2".repeat(16);
const PT = "0x" + "c3d5".repeat(16);
const PS = "0x" + "d9f1".repeat(16);
const WAVE = "0x" + "0a1b".repeat(16);
const DEC = "0x" + "0d2e".repeat(16);
const N = 20787; // Mon 30 Nov 2026
const NOW = (N * 86400 + 14 * 3600) * 1000;
// this computer's clock, the test's time (the whole draft check reads Date.now)
Date.now = () => NOW;
// real time too, not only turns: the page drafts a fee on a timer
const settle = async () => { for (let j = 0; j < 3; j++) { await new Promise((r) => setTimeout(r, 2)); for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); } };

// ---------------------------------------------------------------- the node's draft, as POST /v1/draft builds it
const SMALL = (t) => /^u?int(8|16|32)$/.test(t);
function typedValue(type, v, types) {
  if (type.endsWith("[]")) return (v || []).map((x) => typedValue(type.slice(0, -2), x, types));
  if (types[type]) return Object.fromEntries(types[type].map(([n, t]) => [n, typedValue(t, (v || {})[n], types)]));
  if (/^u?int\d+$/.test(type)) return SMALL(type) ? Number(v) : String(v);
  if (type === "string") return String(v ?? "");
  return String(v ?? "").toLowerCase();
}
function draftOf(req, change = (x) => x) {
  const spec = X.OPS[req.opType];
  const own = spec.types || {};
  const header = { ruleVersion: 8, principal: req.principal || Z, keyType: 1, keyId: C.addressWord(req.signer), authRef: Z, nonceLane: 0, nonce: "4", notBefore: String(NOW - 60000), expiresAt: String(NOW + 3600000), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: "640000000000000000", maxWork: "1800000", tipPerRU: "0" };
  const body = Object.fromEntries(spec.body.map(([n, t]) => [n, typedValue(t, (req.body || {})[n], own)]));
  const fields = (list) => list.map(([name, type]) => ({ name, type }));
  const types = { EIP712Domain: fields([["name", "string"], ["version", "string"], ["salt", "bytes32"]]), [spec.primary]: fields([["header", "TxHeader"], ["body", `${spec.primary}Body`]]), TxHeader: fields(C.TX_HEADER), [`${spec.primary}Body`]: fields(spec.body), ...Object.fromEntries(Object.entries(own).map(([k, v]) => [k, fields(v)])) };
  const typedData = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: spec.primary, types, message: { header, body } };
  change(typedData);
  return { txId: C.eip712Digest(typedData), opName: req.opType, typedData, unsigned: "0x01", feePayer: { kind: "identity", account: P }, fee: { maxWork: "1800000", worst: "284000000000000000", maxFee: header.maxFee, sizeBytes: 520 }, readAt: 57850 };
}

// ---------------------------------------------------------------- the chain and this identity
// GET /chain's base fees: every honest fee limit here well inside what they
// allow for its work and size (the whole draft check refuses a fee limit far
// above them, and fails closed without them)
const BASE_FEES = [{ resource: 0, kind: "ru", per_unit: "1000000000000" }, { resource: 1, kind: "bytes", per_unit: "100000000000" }];
const CHAIN = { state: "live", network_id: NET, currency: { symbol: "$fake6529", asset_id: "0x" + "80".repeat(32), decimals: 18, test: true }, fees: { base: BASE_FEES }, rule_version: 8 };
const OPS = (open = true) => ({ ruleVersion: open ? 8 : 7, currencyAsset: "0x" + "80".repeat(32), rejoinWaitMs: 86400000, ops: ["BALANCE_TRANSFER", "IDENTITY_CREATE", "HANDLE_CLAIM", "IDENTITY_JOIN", "IDENTITY_REMOVE", "DELEGATION_SET", "DELEGATION_REVOKE", "RATING_SET", ...(open ? ["PTDH_GRANT", "PTDH_REVOKE", "PTDH_END_SET", "PTDH_RATE"] : [])].map((name) => ({ name })) });
const MB = { import: { fileHash: "0x" + "4f".repeat(32), count: 4096, next: 4096, startMs: NOW - 3600000, doneHeight: 900, completed: true } };
const person = (principalId, handle, wallets, o = {}) => ({ principalId, kind: "person", status: "active", handle, anchor: wallets[0], primary: wallets[0], primarySource: "anchor", wallets, rep: { total: "900", raters: 3 }, nic: { total: "0", raters: 0 }, level: { level: 12, raw: "60900", rep: "900", tdh: "60000", tdhDay: N }, mergedInto: null, ...o });
const ID = (o = {}) => person(P, "sample_holder", [ME, W2, W3], { level: { level: 42, raw: "362400", rep: "12400", tdh: "350000", tdhDay: N }, ...o });
const OTHER = person(PO, "sample_other", [OUT]);
const THIRD = person(PT, "sample_third", [W3.replace("3c9e", "4d0f")]);
const SHARED = { ...person(PS, "sample_shared", [LOOSE.replace("9b0e", "6a2c")]), kind: "shared" };
const ART = X.categoryId("Art");

// the proxies: this identity gave two, and holds one from sample_other and one to its wallet W2
const scope = (o) => ({ scopeId: "0x" + "5c".repeat(32), flags: 0, unlimited: false, nic: false, repAnyCategory: false, repCategories: [], waveRepAnyWave: false, waveRepWaves: [], allDecisions: false, waves: [], decisions: [], families: { rep: false, nic: false, waveRep: false, decisions: false }, grants: 1, ...o });
const loan = (o) => ({ grantId: "0x" + "61".repeat(32), index: 0, grantor: P, grantee: { kind: "identity", principalId: PO, wallet: null }, status: "active", amount: "5000", held: "0", used: { rep: "0", nic: "0", waveRep: "0" }, endDay: N + 30, settleDay: N - 1, cutDay: 0, votesEnded: false, scope: scope({}), ...o });
const G1 = "0x" + "11aa".repeat(16), G2 = "0x" + "22bb".repeat(16), G3 = "0x" + "33cc".repeat(16), G4 = "0x" + "44dd".repeat(16);
const LENT = [
  loan({ grantId: G2, index: 0, amount: "40000", scope: scope({ waves: [WAVE], families: { rep: false, nic: false, waveRep: false, decisions: true } }) }),
  loan({ grantId: G1, index: 1, grantee: { kind: "wallet", principalId: null, wallet: LOOSE }, amount: "700", endDay: N + 7, scope: scope({ flags: 2, nic: true, families: { rep: false, nic: true, waveRep: false, decisions: false } }) }),
];
const HELD = [loan({ grantId: G3, grantor: PO, grantee: { kind: "identity", principalId: P, wallet: null }, amount: "900", used: { rep: "250", nic: "0", waveRep: "0" }, endDay: N + 20, scope: scope({ flags: 4, repAnyCategory: true, families: { rep: true, nic: false, waveRep: false, decisions: false } }) })];
const HELD_W2 = [loan({ grantId: G4, grantor: PT, grantee: { kind: "wallet", principalId: null, wallet: W2 }, amount: "300", endDay: N + 60, scope: scope({ flags: 2, nic: true, families: { rep: false, nic: true, waveRep: false, decisions: false } }) })];
const HOLDER = { holder: { kind: "identity", principalId: P, wallet: null }, gave: { grants: 2, unlimited: "0", unlimitedHeld: "0", allDecisions: "0", allDecisionsHeld: "0", decisionPeak: "40000", rep: "0", nic: "700", waveRep: "0", used: { rep: "0", nic: "0", waveRep: "0" }, narrowKeys: 1 }, holds: { unlimited: "0", allDecisions: "0", inKeys: 0, receivingMask: 0 }, checkedDay: N };
const PTDH = () => ({ for: P, holder: HOLDER, lent: LENT, held: { [P]: HELD, [ME]: [], [W2]: HELD_W2, [W3]: [] } });

// what this identity gives now: 12,400 REP, 0 NIC
const rating = (rater, target, cat, name, value, updatedHeight, viaGrant = null) => ({ rater, targetKind: 1, target, matter: "rep", category: { id: cat, name }, value, updatedHeight, viaGrant });
const BOOK = X.bookOf([rating(P, PT, ART, "Art", 12400, 57000)]);
// what sample_other gives: one rating through the proxy to this identity, one of its own
const OTHER_BOOK = X.bookOf([rating(PO, PT, ART, "Art", 250, 57100, G3), rating(PO, OUT, X.categoryId("Music"), "Music", 40, 56000)]);
const WAVE_12 = { waveId: WAVE, number: 12, legacyId: null, status: "open", decisions: 3 };
const known = (o) => Object.fromEntries(Object.entries(o).map(([k, value]) => [k, { at: Date.now(), value }]));
const ASK = (o = {}) => known({
  "t:handle:sample_other": OTHER, "t:handle:sample_third": THIRD, "t:handle:sample_shared": SHARED, "t:handle:sample_holder": ID(),
  [`t:id:${PO}`]: OTHER, [`t:id:${PT}`]: THIRD, [`t:id:${P}`]: ID(), [`i:${LOOSE}`]: false, [`i:${OUT}`]: OTHER,
  [`rb:${P}:rep`]: BOOK, [`rb:${P}:nic`]: X.bookOf([]), [`rb:${PO}:rep`]: OTHER_BOOK, [`rb:${PT}:nic`]: X.bookOf([]),
  [`tc:${PO}`]: [{ matter: "rep", category: { id: ART, name: "Art" }, total: "700", raters: 2 }], [`tc:${PT}`]: [],
  "ptdh:objects": true, "ptdh:wave:number:12": WAVE_12, [`ptdh:wave:id:${WAVE}`]: WAVE_12,
  ...o,
});
const flowOf = (o) => ({ wallet: null, account: null, phase: "idle", msg: null, req: 0, form: {}, target: null, hold: null, ask: {}, ...o });
function wallet(account) {
  const w = { calls: [], account };
  w.provider = { request: async ({ method, params }) => { w.calls.push([method, params]); if (method === "eth_requestAccounts") return [w.account]; return "0x" + "11".repeat(32) + "22".repeat(32) + "1b"; } };
  w.info = { name: "MetaMask", uuid: "mm" };
  return w;
}
function state(o = {}) {
  // a fresh tab: no change an earlier test sent is still on its way in it (pending.js)
  window.sessionStorage.removeItem("validator.identity.sent"); window.sessionStorage.removeItem("validator.pending.sent");
  const w = o.wallet || wallet(o.account || ME);
  return { idPreMs: 0, path: o.path || T.LEND_PATH, session: { admin: true, mode: "node", network: "devnet" }, chain: CHAIN, chainMe: { wallet: ME }, awards: { account: ME }, now: () => NOW / 1000,
    idv: { ops: o.ops || OPS(), membership: MB, mine: o.mine || ID(), mineFor: ME, balance: { available: "3200000000000000000", holdings: { identity: "3200000000000000000" } }, tx: {}, ptdh: o.ptdh || PTDH() },
    idf: flowOf({ wallet: w, account: o.account || ME, form: o.form || {}, target: o.target || null, ask: o.ask || ASK() }) };
}
const actions = () => { const A = { went: null, rerender() {}, go(p) { A.went = p; }, flash() {} }; return A; };
const view = (S, A = actions()) => X.identityPage(S, A);
const words = (S) => textOf(view(S).main);
const signOff = (S) => all(view(S).main, "button").find((x) => textOf(x).includes("Sign with MetaMask")).hasAttribute("disabled");
const press = (S, A, text) => { const b = all(view(S, A).main, "button").find((x) => textOf(x).includes(text) && !x.hasAttribute("disabled")); assert.ok(b, `a button ${text}`); b.click(); };
let sent = [];
let reply = {};
function serve() {
  sent = [];
  reply = {};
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
const signsOf = (w) => w.calls.filter(([m]) => m === "eth_signTypedData_v4");
const lend = (o) => ({ lend: { who: ["sample_other"], until: "30", repAny: "one", waveAny: "one", kind: "wave", obj: "12", amt: "5000", ...o } });

// ---------------------------------------------------------------- Grant proxy TDH
test("Grant proxy TDH: to whom, for what, how much and until when, what it does and its fee, then the wallet signs the checked draft", async () => {
  serve();
  const w = wallet(ME);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b) }];
  reply["/api/v1/chain/id/submit"] = () => [200, { read: {}, data: { txId: "0x" + "7e".repeat(32), accepted: true } }];
  const S = state({ wallet: w, form: lend() });
  const A = actions();
  view(S, A);
  await settle();
  const t = words(S);
  assert.match(t, /^Grant proxy TDH\. Someone else votes or rates with part of your TDH until a date you choose\. You can end it at any time\./);
  assert.match(t, /To sample_other, level 12\. Add someone else For Votes in one wave Votes in one decision REP NIC More choices Wave 12, open\. Amount Your TDH 350,000 TDH You can grant up to 310,000 for this\. Until 7 days 30 days 90 days A date Ends on Wed 30 Dec 2026\. Proxy TDH lasts at most a year\./);
  // what it does, then what it costs, both before Sign
  assert.match(t, /sample_other can use up to 5,000 of your TDH for votes in wave 12's decisions, until Wed 30 Dec 2026\. They can vote with it after the next daily TDH update\. Your own votes there count 5,000 less from now\. Votes you already cast above that are cut at that update\. You can end it at any time\. Ratings given with it stay, as yours\. Fee: up to 0\.64 \$fake6529\. Paid from what's left in your identity \(3\.20\)\./);
  // what the wallet shows, line by line
  assert.match(t, /Your wallet shows Means flags 0 only what the lists below name waves ends …0a1b votes in wave 12 endDay 20817 Wed 30 Dec 2026, the day it ends kind 1 an identity id ends …b7e2 sample_other amounts 5000 5,000 TDH maxFee/);
  assert.equal(signOff(S), false);
  view(S, A); await settle(); // its fee shows first: the draft is held to it
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.deepEqual(drafts().at(-1), { opType: "PTDH_GRANT", principal: P, signer: ME, body: { scope: { flags: 0, categories: [], repWaves: [], waves: [WAVE], decisions: [] }, endDay: N + 30, grantees: [{ kind: 1, id: PO }], amounts: ["5000"] } });
  assert.equal(signsOf(w).length, 1);
  // followed by the change the page computed and the wallets signed, whatever the node answered
  const id = signedId(w);
  assert.equal(A.went, `/identity/tx/${id}`);
  S.path = `/identity/tx/${id}`;
  S.idv.tx[id] = { txId: id, status: "final", height: 57851 };
  assert.match(words(S), /^Proxy TDH granted\. Signed In a block Block 57,851 Final Granted 5,000 TDH to sample_other, until Wed 30 Dec 2026 Change ID/);
});

test("Grant proxy TDH to several at once: each checked, a wallet as itself, the amount each and in all; past 20, or 18 with a wallet among them, it goes out in more sends", () => {
  const S = state({ form: lend({ who: ["sample_other", LOOSE, "sample_third"], kind: "rep", repAny: "one", cat: "art", amt: "1,000" }) });
  const t = words(S);
  assert.match(t, /To 3 names Remove sample_other, level 12\. Remove A wallet with no identity\. Only this wallet can use the proxy TDH you grant, and this app shows it only once it joins an identity\. Remove sample_third, level 12\. Add someone else/);
  // REP in one existing category: Art, from this identity's own ratings
  assert.match(t, /In one category In any category Art Amount each/);
  // REP: TDH 350,000, gives 12,400 REP itself, gives none as proxy TDH for REP
  assert.match(t, /Amount each Your TDH 350,000 TDH You can grant up to 337,600 in all for this\./);
  assert.match(t, /Each of these 3 can use up to 1,000 of your TDH for REP in Art, until Wed 30 Dec 2026\. They can rate with it at once, and the REP you can give yourself drops by 3,000\./);
  assert.match(t, /kind 2 a wallet id ends …2f37 wallet 0x9b0e…2f37/);
  assert.equal(signOff(S), false);
  // the same one twice is refused (0x010D)
  assert.match(words(state({ form: lend({ who: ["sample_other", "@" + "Sample_Other"] }) })), /Named twice\./);
  assert.equal(signOff(state({ form: lend({ who: ["sample_other", "@" + "Sample_Other"] }) })), true);
  // more names can always be added: past what one send takes, the proxy TDH goes out in more sends
  const twenty = state({ form: lend({ who: Array.from({ length: 20 }, () => "") }) });
  assert.ok(all(view(twenty).main, "button").some((b) => textOf(b) === "Add someone else"));
  // twenty identities in one send; a twenty-first goes in a second (maxGranteesPerTx)
  const people = (n) => Array.from({ length: n }, (_, i) => `sample_p${i + 1}`);
  const idOf = (i) => "0x" + String(i + 1).padStart(4, "0").repeat(16);
  const wallets = (n) => Array.from({ length: n }, (_, i) => `0x${String(i + 1).padStart(4, "0")}${"5a".repeat(18)}`);
  const ask = (n, m = 0) => ASK({
    ...Object.fromEntries(people(n).map((hd, i) => [`t:handle:${hd}`, person(idOf(i), hd, [`0x${String(i + 1).padStart(4, "0")}${"6b".repeat(18)}`])])),
    ...Object.fromEntries(wallets(m).map((a) => [`i:${a}`, false])),
  });
  const nic = (n, m = 0) => state({ form: lend({ who: [...people(n), ...wallets(m)], kind: "nic", amt: "10" }), ask: ask(n, m) });
  assert.match(words(nic(20)), /Each of these 20 can use up to 10 of your TDH for NIC/);
  assert.equal(signOff(nic(20)), false);
  assert.equal(signOff(nic(21)), false);
  assert.doesNotMatch(words(nic(21)), /Each of these 21/);
  assert.match(words(nic(21)), /To 21 names .*This proxy TDH goes out as 2 sends, because one send takes at most 20 names\. You sign them one at a time, starting with the first 20; the others wait in this list for their send\./);
  assert.match(words(nic(21)), /Send 1 of 2: Each of these 20 can use up to 10 of your TDH for NIC/);
  // a wallet costs more to give to than an identity (P65 12): with any
  // wallet among them, at most 18 a send before rule version 12
  assert.match(words(nic(0, 18)), /To 18 names .*Each of these 18 can use up to 10 of your TDH for NIC/);
  assert.doesNotMatch(words(nic(0, 18)), /sends/);
  assert.equal(signOff(nic(0, 18)), false);
  // in the order named: 19 identities then a wallet go as 19, then the wallet
  for (const [n, m, firstSend] of [[0, 19, 18], [0, 20, 18], [17, 2, 18], [19, 1, 19]]) {
    const t = words(nic(n, m));
    assert.match(t, /This proxy TDH goes out as 2 sends, because one send takes at most 18 names once a wallet is among them\./, `${n} identities, ${m} wallets`);
    assert.match(t, new RegExp(`Send 1 of 2: Each of these ${firstSend} can use`), `${n} identities, ${m} wallets`);
    assert.equal(signOff(nic(n, m)), false, `${n} identities, ${m} wallets`);
  }
  assert.doesNotMatch(words(nic(16, 2)), /sends/, "16 identities and 2 wallets: one send");
});

test("a change too large for one transaction: the draft's refusal in true words, never \"try again\"", () => {
  const e = { status: 400, data: { error: { code: "bad_request", message: "This transaction needs at least 6048224, more than the 6000000 a transaction may reserve, so it can't be drafted." } } };
  assert.equal(X.refusalWords(e), "This change is too large for one transaction, so nothing was changed. Split it into smaller ones, such as fewer people at once.");
  assert.doesNotMatch(X.refusalWords(e), /try again/i);
});

test("Grant proxy TDH, refused before Sign: yourself, your own wallet, a shared wallet, nobody, a typo", () => {
  const note = (who) => words(state({ form: lend({ who: [who] }) }));
  assert.match(note("sample_holder"), /You can't grant proxy TDH to your own identity or its wallets\./);
  assert.match(note(W2), /You can't grant proxy TDH to your own identity or its wallets\./);
  assert.match(note("sample_shared"), /That's a shared wallet\. Only a person's identity can be granted proxy TDH\./);
  assert.match(words(state({ form: lend({ who: ["nobody_here"] }), ask: ASK({ "t:handle:nobody_here": false }) })), /No identity has the handle nobody_here\./);
  assert.match(note("no"), /A handle is 3 to 15 letters, digits or underscores\./);
  // a wallet that is another identity's: given to it as typed, with the way to its identity
  const t = note(OUT);
  assert.match(t, /A wallet of sample_other\. Only this wallet can use the proxy TDH you grant\. Grant it to sample_other instead, so any of its wallets can use it\./);
  for (const who of ["sample_holder", W2, "sample_shared", "no"]) assert.equal(signOff(state({ form: lend({ who: [who] }) })), true, who);
});

test("Grant proxy TDH: the caps per family and per contest (P65 4), and an amount past them is refused with the figures", () => {
  // wave 12 already carries 40,000 of a 350,000 TDH
  const over = state({ form: lend({ amt: "310,001" }) });
  assert.match(words(over), /That's more than your TDH leaves for this\. The most is 310,000\./);
  assert.equal(signOff(over), true);
  assert.equal(signOff(state({ form: lend({ amt: "310,000" }) })), false);
  // another contest has the whole TDH: the photographers example
  const ask = ASK({ "ptdh:wave:number:13": { ...WAVE_12, waveId: "0x" + "0b2c".repeat(16), number: 13 } });
  assert.match(words(state({ form: lend({ obj: "13", amt: "350,000" }), ask })), /You can grant up to 350,000 for this\./);
  // NIC: 700 given already
  assert.match(words(state({ form: lend({ kind: "nic", amt: "1" }) })), /You can grant up to 349,300 for this\./);
  // several: the most in all and each
  assert.match(words(state({ form: lend({ who: ["sample_other", "sample_third"], kind: "nic", amt: "200,000" }) })), /400,000 in all is more than your TDH leaves for this\. The most is 349,300 in all, 174,650 each\./);
  assert.match(words(state({ form: lend({ amt: "0" }) })), /At least 1 TDH\./);
  // not yet read: no figure, and nothing to sign
  const reading = state({ form: lend(), ptdh: { ...PTDH(), holder: undefined } });
  assert.match(words(reading), /Checking what you give in your own name and the proxy TDH you have granted…/);
  assert.equal(signOff(reading), true);
});

test("Grant proxy TDH: the end date is required, a month unless changed, at most a year (rule R2)", () => {
  assert.match(words(state({ form: lend({ until: "90" }) })), /Ends on Sun 28 Feb 2027\./);
  const date = (d) => state({ form: lend({ until: "date", date: d }) });
  assert.match(words(date("2027-12-01")), /Ends on Wed 1 Dec 2027\./);
  assert.equal(signOff(date("2027-12-01")), false);
  assert.match(words(date("2027-12-02")), /Pick Wed 1 Dec 2027 or earlier\./);
  assert.equal(signOff(date("2027-12-02")), true);
  assert.match(words(date("2026-12-02")), /Pick Thu 3 Dec 2026 or later\./);
  assert.equal(signOff(date("")), true);
  // the date field's own bounds
  const input = all(view(date("2027-01-01")).main, "input").find((i) => i.getAttribute("type") === "date");
  assert.equal(input.getAttribute("min"), "2026-12-03");
  assert.equal(input.getAttribute("max"), "2027-12-01");
  // no TDH day from the node: nothing to sign
  const noDay = state({ form: lend(), mine: ID({ level: { level: 42, raw: "1", rep: "0", tdh: "350000" } }) });
  assert.match(words(noDay), /didn't say the chain's TDH day/);
  assert.equal(signOff(noDay), true);
});

test("Grant proxy TDH: no Wave REP choice while no screen rates a wave with proxy TDH; a choice of it kept from before signs nothing", () => {
  const S = state({ form: lend({ more: true, kind: "nic", amt: "10" }) });
  const chips = all(view(S).main, "button.idchip").map(textOf);
  assert.ok(chips.includes("Votes in every wave") && chips.includes("Everything"), chips.join(" | "));
  assert.ok(!chips.some((c) => /wave rep/i.test(c)), chips.join(" | "));
  const kept = state({ form: lend({ more: true, kind: "waverep", waveAny: "any", amt: "10" }) });
  assert.equal(signOff(kept), true);
  assert.doesNotMatch(words(kept), /can use up to 10 of your TDH for wave REP/);
});

test("Grant proxy TDH: Everything only by choice, with its warning; a wave or decision is checked before Sign", () => {
  const S = state({ form: lend({ kind: "everything", amt: "10", more: true }) });
  const t = words(S);
  assert.match(t, /Everything covers every use of proxy TDH\. They can vote in every decision and give REP, NIC and wave REP for you, with up to the amount you grant, until the end date\. Choose it only for someone you would trust with all of that\./);
  // its wave REP figure comes from the wave ratings, read here
  assert.match(t, /Checking what you give in your own name and the proxy TDH you have granted…|can use up to 10 of your TDH for all votes and ratings/);
  // no choice, nothing to sign
  assert.equal(signOff(state({ form: lend({ kind: undefined }) })), true);
  // a closed wave takes no votes; a decision that doesn't count TDH takes no proxy
  const ask = ASK({ "ptdh:wave:number:14": { ...WAVE_12, waveId: "0x" + "0c3d".repeat(16), number: 14, status: "closed" }, "ptdh:decision:number:40": { decisionId: DEC, number: 40, status: "published", config: { creditSource: 2 } } });
  assert.match(words(state({ form: lend({ obj: "14" }), ask })), /Wave 14 is closed, so no one votes in it now\./);
  assert.match(words(state({ form: lend({ kind: "decision", obj: "40" }), ask })), /Decision 40 doesn't count votes by TDH, so proxy TDH can't vote in it\./);
  assert.match(words(state({ form: lend({ obj: "15" }), ask: ASK({ "ptdh:wave:number:15": false }) })), /No wave has the number 15\./);
  // a release whose node doesn't read waves: the narrow choice waits, nothing unchecked is signed
  const closed = state({ form: lend(), ask: ASK({ "ptdh:objects": false }) });
  assert.match(words(closed), /This validator can't read waves yet, so it can't check this one\. Proxy TDH for one wave opens with an update\./);
  assert.equal(signOff(closed), true);
});

test("a proxy's draft that differs from the request never reaches the wallet: its scope, grantees and amounts field by field", async () => {
  const body = { scope: { flags: 0, categories: [], repWaves: [], waves: [WAVE], decisions: [] }, endDay: N + 30, grantees: [{ kind: 1, id: PO }], amounts: ["5000"] };
  const check = (o = {}) => {
    const d = draftOf({ opType: "PTDH_GRANT", principal: P, signer: ME, body: o.draftBody || body }, o.change);
    return X.checkIdentityDraft(d.typedData, { op: "PTDH_GRANT", body, principal: P, signer: ME, networkId: NET, txId: d.txId, maxFee: d.fee.maxFee, now: NOW });
  };
  assert.deepEqual(check(), []);
  for (const [field, value] of [
    ["scope", { ...body.scope, waves: ["0x" + "0b2c".repeat(16)] }],
    ["scope", { ...body.scope, flags: 1 }],
    ["scope", { ...body.scope, decisions: [DEC] }],
    ["endDay", N + 366],
    ["grantees", [{ kind: 1, id: PO }, { kind: 2, id: C.addressWord(OUT) }]],
    ["grantees", [{ kind: 2, id: PO }]],
    ["amounts", ["50000"]],
    ["amounts", ["5000", "5000"]],
  ]) assert.match(check({ draftBody: { ...body, [field]: value } })[0] || "", new RegExp(`its ${field} isn't the one you chose`), `${field} ${JSON.stringify(value)}`);
  // the struct types are the chain's, and no other type rides along
  assert.match(check({ change: (t) => { t.types.GrantScope[0].type = "uint16"; } })[0], /its GrantScope type isn't the chain's/);
  assert.match(check({ change: (t) => { t.types.PtdhGrantee.push({ name: "note", type: "string" }); t.message.body.grantees[0].note = ""; } }).join("; "), /its PtdhGrantee type isn't the chain's/);
  assert.match(check({ change: (t) => { t.types.Extra = [{ name: "x", type: "uint8" }]; } })[0], /it defines other types: Extra/);
  // a field no type names, deep in the body
  assert.match(check({ change: (t) => { t.message.body.scope.memo = "x"; } }).join("; "), /its scope isn't the one you chose/);
  // through the screen: a node that drafts another grantee is refused, and no wallet opens
  serve();
  const w = wallet(ME);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf({ ...b, body: { ...b.body, grantees: [{ kind: 1, id: PT }] } }) }];
  const S = state({ wallet: w, form: lend() });
  const A = actions();
  view(S, A); await settle(); // its fee shows first: the draft is held to it
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.equal(signsOf(w).length, 0, "the wallet never saw it");
  // one sentence, the reason for Details
  assert.equal(S.idf.msg, "Your validator prepared something other than what you asked for. Nothing was signed.");
  assert.equal(S.idf.why, "one of its details isn't the one you asked for");
});

// ---------------------------------------------------------------- End a proxy
test("End a proxy: the proxies you gave to pick, ids ascending, what ends at once and what waits", async () => {
  serve();
  const w = wallet(ME);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b) }];
  reply["/api/v1/chain/id/submit"] = () => [200, { read: {}, data: { txId: "0x" + "7f".repeat(32), accepted: true } }];
  const S = state({ wallet: w, path: T.TAKE_BACK_PATH, form: { back: { side: "lent", pick: [G2, G1] } } });
  const A = actions();
  const t = words(S);
  // when votes come back is said only for the proxies of votes picked
  assert.match(t, /^End a proxy\. The proxy loses it at once\. M MetaMask/);
  assert.match(t, /Proxy TDH you granted Show proxy TDH you hold sample_other/);
  assert.match(t, /sample_other 40,000 TDH for votes in wave 12's decisions Until Wed 30 Dec 2026 wallet 0x9b0e…2f37 700 TDH for NIC Until Mon 7 Dec 2026 Pick one or more, at most 16 at once\./);
  assert.match(t, /You end the proxy TDH you granted 2 proxies: sample_other and wallet 0x9b0e…2f37\. Your votes there count again after the next daily TDH update\. The NIC you can give yourself goes back up at once\. Ratings given with them stay, as yours\./);
  assert.match(t, /grantIds ends …11aa your proxy TDH for wallet 0x9b0e…2f37 grantIds ends …22bb your proxy TDH for sample_other/);
  view(S, A); await settle(); // its fee shows first: the draft is held to it
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.deepEqual(drafts().at(-1), { opType: "PTDH_REVOKE", principal: P, signer: ME, body: { grantIds: [G1, G2] } });
  assert.equal(signsOf(w).length, 1);
  // the change the page computed and the wallet signed, whatever the node answered
  const id = signedId(w);
  S.path = `/identity/tx/${id}`;
  S.idv.tx[id] = { status: "in_block", height: 57900, result: { code: "0x0000", name: "OK", detail: 0, feePaid: "220000000000000000", ruUsed: 1000 } };
  assert.match(words(S), /^Proxy TDH ended\. Final in a few minutes\. .* Ended To sample_other and wallet 0x9b0e…2f37/);
  // a proxy for ratings only says nothing of votes
  const nicOnly = state({ path: T.TAKE_BACK_PATH, form: { back: { side: "lent", pick: [G1] } } });
  assert.doesNotMatch(words(nicOnly), /count again after/);
  // it says the NIC comes back at once and the ratings stay (takeBackSentences)
  assert.match(words(nicOnly), /You end the 700 proxy TDH you granted wallet 0x9b0e…2f37 for NIC\. The NIC you can give yourself goes back up at once\. Ratings given with it stay, as yours\./);
});

test("End a proxy: a proxy that hasn't started says on its row when it starts, in its status words", () => {
  const S = state({ path: T.TAKE_BACK_PATH, ptdh: { ...PTDH(), lent: [{ ...LENT[0], status: "pending" }] }, form: { back: { side: "lent", pick: [] } } });
  // the row takes its words from statusWords, as Identity's row does; ptdh30.test.mjs pins the words
  assert.equal(textOf(all(view(S).main, "button.ptpick")[0]), `sample_other 40,000 TDH for votes in wave 12's decisions Until Wed 30 Dec 2026. ${T.statusWords({ status: "pending" })}`);
});

test("End a proxy: at most 16 proxies at once (maxRevokesPerTx); the rest wait, and more can't be signed", () => {
  const ids = Array.from({ length: 18 }, (_, i) => "0x" + String(i + 1).padStart(4, "0").repeat(16));
  const many = ids.map((grantId, i) => loan({ grantId, index: i, amount: "100", scope: scope({ flags: 2, nic: true, families: { rep: false, nic: true, waveRep: false, decisions: false } }) }));
  const rows = (S) => all(view(S).main, "button.ptpick");
  const S = state({ path: T.TAKE_BACK_PATH, ptdh: { ...PTDH(), lent: many }, form: { back: { side: "lent", pick: ids.slice(0, 16) } } });
  assert.equal(rows(S).length, 18);
  assert.match(words(S), /Pick one or more, at most 16 at once\./);
  assert.match(words(S), /You end the 1,600 proxy TDH you granted sample_other\./);
  // sixteen picked: the other two can't be picked, and Sign is on
  assert.deepEqual(rows(S).map((b) => b.hasAttribute("disabled")), [...Array(16).fill(false), true, true]);
  assert.equal(signOff(S), false);
  // one taken off: the rest can be picked again
  S.idf.form.back.pick = ids.slice(0, 15);
  assert.deepEqual(rows(S).map((b) => b.hasAttribute("disabled")), Array(18).fill(false));
  // seventeen, however they came: never signed
  S.idf.form.back.pick = ids.slice(0, 17);
  assert.equal(signOff(S), true);
  assert.doesNotMatch(words(S), /17 loans of TDH end/);
});

test("End a proxy you hold: proxy TDH you hold or a wallet of yours holds, chosen on Identity; the words follow the side, the title is End a proxy", () => {
  // opened from Identity's row: that proxy, already picked
  const S = state({ path: T.TAKE_BACK_PATH, target: { ptdh: G4, side: "held" } });
  globalThis.history = { state: { from: "/identity" } };
  const t = words(S);
  assert.match(t, /^End a proxy\. You stop using it at once\./);
  assert.match(t, /Proxy TDH you hold Show proxy TDH you granted From sample_other/);
  assert.match(t, /From sample_other 900 TDH for REP in any category Until Sun 20 Dec 2026 From sample_third, to wallet 0x5eed…a1b2 300 TDH for NIC Until Fri 29 Jan 2027/);
  assert.match(t, /You end the 300 proxy TDH sample_third granted you for NIC\. You can't rate with it after this\. Ratings you gave with it stay and count as sample_third's\./);
  assert.equal(signOff(S), false);
  // opened from anywhere else, nothing is chosen for you
  globalThis.history = { state: { from: "/transactions" } };
  const S2 = state({ path: T.TAKE_BACK_PATH, target: { ptdh: G4, side: "held" } });
  assert.equal(signOff(S2), true);
  delete globalThis.history;
});

// ---------------------------------------------------------------- the end date
test("Change when a proxy ends: the giver renews or shortens; its holder only shortens", () => {
  const lender = state({ path: T.END_PATH, form: { end: { side: "lent", pick: G2, until: "90" } } });
  const t = words(lender);
  assert.match(t, /^Change when a proxy ends\. Earlier or later, up to a year ahead\. Only the identity that granted it can make it later\./);
  assert.match(t, /Ends on Now Wed 30 Dec 2026 7 days from today 30 days from today 90 days from today A date Ends on Sun 28 Feb 2027, in place of Wed 30 Dec 2026\. Proxy TDH lasts at most a year from today\. Renew it here before it ends\./);
  assert.match(t, /The 40,000 proxy TDH you granted sample_other for votes in wave 12's decisions ends on Sun 28 Feb 2027, in place of Wed 30 Dec 2026\./);
  assert.match(t, /grantId ends …22bb your proxy TDH for sample_other endDay 20877 Sun 28 Feb 2027, the day it ends/);
  assert.equal(signOff(lender), false);
  assert.match(words(state({ path: T.END_PATH, form: { end: { side: "lent", pick: G2, until: "30" } } })), /That's when it ends now\./);
  // nothing is chosen for the person: no day pressed, nothing to sign
  const fresh = state({ path: T.END_PATH, form: { end: { side: "lent", pick: G2 } } });
  assert.ok(!all(view(fresh).main, "button.idchip").some((b) => b.getAttribute("aria-pressed") === "true"));
  assert.doesNotMatch(words(fresh), /Ends on [A-Z][a-z]{2} \d/);
  assert.equal(signOff(fresh), true);
  // the other side: a date only, before the end now
  const holder = state({ path: T.END_PATH, form: { end: { side: "held", pick: G3, date: "2026-12-10" } } });
  assert.match(words(holder), /Only the identity that granted it can make it last longer\./);
  assert.match(words(holder), /The 900 proxy TDH sample_other granted you for REP in any category ends on Thu 10 Dec 2026, in place of Sun 20 Dec 2026\./);
  const input = all(view(holder).main, "input").find((i) => i.getAttribute("type") === "date");
  assert.equal(input.getAttribute("max"), "2026-12-19");
  assert.match(words(state({ path: T.END_PATH, form: { end: { side: "held", pick: G3, date: "2026-12-20" } } })), /Pick Sat 19 Dec 2026 or earlier\./);
});

// ---------------------------------------------------------------- rating with proxy TDH
test("Rate with proxy TDH: in the giver's name, within what the proxy carries, signed by the identity that holds it", async () => {
  serve();
  const w = wallet(ME);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b) }];
  reply["/api/v1/chain/id/submit"] = () => [200, { read: {}, data: { txId: "0x" + "80".repeat(32), accepted: true } }];
  const S = state({ wallet: w, path: T.RATE_LENT_PATH, form: { prate: { pick: G3, who: "sample_third", cat: "Art", value: "600" } } });
  const A = actions();
  const t = words(S);
  assert.match(t, /^Rate with proxy TDH\. Give REP or NIC with proxy TDH you hold\. The rating counts as one by the identity that granted it\./);
  // the rating sample_other gives sample_third through this proxy: 250 now, so 650 + 250 at most
  assert.match(t, /Amount Now: 250 REP At most 900, above or below 0\. The rating counts as sample_other's, and it stays theirs after the proxy TDH ends\./);
  assert.match(t, /You give sample_third 600 REP for Art in sample_other's name, in place of 250\./);
  view(S, A); await settle(); // its fee shows first: the draft is held to it
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.deepEqual(drafts().at(-1), { opType: "PTDH_RATE", principal: P, signer: ME, body: { matter: 1, targetKind: 1, target: PT, category: ART, categoryName: "Art", value: "600", priorVersion: "57100", grantId: G3 } });
  assert.equal(signsOf(w).length, 1);
  // past what the proxy carries
  assert.match(words(state({ path: T.RATE_LENT_PATH, form: { prate: { pick: G3, who: "sample_third", cat: "Art", value: "901" } } })), /This proxy TDH carries 900, and 250 of it is in ratings now\. The most here is 900, above or below 0\./);
  // the giver's own rating isn't the proxy's to change (0x2810)
  assert.match(words(state({ path: T.RATE_LENT_PATH, form: { prate: { pick: G3, who: OUT, cat: "Music", value: "1" } }, ask: ASK({ [`i:${OUT}`]: OTHER }) })), /That's sample_other, who granted you the proxy TDH/);
  // never to the giver
  assert.match(words(state({ path: T.RATE_LENT_PATH, form: { prate: { pick: G3, who: "sample_other", cat: "Art", value: "1" } } })), /That's sample_other, who granted you the proxy TDH\. A rating with it can't go to them\./);
});

test("Rate with proxy TDH waits for the giver's TDH, and is never signed without it", () => {
  const form = { prate: { pick: G3, who: "sample_third", cat: "Art", value: "1" } };
  // the giver's identity not read yet
  const reading = state({ path: T.RATE_LENT_PATH, form, ask: ASK({ [`t:id:${PO}`]: undefined }) });
  // named by its ID until its identity is read
  assert.match(words(reading), /Checking what identity 0xb7e2…b7e2 has…/);
  assert.equal(signOff(reading), true);
  // read, but no TDH said for it
  const silent = state({ path: T.RATE_LENT_PATH, form, ask: ASK({ [`t:id:${PO}`]: { ...OTHER, level: null } }) });
  assert.match(words(silent), /This validator didn't say what TDH sample_other has, so nothing can be signed\./);
  assert.equal(signOff(silent), true);
  // read with its TDH: it can be signed
  assert.equal(signOff(state({ path: T.RATE_LENT_PATH, form })), false);
});

test("Rate with proxy TDH a wallet holds: only that wallet signs, as itself", () => {
  const S = state({ path: T.RATE_LENT_PATH, account: ME, form: { prate: { pick: G4, who: "sample_other", value: "5" } } });
  assert.match(words(S), /Wallet 0x5eed…a1b2 holds it, and only that wallet signs with it\./);
  assert.equal(signOff(S), true);
  const S2 = state({ path: T.RATE_LENT_PATH, account: W2, form: { prate: { pick: G4, who: "sample_other", value: "5" } } });
  assert.match(words(S2), /The wallet that holds it, so it can sign\./);
  assert.match(words(S2), /You give sample_other 5 NIC in sample_third's name\./);
  assert.equal(signOff(S2), false);
});

// ---------------------------------------------------------------- Identity and Transactions
test("Identity: proxy TDH you granted and proxy TDH you hold, each with what can be done with it", () => {
  const S = state({ path: "/identity" });
  const A = actions();
  const t = words(S);
  assert.match(t, /Proxy TDH Grant proxy TDH Proxy TDH you granted sample_other 40,000 TDH Change end date End a proxy For votes in wave 12's decisions · Until Wed 30 Dec 2026 · Active wallet 0x9b0e…2f37 700 TDH Change end date End a proxy For NIC · Until Mon 7 Dec 2026 · Active Proxy TDH you hold From sample_other 900 TDH Rate with it End sooner End a proxy For REP in any category · Until Sun 20 Dec 2026 · Active · 250 in ratings From sample_third 300 TDH Rate with it End sooner End a proxy For NIC · Until Fri 29 Jan 2027 · Active · To wallet 0x5eed…a1b2 All proxy TDH has an end date, at most a year ahead, and either side can end it at any time\./);
  // a row's action opens its screen with that proxy chosen
  const b = all(view(S, A).main, "button").find((x) => x.getAttribute("aria-label") === "End a proxy: from sample_third");
  b.click();
  assert.equal(A.went, T.TAKE_BACK_PATH);
  assert.deepEqual(S.idf.target, { ptdh: G4, side: "held" });
  // before the chain runs it, no section
  assert.doesNotMatch(words(state({ path: "/identity", ops: OPS(false) })), /Proxy TDH/);
  // a list that goes on past the pages read says so, never silently
  const long = PTDH();
  long.held[P] = Object.assign([...HELD], { more: true });
  assert.match(words(state({ path: "/identity", ptdh: long })), /Proxy TDH you hold .*Only the first 2 are listed here./);
  assert.match(words(state({ path: T.TAKE_BACK_PATH, ptdh: long, form: { back: { side: "held", pick: [] } } })), /Only the first 2 are listed here./);
  assert.doesNotMatch(words(S), /Only the first/);
});

test("Identity: what a proxy is for and an ended proxy's status can run long, so they wrap on a phone; each other fact stays on one line", () => {
  const S = state({ path: "/identity", ptdh: { ...PTDH(), lent: [{ ...LENT[0], status: "ended" }] } });
  const metas = all(view(S).main, "div.iddmeta");
  const facts = (text) => all(metas.find((d) => textOf(d).includes(text)), "span").map((s) => [s.className, textOf(s)]);
  // .nowrap keeps a span on one line (app.css); what it is for and the status have classes of their own, which no rule keeps on one line
  assert.deepEqual(facts("Ended."), [
    ["ptscope", "For votes in wave 12's decisions"],
    ["nowrap", "Until Wed 30 Dec 2026"],
    ["ptstate", "Ended. Your votes count again after the next daily TDH update."],
  ], "what it is for and the status wrap, and the other facts stay whole");
  // the rows of proxy TDH you hold add what is in ratings and the wallet it was given to
  assert.deepEqual(facts("250 in ratings"), [
    ["ptscope", "For REP in any category"],
    ["nowrap", "Until Sun 20 Dec 2026"],
    ["ptstate", "Active"],
    ["nowrap", "250 in ratings"],
  ], "a held row keeps what is in ratings whole");
  assert.deepEqual(facts("To wallet"), [
    ["ptscope", "For NIC"],
    ["nowrap", "Until Fri 29 Jan 2027"],
    ["ptstate", "Active"],
    ["nowrap", "To wallet 0x5eed…a1b2"],
  ], "a held row keeps the wallet whole");
  // every rule in app.css, comments left out, a rule inside a one-line @media block included
  const rules = [...CSS.replace(/\/\*[\s\S]*?\*\//g, "").matchAll(/([^{}]*)\{([^{}]*)\}/g)];
  assert.deepEqual(rules.filter((m) => /\.(iddmeta|ptscope|ptstate)\b/.test(m[1]) && /white-space\s*:\s*nowrap/.test(m[2])).map((m) => m[0].trim()), [], "app.css keeps what it is for or the status on one line");
  // a category name of up to 100 characters with no space breaks too, so what it is for stays on the card
  assert.ok(rules.some((m) => /\.ptscope\b/.test(m[1]) && /overflow-wrap\s*:\s*anywhere/.test(m[2])), "app.css lets what it is for break inside a long word");
});

test("Transactions: a Proxy TDH group with the four, only while the chain's rules run them", () => {
  const has = X.hasScreen;
  const names = (open, o) => TX.pageGroups({ idv: { ops: OPS(open) } }, "$fake6529", has, o).map((g) => [g.label, g.entries.map((e) => e.name)]);
  const open = names(true, { identity: P, v7: true, left: 0n });
  assert.deepEqual(open.at(-1), ["Proxy TDH", ["Grant proxy TDH", "End a proxy", "Change when a proxy ends", "Rate with proxy TDH"]]);
  assert.ok(!names(false, { identity: P, v7: true, left: 0n }).some(([l]) => /Proxy TDH/.test(l)));
  assert.ok(!names(true, { identity: null, v7: true, left: 0n }).some(([l]) => /Proxy TDH/.test(l)));
  for (const p of T.PTDH_PATHS) assert.equal(has(p), true, p);
  // each entry opens its screen
  const S = { session: { admin: true, mode: "node" }, chain: CHAIN, idv: { ops: OPS() }, hold: { for: ME, principal: P }, chainMe: { wallet: ME }, awards: { account: ME } };
  const v = TX.transactionsPage(S, actions());
  const hrefs = all(v.main, "a").map((a) => a.getAttribute("href"));
  for (const p of T.PTDH_PATHS) assert.ok(hrefs.includes(p), p);
  // as every entry there: one short line, what it does and who signs
  for (const row of all(v.main, "a.txp-row").filter((a) => T.PTDH_PATHS.includes(a.getAttribute("href")))) {
    const line = textOf(all(row, ".sub")[0]);
    assert.match(line, /\bsigns\b/, line);
    assert.ok(line.length <= 110, `one short line: ${line}`);
  }
});

test("the row's refusals in plain words, by the chain's code names", () => {
  const e = (code) => ({ data: { error: { code: "rejected", message: `${code} ${Object.keys(T.PTDH_WORDS)[0]}` } } });
  assert.equal(X.refusalWords({ data: { error: { message: "0x2801 PTDH_CAP" } } }), "That's more than your TDH leaves for those votes.");
  assert.equal(X.refusalWords({ data: { error: { message: "0x280C PTDH_END_DAY" } } }), "The end date is outside what the chain allows: at most a year ahead, and at least 2 days ahead for new proxy TDH or 1 day for a new end date.");
  assert.equal(X.resultWords("PTDH_NOT_PARTY"), "Only the proxy or the identity that granted the proxy TDH can change it, and only the identity that granted it can make it last longer.");
  assert.ok(e);
});

// ---------------------------------------------------------------- proxy TDH to many in several sends (rule version 12)
// From rule version 12 a proxy can need more signatures, and each one leaves
// room for fewer names in a send (ptdh.js `LEND_ROOM`): the page splits a
// proxy to many into sends sized by its own signers, says so before
// signing, signs them one at a time and keeps every name not yet sent.
const R12 = (more = []) => ({ ...OPS(), ruleVersion: 12, ops: [...OPS().ops, ...more.map((name) => ({ name }))] });
const split12 = (o = {}) => {
  const S = state(o);
  S.chain = { ...CHAIN, rule_version: 12 };
  return S;
};
const persons = (n, tag = "sample_q") => Array.from({ length: n }, (_, i) => `${tag}${i + 1}`);
const pid = (i) => "0x" + String(i + 101).padStart(4, "0").repeat(16);
const askFor = (names, o = {}) => ASK({ ...Object.fromEntries(names.map((hd, i) => [`t:handle:${hd}`, person(pid(i), hd, [`0x${String(i + 101).padStart(4, "0")}${"7c".repeat(18)}`])])), ...o });
const nicLend = (who) => lend({ who, kind: "nic", amt: "10" });
const holdKey = `validator.identity.lend.${P}`;

// the identity's rules over its three wallets: the money rule `tree` (2 of
// 3 unless named) and the members that meet it alone, as the node reads them
const tree3 = (op, k) => ({ op, ...(k ? { k } : {}), of: [0, 1, 2].map((member) => ({ op: "member", member })) });
const RULED = (tree = tree3("atLeast", 2), alone = [], most = 2) => {
  const policy = { version: 1, members: [ME, W2, W3].map((address, index) => ({ index, address, bound: true })), recovery: false,
    rules: [{ class: "money", tree, direct: true, fewest: Math.min(2, most), most, alone }, { class: "policy", tree: tree3("atLeast", 2), direct: true, fewest: 2, most: 2, alone: [] }] };
  return { shared: {}, wallets: {}, id: { account: P, kind: "identity", policy, pending: null, seq: "0" }, idFor: P };
};
const ANY3 = tree3("any");
// W2 or W3 alone; this wallet in no money rule
const NOT_ME = { op: "any", of: [1, 2].map((member) => ({ op: "member", member })) };

test("rule version 12, under the identity's rules: a co-signer leaves room for 19 a send, each send waiting for its signatures and a block; a wallet the money rule doesn't name is stopped before Sign", () => {
  window.localStorage.removeItem(holdKey);
  const names = persons(20);
  const S = split12({ ops: R12(["POLICY_SET"]), form: nicLend(names), ask: askFor(names) });
  S.rv = RULED();
  let t = words(S);
  assert.match(t, /This proxy TDH goes out as 2 sends, because your identity's rules need a second signature\. You sign them one at a time, starting with the first 19; the others wait in this list for their send\. Each send waits until it has all its signatures and is in a block, for up to 23 hours, before the next can start; one that runs out of time gives its names back to this list\./);
  assert.match(t, /Send 1 of 2: Each of these 19 can use up to 10 of your TDH for NIC/);
  assert.doesNotMatch(t, /comes in an update/);
  assert.equal(signOff(S), false);
  // this wallet meets them alone: one signature, 20 in one send
  S.rv = RULED(ANY3, [0, 1, 2], 1);
  t = words(S);
  assert.doesNotMatch(t, /sends/);
  assert.match(t, /Each of these 20 can use up to 10 of your TDH for NIC/);
  assert.equal(signOff(S), false);
  // the money rule doesn't name this wallet: said, with the wallets that can
  S.rv = RULED(NOT_ME, [1, 2], 1);
  t = words(S);
  assert.match(t, /Your identity's rules don't let this wallet grant proxy TDH\. Grant proxy TDH from 0x5eed…a1b2 or 0x3c9e…71d4, which each meet them on their own\./);
  assert.equal(signOff(S), true);
  assert.equal(window.localStorage.getItem(holdKey), null);
  // before rule version 12 the identity's rules don't cover giving proxy TDH: 20 in one send
  const eleven = state({ ops: { ...R12(["POLICY_SET"]), ruleVersion: 11 }, form: nicLend(names), ask: askFor(names) });
  eleven.chain = { ...CHAIN, rule_version: 11 };
  eleven.rv = RULED();
  t = words(eleven);
  assert.doesNotMatch(t, /sends|co-signers/);
  assert.equal(signOff(eleven), false);
});

test("rule version 12, under the identity's rules: a new end date goes from any wallet the money rule names; one it doesn't name is stopped before Sign", () => {
  const S = split12({ ops: R12(["POLICY_SET"]), path: T.END_PATH, form: { end: { side: "lent", pick: G2, until: "90" } } });
  S.rv = RULED();
  assert.doesNotMatch(words(S), /don't let this wallet/);
  assert.equal(signOff(S), false);
  S.rv = RULED(NOT_ME, [1, 2], 1);
  assert.match(words(S), /Your identity's rules don't let this wallet change when a proxy ends\. Change it from 0x5eed…a1b2 or 0x3c9e…71d4, which each meet them on their own\./);
  assert.equal(signOff(S), true);
  S.rv = RULED({ op: "all", of: [1, 2].map((member) => ({ op: "member", member })) }, [], 2);
  assert.match(words(S), /Change it from a wallet they name for it: 0x5eed…a1b2 or 0x3c9e…71d4\./);
  assert.equal(signOff(S), true);
});

test("rule version 12: proxy TDH to many, sent in turn, every name kept between sends, in this browser for this identity; each send waits for the last in a block, and the hold ends with the last send in a block or Drop the rest", async () => {
  serve();
  window.localStorage.removeItem(holdKey);
  const names = persons(21);
  const w = wallet(ME);
  const T1 = "0x" + "7e".repeat(32), T2 = "0x" + "7f".repeat(32);
  let next = T1;
  // the node drafts at rule version 12 and at the head's next number: 4, then 5 once send 1 is in a block
  let headNonce = 4;
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b, (t) => { t.message.header.ruleVersion = 12; t.message.header.nonce = String(b.nonce != null ? b.nonce : headNonce); }) }];
  reply["/api/v1/chain/id/submit"] = () => [200, { read: {}, data: { txId: next, accepted: true } }];
  const S = split12({ wallet: w, form: nicLend(names), ask: askFor(names) });
  const A = actions();
  view(S, A);
  await settle();
  let t = words(S);
  assert.match(t, /This proxy TDH goes out as 2 sends, because one send takes at most 20 names\./);
  assert.match(t, /Send 1 of 2: Each of these 20 can use up to 10 of your TDH for NIC/);
  // the wallet shows this send's 20 and no more (the card is drawn for a
  // wide window and for a phone, so twice)
  assert.equal((t.match(/kind 1 an identity/g) || []).length, 40);
  assert.doesNotMatch(t, /id ends …0121 sample_q21/);
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.deepEqual(drafts().at(-1).body.grantees.map((g) => g.id), names.slice(0, 20).map((_, i) => pid(i)), "the first 20, in the order named");
  // followed by the ID the page computed from what the wallet signed, whatever the node answered
  const S1 = signedId(w);
  assert.equal(A.went, `/identity/tx/${S1}`);
  // the 21st waits for its send, kept in this browser for this identity;
  // the first 20 are on their way, not sent until the chain has them
  const kept = JSON.parse(window.localStorage.getItem(holdKey));
  assert.deepEqual(kept.L.who, ["sample_q21"]);
  assert.deepEqual(kept.sent, []);
  assert.deepEqual([kept.pending.txId, kept.pending.kind, kept.pending.names.length], [S1, "sent", 20]);
  // Identity: the rest and the send on its way, with the ways on
  S.path = "/identity";
  t = words(S);
  assert.match(t, /Your proxy TDH still has 1 name to send to\. Send 1, to sample_q1, .*sample_q19 and sample_q20, is on its way\. Continue granting proxy TDH · Drop the rest/);
  assert.equal(all(view(S).main, "a").find((a) => textOf(a) === "Continue granting proxy TDH").getAttribute("href"), T.LEND_PATH);
  // back on Grant proxy TDH (another visit): the form with the rest; the second
  // send waits for the first in a block, as it would take its nonce, and
  // nothing is called sent before then
  S.path = T.LEND_PATH;
  Object.assign(S.idf, { form: {}, msg: null, phase: "idle" });
  // what this identity gives, read again after the first send
  S.idf.ask[`rb:${P}:nic`] = { at: Date.now(), value: X.bookOf([]) };
  t = words(S);
  assert.match(t, /Send 1, to sample_q1, .*sample_q20, is on its way\. This is send 2 of 2\. Drop the rest/);
  assert.match(t, /Send 2 can start once send 1 is in a block\./);
  assert.doesNotMatch(t, /Already sent/);
  assert.equal(signOff(S), true);
  assert.ok(window.localStorage.getItem(holdKey), "nothing lost");
  // once it is in a block, its names are sent, and the last send goes
  S.idv.tx[S1] = { txId: S1, status: "in_block", height: 57851 };
  headNonce = 5;
  t = words(S);
  assert.match(t, /Already sent to sample_q1, .*sample_q19 and sample_q20\. This is send 2 of 2\. Drop the rest/);
  assert.match(t, /Send 2 of 2: sample_q21 can use up to 10 of your TDH for NIC/);
  next = T2;
  view(S, A);
  await settle();
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.deepEqual(drafts().at(-1).body.grantees.map((g) => g.id), [pid(20)]);
  const S2 = signedId(w);
  assert.equal(A.went, `/identity/tx/${S2}`);
  // the last send is followed until it is in a block too; then the hold ends
  assert.equal(JSON.parse(window.localStorage.getItem(holdKey)).pending.txId, S2);
  S.path = "/identity";
  t = words(S);
  assert.match(t, /Send 2, to sample_q21, is on its way\./);
  assert.doesNotMatch(t, /still has|Continue granting proxy TDH/);
  S.idv.tx[S2] = { txId: S2, status: "final", height: 57852 };
  assert.doesNotMatch(words(S), /Send 2|still has/);
  assert.equal(window.localStorage.getItem(holdKey), null, "the last send in a block ends the hold");
  // Drop the rest: kept names go, on purpose
  window.localStorage.setItem(holdKey, JSON.stringify({ L: { ...nicLend(["sample_q21"]).lend }, sent: [{ names: ["sample_q1"] }] }));
  const D = split12({ path: "/identity", ask: askFor(names) });
  press(D, actions(), "Drop the rest");
  assert.equal(window.localStorage.getItem(holdKey), null);
  // while a send is on its way the rest go, and that send is still
  // followed, so nothing new takes its nonce
  window.localStorage.setItem(holdKey, JSON.stringify({ L: { ...nicLend(["sample_q21"]).lend }, sent: [], pending: { names: ["sample_q1"], raw: ["sample_q1"], txId: T1, until: NOW + 3600000, at: NOW, kind: "sent" } }));
  const D2 = split12({ path: "/identity", ask: askFor(persons(30)) });
  press(D2, actions(), "Drop the rest");
  const left = JSON.parse(window.localStorage.getItem(holdKey));
  assert.deepEqual([left.L.who, left.pending.txId], [[], T1]);
  D2.path = T.LEND_PATH;
  D2.idf.form = nicLend(["sample_q30"]);
  assert.match(words(D2), /Send 1, to sample_q1, is on its way\. This is send 2 of 2\./);
  assert.equal(signOff(D2), true);
  // another identity sees no hold of this one's
  window.localStorage.setItem(holdKey, JSON.stringify({ L: { ...nicLend(["sample_q21"]).lend }, sent: [] }));
  const other = split12({ path: "/identity", mine: person(PT, "sample_third", [ME]), ask: askFor(names) });
  assert.doesNotMatch(words(other), /still has/);
  window.localStorage.removeItem(holdKey);
});

test("rule version 12: a wallet with its own rules leaves room for 19 a send; rules that need more than its own key stop the proxy before Sign, named", () => {
  window.localStorage.removeItem(holdKey);
  const names = persons(20);
  const word = (a) => C.addressWord(a);
  const node = (op, inputs, arg) => ({ class: 2, op, inputs, arg });
  const rules = (nodes) => ({ known: true, address: ME, balance: "0", lock: null, pending: null,
    policy: { version: 2, members: [ME, OUT].map((a, index) => ({ index, kind: 1, id: word(a), address: a })), nodes } });
  // the wallet's own key alone meets its POLICY rule: 19 a send
  const alone = split12({ ops: R12(["WALLET_LOCK"]), form: nicLend(names), ask: askFor(names, { [`wr:${ME}`]: rules([node(1, [], "0x00"), node(1, [], "0x01"), node(3, [0, 1], "0x")]) }) });
  let t = words(alone);
  assert.match(t, /This proxy TDH goes out as 2 sends, because this wallet has its own signing rules\. You sign them one at a time, starting with the first 19/);
  assert.equal(signOff(alone), false);
  // its rules need a second key: said, and nothing to sign
  const both = split12({ ops: R12(["WALLET_LOCK"]), form: nicLend(names.slice(0, 2)), ask: askFor(names, { [`wr:${ME}`]: rules([node(1, [], "0x00"), node(1, [], "0x01"), node(2, [0, 1], "0x")]) }) });
  t = words(both);
  assert.match(t, /0x7a3f…c91e has its own signing rules, and they need more than its own key to grant proxy TDH\. This page can't gather those signatures yet\. Grant it from another wallet of your identity\./);
  assert.equal(signOff(both), true);
  // still reading the wallet's rules: nothing to sign yet
  const reading = split12({ ops: R12(["WALLET_LOCK"]), form: nicLend(names.slice(0, 2)), ask: askFor(names) });
  serve();
  assert.match(words(reading), /Checking which wallets need to sign…/);
  assert.equal(signOff(reading), true);
});

test("rule version 12, under the identity's rules: a send kept as a signing request holds the next one back, its names held, until it is in a block", async () => {
  serve();
  window.localStorage.removeItem(holdKey);
  const names = persons(25);
  const S = split12({ ops: R12(["POLICY_SET"]), form: nicLend(names), ask: askFor(names) });
  S.rv = RULED(ANY3, [0, 1, 2], 1);
  let t;
  // a send kept as a signing request for co-signers, as start() hands it
  // on (`lendSent`, kind "request"): its 19 are on their way, not sent, and
  // send 2 waits
  const T1 = "0x" + "7a".repeat(32);
  T.lendSent({ p: P, L: { ...nicLend(names.slice(19)).lend }, sent: [], batch: { names: names.slice(0, 19), raw: names.slice(0, 19) } }, { txId: T1, until: NOW + 23 * 3600000, at: NOW, kind: "request" });
  Object.assign(S.idf, { form: {}, msg: null, phase: "idle" });
  S.idf.ask[`rb:${P}:nic`] = { at: Date.now(), value: X.bookOf([]) };
  t = words(S);
  assert.match(t, /Send 1, to sample_q1, .*sample_q18 and sample_q19, is waiting for the other signatures your identity's rules need\. This is send 2 of 2\. Drop the rest/);
  assert.match(t, /Send 2 can start once send 1 has all its signatures and is in a block\. If it isn't by [A-Z][a-z]{2} \d+ [A-Z][a-z]{2}, \d\d:\d\d [A-Z]+, its names come back to this list\./);
  assert.doesNotMatch(t, /Already sent/);
  assert.equal(signOff(S), true);
  assert.deepEqual(JSON.parse(window.localStorage.getItem(holdKey)).L.who, names.slice(19), "the rest held");
  S.path = "/identity";
  assert.match(words(S), /Your proxy TDH still has 6 names to send to\. Send 1, to sample_q1, .*sample_q19, is waiting for the other signatures your identity's rules need\. Continue granting proxy TDH · Drop the rest/);
  // a request isn't at the node until its last signer sends it: the
  // node's 404, minutes on, gives nothing back
  S.idv.tx[T1] = null;
  S.idv.txAt = { [T1]: NOW + 600000 };
  assert.match(words(S), /is waiting for the other signatures/);
  // in a block: sent, and send 2 opens
  S.path = T.LEND_PATH;
  S.idv.tx[T1] = { txId: T1, status: "in_block", height: 57851 };
  t = words(S);
  assert.match(t, /Already sent to sample_q1, .*sample_q19\. This is send 2 of 2\. Drop the rest/);
  assert.match(t, /Send 2 of 2: Each of these 6 can use up to 10 of your TDH for NIC/);
  assert.equal(signOff(S), false);
  window.localStorage.removeItem(holdKey);
});

test("rule version 12: a send that fails or runs out of time gives its names back first; one the node no longer has holds them until its time is over; an answer that didn't arrive is never called sent", async () => {
  serve();
  window.localStorage.removeItem(holdKey);
  const names = persons(21);
  const w = wallet(ME);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOf(b, (t) => { t.message.header.ruleVersion = 12; }) }];
  reply["/api/v1/chain/id/submit"] = () => [504, { error: "still working" }];
  const S = split12({ wallet: w, form: nicLend(names), ask: askFor(names) });
  const A = actions();
  view(S, A);
  await settle();
  press(S, A, "Sign with MetaMask");
  await settle();
  // the answer didn't arrive: on its way, not sent
  const kept = JSON.parse(window.localStorage.getItem(holdKey));
  assert.equal(kept.pending.kind, "lost");
  const T1 = kept.pending.txId;
  S.path = T.LEND_PATH;
  Object.assign(S.idf, { form: {}, msg: null, phase: "idle" });
  S.idf.ask[`rb:${P}:nic`] = { at: Date.now(), value: X.bookOf([]) };
  let t = words(S);
  assert.match(t, /Send 1, to sample_q1, .*sample_q20, was sent, not confirmed yet\. This is send 2 of 2\./);
  assert.doesNotMatch(t, /Already sent/);
  assert.equal(signOff(S), true);
  // the node doesn't have it two minutes after: a peer's pool may still, so
  // it can arrive until its time is over; its 20 stay held and send 2 waits
  S.idv.tx[T1] = null;
  S.idv.txAt = { [T1]: NOW + 120000 };
  t = words(S);
  assert.match(t, /The node no longer has send 1, to sample_q1, .*sample_q20, but it can still arrive until [A-Z][a-z]{2} \d+ [A-Z][a-z]{2}, \d\d:\d\d [A-Z]+\. Its names stay here until then\./);
  assert.match(t, /Send 2 can start once send 1 is in a block\. If it isn't by [A-Z][a-z]{2} \d+ [A-Z][a-z]{2}, \d\d:\d\d [A-Z]+, its names come back to this list\./);
  assert.doesNotMatch(t, /didn't go through|back in the list/);
  assert.equal(signOff(S), true);
  assert.deepEqual(JSON.parse(window.localStorage.getItem(holdKey)).L.who, ["sample_q21"], "its names held");
  // then it arrives after all: sent, and send 2 opens
  S.idv.tx[T1] = { txId: T1, status: "in_block", height: 57851 };
  t = words(S);
  assert.match(t, /Already sent to sample_q1, .*sample_q19 and sample_q20\. This is send 2 of 2\./);
  assert.equal(signOff(S), false);
  // failed in a block, out of its time, or gone and then out of its time: its names come back first
  const over = NOW + 3600000 + OVER_MS;
  for (const [tx, now, why] of [[{ txId: T1, status: "failed", height: 57851 }, NOW, "didn't go through"], [{ txId: T1, status: "pending" }, over, "ran out of time before it was in a block"], [null, over, "ran out of time before it was in a block"]]) {
    window.localStorage.setItem(holdKey, JSON.stringify({ L: { ...nicLend(["sample_q21"]).lend }, sent: [], pending: { names: ["sample_q1"], raw: ["sample_q1"], txId: T1, until: NOW + 3600000, at: NOW, kind: "sent" } }));
    const F = split12({ ask: askFor(names) });
    F.now = () => now / 1000;
    F.idv.tx = tx === undefined ? {} : { [T1]: tx };
    F.idv.txAt = { [T1]: now };
    t = words(F);
    assert.match(t, new RegExp(`The last send ${why}, so its names are back in the list\\.`));
    assert.deepEqual(JSON.parse(window.localStorage.getItem(holdKey)).L.who, ["sample_q1", "sample_q21"]);
  }
  window.localStorage.removeItem(holdKey);
});

test("rule version 12: the identity's rules not read, or the rule version not read, and the proxy waits with words, never signed", () => {
  window.localStorage.removeItem(holdKey);
  const names = persons(2);
  // the read failed: said, with what to do
  const failed = split12({ ops: R12(["POLICY_SET"]), form: nicLend(names), ask: askFor(names) });
  failed.rv = { shared: {}, wallets: {}, idErr: P };
  let t = words(failed);
  assert.match(t, /This page couldn't read your signing rules, so it can't tell how many names one send takes\. It asks again in a moment\./);
  assert.doesNotMatch(t, /Checking which wallets need to sign/);
  assert.equal(signOff(failed), true);
  // the chain's rule version not yet read: nothing sized, nothing signed
  const unknown = state({ form: nicLend(names), ask: askFor(names) });
  unknown.chain = { ...CHAIN, rule_version: undefined };
  assert.match(words(unknown), /Checking which wallets need to sign…/);
  assert.equal(signOff(unknown), true);
});

test("rule versions 10 and 11: a wallet whose own rules need more than its key stops the proxy before Sign; one whose key alone meets them gives as before", () => {
  window.localStorage.removeItem(holdKey);
  const names = persons(20);
  const word = (a) => C.addressWord(a);
  const node = (op, inputs, arg) => ({ class: 2, op, inputs, arg });
  const rules = (nodes) => ({ known: true, address: ME, balance: "0", lock: null, pending: null,
    policy: { version: 2, members: [ME, OUT].map((a, index) => ({ index, kind: 1, id: word(a), address: a })), nodes } });
  for (const rv of [10, 11]) {
    const at = (o) => { const S = state(o); S.chain = { ...CHAIN, rule_version: rv }; return S; };
    const ops = { ...R12(["WALLET_LOCK"]), ruleVersion: rv };
    const both = at({ ops, form: nicLend(names.slice(0, 2)), ask: askFor(names, { [`wr:${ME}`]: rules([node(1, [], "0x00"), node(1, [], "0x01"), node(2, [0, 1], "0x")]) }) });
    assert.match(words(both), /0x7a3f…c91e has its own signing rules, and they need more than its own key to grant proxy TDH\. This page can't gather those signatures yet\. Grant it from another wallet of your identity\./, `rule version ${rv}`);
    assert.equal(signOff(both), true);
    // its own key alone: today's 20 in one send
    const alone = at({ ops, form: nicLend(names), ask: askFor(names, { [`wr:${ME}`]: rules([node(1, [], "0x00"), node(1, [], "0x01"), node(3, [0, 1], "0x")]) }) });
    const t = words(alone);
    assert.doesNotMatch(t, /sends|own signing rules/);
    assert.match(t, /Each of these 20 can use/);
    assert.equal(signOff(alone), false);
  }
});

test("the one-signature row's 20 identities hold only because a draft whose fee someone else pays never reaches the wallet", () => {
  // 20 identities with one signature (ptdh.js `LEND_ROOM`'s plain row); under
  // a sponsor at 51 they would take up to 5,941,855 (mode 2), past the
  // floor of maxTxWork, 5,870,000
  assert.equal(T.LEND_ROOM.plain[20], 0);
  assert.equal(T.LEND_ROOM.plain[0], 18);
  const body = { scope: { flags: 2, categories: [], repWaves: [], waves: [], decisions: [] }, endDay: N + 30, grantees: Array.from({ length: 20 }, (_, i) => ({ kind: 1, id: pid(i) })), amounts: ["10"] };
  const check = (change) => {
    const d = draftOf({ opType: "PTDH_GRANT", principal: P, signer: ME, body }, change);
    return X.checkIdentityDraft(d.typedData, { op: "PTDH_GRANT", body, principal: P, signer: ME, networkId: NET, txId: d.txId, maxFee: d.fee.maxFee, now: NOW });
  };
  assert.deepEqual(check(), []);
  assert.ok(check((t) => { t.message.header.sponsorRef = "0x" + "5a".repeat(32); }).includes("its fee is paid by someone else"));
  assert.ok(check((t) => { t.message.header.feeMode = 1; }).includes("its fee is paid by someone else"));
});

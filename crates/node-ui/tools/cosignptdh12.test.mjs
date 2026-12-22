// Proxy TDH under an identity's signing rules from rule version 12
// (assets/identity.js, assets/rules.js, assets/cosign.js, assets/ptdh.js):
// proxy TDH's send signed first here and kept as a signing request for the
// rule's co-signer, who reads on Sign a request every recipient by name
// and id, how much each, what for, until when and what the wallet shows,
// before signing; the proxy's next send waits for it in a block. The node's
// answers are chain-api's with the rule version 12 classes (f42a593dc:
// describe reads PTDH_GRANT and PTDH_END_SET under the money rule). Every
// identity, wallet and figure is made up.
//
//   node --test crates/node-ui/tools/cosignptdh12.test.mjs

import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf as rawText, all, clearNonces } from "./dom.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.])/g, "$1");

installDom();
// each case its own browser: no number an earlier case's change holds
beforeEach(() => clearNonces());
const X = await import("../assets/identity.js");
const C = await import("../assets/chain.js");
const T = await import("../assets/ptdh.js");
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
const settle = async () => { for (let i = 0; i < 12; i++) await new Promise((r) => setImmediate(r)); };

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
// GET /chain's base fees: the whole draft check refuses a fee limit far above them
const CHAIN = { state: "live", network_id: NET, currency: { symbol: "$fake6529", asset_id: "0x" + "80".repeat(32), decimals: 18, test: true }, fees: { base: [{ resource: 0, kind: "ru", per_unit: "1000000000000" }, { resource: 1, kind: "bytes", per_unit: "100000000000" }] }, rule_version: 8 };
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

// ---------------------------------------------------------------- rule version 12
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
const tree3 = (op, k) => ({ op, ...(k ? { k } : {}), of: [0, 1, 2].map((member) => ({ op: "member", member })) });
const RULED = (tree = tree3("atLeast", 2), alone = [], most = 2) => {
  const policy = { version: 1, members: [ME, W2, W3].map((address, index) => ({ index, address, bound: true })), recovery: false,
    rules: [{ class: "money", tree, direct: true, fewest: Math.min(2, most), most, alone }, { class: "policy", tree: tree3("atLeast", 2), direct: true, fewest: 2, most: 2, alone: [] }] };
  return { shared: {}, wallets: {}, id: { account: P, kind: "identity", policy, pending: null, seq: "0" }, idFor: P };
};
// ---------------------------------------------------------------- the node's reading of a proxy's request
// chain-api policy.rs describe with the rule version 12 classes (f42a593dc:
// policy_class_in with Rules::ptdh_classes): PTDH_GRANT and PTDH_END_SET
// under an identity's money rule, its signatures, and no effect (describe
// has no pTDH arm, so Sign a request says the proxy TDH from its body).
const K = await import("../assets/cosign.js");
const { unsignedOf } = await import("./walletdraft.mjs");
const SIG = { [ME]: "0x" + "a1".repeat(32) + "11".repeat(32) + "1b", [W2]: "0x" + "b2".repeat(32) + "12".repeat(32) + "1c", [W3]: "0x" + "c3".repeat(32) + "13".repeat(32) + "1b" };
const WHO = Object.fromEntries(Object.entries(SIG).map(([a, s]) => [s, a]));
function signer(account) {
  const w = { calls: [], account };
  w.provider = { request: async ({ method, params }) => { w.calls.push([method, params]); if (method === "eth_requestAccounts") return [w.account]; return SIG[w.account]; } };
  w.info = { name: "MetaMask", uuid: "mm" };
  return w;
}
// each draft's typed data by its bytes, as the node would read them back;
// `keyType`: the first signer's (5 and 6: a 6529 wallet's)
const TYPED = {};
function draftOfRequest(req, keyType = 1) {
  const d = draftOf(req, (t) => { t.message.header.expiresAt = String(NOW + 23 * 3600000); t.message.header.ruleVersion = 12; t.message.header.keyType = keyType; });
  // the header in the bytes, as chain-tx writes it, then the ID as filler
  const unsigned = unsignedOf(d.typedData.message.header, d.typedData.domain.salt, 200).slice(0, -64) + d.txId.slice(2);
  TYPED[unsigned] = d.typedData;
  return { ...d, txId: C.eip712Digest(d.typedData), unsigned };
}
const MEMBERS = [ME, W2, W3];
function reading(unsigned, sigs, k = 2) {
  const typed = TYPED[unsigned];
  const got = sigs.map((s) => WHO[s] || null);
  const rows = got.map((a, i) => (a == null ? { address: null, ok: false, problem: "bad" } : got.indexOf(a) < i ? { address: a, ok: false, problem: "twice" } : MEMBERS.includes(a) ? { address: a, role: a === ME ? 0 : 2, ok: true, problem: null } : { address: a, role: 2, ok: false, problem: "not_member" }));
  const signed = MEMBERS.filter((m) => rows.some((r) => r.ok && r.address === m));
  const n = signed.length;
  const complete = n >= k && signed.includes(ME);
  const tree = k === 1 ? { op: "any", of: [0, 1, 2].map((member) => ({ op: "member", member })) } : { op: "atLeast", k, of: [0, 1, 2].map((member) => ({ op: "member", member })) };
  return {
    txId: C.eip712Digest(typed), opType: C.TX_TYPES[typed.primaryType === "PtdhGrant" ? "PTDH_GRANT" : "PTDH_END_SET"].op, opName: typed.primaryType === "PtdhGrant" ? "PTDH_GRANT" : "PTDH_END_SET", opVersion: 1,
    typedData: typed, header: typed.message.header, admission: null,
    principal: { id: P, kind: "identity", status: "active", handle: "sample_holder" }, entry0: ME, joiner: null, class: "money",
    rule: { kind: "rule", class: "money", tree, members: MEMBERS.map((a, i) => ({ index: i, address: a, bound: true, signed: signed.includes(a), helps: !signed.includes(a) && n < k, entry0: a === ME })),
      entry0Member: true, meets: n >= k, canComplete: n <= k, fewestMore: n <= k ? k - n : null, fewest: k, most: k },
    signatures: rows, complete, submit: complete ? [{ role: 0, keyType: 1, sig: SIG[ME] }, ...signed.filter((a) => a !== ME).map((a) => ({ role: 2, keyType: 1, sig: SIG[a] }))] : [],
    room: 2, workOk: true, window: { notBefore: String(NOW - 60000), expiresAt: String(NOW + 23 * 3600000), nowMs: String(NOW), state: "open" },
    nonce: { lane: 0, nonce: "4", next: "4", state: "ready" },
    fee: { maxFee: typed.message.header.maxFee, maxWork: "1800000", sizeBytes: 3000, payer: { kind: "identity", account: P } },
    effect: null,
    ready: complete,
  };
}
const slow = async () => { for (let j = 0; j < 4; j++) { await new Promise((r) => setTimeout(r, 2)); for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r)); } };
// the names the request's page asks for, as the node answers them
const namesGet = (names) => (key, url, ms, ok, bad) => {
  const m = /\/identities\/(0x[0-9a-f]{64})\?at=head$/.exec(url);
  if (m) { const i = names.findIndex((_, j) => pid(j) === m[1]); return i >= 0 ? ok({ data: person(pid(i), names[i], []) }) : bad({ status: 404 }); }
};

test("rule version 12, proxy TDH under the identity's rules: the first wallet signs, the request waits for its co-signer, who reads every recipient by name and id before signing; then the proxy's next send opens", async () => {
  serve();
  window.localStorage.removeItem(holdKey);
  const names = persons(25);
  const me = signer(ME);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOfRequest(b) }];
  reply["/api/v1/chain/id/describe"] = (b) => [200, { read: {}, data: reading(b.unsigned, b.signatures.map((s) => s.sig)) }];
  const S = split12({ wallet: me, ops: R12(["POLICY_SET"]), form: nicLend(names), ask: askFor(names) });
  S.rv = RULED();
  const A = actions();
  view(S, A);
  await slow();
  let t = words(S);
  // 2 sends with or without the co-signer, so the names are the reason; the co-signer makes the first 19
  assert.match(t, /This proxy TDH goes out as 2 sends, because one send takes at most 20 names\. You sign them one at a time, starting with the first 19; the others wait in this list for their send\. Each send waits until it has all its signatures and is in a block, for up to 23 hours, before the next can start/);
  press(S, A, "Sign with MetaMask");
  await slow();
  // the draft has room for the co-signer; the first wallet signs the node's typed data
  const req = drafts().at(-1);
  assert.deepEqual(req.cosigners, [W2]);
  assert.equal(req.body.grantees.length, 19);
  assert.equal(signsOf(me).length, 1);
  const txId = A.went.split("/").pop();
  assert.equal(A.went, `${K.SIGN_PATH}/${txId}`);
  // kept as a request: its 19 on their way, not sent; send 2 waits for them
  const hold = JSON.parse(window.localStorage.getItem(holdKey));
  assert.deepEqual([hold.pending.kind, hold.pending.txId, hold.pending.names.length, hold.L.who.length], ["request", txId, 19, 6]);
  Object.assign(S.idf, { form: {}, msg: null, phase: "idle" });
  S.idf.ask[`rb:${P}:nic`] = { at: Date.now(), value: X.bookOf([]) };
  t = words(S);
  assert.match(t, /Send 1, to sample_q1, .*sample_q19, is waiting for the other signatures your identity's rules need\. This is send 2 of 2\./);
  assert.match(t, /Send 2 can start once send 1 has all its signatures and is in a block\. If it isn't by [A-Z][a-z]{2} \d+ [A-Z][a-z]{2}, \d\d:\d\d [A-Z]+, its names come back to this list\./);
  assert.equal(signOff(S), true);
  // the co-signer's page: who gets it, how much, for what, until when
  S.path = A.went;
  const C2 = K.cos(S);
  C2.sent[txId] = null;
  const w2 = signer(W2);
  Object.assign(C2, { wallet: w2, account: W2 });
  K.signPage(S, A);
  await slow();
  K.signReads(S, namesGet(names), () => {});
  t = textOf(K.signPage(S, A).main);
  assert.match(t, /Sign a request Grant up to 10 of identity sample_holder's TDH as proxy TDH to each of 19 recipients, until Wed 30 Dec 2026\./);
  assert.match(t, /Who gets it, 19 recipients: 1\. sample_q1 \(identity 0x(0101){16}\)\. 2\. sample_q2 \(identity 0x(0102){16}\)\./);
  assert.match(t, /19\. sample_q19 \(identity 0x(0119){16}\)\./);
  assert.match(t, /How much: up to 10 TDH each, 190 TDH in all\. Each of these 19 can use up to 10 of your TDH for NIC, until Wed 30 Dec 2026\. They can rate with it at once, and the NIC you can give yourself drops by 190\./);
  assert.doesNotMatch(t, /doesn't sign this kind/);
  // what MetaMask shows, line by line, each id beside its name
  assert.match(t, /Your wallet shows Means primaryType PtdhGrant the kind of transaction principal …a1c4 identity sample_holder flags 2 NIC endDay 20817 Wed 30 Dec 2026, the day it ends kind 1 an identity id …0101 sample_q1 kind 1 an identity id …0102 sample_q2/);
  assert.match(t, /amounts 10 10 TDH for each/);
  // the co-signer signs, and the rule met, it goes to the node
  reply["/api/v1/chain/id/submit"] = () => [200, { read: {}, data: { txId, accepted: true } }];
  const btn = all(K.signPage(S, A).main, "button").find((x) => textOf(x).includes("Sign with MetaMask") && !x.hasAttribute("disabled"));
  assert.ok(btn, "Sign with MetaMask");
  btn.click();
  await slow();
  assert.equal(signsOf(w2).length, 1);
  const sub = sent.find(([p]) => p.endsWith("/submit"));
  assert.ok(sub, "sent");
  assert.deepEqual(sub[1].signatures.map((s) => [s.role, s.sig]), [[0, SIG[ME]], [2, SIG[W2]]]);
  // in a block: sent, and the proxy's second send opens
  S.path = T.LEND_PATH;
  S.idv.tx[txId] = { txId, status: "in_block", height: 57851 };
  t = words(S);
  assert.match(t, /Already sent to sample_q1, .*sample_q19\. This is send 2 of 2\./);
  assert.match(t, /Send 2 of 2: Each of these 6 can use up to 10 of your TDH for NIC/);
  assert.equal(signOff(S), false);
  window.localStorage.removeItem(holdKey);
});

test("rule version 12, a wallet that meets the identity's rules on its own: the same request, sent to the node at once", async () => {
  serve();
  // a fresh browser: no request the case before kept holds its number
  window.localStorage.clear();
  const names = persons(25);
  const me = signer(ME);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { read: {}, data: draftOfRequest(b) }];
  reply["/api/v1/chain/id/describe"] = (b) => [200, { read: {}, data: reading(b.unsigned, b.signatures.map((s) => s.sig), 1) }];
  reply["/api/v1/chain/id/submit"] = (b) => [200, { read: {}, data: { txId: "0x" + "00".repeat(32), accepted: true } }];
  const S = split12({ wallet: me, ops: R12(["POLICY_SET"]), form: nicLend(names), ask: askFor(names) });
  // this wallet alone, or the other two together: it meets the rule on its own
  S.rv = RULED({ op: "any", of: [{ op: "member", member: 0 }, { op: "all", of: [1, 2].map((member) => ({ op: "member", member })) }] }, [0], 2);
  const A = actions();
  view(S, A);
  await slow();
  const t0 = words(S);
  assert.match(t0, /This proxy TDH goes out as 2 sends, because one send takes at most 20 names\. You sign them one at a time, starting with the first 20; the others wait in this list for their send\./);
  assert.doesNotMatch(t0, /Each send waits until it has all its signatures/, "no co-signer to wait for");
  press(S, A, "Sign with MetaMask");
  await slow();
  const req = drafts().at(-1);
  assert.equal(req.cosigners, undefined, "no room for a co-signer");
  assert.equal(signsOf(me).length, 1);
  const sub = sent.find(([p]) => p.endsWith("/submit"));
  assert.ok(sub, "sent at once");
  assert.deepEqual(sub[1].signatures.map((s) => [s.role, s.sig]), [[0, SIG[ME]]]);
  const hold = JSON.parse(window.localStorage.getItem(holdKey));
  assert.deepEqual([hold.pending.kind, hold.pending.names.length, hold.L.who.length], ["sent", 20, 5]);
  window.localStorage.removeItem(holdKey);
});

test("Sign a request reads proxy TDH whole: a wallet said to be a wallet, Everything's warning, a category by its ID, a name still read; a new end date with the proxy it moves and its giver", () => {
  const typed = (primary, body, principal = P) => ({ primaryType: primary, message: { header: { principal }, body } });
  const WAL = C.addressWord("0x5d0100000000000000000000000000000000ab12");
  const d = { opName: "PTDH_GRANT", typedData: typed("PtdhGrant", { scope: { flags: 1, categories: [], repWaves: [], waves: [], decisions: [] }, endDay: N + 7, grantees: [{ kind: 1, id: PO }, { kind: 2, id: WAL }, { kind: 1, id: PT }], amounts: ["500"] }) };
  const N1 = { ids: { [PO]: OTHER, [PT]: undefined }, objects: {} };
  assert.equal(T.ptdhRequestTitle(d, "identity sample_holder", N1), "Grant up to 500 of identity sample_holder's TDH as proxy TDH to each of 3 recipients, until Mon 7 Dec 2026.");
  const lines = T.ptdhRequestLines(d, N1);
  assert.deepEqual(lines.slice(0, 5), [
    "Who gets it, 3 recipients:",
    `1. sample_other (identity ${PO}).`,
    "2. wallet 0x5d0100000000000000000000000000000000ab12, a wallet and not an identity: only that wallet can use it.",
    `3. identity ${PT} (its name is still being read).`,
    "How much: up to 500 TDH each, 1,500 TDH in all.",
  ]);
  assert.match(lines.filter((x) => typeof x === "string").join(" "), /can use up to 500 of your TDH for all votes and ratings, until Mon 7 Dec 2026\./);
  assert.deepEqual(lines.at(-1), { warn: "Everything covers every use of proxy TDH. They can vote in every decision and give REP, NIC and wave REP for your identity, with up to the amount granted, until the end date. Sign only if you would trust them with all of that." });
  assert.deepEqual(T.ptdhRequestCheck(d, N1).find(([k, v]) => k === "id" && v === "…ab12"), ["id", "…ab12", "wallet 0x5d01…ab12"]);
  assert.equal(T.ptdhRequestCheck(d, N1)[0][2], "everything");
  assert.equal(T.ptdhRequestStop(d, N1), null);
  // one recipient, REP in a named category: the category by its ID, to check by name
  const ART_ID = X.categoryId("Art");
  const one = { opName: "PTDH_GRANT", typedData: typed("PtdhGrant", { scope: { flags: 0, categories: [ART_ID], repWaves: [], waves: [WAVE], decisions: [] }, endDay: N + 30, grantees: [{ kind: 1, id: PO }], amounts: ["5000"] }) };
  const N2 = { ids: { [PO]: OTHER }, objects: { [WAVE]: { number: 12 } } };
  assert.equal(T.ptdhRequestTitle(one, "identity sample_holder", N2), "Grant up to 5,000 of identity sample_holder's TDH as proxy TDH to sample_other, until Wed 30 Dec 2026.");
  const l2 = T.ptdhRequestLines(one, N2).join(" ");
  assert.match(l2, new RegExp(`^Who gets it: sample_other \\(identity ${PO}\\)\\. How much: up to 5,000 TDH\\.`));
  assert.match(l2, /for votes in wave 12's decisions, and REP in a category, until Wed 30 Dec 2026\./);
  assert.match(l2, new RegExp(`The category is named by ID: ${ART_ID}\\. This validator can't read a category's name from its ID: type the name below to check it, or ask whoever started this request\\.`));
  // a new end date: the proxy it moves, read from the chain, with its giver
  const end = { opName: "PTDH_END_SET", typedData: typed("PtdhEndSet", { grantId: G2, endDay: N + 90 }) };
  assert.deepEqual(T.ptdhNeeds(end), { ids: [], waves: [], decisions: [], grant: G2.toLowerCase(), wallets: [] });
  const N3 = { grant: LENT[0], ids: { [P]: ID(), [PO]: OTHER }, objects: { [WAVE]: { number: 12 } } };
  assert.deepEqual(T.ptdhNeeds(end, N3), { ids: [P, PO], waves: [WAVE], decisions: [], grant: G2.toLowerCase(), wallets: [] });
  assert.equal(T.ptdhRequestTitle(end, "identity sample_holder", N3), "Change when identity sample_holder's proxy TDH ends, to Sun 28 Feb 2027.");
  assert.deepEqual(T.ptdhRequestLines(end, N3), [
    `The proxy TDH: 40,000 TDH granted by sample_holder (identity ${P}) to sample_other (identity ${PO}), for votes in wave 12's decisions. It ends on Wed 30 Dec 2026 now.`,
    "After this it ends on Sun 28 Feb 2027, later than now.",
  ]);
  assert.deepEqual(T.ptdhRequestCheck(end, N3), [["grantId", "…22bb", "the 40,000 proxy TDH granted by sample_holder to sample_other"], ["endDay", String(N + 90), "Sun 28 Feb 2027, the day it ends"]]);
  assert.equal(T.ptdhRequestStop(end, N3), null, "its lender makes it last longer");
  // the same day: said as it is
  const same = { opName: "PTDH_END_SET", typedData: typed("PtdhEndSet", { grantId: G2, endDay: N + 30 }) };
  assert.equal(T.ptdhRequestLines(same, N3)[1], "After this it ends on Wed 30 Dec 2026, the same day as now.");
});

test("a new end date from an identity that is neither its giver nor its holder is refused, both named, whichever way it moves; its holder only shortens", () => {
  const at = (endDay) => ({ opName: "PTDH_END_SET", typedData: { primaryType: "PtdhEndSet", message: { header: { principal: P }, body: { grantId: G2, endDay } } } });
  const ids = { [P]: ID(), [PO]: OTHER, [PT]: THIRD };
  const neither = { ...LENT[0], grantor: PT, grantee: { kind: "identity", principalId: PO, wallet: null } };
  const words = `Only the identity that granted this proxy TDH, sample_third (identity ${PT}), or the proxy, sample_other (identity ${PO}), can change when it ends, so the chain would refuse this change.`;
  assert.deepEqual(T.ptdhRequestStop(at(N + 10), { grant: neither, ids }), { words }, "sooner");
  assert.deepEqual(T.ptdhRequestStop(at(N + 90), { grant: neither, ids }), { words }, "later");
  // its holder: sooner yes, later only by its giver
  const held = { ...LENT[0], grantor: PT, grantee: { kind: "identity", principalId: P, wallet: null } };
  assert.equal(T.ptdhRequestStop(at(N + 10), { grant: held, ids }), null);
  assert.match(T.ptdhRequestStop(at(N + 90), { grant: held, ids }).words, /^Only the identity that granted this proxy TDH, sample_third \(identity 0x(c3d5){16}\), can make it last longer/);
  // given to a wallet: the identity that wallet belongs to is its side
  const W9 = "0x5d0200000000000000000000000000000000cd34";
  const toWallet = { ...LENT[0], grantor: PT, grantee: { kind: "wallet", principalId: null, wallet: W9 } };
  assert.deepEqual(T.ptdhNeeds(at(N + 10), { grant: toWallet }).wallets, [W9]);
  assert.deepEqual(T.ptdhRequestStop(at(N + 10), { grant: toWallet, ids }), { words: "Checking the identity of the wallet that holds this proxy TDH…", wait: true });
  assert.match(T.ptdhRequestStop(at(N + 10), { grant: toWallet, ids, wallets: { [W9]: "?" } }).words, /couldn't read the identity of the wallet that holds this proxy TDH, so this change can't be signed yet\./);
  assert.equal(T.ptdhRequestStop(at(N + 10), { grant: toWallet, ids, wallets: { [W9]: { principalId: P } } }), null, "a wallet of this identity");
  assert.deepEqual(T.ptdhRequestStop(at(N + 10), { grant: toWallet, ids, wallets: { [W9]: { principalId: PO } } }),
    { words: `Only the identity that granted this proxy TDH, sample_third (identity ${PT}), or the proxy, wallet ${W9}, or the identity it belongs to, sample_other (identity ${PO}), can change when it ends, so the chain would refuse this change.` });
  assert.match(T.ptdhRequestStop(at(N + 10), { grant: toWallet, ids, wallets: { [W9]: false } }).words, new RegExp(`or the proxy, wallet ${W9}, can change when it ends`));
});

test("a proxy's amounts as the chain reads them: one each when they differ, the true sum, each beside its recipient; a count the chain refuses is never signed", () => {
  const typed = (body) => ({ primaryType: "PtdhGrant", message: { header: { principal: P }, body } });
  const grantees = [{ kind: 1, id: PO }, { kind: 1, id: PT }, { kind: 1, id: PS }];
  const N1 = { ids: { [PO]: OTHER, [PT]: THIRD, [PS]: SHARED }, objects: {} };
  const scope = { flags: 2, categories: [], repWaves: [], waves: [], decisions: [] };
  // 1, 1 and 1,000,000,000: never "up to 1 TDH each"
  const d = { opName: "PTDH_GRANT", typedData: typed({ scope, endDay: N + 30, grantees, amounts: ["1", "1", "1000000000"] }) };
  assert.equal(T.ptdhRequestTitle(d, "identity sample_holder", N1), "Grant different amounts of identity sample_holder's TDH as proxy TDH to 3 recipients, 1,000,000,002 TDH in all, until Wed 30 Dec 2026.");
  const lines = T.ptdhRequestLines(d, N1);
  assert.deepEqual(lines.slice(0, 5), [
    "Who gets it, 3 recipients, each with its own amount:",
    `1. sample_other (identity ${PO}): up to 1 TDH.`,
    `2. sample_third (identity ${PT}): up to 1 TDH.`,
    `3. sample_shared (identity ${PS}): up to 1,000,000,000 TDH.`,
    "How much: different amounts, 1,000,000,002 TDH in all.",
  ]);
  assert.equal(lines[5], "Each of these 3 can use up to the amount beside their name above, of your TDH, for NIC, until Wed 30 Dec 2026.");
  assert.match(lines.join(" "), /the NIC you can give yourself drops by 1,000,000,002\./);
  assert.doesNotMatch(lines.join(" "), /up to 1 TDH each|3 TDH in all/);
  const rows = T.ptdhRequestCheck(d, N1).filter(([k]) => k === "id" || k === "amounts");
  assert.deepEqual(rows, [
    ["id", "…b7e2", "sample_other"], ["amounts", "1", "1 TDH for sample_other"],
    ["id", "…c3d5", "sample_third"], ["amounts", "1", "1 TDH for sample_third"],
    ["id", "…d9f1", "sample_shared"], ["amounts", "1000000000", "1,000,000,000 TDH for sample_shared"],
  ]);
  assert.equal(T.ptdhRequestStop(d, N1), null);
  // one each, all the same: as one shared amount
  const even = { opName: "PTDH_GRANT", typedData: typed({ scope, endDay: N + 30, grantees, amounts: ["7", "7", "7"] }) };
  assert.equal(T.ptdhRequestTitle(even, "identity sample_holder", N1), "Grant up to 7 of identity sample_holder's TDH as proxy TDH to each of 3 recipients, until Wed 30 Dec 2026.");
  assert.equal(T.ptdhRequestCheck(even, N1).filter(([k]) => k === "amounts").length, 3, "a row for each amount the wallet shows");
  // two amounts for three: the chain refuses it (check_grant, field 4)
  const bad = { opName: "PTDH_GRANT", typedData: typed({ scope, endDay: N + 30, grantees, amounts: ["1", "2"] }) };
  assert.equal(T.ptdhRequestTitle(bad, "identity sample_holder", N1), "Proxy TDH from identity sample_holder that the chain would refuse: 2 amounts for 3 recipients.");
  assert.deepEqual(T.ptdhRequestStop(bad, N1), { words: "This request has 2 amounts for 3 recipients. The chain takes one amount for all of them or one for each, so it would refuse this. Don't sign it." });
  assert.equal(T.ptdhRequestLines(bad, N1).at(-1), "Amounts: 1 and 2 TDH, 2 for 3 recipients.");
  assert.deepEqual(T.ptdhRequestCheck(bad, N1).filter(([k]) => k === "amounts").map((r) => r[2]), ["one of 2 amounts for 3 recipients, which the chain refuses", "one of 2 amounts for 3 recipients, which the chain refuses"]);
});

test("a new end date is signed only once its proxy is read: pending, a failed read and a missing proxy keep Sign off; a later end from an identity that isn't the giver is refused, named", async () => {
  serve();
  window.localStorage.clear();
  const d = draftOfRequest({ opType: "PTDH_END_SET", principal: P, signer: ME, body: { grantId: G2, endDay: N + 90 } });
  const txId = d.txId.toLowerCase();
  K.keepRequest(txId, { unsigned: d.unsigned, sigs: [SIG[ME]], until: NOW + 23 * 3600000 });
  reply["/api/v1/chain/id/describe"] = (b) => [200, { read: {}, data: reading(b.unsigned, b.signatures.map((s) => s.sig)) }];
  let lender = ID();
  const page = async (answer) => {
    const S = split12({ path: `${K.SIGN_PATH}/${txId}` });
    const A = actions();
    const C2 = K.cos(S);
    C2.sent[txId] = null;
    Object.assign(C2, { wallet: signer(W2), account: W2 });
    K.signPage(S, A);
    await slow();
    const get = (key, url, ms, ok, bad) => { if (/\/ptdh\/grants\//.test(url)) answer(ok, bad); else if (/\/identities\//.test(url)) { const id = /identities\/(0x[0-9a-f]{64})/.exec(url)[1]; if (id === P && lender === false) return bad({ status: 404 }); if (id === P && lender === "fail") return bad({ status: 500 }); ok({ data: id === P ? lender : id === PO ? OTHER : THIRD }); } };
    K.signReads(S, get, () => {});
    K.signReads(S, get, () => {});
    const main = K.signPage(S, A).main;
    return { t: textOf(main), sign: all(main, "button").some((x) => textOf(x).includes("Sign with MetaMask")) };
  };
  let v = await page(() => {});
  assert.match(v.t, /Reading the proxy TDH this changes…/);
  assert.equal(v.sign, false, "not while the loan is read");
  v = await page((ok, bad) => bad({ status: 500 }));
  assert.match(v.t, /This validator couldn't read the proxy TDH this changes, so it can't be signed yet\. It asks again in a moment\./);
  assert.equal(v.sign, false);
  v = await page((ok, bad) => bad({ status: 404 }));
  assert.match(v.t, new RegExp(`This validator can't find the proxy TDH with ID ${G2.toLowerCase()}, so the chain would refuse this change\\.`));
  assert.equal(v.sign, false);
  // the giver read with no level, or unknown: said, Sign off
  lender = ID({ level: null });
  v = await page((ok) => ok({ data: LENT[0] }));
  assert.match(v.t, /This validator doesn't have today's TDH day yet, so it can't check this change\. Try again later\./);
  assert.equal(v.sign, false);
  lender = false;
  v = await page((ok) => ok({ data: LENT[0] }));
  assert.match(v.t, new RegExp(`This validator doesn't know the identity that granted this proxy TDH, ${P}, so it can't check this change\\.`));
  assert.equal(v.sign, false);
  lender = "fail";
  v = await page((ok) => ok({ data: LENT[0] }));
  assert.match(v.t, new RegExp(`This validator couldn't read the identity that granted this proxy TDH, ${P}, so it can't check this change yet\\. It asks again in a moment\\.`));
  assert.equal(v.sign, false);
  lender = ID();
  v = await page((ok) => ok({ data: LENT[0] }));
  assert.match(v.t, new RegExp(`The proxy TDH: 40,000 TDH granted by sample_holder \\(identity ${P}\\) to sample_other \\(identity ${PO}\\)`));
  assert.equal(v.sign, true, "the lender's own later end");
  // a proxy another identity gave: only its giver makes it last longer
  v = await page((ok) => ok({ data: { ...LENT[0], grantor: PT, grantee: { kind: "identity", principalId: P, wallet: null } } }));
  assert.match(v.t, new RegExp(`Only the identity that granted this proxy TDH, sample_third \\(identity ${PT}\\), can make it last longer, so the chain would refuse this change\\.`));
  assert.equal(v.sign, false);
  // a sooner end from that side is the chain's to take
  const sooner = { opName: "PTDH_END_SET", typedData: { primaryType: "PtdhEndSet", message: { header: { principal: P }, body: { grantId: G2, endDay: N + 10 } } } };
  assert.equal(T.ptdhRequestStop(sooner, { grant: { ...LENT[0], grantor: PT, grantee: { kind: "identity", principalId: P, wallet: null } }, ids: { [PT]: THIRD } }), null);
  // a proxy between two other identities: neither side's, refused before Sign
  v = await page((ok) => ok({ data: { ...LENT[0], grantor: PT } }));
  assert.match(v.t, new RegExp(`Only the identity that granted this proxy TDH, sample_third \\(identity ${PT}\\), or the proxy, sample_other \\(identity ${PO}\\), can change when it ends, so the chain would refuse this change\\.`));
  assert.equal(v.sign, false);
});

test("a category named by its ID: the one who signs types its name and the page says whether it matches", async () => {
  serve();
  window.localStorage.clear();
  const ART_ID = X.categoryId("Art");
  const d = draftOfRequest({ opType: "PTDH_GRANT", principal: P, signer: ME, body: { scope: { flags: 0, categories: [ART_ID], repWaves: [], waves: [], decisions: [] }, endDay: N + 30, grantees: [{ kind: 1, id: PO }], amounts: ["5000"] } });
  const txId = d.txId.toLowerCase();
  K.keepRequest(txId, { unsigned: d.unsigned, sigs: [SIG[ME]], until: NOW + 23 * 3600000 });
  reply["/api/v1/chain/id/describe"] = (b) => [200, { read: {}, data: reading(b.unsigned, b.signatures.map((s) => s.sig)) }];
  const S = split12({ path: `${K.SIGN_PATH}/${txId}` });
  const A = actions();
  K.cos(S).sent[txId] = null;
  K.signPage(S, A);
  await slow();
  const type = (text) => {
    const input = all(K.signPage(S, A).main, "input").find((x) => x.getAttribute("aria-label") === `The name of the category with ID ${ART_ID}`);
    assert.ok(input, "a field to check the category");
    for (const f of input.listeners.input) f({ target: { value: text } });
    return textOf(K.signPage(S, A).main);
  };
  let t = textOf(K.signPage(S, A).main);
  assert.match(t, new RegExp(`The category is named by ID: ${ART_ID}\\.`));
  assert.match(t, /Type the category's name to check it/);
  t = type("art");
  assert.match(t, new RegExp(`Yes: art is the category with ID ${ART_ID}\\.`));
  t = type("Music");
  assert.match(t, new RegExp(`No: Music isn't the category with ID ${ART_ID}\\.`));
  assert.match(t, new RegExp(ART_ID), "the ID stays in full");
});

test("Sign a request takes proxy TDH's two changes, checked as the chain types them, and no other proxy TDH change", () => {
  for (const op of ["PTDH_GRANT", "PTDH_END_SET"]) assert.equal(K.REQUEST_OPS[op], C.TX_TYPES[op], op);
  for (const op of ["PTDH_REVOKE", "PTDH_RATE"]) assert.equal(K.REQUEST_OPS[op], undefined, `${op} stays one wallet's`);
  const body = { scope: { flags: 2, categories: [], repWaves: [], waves: [], decisions: [] }, endDay: N + 30, grantees: [{ kind: 1, id: PO }], amounts: ["10"] };
  const d = draftOf({ opType: "PTDH_GRANT", principal: P, signer: ME, body });
  assert.deepEqual(K.checkRequestTyped(d.typedData, { opName: "PTDH_GRANT", txId: d.txId, networkId: NET }), []);
  const e = draftOf({ opType: "PTDH_END_SET", principal: P, signer: ME, body: { grantId: G2, endDay: N + 90 } });
  assert.deepEqual(K.checkRequestTyped(e.typedData, { opName: "PTDH_END_SET", txId: e.txId, networkId: NET }), []);
  // a struct type changed is refused before any wallet sees it
  const bad = draftOf({ opType: "PTDH_GRANT", principal: P, signer: ME, body }, (t) => { t.types.PtdhGrantee[0].type = "uint16"; });
  assert.match(K.checkRequestTyped(bad.typedData, { opName: "PTDH_GRANT", txId: bad.txId, networkId: NET }).join("; "), /its PtdhGrantee type isn't the chain's/);
});

test("a new end date the chain refuses for its proxy or its day is stopped before Sign: a proxy already ended, one whose end day has come, a day outside tomorrow to a year ahead", () => {
  const at = (endDay) => ({ opName: "PTDH_END_SET", typedData: { primaryType: "PtdhEndSet", message: { header: { principal: P }, body: { grantId: G2, endDay } } } });
  const ids = { [P]: ID(), [PO]: OTHER };
  const loan = (o = {}) => ({ ...LENT[0], ...o });
  // the giver's own proxy, its day inside the range: nothing stops it
  assert.equal(T.ptdhRequestStop(at(N + 90), { grant: loan(), ids }), null);
  // already ended (PTDH_NOT_LIVE)
  assert.deepEqual(T.ptdhRequestStop(at(N + 90), { grant: loan({ status: "ended" }), ids }), { words: "This proxy TDH has already ended, so the chain would refuse this change." });
  // its end day has come (PTDH_LAPSED): today, or before
  for (const day of [N, N - 3]) {
    assert.deepEqual(T.ptdhRequestStop(at(N + 90), { grant: loan({ endDay: day }), ids }), { words: `This proxy TDH's end day, ${T.dayText(day)}, has come, so it can't be changed any more and the chain would refuse this change.` });
  }
  assert.match(T.ptdhRequestStop(at(N + 90), { grant: loan({ endDay: N }), ids }).words, /^This proxy TDH's end day, Mon 30 Nov 2026, has come/);
  // a new day outside N + 1 to N + 366 (PTDH_END_DAY, R2), named as dates
  const range = "Proxy TDH's new end day must be from Tue 1 Dec 2026 to Wed 1 Dec 2027, so the chain would refuse";
  assert.deepEqual(T.ptdhRequestStop(at(N + 367), { grant: loan(), ids }), { words: `${range} Thu 2 Dec 2027.` });
  assert.deepEqual(T.ptdhRequestStop(at(N), { grant: loan(), ids }), { words: `${range} Mon 30 Nov 2026.` });
  assert.deepEqual(T.ptdhRequestStop(at(0), { grant: loan(), ids }), { words: `${range} proxy TDH with no end day.` });
  assert.equal(T.ptdhRequestStop(at(N + 1), { grant: loan(), ids }), null, "tomorrow");
  assert.equal(T.ptdhRequestStop(at(N + 366), { grant: loan(), ids }), null, "a year ahead");
  // the giver's TDH day not read yet: Sign waits
  assert.deepEqual(T.ptdhRequestStop(at(N + 90), { grant: loan(), ids: {} }), { words: "Reading today's TDH day…", wait: true });
  // read, with no level (the node holds no TDH figures for today): said, Sign stays off
  assert.deepEqual(T.ptdhRequestStop(at(N + 90), { grant: loan(), ids: { [P]: ID({ level: null }) } }), { words: "This validator doesn't have today's TDH day yet, so it can't check this change. Try again later." });
  // the giver's read failed: said, Sign stays off, and it asks again
  assert.deepEqual(T.ptdhRequestStop(at(N + 90), { grant: loan(), ids: { [P]: "?" } }), { words: `This validator couldn't read the identity that granted this proxy TDH, ${P}, so it can't check this change yet. It asks again in a moment.` });
  // the giver unknown to the node (a 404): said, Sign stays off
  assert.deepEqual(T.ptdhRequestStop(at(N + 90), { grant: loan(), ids: { [P]: false } }), { words: `This validator doesn't know the identity that granted this proxy TDH, ${P}, so it can't check this change.` });
  // the chain's order: neither side is said first, then an ended proxy
  assert.match(T.ptdhRequestStop(at(N + 90), { grant: loan({ grantor: PT, status: "ended" }), ids: { ...ids, [PT]: THIRD } }).words, /^Only the identity that granted this proxy TDH, sample_third/);
  // the holder, sooner, on an ended proxy: the ended proxy
  assert.match(T.ptdhRequestStop(at(N + 10), { grant: loan({ grantor: PT, grantee: { kind: "identity", principalId: P, wallet: null }, status: "ended" }), ids: { ...ids, [PT]: THIRD } }).words, /^This proxy TDH has already ended/);
});

test("a read that fails after one that worked keeps what was read: the proxy, its giver and the wallet it was given to; a 404 is still an answer", async () => {
  serve();
  window.localStorage.clear();
  const d = draftOfRequest({ opType: "PTDH_END_SET", principal: P, signer: ME, body: { grantId: G2, endDay: N + 10 } });
  const txId = d.txId.toLowerCase();
  K.keepRequest(txId, { unsigned: d.unsigned, sigs: [SIG[ME]], until: NOW + 23 * 3600000 });
  reply["/api/v1/chain/id/describe"] = (b) => [200, { read: {}, data: reading(b.unsigned, b.signatures.map((s) => s.sig)) }];
  const W9 = "0x5d0200000000000000000000000000000000cd34";
  const grant = { ...LENT[0], grantee: { kind: "wallet", principalId: null, wallet: W9 } };
  const S = split12({ path: `${K.SIGN_PATH}/${txId}` });
  const A = actions();
  K.cos(S).sent[txId] = null;
  K.signPage(S, A);
  await slow();
  const reads = (answer) => { const get = (key, url, ms, ok, bad) => answer(url, ok, bad); K.signReads(S, get, () => {}); K.signReads(S, get, () => {}); };
  const M = () => K.cos(S).names;
  // every read works
  reads((url, ok) => {
    if (/\/ptdh\/grants\//.test(url)) return ok({ data: grant });
    if (/by-wallet/.test(url)) return ok({ data: OTHER });
    if (/\/identities\//.test(url)) return ok({ data: ID() });
  });
  assert.equal(M().grants[G2.toLowerCase()].grantId, grant.grantId);
  assert.equal(M().wallets[W9].principalId, PO);
  assert.equal(M().ids[P].handle, "sample_holder");
  // then each fails with a 500: what was read stays
  reads((url, ok, bad) => { if (/\/ptdh\/|\/identities\//.test(url)) bad({ status: 500 }); });
  assert.equal(M().grants[G2.toLowerCase()].grantId, grant.grantId, "the loan");
  assert.equal(M().wallets[W9].principalId, PO, "the wallet's identity");
  assert.equal(M().ids[P].handle, "sample_holder", "the lender");
  assert.match(textOf(K.signPage(S, A).main), /The proxy TDH: 40,000 TDH granted by sample_holder/);
  // a 404 is an answer: it replaces the value
  reads((url, ok, bad) => { if (/by-wallet/.test(url)) bad({ status: 404 }); });
  assert.equal(M().wallets[W9], false);
  // nothing read yet, then a 500: "?"
  const S2 = split12({ path: `${K.SIGN_PATH}/${txId}` });
  K.cos(S2).sent[txId] = null;
  K.signPage(S2, A);
  await slow();
  const get2 = (key, url, ms, ok, bad) => { if (/\/ptdh\/grants\//.test(url)) return ok({ data: grant }); if (/\/identities\//.test(url)) return bad({ status: 500 }); };
  K.signReads(S2, get2, () => {});
  K.signReads(S2, get2, () => {});
  assert.equal(K.cos(S2).names.ids[P], "?");
  assert.equal(K.cos(S2).names.wallets[W9], "?");
  const S3 = split12({ path: `${K.SIGN_PATH}/${txId}` });
  K.cos(S3).sent[txId] = null;
  K.signPage(S3, A);
  await slow();
  K.signReads(S3, (key, url, ms, ok, bad) => { if (/\/ptdh\/grants\//.test(url)) bad({ status: 503 }); }, () => {});
  assert.equal(K.cos(S3).names.grants[G2.toLowerCase()], "?");
});

test("a proxy that ends while the co-signer's wallet asks: its signature isn't kept and nothing is sent, so no refused send spends its fee", async () => {
  serve();
  window.localStorage.clear();
  const d = draftOfRequest({ opType: "PTDH_END_SET", principal: P, signer: ME, body: { grantId: G2, endDay: N + 10 } });
  const txId = d.txId.toLowerCase();
  K.keepRequest(txId, { unsigned: d.unsigned, sigs: [SIG[ME]], until: NOW + 23 * 3600000 });
  reply["/api/v1/chain/id/describe"] = (b) => [200, { read: {}, data: reading(b.unsigned, b.signatures.map((s) => s.sig)) }];
  reply["/api/v1/chain/id/submit"] = () => [200, { read: {}, data: { txId, accepted: true } }];
  const S = split12({ path: `${K.SIGN_PATH}/${txId}` });
  const A = actions();
  const C2 = K.cos(S);
  C2.sent[txId] = null;
  // the co-signer's wallet: while it asks, the proxy ends on the chain and the page reads it
  const w2 = signer(W2);
  const ask = w2.provider.request;
  w2.provider.request = async (q) => { if (q.method === "eth_signTypedData_v4") C2.names.grants[G2.toLowerCase()] = { ...LENT[0], status: "ended" }; return ask(q); };
  Object.assign(C2, { wallet: w2, account: W2 });
  K.signPage(S, A);
  await slow();
  const get = (key, url, ms, ok) => { if (/\/ptdh\/grants\//.test(url)) return ok({ data: LENT[0] }); if (/\/identities\//.test(url)) return ok({ data: /a1c4/.test(url) ? ID() : OTHER }); };
  K.signReads(S, get, () => {});
  K.signReads(S, get, () => {});
  const btn = all(K.signPage(S, A).main, "button").find((x) => textOf(x).includes("Sign with MetaMask") && !x.hasAttribute("disabled"));
  assert.ok(btn, "Sign while the loan is live");
  btn.click();
  await slow();
  assert.equal(signsOf(w2).length, 1, "the wallet was asked");
  assert.equal(sent.filter(([p]) => p.endsWith("/submit")).length, 0, "nothing sent");
  assert.deepEqual(K.keptRequest(txId).sigs, [SIG[ME]], "its signature not kept");
  assert.equal(C2.msg, "This proxy TDH has already ended, so the chain would refuse this change. The signature wasn't kept.");
  const t = textOf(K.signPage(S, A).main);
  assert.match(t, /This proxy TDH has already ended, so the chain would refuse this change\./);
  assert.ok(!all(K.signPage(S, A).main, "button").some((x) => textOf(x).includes("Sign with MetaMask")), "no Sign once stopped");
});

test("Send it to the chain, pressed in the moment between a read that stops the proxy's request and the page drawn again, sends nothing and says why", async () => {
  serve();
  window.localStorage.clear();
  const d = draftOfRequest({ opType: "PTDH_END_SET", principal: P, signer: ME, body: { grantId: G2, endDay: N + 10 } });
  const txId = d.txId.toLowerCase();
  // both signatures in: the rule is met, so the page offers Send
  K.keepRequest(txId, { unsigned: d.unsigned, sigs: [SIG[ME], SIG[W2]], until: NOW + 23 * 3600000 });
  reply["/api/v1/chain/id/describe"] = (b) => [200, { read: {}, data: reading(b.unsigned, b.signatures.map((s) => s.sig)) }];
  reply["/api/v1/chain/id/submit"] = () => [200, { read: {}, data: { txId, accepted: true } }];
  const S = split12({ path: `${K.SIGN_PATH}/${txId}` });
  const A = actions();
  const C2 = K.cos(S);
  C2.sent[txId] = null;
  K.signPage(S, A);
  await slow();
  const get = (key, url, ms, ok) => { if (/\/ptdh\/grants\//.test(url)) return ok({ data: LENT[0] }); if (/\/identities\//.test(url)) return ok({ data: /a1c4/.test(url) ? ID() : OTHER }); };
  K.signReads(S, get, () => {});
  K.signReads(S, get, () => {});
  // the button as drawn while the proxy was live
  const btn = all(K.signPage(S, A).main, "button").find((x) => textOf(x).includes("Send it to the chain") && !x.hasAttribute("disabled"));
  assert.ok(btn, "Send while the loan is live");
  // a read turns the stop on (the proxy ended), and Send is pressed before the page is drawn again
  C2.names.grants[G2.toLowerCase()] = { ...LENT[0], status: "ended" };
  btn.click();
  await slow();
  assert.equal(sent.filter(([p]) => p.endsWith("/submit")).length, 0, "nothing sent");
  assert.equal(C2.msg, "This proxy TDH has already ended, so the chain would refuse this change.");
  assert.match(textOf(K.signPage(S, A).main), /This proxy TDH has already ended, so the chain would refuse this change\./);
});

// ---------------------------------------------------------------- a 6529 wallet that signs first
// A software authenticator for rpId localhost on port 3101, as
// cosign.test.mjs's: it signs as a browser's platform authenticator does.
const P256 = await import("../assets/p256.js");
const PKY = await import("../assets/passkey.js");
function authenticator(d) {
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
    const cd = new TextEncoder().encode(`{"type":"webauthn.get","challenge":"${PKY.b64url(ch)}","origin":"http://localhost:3101","crossOrigin":false}`);
    const ad = P256.concat(P256.sha256(new TextEncoder().encode("localhost")), [PKY.UP | PKY.UV], [0, 0, 0, 7]);
    const { r, s } = P256.signRaw(d, P256.concat(ad, P256.sha256(cd)));
    return { rawId: new Uint8Array([9, 9]).buffer, response: { authenticatorData: ad.buffer, clientDataJSON: cd.buffer, signature: der(r, s).buffer } };
  };
  const keyAddress = PKY.keyAddress(6, PKY.keyDesc6(q, 1, "localhost"));
  return { get, calls, keyAddress, kept: { keyType: 6, credentialId: "0909", x: "0x" + q[0].toString(16), y: "0x" + q[1].toString(16), keyAddress, rpId: "localhost", label: "This computer" } };
}
// The node's reading of a proxy's request whose first signer is the 6529
// wallet `w`, key type `kt`: its approval alone meets the identity's rules
// (describe v2: each item proved, the wallet's own key entry 0).
function reading6529(unsigned, items, w, kt) {
  const typed = TYPED[unsigned];
  const txId = C.eip712Digest(typed);
  const rows = items.map((x) => {
    let a = null;
    try { const t = P256.fromHex(txId), s = P256.fromHex(x.sig), pr = P256.fromHex(x.proof); a = String(kt === 6 ? PKY.verify6(t, s, pr).keyAddress : PKY.verify5(t, s, pr)).toLowerCase(); } catch (_) { a = null; }
    return a === w && Number(x.keyType) === kt ? { address: w, keyType: kt, wallet: w, role: 0, ok: true, problem: null } : { address: a, keyType: x.keyType, wallet: null, ok: false, problem: "bad", code: "0x0201" };
  });
  const has0 = rows.some((r) => r.ok);
  return {
    txId, opType: C.TX_TYPES.PTDH_END_SET.op, opName: "PTDH_END_SET", opVersion: 1, typedData: typed, header: typed.message.header, admission: null,
    principal: { id: P, kind: "identity", status: "active", handle: "sample_holder" }, entry0: w, entry0KeyType: kt, walletPolicy: false, joiner: null, class: "money",
    rule: { kind: "rule", class: "money", tree: { op: "any", of: [0, 1, 2].map((member) => ({ op: "member", member })) },
      members: [w, W2, W3].map((a, i) => ({ index: i, address: a, bound: true, signed: has0 && i === 0, helps: !has0, entry0: i === 0 })),
      entry0Member: true, meets: has0, canComplete: true, fewestMore: has0 ? 0 : 1, fewest: 1, most: 1 },
    signatures: rows, complete: has0, submit: has0 ? [{ role: 0, keyType: kt, sig: items[0].sig, proof: items[0].proof }] : [],
    room: 2, roomPasskey: 1, workOk: true, window: { notBefore: String(NOW - 60000), expiresAt: String(NOW + 23 * 3600000), nowMs: String(NOW), state: "open" },
    nonce: { lane: 0, nonce: "4", next: "4", state: "ready" },
    fee: { maxFee: typed.message.header.maxFee, maxWork: "1800000", sizeBytes: 3000, payer: { kind: "identity", account: P } },
    effect: null,
    ready: has0,
  };
}

test("a 6529 wallet that signs a proxy's request first: Approve pressed after a read stopped the proxy asks nothing; a proxy stopped while this computer approves keeps no approval and sends nothing", async () => {
  // a browser at localhost that has passkeys, for this case only
  const loc0 = globalThis.location, pkc0 = globalThis.PublicKeyCredential, nav0 = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  globalThis.location = { ...loc0, hostname: "localhost", port: "3101", origin: "http://localhost:3101" };
  globalThis.PublicKeyCredential = function PublicKeyCredential() {};
  Object.defineProperty(globalThis, "navigator", { value: { userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", credentials: { create: async () => null, get: async () => null } }, configurable: true, writable: true });
  try {
    const raw = Uint8Array.from({ length: 16 }, (_, i) => 5 * i + 2);
    const ENDED = "This proxy TDH has already ended, so the chain would refuse this change.";
    // `when`: the proxy's read turns stopped before Approve lands ("press"),
    // or between the press and the signature ("approval"): with the
    // passkey's prompt open, or as the node judges the recovery code's key
    for (const k of [6, 5]) for (const when of ["press", "approval"]) {
      const why = `key type ${k}, the loan stopped at the ${when}`;
      serve();
      window.localStorage.clear();
      const au = authenticator(24680n + BigInt(k));
      const W6 = (k === 6 ? au.keyAddress : PKY.recoverySigner(raw).keyAddress).toLowerCase();
      window.localStorage.setItem("6529.wallets.v1", JSON.stringify({ wallets: [{ address: W6, handle: null, signers: [k === 6 ? au.kept : { keyType: 5, keyAddress: W6, label: "Recovery code" }] }] }));
      const d = draftOfRequest({ opType: "PTDH_END_SET", principal: P, signer: W6, body: { grantId: G2, endDay: N + 10 } }, k);
      const txId = d.txId.toLowerCase();
      K.keepRequest(txId, { unsigned: d.unsigned, sigs: [], until: NOW + 23 * 3600000 });
      const S = split12({ path: `${K.SIGN_PATH}/${txId}` });
      const A = actions();
      const C2 = K.cos(S);
      C2.sent[txId] = null;
      const stopLoan = () => { C2.names.grants[G2.toLowerCase()] = { ...LENT[0], status: "ended" }; };
      globalThis.navigator.credentials.get = async (o) => { if (when === "approval") stopLoan(); return au.get(o); };
      reply["/api/v1/chain/id/describe"] = (b) => { if (when === "approval" && k === 5 && b.entry0Key) stopLoan(); return [200, { read: {}, data: reading6529(b.unsigned, b.signatures, W6, k) }]; };
      reply["/api/v1/chain/id/submit"] = () => [200, { read: {}, data: { txId, accepted: true } }];
      K.signPage(S, A);
      await slow();
      const get = (key, url, ms, ok) => { if (/\/ptdh\/grants\//.test(url)) return ok({ data: LENT[0] }); if (/\/identities\//.test(url)) return ok({ data: /a1c4/.test(url) ? ID() : OTHER }); };
      K.signReads(S, get, () => {});
      K.signReads(S, get, () => {});
      // the approval as drawn while the proxy was live
      const main = K.signPage(S, A).main;
      const label = k === 6 ? "Approve on this computer" : "Approve with your recovery code";
      const btn = all(main, "button").find((x) => textOf(x).includes(label) && !x.hasAttribute("disabled"));
      assert.ok(btn, `${why}: Approve while the loan is live`);
      if (k === 5) all(main, "input").find((x) => x.getAttribute("aria-label") === "Your recovery code").value = PKY.recoveryShown(PKY.recoveryCode(raw));
      if (when === "press") stopLoan();
      btn.click();
      await slow();
      const asked = sent.filter(([p]) => p.endsWith("/describe")).map(([, b]) => b);
      assert.deepEqual(K.keptRequest(txId).sigs, [], `${why}: no approval kept`);
      assert.equal(sent.filter(([p]) => p.endsWith("/submit")).length, 0, `${why}: nothing sent`);
      if (when === "press") {
        assert.equal(C2.msg, ENDED, why);
        assert.ok(!asked.some((b) => b.entry0Key || b.signatures.length), `${why}: the node was asked about no key and no approval`);
        assert.equal(au.calls.length, 0, `${why}: no prompt`);
      } else {
        assert.equal(C2.msg, `${ENDED} The approval wasn't kept.`, why);
        assert.equal(au.calls.length, k === 6 ? 1 : 0, `${why}: the passkey asked once, the code signed on the page`);
        assert.ok(asked.some((b) => b.signatures.length === 1), `${why}: the approval was made`);
      }
      const after = K.signPage(S, A).main;
      assert.match(textOf(after), /This proxy TDH has already ended, so the chain would refuse this change\./, why);
      assert.ok(!all(after, "button").some((x) => textOf(x).includes(label)), `${why}: no Approve once stopped`);
    }
  } finally {
    globalThis.location = loc0;
    globalThis.PublicKeyCredential = pkc0;
    if (nav0) Object.defineProperty(globalThis, "navigator", nav0); else delete globalThis.navigator;
  }
});

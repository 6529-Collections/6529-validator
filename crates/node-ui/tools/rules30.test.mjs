// Rule version 9 (assets/cosign.js, assets/rules.js): a signing request's
// code, read back exactly and refused when changed; the node's reading
// checked before a wallet signs; the rules in words; who may sign and who
// may not (a signature past what the rule needs is refused before any
// wallet sees it); the policy's flat form; the warnings; and the Sign a
// request page from a pasted code to a sent transaction, the words coming
// from the node's reading, never from the code. The node's answers are
// chain-api policy.rs's shapes, every wallet and figure made up.
//
//   node --test crates/node-ui/tools/rules30.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf as rawText, all } from "./dom.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.])/g, "$1");
const { store } = installDom();
const K = await import("../assets/cosign.js");
const R = await import("../assets/rules.js");
const C = await import("../assets/chain.js");

const NET = "0x" + "4e".repeat(32);
const Z = "0x" + "0".repeat(64);
const A1 = "0x7a3f00000000000000000000000000000000c91e";
const B1 = "0x5eed00000000000000000000000000000000a1b2";
const C1 = "0x3c9e0000000000000000000000000000000071d4";
const OUT = "0x6c2a0000000000000000000000000000000019e7";
const SH = "0x" + "5e".repeat(32);
const NOW = 1797000000000;
// this computer's clock, the test's time, which is the node's too (the
// whole draft check reads Date.now, and cosign.js requestLimits holds the
// node's time to this computer's within ten minutes)
Date.now = () => NOW;
const settle = async () => { for (let j = 0; j < 3; j++) { await new Promise((r) => setTimeout(r, 2)); for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); } };
// each wallet's signature over the request, as the fake node recovers it
// (low s, v 27 or 28: as normalizeSig leaves them)
const SIG = { [A1]: "0x" + "a1".repeat(32) + "11".repeat(32) + "1b", [B1]: "0x" + "b2".repeat(32) + "12".repeat(32) + "1c", [C1]: "0x" + "c3".repeat(32) + "13".repeat(32) + "1b", [OUT]: "0x" + "d4".repeat(32) + "14".repeat(32) + "1b" };
const WHO = Object.fromEntries(Object.entries(SIG).map(([a, s]) => [s, a]));
// A request's own bytes: chain-tx Envelope::unsigned_bytes up to the
// header's expiresAt, the header transferTyped() signs by default (the whole
// draft check of a described request holds the node's reading to them), then
// bytes of the rest.
const hex = (v, bytes) => BigInt(v).toString(16).padStart(bytes * 2, "0");
const UNSIGNED = "0x" + "4001" + "0001" + NET.slice(2) + hex(9, 4) + SH.slice(2) + hex(1, 1) + C.addressWord(A1).slice(2) + "00" + hex(0, 4) + hex(7, 8) + hex(NOW - 60000, 8) + hex(NOW + 23 * 3600000, 8) + "ab".repeat(160);

// ---------------------------------------------------------------- the transaction, as the node reads it
const TX_TYPES = (primary, body, extra = {}) => ({
  EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }],
  [primary]: [{ name: "header", type: "TxHeader" }, { name: "body", type: `${primary}Body` }],
  TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })),
  [`${primary}Body`]: body.map(([name, type]) => ({ name, type })),
  ...Object.fromEntries(Object.entries(extra).map(([k, v]) => [k, v.map(([name, type]) => ({ name, type }))])),
});
function transferTyped(o = {}) {
  const header = { ruleVersion: 9, principal: SH, keyType: 1, keyId: C.addressWord(A1), authRef: Z, nonceLane: 0, nonce: "7", notBefore: String(NOW - 60000), expiresAt: String(NOW + 23 * 3600000), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: "640000000000000000", maxWork: "420000", tipPerRU: "0", ...(o.header || {}) };
  const body = { assetId: "0x" + "80".repeat(32), amount: "25000000000000000000", recipientKind: 2, recipient: C.addressWord(OUT), memo: Z, ...(o.body || {}) };
  return { domain: { name: "6529 Network", version: "1", salt: o.salt || NET }, primaryType: "BalanceTransfer", types: TX_TYPES("BalanceTransfer", C.TRANSFER_BODY), message: { header, body } };
}
// The fake node's reading of the request: a shared account whose spending
// rule is any 2 of A, B and C, entry 0 A; the signatures recovered by SIG.
function reading(sigs, o = {}) {
  const typed = o.typed || transferTyped();
  const members = [A1, B1, C1];
  const k = o.k || 2;
  const got = sigs.map((s) => WHO[s] || null);
  const rows = got.map((a, i) => (a == null ? { address: null, ok: false, problem: "bad" } : got.indexOf(a) < i ? { address: a, ok: false, problem: "twice" } : members.includes(a) ? { address: a, role: a === A1 ? 0 : 2, ok: true, problem: null } : { address: a, role: 2, ok: false, problem: "not_member" }));
  const signed = members.filter((m) => rows.some((r) => r.ok && r.address === m));
  const n = signed.length;
  const complete = n === k && signed.includes(A1);
  return {
    txId: C.eip712Digest(typed), opType: 2305, opName: "BALANCE_TRANSFER", opVersion: 1, typedData: typed, header: typed.message.header, admission: null,
    principal: { id: SH, kind: "shared", status: "active", handle: null }, entry0: A1, joiner: null, class: "money",
    rule: { kind: "rule", class: "money", tree: { op: "atLeast", k, of: [0, 1, 2].map((m) => ({ op: "member", member: m })) },
      members: members.map((a, i) => ({ index: i, address: a, signed: signed.includes(a), helps: !signed.includes(a) && n < k, entry0: a === A1 })),
      entry0Member: true, meets: n >= k, canComplete: n <= k, fewestMore: n <= k ? k - n : null, fewest: k, most: k },
    signatures: rows, complete, submit: complete ? [{ role: 0, keyType: 1, sig: SIG[A1] }, ...signed.filter((a) => a !== A1).map((a) => ({ role: 2, keyType: 1, sig: SIG[a] }))] : [],
    room: 2, workOk: true, window: { notBefore: String(NOW - 60000), expiresAt: String(NOW + 23 * 3600000), nowMs: String(NOW), state: "open" },
    nonce: { lane: 0, nonce: "7", next: o.used ? "8" : "7", state: o.used ? "used" : "ready" },
    fee: { maxFee: "640000000000000000", maxWork: "420000", sizeBytes: 600, payer: { kind: "identity", account: SH } },
    effect: { kind: "transfer", asset: "0x" + "80".repeat(32), currency: true, amount: "25000000000000000000", recipientKind: 2, recipient: C.addressWord(OUT) },
    ready: complete && !o.used,
  };
}

// ---------------------------------------------------------------- the code
test("a request's code reads back to the same bytes and signatures, whitespace and all", () => {
  const code = K.encodeRequest(UNSIGNED, [SIG[A1], SIG[B1]]);
  assert.match(code, /^6529sign1\.[A-Za-z0-9_-]+\.[0-9a-f]{8}$/);
  assert.deepEqual(K.decodeRequest(code), { unsigned: UNSIGNED, sigs: [SIG[A1], SIG[B1]] });
  // a chat app's line breaks and spaces are dropped
  const broken = code.slice(0, 30) + "\n  " + code.slice(30, 90) + " " + code.slice(90);
  assert.deepEqual(K.decodeRequest(broken), { unsigned: UNSIGNED, sigs: [SIG[A1], SIG[B1]] });
  // no signatures yet, and every length of bytes the base64 can end on
  for (const n of [1, 2, 3, 4, 181]) {
    const u = "0x" + "c7".repeat(n);
    assert.deepEqual(K.decodeRequest(K.encodeRequest(u, [])), { unsigned: u, sigs: [] }, `${n} bytes`);
  }
  assert.throws(() => K.encodeRequest(UNSIGNED, ["0x12"]), /65 bytes/);
});

test("a changed code is refused, and one rebuilt with new bytes reads as those bytes", () => {
  const code = K.encodeRequest(UNSIGNED, [SIG[A1]]);
  const [pre, b64, check] = code.split(".");
  // one letter of the payload changed: the checksum refuses it
  const flip = b64.slice(0, 20) + (b64[20] === "A" ? "B" : "A") + b64.slice(21);
  assert.match(K.decodeRequest(`${pre}.${flip}.${check}`).problem, /missing or changed/);
  // the checksum changed, or the code cut short
  assert.match(K.decodeRequest(`${pre}.${b64}.${check === "00000000" ? "11111111" : "00000000"}`).problem, /missing or changed/);
  assert.match(K.decodeRequest(code.slice(0, -3)).problem, /missing/);
  assert.match(K.decodeRequest(`${pre}.${b64.slice(0, -4)}.${check}`).problem, /missing or changed/);
  // not a request, a later format, nothing
  assert.match(K.decodeRequest("hello").problem, /isn't a signing request/);
  assert.match(K.decodeRequest(code.replace(/^6529sign1/, "6529sign3")).problem, /newer release/);
  // version 1's bytes under version 2's prefix: the version byte says 1
  assert.match(K.decodeRequest(code.replace(/^6529sign1/, "6529sign2")).problem, /missing or changed/);
  assert.equal(K.decodeRequest("  ").problem, "Paste the code first.");
  // whoever rebuilds the code with other bytes (and a good checksum) gets
  // those bytes read: the page shows the node's reading of them
  const other = "0x" + "02" + "cd".repeat(180);
  assert.deepEqual(K.decodeRequest(K.encodeRequest(other, [SIG[A1]])), { unsigned: other, sigs: [SIG[A1]] });
});

// ---------------------------------------------------------------- the node's reading, checked
test("the node's reading reaches a wallet only as the chain's own types, for this network, with no tip", () => {
  const ok = (typed, o = {}) => K.checkRequestTyped(typed, { opName: "BALANCE_TRANSFER", txId: C.eip712Digest(typed), networkId: NET, ...o });
  assert.deepEqual(ok(transferTyped()), []);
  assert.match(ok(transferTyped({ header: { tipPerRU: "5" } }))[0], /adds a tip/);
  assert.match(ok(transferTyped({ salt: "0x" + "99".repeat(32) }))[0], /another network/);
  assert.match(ok(transferTyped({ header: { feeMode: 2 } }))[0], /fee isn't paid by its own account/);
  assert.match(ok(transferTyped({ header: { ethRefNumber: "77" } }))[0], /reads Ethereum/);
  assert.match(ok(transferTyped(), { txId: "0x" + "12".repeat(32) })[0], /isn't the digest your wallet signs/);
  assert.match(ok(transferTyped(), { opName: "PAYOUT_SET" })[0], /doesn't sign that kind/);
  // rule version 10's proposals are signed here (proposals.js), each as its own type
  assert.match(ok(transferTyped(), { opName: "PROPOSAL_CREATE" })[0], /it is a "BalanceTransfer", not a ProposalCreate/);
  const extra = transferTyped();
  extra.types.Mail = [{ name: "x", type: "string" }];
  assert.match(ok(extra).join("; "), /defines other types: Mail/);
  const stray = transferTyped();
  stray.message.body.note = "pay me";
  assert.match(ok(stray).join("; "), /fields its types don't name/);
  assert.match(ok(transferTyped(), { mainnet: true })[0], /another network than the main one/);
  // a policy's nested types: PolicyMember and PolicyNode, as the chain's
  const P_BODY = [["version", "uint8"], ["members", "PolicyMember[]"], ["nodes", "PolicyNode[]"]];
  const pol = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: "PolicySet",
    types: TX_TYPES("PolicySet", P_BODY, { PolicyMember: [["kind", "uint8"], ["id", "bytes32"]], PolicyNode: [["class", "uint8"], ["op", "uint8"], ["inputs", "uint8[]"], ["arg", "bytes"]] }),
    message: { header: transferTyped().message.header, body: R.policyBody([A1, B1], { money: 1, policy: 2, recovery: null }) } };
  assert.deepEqual(K.checkRequestTyped(pol, { opName: "POLICY_SET", txId: C.eip712Digest(pol), networkId: NET }), []);
  pol.types.PolicyNode[3].type = "bytes32";
  assert.match(K.checkRequestTyped(pol, { opName: "POLICY_SET", txId: C.eip712Digest(pol), networkId: NET })[0], /PolicyNode type isn't the chain's/);
});

// ---------------------------------------------------------------- rules in words
test("rules read as what they need, nested ones too", () => {
  const ms = [A1, B1, C1].map((address, index) => ({ index, address }));
  const m = (i) => ({ op: "member", member: i });
  assert.equal(K.ruleWords({ op: "atLeast", k: 2, of: [m(0), m(1), m(2)] }, ms), "any 2 of 0x7a3f…c91e, 0x5eed…a1b2 and 0x3c9e…71d4");
  assert.equal(K.ruleWords({ op: "all", of: [m(0), m(1)] }, ms), "both 0x7a3f…c91e and 0x5eed…a1b2");
  // two members read "both"; three or more "all of" (cosign.js ruleWords)
  assert.equal(K.ruleWords({ op: "atLeast", k: 2, of: [m(0), m(1)] }, ms), "both 0x7a3f…c91e and 0x5eed…a1b2");
  assert.equal(K.ruleWords({ op: "all", of: [m(0), m(1), m(2)] }, ms), "all of 0x7a3f…c91e, 0x5eed…a1b2 and 0x3c9e…71d4");
  assert.equal(K.ruleWords({ op: "any", of: [m(0), m(2)] }, ms), "any one of 0x7a3f…c91e or 0x3c9e…71d4");
  assert.equal(K.ruleWords(m(1), ms), "0x5eed…a1b2");
  assert.equal(K.ruleWords({ op: "atLeast", k: 3, of: [m(0), m(1), m(2)] }, ms), "all of 0x7a3f…c91e, 0x5eed…a1b2 and 0x3c9e…71d4");
  assert.equal(K.ruleWords({ op: "any", of: [{ op: "all", of: [m(0), m(1)] }, m(2)] }, ms), "(both 0x7a3f…c91e and 0x5eed…a1b2) or (0x3c9e…71d4)");
  // a name the page knows
  assert.equal(K.ruleWords(m(0), ms, (a) => (a === A1 ? "you" : null)), "you");
  assert.equal(K.classWords("money", "shared"), "Spending");
  assert.equal(K.classWords("policy", "identity"), "Changing wallets and rules");
  // the policy's flat form, as the chain's draft takes it
  const body = R.policyBody([A1, B1, C1], { money: 2, policy: 3, recovery: 1 });
  assert.deepEqual(body.members[1], { kind: 1, id: C.addressWord(B1) });
  assert.deepEqual(body.nodes.map((n) => [n.class, n.op, n.inputs.join(""), n.arg]), [
    [1, 1, "", "0x00"], [1, 1, "", "0x01"], [1, 1, "", "0x02"], [1, 4, "012", "0x02"],
    [2, 1, "", "0x00"], [2, 1, "", "0x01"], [2, 1, "", "0x02"], [2, 2, "012", "0x"],
    [3, 1, "", "0x00"], [3, 1, "", "0x01"], [3, 1, "", "0x02"], [3, 3, "012", "0x"],
  ]);
  assert.deepEqual(R.policyBody([A1], { money: 1, policy: 1, recovery: null }).nodes, [{ class: 1, op: 1, inputs: [], arg: "0x00" }, { class: 2, op: 1, inputs: [], arg: "0x00" }]);
  assert.equal(R.thresholdOf(R.thresholdTree(2, 3), 3), 2);
  assert.equal(R.thresholdOf(R.thresholdTree(3, 3), 3), 3);
  assert.equal(R.thresholdOf({ op: "any", of: [{ op: "all", of: [m(0), m(1)] }, m(2)] }, 3), null);
  assert.deepEqual([...R.treeMembers({ op: "any", of: [{ op: "all", of: [m(0), m(10)] }, m(2)] })].sort((a, b) => a - b), [0, 2, 10]);
});

test("the warnings: one wallet alone, both of two, no recovery", () => {
  const w = (o) => R.ruleWarnings(o).join(" | ");
  assert.match(w({ n: 3, money: 1, policy: 1, recovery: null, kind: "identity" }), /One wallet alone can change these rules and add or remove wallets/);
  assert.match(w({ n: 2, money: 2, policy: 2, recovery: null, kind: "identity" }), /If you lose either key, only a recovery rule gets you back in/);
  assert.doesNotMatch(w({ n: 2, money: 2, policy: 2, recovery: 1, kind: "identity" }), /either key/);
  assert.match(w({ n: 3, money: 2, policy: 2, recovery: null, kind: "shared" }), /locked for good/);
  assert.match(w({ n: 3, money: 2, policy: 2, recovery: 1, kind: "shared" }), /1 member can start one; the others have 30 days to cancel it/);
  assert.equal(w({ n: 3, money: 2, policy: 2, recovery: null, kind: "identity" }), "");
});

// ---------------------------------------------------------------- who may sign
test("a member signs while the rule needs it; past that, no wallet is asked", () => {
  const d0 = reading([SIG[A1]]);
  assert.deepEqual(K.maySign(d0, B1, NOW), { ok: true, words: "A member whose signature counts toward the rule." });
  assert.match(K.maySign(d0, A1, NOW).words, /has signed this request already/);
  assert.match(K.maySign(d0, OUT, NOW).words, /isn't a member of these rules/);
  const d1 = reading([SIG[A1], SIG[B1]]);
  // 2 of 3 met: C's signature would make three, which the chain refuses (0x0212)
  const c = K.maySign(d1, C1, NOW);
  assert.equal(c.ok, false);
  assert.match(c.words, /Another signature would be more than the rules need, and the chain would refuse it/);
  // run out, or void
  assert.match(K.maySign(d0, B1, NOW + 24 * 3600000).words, /ran out/);
  assert.match(K.maySign(reading([SIG[A1]], { used: true }), B1, NOW).words, /used its number first, so this request is void/);
  const P = K.progressOf(d0);
  assert.equal(P.more, 1);
  assert.deepEqual(P.from, [B1, C1]);
  assert.equal(K.progressOf(d1).done, true);
});

// ---------------------------------------------------------------- the page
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
function wallet(account, name = "MetaMask") {
  const w = { calls: [], account };
  w.provider = { request: async ({ method, params }) => { w.calls.push([method, params]); if (method === "eth_requestAccounts") return [w.account]; return SIG[lc(w.account)]; } };
  w.info = { name, uuid: name };
  return w;
}
const lc = (x) => String(x).toLowerCase();
// GET /chain's rule version and base fees: a request is signed only for the
// chain's rules, and every honest fee limit here is well inside what they
// allow for its work and size (the whole draft check refuses a fee limit far
// above them, and fails closed without them)
const BASE_FEES = [{ resource: 0, kind: "ru", per_unit: "1000000000000" }, { resource: 1, kind: "bytes", per_unit: "100000000000" }];
const CHAIN = { state: "live", network_id: NET, rule_version: 9, currency: { symbol: "$fake6529", asset_id: "0x" + "80".repeat(32), decimals: 18, test: true }, fees: { base: BASE_FEES } };
const OPS9 = { ruleVersion: 9, currencyAsset: "0x" + "80".repeat(32), ops: ["BALANCE_TRANSFER", "POLICY_SET", "POLICY_CANCEL", "RECOVERY_START", "SHARED_CREATE", "IDENTITY_JOIN", "IDENTITY_REMOVE"].map((name) => ({ name })) };
const state = (o = {}) => ({ path: o.path || "/transactions/sign", session: { admin: true, mode: "node", network: "devnet" }, chain: CHAIN, chainMe: { wallet: C1 }, now: () => NOW / 1000, idv: { ops: OPS9, tx: {} }, rulesPreMs: 0, ...o });
const actions = () => { const A = { went: null, flashed: null, rerender() {}, go(p) { A.went = p; }, flash(t) { A.flashed = t; } }; return A; };
const press = (main, text) => { const b = all(main, "button").find((x) => textOf(x).includes(text) && !x.hasAttribute("disabled")); assert.ok(b, `a button ${text}`); b.click(); };

test("Sign a request: a pasted code, the node's own reading, one member signs, the next sends", async () => {
  serve();
  store.clear();
  const d1 = reading([SIG[A1]]);
  const txId = d1.txId;
  reply["/api/v1/chain/id/describe"] = (b) => [200, { read: {}, data: reading(b.signatures.map((s) => s.sig)) }];
  reply["/api/v1/chain/id/submit"] = () => [200, { read: {}, data: { txId, accepted: true } }];
  // B pastes the code A sent: the page asks its node what the bytes are
  const S = state();
  const A = actions();
  const code = K.encodeRequest(UNSIGNED, [SIG[A1]]);
  K.cos(S).code = code;
  press(K.signPage(S, A).main, "Read the request");
  await settle();
  assert.equal(A.went, `/transactions/sign/${lc(txId)}`);
  assert.deepEqual(sent[0], ["/api/v1/chain/id/describe", { unsigned: UNSIGNED, signatures: [{ sig: SIG[A1] }] }]);
  // the request's page: what it does, in the node's words
  S.path = A.went;
  K.cos(S).sent[lc(txId)] = null;
  K.signPage(S, A);
  await settle();
  const t = textOf(K.signPage(S, A).main);
  assert.match(t, /Sign a request Send 25\.00 \$fake6529 from shared wallet 0x5e5e…5e5e to 0x6c2a0000000000000000000000000000000019e7\./);
  assert.match(t, /Spending: needs any 2 of 0x7a3f…c91e, 0x5eed…a1b2 and 0x3c9e…71d4 \(this validator\)\./);
  assert.match(t, /1 more signature: 0x5eed…a1b2 or 0x3c9e…71d4\./);
  assert.match(t, /Fee: up to 0\.64 \$fake6529, from the shared wallet's balance\. It runs out/);
  assert.match(t, /It runs out on Sat 12 Dec, 13:40 UTC\. It is void sooner if another transaction from this shared wallet goes first\./);
  assert.match(t, /Pass this code on to 0x5eed…a1b2 or 0x3c9e…71d4/);
  // B connects and signs: the typed data the node gave, as the wallet's
  const wb = wallet(B1);
  Object.assign(K.cos(S), { wallet: wb, account: B1 });
  const t2 = textOf(K.signPage(S, A).main);
  assert.match(t2, /A member whose signature counts toward the rule\./);
  assert.match(t2, /Check this in MetaMask/);
  press(K.signPage(S, A).main, "Sign with MetaMask");
  await settle();
  const signs = wb.calls.filter(([m]) => m === "eth_signTypedData_v4");
  assert.equal(signs.length, 1);
  assert.equal(signs[0][1][0], B1);
  assert.deepEqual(JSON.parse(signs[0][1][1]), d1.typedData);
  // the rule met: sent at once, with the node's ordered list
  const sub = sent.find(([p]) => p.endsWith("/submit"));
  assert.ok(sub, "sent");
  assert.deepEqual(sub[1].signatures.map((s) => [s.role, s.sig]), [[0, SIG[A1]], [2, SIG[B1]]]);
  assert.equal(sub[1].unsigned, UNSIGNED);
  assert.match(textOf(K.signPage(S, A).main), /^Sent\./);
});

test("a third member's signature is refused before the wallet sees it, and a wrong account's isn't added", async () => {
  serve();
  store.clear();
  reply["/api/v1/chain/id/describe"] = (b) => [200, { read: {}, data: reading(b.signatures.map((s) => s.sig)) }];
  const d2 = reading([SIG[A1], SIG[B1]]);
  const txId = lc(d2.txId);
  K.keepRequest(txId, { unsigned: UNSIGNED, sigs: [SIG[A1], SIG[B1]], until: NOW + 3600000 });
  const S = state({ path: `/transactions/sign/${txId}` });
  const A = actions();
  K.cos(S).sent[txId] = null;
  K.signPage(S, A);
  await settle();
  const wc = wallet(C1);
  Object.assign(K.cos(S), { wallet: wc, account: C1 });
  const t = textOf(K.signPage(S, A).main);
  assert.match(t, /^Ready to send/);
  assert.match(t, /Enough wallets have signed\./);
  assert.ok(!all(K.signPage(S, A).main, "button").some((b) => textOf(b).includes("Sign with")), "no Sign once the rule is met");
  assert.equal(wc.calls.length, 0);
  // a request that still needs one: the wallet signs as another account
  store.clear();
  const d1 = reading([SIG[A1]]);
  K.keepRequest(lc(d1.txId), { unsigned: UNSIGNED, sigs: [SIG[A1]], until: NOW + 3600000 });
  const S2 = state({ path: `/transactions/sign/${lc(d1.txId)}` });
  K.cos(S2).sent[lc(d1.txId)] = null;
  K.signPage(S2, A);
  await settle();
  const odd = wallet(B1);
  odd.provider.request = async ({ method }) => (method === "eth_requestAccounts" ? [B1] : SIG[OUT]);
  Object.assign(K.cos(S2), { wallet: odd, account: B1 });
  press(K.signPage(S2, A).main, "Sign with MetaMask");
  await settle();
  assert.match(K.cos(S2).msg, /signed with another account than 0x5eed…a1b2\. That signature wasn't added\./);
  assert.deepEqual(K.keptRequest(lc(d1.txId)).sigs, [SIG[A1]]);
});

test("the words come from the node's reading of the bytes, never from the code", async () => {
  serve();
  store.clear();
  // a code whose bytes say "send to OUT"; someone rebuilt it to send 9,000
  // elsewhere: the node reads the new bytes, and the page says that
  const evil = transferTyped({ body: { amount: "9000000000000000000000", recipient: C.addressWord(B1) } });
  reply["/api/v1/chain/id/describe"] = (b) => [200, { read: {}, data: reading(b.signatures.map((s) => s.sig), { typed: evil }) }];
  const S = state();
  const A = actions();
  K.cos(S).code = K.encodeRequest("0x" + "02" + "cd".repeat(180), [SIG[A1]]);
  press(K.signPage(S, A).main, "Read the request");
  await settle();
  S.path = A.went;
  const id = A.went.split("/").pop();
  K.cos(S).sent[id] = null;
  K.signPage(S, A);
  await settle();
  assert.match(textOf(K.signPage(S, A).main), /Send 9,000\.00 \$fake6529 from shared wallet 0x5e5e…5e5e to 0x5eed00000000000000000000000000000000a1b2\./);
  // a code that doesn't decode never reaches the node
  const before = sent.length;
  K.cos(S).code = "6529sign1.AAAA.00000000";
  S.path = "/transactions/sign";
  press(K.signPage(S, A).main, "Read the request");
  assert.equal(sent.length, before);
  assert.match(K.cos(S).msg, /missing or changed/);
});

test("signing rules for a shared wallet: drafted with room for its signers, the draft checked, then a request", async () => {
  serve();
  store.clear();
  const acct = { account: SH, kind: "shared", status: "active", seq: "0", balance: { asset: "0x" + "80".repeat(32), available: "100000000000000000000" },
    policy: { version: 1, members: [A1, B1, C1].map((address, index) => ({ index, address })), recovery: false,
      rules: ["money", "policy"].map((c) => ({ class: c, tree: R.thresholdTree(2, 3), direct: true, fewest: 2, most: 2, alone: [] })) }, pending: null };
  const S = state({ path: `/shared/${SH}/send`, rv: { shared: { [SH]: acct }, wallets: {} } });
  const A = actions();
  const w = wallet(A1);
  S.rf = { wallet: w, account: A1, phase: "idle", msg: null, req: 0, form: { to: OUT, amt: "25" }, ask: {}, pre: null, path: S.path };
  let typed = null;
  reply["/api/v1/chain/id/draft"] = (b) => {
    typed = transferTyped({ header: { expiresAt: String(NOW + b.validForMs) }, body: b.body });
    return [200, { read: {}, data: { txId: C.eip712Digest(typed), opName: b.opType, typedData: typed, unsigned: UNSIGNED, fee: { maxFee: "640000000000000000" }, feePayer: { kind: "identity", account: SH } } }];
  };
  reply["/api/v1/chain/id/describe"] = (b) => [200, { read: {}, data: reading(b.signatures.map((s) => s.sig), { typed }) }];
  R.rulesPage(S, A);
  await settle();
  const t = textOf(R.rulesPage(S, A).main);
  assert.match(t, /^Send from the shared wallet You sign first, then enough members./);
  assert.match(t, /Fee: up to 0\.64 \$fake6529, from the shared wallet's balance\./);
  assert.match(t, /Its rule needs any 2 of .*\. You sign first, then 1 more member, here or in their own app./);
  const draft = sent.find(([p]) => p.endsWith("/draft"))[1];
  assert.deepEqual(draft, { opType: "BALANCE_TRANSFER", principal: SH, signer: A1, body: { assetId: "0x" + "80".repeat(32), amount: "25000000000000000000", recipientKind: 2, recipient: C.addressWord(OUT), memo: Z }, cosigners: [B1], validForMs: R.REQUEST_VALID_MS });
  press(R.rulesPage(S, A).main, "Sign with MetaMask");
  await settle();
  assert.equal(w.calls.filter(([m]) => m === "eth_signTypedData_v4").length, 1);
  // signFirst asks the node with the connected wallet's key before it signs
  assert.ok(sent.some(([p, b]) => p.endsWith("/describe") && b.signatures.length === 0 && b.entry0Key === A1), "the node judged the connected key first");
  assert.ok(!sent.some(([p]) => p.endsWith("/submit")), "one of two: not sent");
  assert.match(A.went, /^\/transactions\/sign\/0x[0-9a-f]{64}$/);
  const kept = K.keptRequest(A.went.split("/").pop());
  assert.deepEqual(kept.sigs, [SIG[A1]]);
  // a draft that names another body never reaches the wallet
  serve();
  reply["/api/v1/chain/id/draft"] = (b) => {
    typed = transferTyped({ header: { expiresAt: String(NOW + b.validForMs) }, body: { ...b.body, recipient: C.addressWord(B1) } });
    return [200, { read: {}, data: { txId: C.eip712Digest(typed), opName: b.opType, typedData: typed, unsigned: UNSIGNED, fee: { maxFee: "640000000000000000" }, feePayer: { kind: "identity", account: SH } } }];
  };
  reply["/api/v1/chain/id/describe"] = (b) => [200, { read: {}, data: reading(b.signatures.map((s) => s.sig), { typed }) }];
  S.path = `/shared/${SH}/send`;
  S.rf = { wallet: w, account: A1, phase: "idle", msg: null, req: 0, form: { to: OUT, amt: "25" }, ask: {}, pre: null, path: S.path };
  R.rulesPage(S, A);
  await settle();
  press(R.rulesPage(S, A).main, "Sign with MetaMask");
  await settle();
  // one sentence, checkRulesDraft's reason for Details
  assert.equal(S.rf.msg, "Your validator prepared something other than what you asked for. Nothing was signed.");
  assert.equal(S.rf.why, "its body isn't the one you chose");
  assert.equal(w.calls.filter(([m]) => m === "eth_signTypedData_v4").length, 1, "no second signature");
});

// ---------------------------------------------------------------- records
test("records: each type in plain words, the rules read back from the body, a new account's ID", () => {
  // the spec's vector: T1's txId and the principal it creates
  assert.equal(R.sharedAccountId("0xb0c3ca9137f75b93653f5459a372f8c9245ba392065f9c294fce4e7bf548395c"), "0x15e9bf487b79f2785b7026f2949f2affad63173af06313474317113737581a97");
  const body = R.policyBody([A1, B1, C1], { money: 2, policy: 3, recovery: null });
  const P = R.policyFromBody(body);
  assert.deepEqual(P.members.map((m) => m.address), [A1, B1, C1]);
  assert.deepEqual(P.rules.map((r) => [r.class, R.thresholdOf(r.tree, 3)]), [["money", 2], ["policy", 3]]);
  const t = { id: "0xb0c3ca9137f75b93653f5459a372f8c9245ba392065f9c294fce4e7bf548395c", body, signers: [{ address: A1, role: 0 }, { address: B1, role: 2 }] };
  assert.deepEqual(R.ruleRecordLines("0x0105", t), [
    "Signed by 0x7a3f…c91e and 0x5eed…a1b2, meeting the rule for changing members and rules.",
    "Spending: any 2 of 0x7a3f…c91e, 0x5eed…a1b2 and 0x3c9e…71d4.",
    "Changing members and rules: all of 0x7a3f…c91e, 0x5eed…a1b2 and 0x3c9e…71d4.",
    "No recovery person.",
    "Stricter rules applied at once. Looser ones wait 2 days after this block.",
  ]);
  const made = R.ruleRecordLines("0x010a", { ...t, signers: [{ address: A1, role: 0 }] });
  assert.equal(made[0], "Signed by 0x7a3f…c91e.");
  assert.equal(made[1], "Its ID is 0x15e9…1a97. 3 members.");
  assert.match(R.ruleRecordLines("0x0106", t, { accountKind: "identity" }).join(" "), /meeting the rule for recovery\..*Spending, delegations and primary address: any 2.*30 days after this block/);
});

// ---------------------------------------------------------------- an identity's change under its rules
test("under signing rules, Identity's delegation that money governs is drafted with room for the rule and becomes a request", async () => {
  serve();
  store.clear();
  const X = await import("../assets/identity.js");
  const P = "0x" + "a1c4".repeat(16);
  const DEL = "0x6c2a0000000000000000000000000000000019e7";
  const policy = { version: 1, members: [A1, B1, C1].map((address, index) => ({ index, address, bound: true })), recovery: false,
    rules: ["money", "policy"].map((c) => ({ class: c, tree: R.thresholdTree(2, 3), direct: true, fewest: 2, most: 2, alone: [] })) };
  const id = { principalId: P, kind: "person", status: "active", handle: "sample_holder", anchor: A1, primary: A1, primarySource: "anchor", wallets: [A1, B1, C1], rep: { total: "0", raters: 0 }, nic: { total: "0", raters: 0 }, level: { level: 3 } };
  const w = wallet(A1);
  const S = state({ path: "/identity/delegations/add", chainMe: { wallet: A1 }, awards: { account: A1 }, idPreMs: 0,
    idv: { ops: OPS9, membership: { import: { count: 1, next: 1, completed: true } }, mine: id, mineFor: A1, balance: { available: "3200000000000000000" }, tx: {} },
    rv: { shared: {}, wallets: {}, id: { account: P, kind: "identity", policy, pending: null, seq: "0" }, idFor: P },
    idf: { wallet: w, account: A1, phase: "idle", msg: null, req: 0, form: { delegate: DEL, useCase: "2", collection: "0x" + "88".repeat(20), covers: "identity" }, target: null, hold: null, ask: {} } });
  const A = actions();
  let typed = null;
  const spec = K.REQUEST_OPS.DELEGATION_SET;
  reply["/api/v1/chain/id/draft"] = (b) => {
    const body = Object.fromEntries(spec.body.map(([n, t]) => [n, /^uint(8|16|32)$/.test(t) ? Number(b.body[n]) : String(b.body[n]).toLowerCase()]));
    // each co-signer's room costs more, as the chain charges its work; the
    // node reports the limit its header holds (chain-api draft.rs)
    const fee = String(640000000000000000n + 100000000000000000n * BigInt((b.cosigners || []).length));
    typed = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: "DelegationSet", types: TX_TYPES("DelegationSet", spec.body),
      message: { header: { ...transferTyped().message.header, principal: P, expiresAt: String(NOW + Number(b.validForMs || 3600000)), maxFee: fee }, body } };
    return [200, { read: {}, data: { txId: C.eip712Digest(typed), opName: b.opType, typedData: typed, unsigned: UNSIGNED, fee: { maxFee: fee }, feePayer: { kind: "identity", account: P } } }];
  };
  reply["/api/v1/chain/id/describe"] = (b) => {
    const d = reading(b.signatures.map((s) => s.sig), { typed });
    return [200, { read: {}, data: { ...d, opName: "DELEGATION_SET", principal: { id: P, kind: "identity", status: "active", handle: "sample_holder" }, effect: null } }];
  };
  X.identityPage(S, A);
  await settle();
  // before Sign: who else signs, read by the node from the preview draft,
  // and how long the request stays open
  const pre = textOf(X.identityPage(S, A).main);
  assert.match(pre, /Its rule needs any 2 of 0x7a3f…c91e \(this validator\), 0x5eed…a1b2 and 0x3c9e…71d4\. You sign first, then 1 more member, here or in their own app\./);
  assert.match(pre, /It becomes a request that stays open for 23 hours, so the others can sign, here or in their own app\./);
  press(X.identityPage(S, A).main, "Sign with MetaMask");
  await settle();
  const drafts = sent.filter(([p]) => p.endsWith("/draft")).map(([, b]) => b);
  const last = drafts.at(-1);
  // the fee shown before Sign is the one signed: the background draft
  // already had the co-signer's room
  assert.ok(drafts.filter((b) => (b.cosigners || []).length === 1).length >= 2, "the preview drafts as Sign does");
  assert.doesNotMatch(String(S.idf.msg || ""), /Fees went up/);
  assert.equal(last.opType, "DELEGATION_SET");
  assert.deepEqual(last.cosigners, [B1], "room for one more member of 2 of 3");
  assert.equal(last.validForMs, R.REQUEST_VALID_MS, "a day for the members to sign");
  assert.equal(w.calls.filter(([m]) => m === "eth_signTypedData_v4").length, 1);
  assert.ok(!sent.some(([p]) => p.endsWith("/submit")), "one signature of two: kept, not sent");
  assert.match(A.went, /^\/transactions\/sign\/0x[0-9a-f]{64}$/);
  assert.deepEqual(K.keptRequest(A.went.split("/").pop()).sigs, [SIG[A1]]);
  // airdrops redirect value: the money rule; a delegation no rule governs
  // (voting) goes as before, one wallet
  assert.equal(R.ruledClass({ op: "DELEGATION_SET", principal: P, signer: A1, body: { useCase: 3 } }), "money");
  assert.equal(R.ruledClass({ op: "DELEGATION_SET", principal: P, signer: A1, body: { useCase: 4 } }), null);
  assert.equal(R.ruledClass({ op: "IDENTITY_REMOVE", principal: P, signer: A1, body: { wallet: A1 } }), null, "leaving is one wallet's");
  assert.equal(R.ruledClass({ op: "IDENTITY_REMOVE", principal: P, signer: A1, body: { wallet: B1 } }), "policy");
  // a wallet the rules name leaves only under the rule for wallets and rules
  assert.equal(R.ruledClass({ op: "IDENTITY_REMOVE", principal: P, signer: A1, body: { wallet: A1 } }, { policy }), "policy");
  assert.equal(R.ruledClass({ op: "IDENTITY_REMOVE", principal: P, signer: OUT, body: { wallet: OUT } }, { policy }), null, "a wallet no rule names leaves alone");
  assert.equal(R.ruledClass({ op: "IDENTITY_REMOVE", principal: P, signer: OUT, body: { wallet: OUT } }, { policy, pending: { policy: { members: [{ address: OUT }] } } }), "policy", "named by the waiting change");
  // revoking a delegation of money's kinds needs the money rule
  assert.equal(R.ruledClass({ op: "DELEGATION_REVOKE", principal: P, signer: A1, body: { useCase: 997 } }), "money");
  assert.equal(R.ruledClass({ op: "DELEGATION_REVOKE", principal: P, signer: A1, body: { useCase: 3 } }), "money");
  assert.equal(R.ruledClass({ op: "DELEGATION_REVOKE", principal: P, signer: A1, body: { useCase: 4 } }), null);
});

test("Transactions lists these screens only once the chain runs signing rules", () => {
  // the group (txfamilies.js txEntries): each entry names the operation the
  // chain must run for its screen, and the page lists it only while GET ops does
  const g = R.txEntries({ idv: { ops: OPS9 } }, { identity: undefined });
  assert.equal(g.key, "rules");
  assert.deepEqual(g.entries.map((x) => [x.route, x.op]), [["/transactions/sign", "POLICY_SET"], ["/shared", "SHARED_CREATE"], ["/shared/create", "SHARED_CREATE"], ["/identity/rules", "POLICY_SET"]]);
  assert.ok(!R.txEntries({ idv: { ops: OPS9 } }, { identity: null }).entries.some((x) => x.route === "/identity/rules"), "no identity: no rules of one");
  for (const x of g.entries) assert.doesNotMatch(`${x.name} ${x.line}`, /policy|0x|POLICY/i);
  // the screens' own gate: signing rules run while GET ops lists POLICY_SET
  assert.equal(R.rulesOpen({ idv: { ops: OPS9 } }), true);
  assert.equal(R.rulesOpen({ idv: { ops: { ops: [{ name: "BALANCE_TRANSFER" }] } } }), false);
  assert.equal(R.rulesOpen({ idv: { ops: null } }), false);
});

test("a description changed in this browser's storage is never shown: the page says what the node reads", async () => {
  serve();
  store.clear();
  reply["/api/v1/chain/id/describe"] = (b) => [200, { read: {}, data: reading(b.signatures.map((s) => s.sig)) }];
  const d = reading([SIG[A1]]);
  const txId = d.txId.toLowerCase();
  K.keepRequest(txId, { unsigned: UNSIGNED, sigs: [SIG[A1]], until: NOW + 3600000, what: "Send 1.00 $fake6529 to a friend." });
  const S = state({ path: `/transactions/sign/${txId}` });
  const A = actions();
  K.cos(S).sent[txId] = null;
  K.signPage(S, A);
  await settle();
  const t = textOf(K.signPage(S, A).main);
  assert.doesNotMatch(t, /to a friend/);
  assert.match(t, /Send 25\.00 \$fake6529 from shared wallet 0x5e5e…5e5e to 0x6c2a0000000000000000000000000000000019e7\./);
  assert.equal(K.keptRequest(txId).what, "Send 25.00 $fake6529 from shared wallet 0x5e5e…5e5e to 0x6c2a…19e7.", "the kept words follow the node's");
});

test("before the first wallet signs: a change the chain would refuse, or a signature that counts for nothing, stops it", () => {
  const d = reading([]);
  assert.equal(R.signWords(d, A1), null);
  assert.match(R.signWords(d, OUT), /isn't a member of the rule/);
  assert.match(R.signWords({ ...d, effect: { kind: "policy_set", fails: { code: "0x2206", name: "MEMBER_UNPROVEN" } } }, A1), /never signed anything on the 6529 chain/);
  assert.match(R.signWords({ ...d, admission: { code: "0x010d", name: "BAD_POLICY", detail: 0 } }, A1), /would refuse this change/);
  const noHelp = { ...d, rule: { ...d.rule, members: d.rule.members.map((m) => ({ ...m, helps: m.address !== A1 })) } };
  assert.match(R.signWords(noHelp, A1), /doesn't count toward the rule/);
  assert.match(R.signWords({ ...d, rule: { kind: "none" } }, A1), /no rule for this change/);
});

test("the wallet that started a request is told how the next member in this browser signs", async () => {
  serve();
  store.clear();
  reply["/api/v1/chain/id/describe"] = (b) => [200, { read: {}, data: reading(b.signatures.map((s) => s.sig)) }];
  const d = reading([SIG[A1]]);
  const txId = d.txId.toLowerCase();
  K.keepRequest(txId, { unsigned: UNSIGNED, sigs: [SIG[A1]], until: NOW + 3600000 });
  const S = state({ path: `/transactions/sign/${txId}` });
  const A = actions();
  const w = wallet(A1);
  Object.assign(K.cos(S), { wallet: w, account: A1 });
  K.cos(S).sent[txId] = null;
  K.signPage(S, A);
  await settle();
  assert.match(textOf(K.signPage(S, A).main), /This wallet has signed this request already\. To sign with 0x5eed…a1b2 or 0x3c9e…71d4, switch to it in MetaMask\./);
  // the wallet switches accounts: the page follows it, and B may sign
  K.cos(S).account = B1;
  assert.match(textOf(K.signPage(S, A).main), /A member whose signature counts toward the rule\./);
});

// A named wallet's going, as the chain does it (CHAIN-SPEC 1.9's
// unbinding rule, chain-exec bindings/mod.rs:265-322 policy_unbound):
// every rule becomes ALL over the members still bound, a waiting rules
// change or recovery is dropped, and with none bound the rules end; from
// rule version 11 the control rule then has the long-standing wallets sign
// a join or another wallet's removal (control.rs:1-28). Leave and Remove
// a wallet say it in the same words as 6529.io's identity page.
const DROPPED = "A rules change or recovery waiting to take effect is dropped.";
const ENDED = "Each wallet then signs on its own, but adding or removing another wallet needs your long-standing wallets.";
const lit = (x) => x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
test("a member leaving the identity is told what its signing rules become", () => {
  const P = "0x" + "a1c4".repeat(16);
  const policy = { version: 1, members: [A1, B1, C1].map((address, index) => ({ index, address, bound: true })), rules: [], recovery: false };
  const S = { idv: { ops: OPS9, mine: { principalId: P } }, rv: { id: { policy }, idFor: P } };
  assert.equal(R.leavingWords(S, C1), `Your signing rules name it. Leaving changes your signing rules. Until you set new ones, each change they cover needs every wallet they name that stays. ${DROPPED}`);
  assert.equal(R.leavingWords(S, OUT), null, "not a member");
  const one = { ...S, rv: { id: { policy: { ...policy, members: [policy.members[0], policy.members[1]] } }, idFor: P } };
  assert.equal(R.leavingWords(one, A1), `Your signing rules name it. Leaving changes your signing rules. Until you set new ones, 0x5eed…a1b2 alone signs each change they cover. ${DROPPED}`);
  // a member no longer bound doesn't stay: the chain reads the bindings
  const gone = { ...S, rv: { id: { policy: { ...policy, members: policy.members.map((m) => (m.address === B1 ? { ...m, bound: false } : m)) } }, idFor: P } };
  assert.match(R.leavingWords(gone, C1), /Until you set new ones, 0x7a3f…c91e alone signs each change they cover\./);
  const last = { ...S, rv: { id: { policy: { ...policy, members: [policy.members[0]] } }, idFor: P } };
  assert.equal(R.leavingWords(last, A1), `Your signing rules name it. Leaving ends your signing rules. ${ENDED} ${DROPPED}`);
  for (const [x, w] of [[S, C1], [one, A1], [last, A1]]) assert.doesNotMatch(R.leavingWords(x, w), /any one wallet|last member of your signing rules|Until you set new rules, all of/);
});

test("a member leaving while a rules change or recovery waits: its leaving drops it", () => {
  const P = "0x" + "a1c4".repeat(16);
  const policy = { version: 1, members: [A1, B1, C1].map((address, index) => ({ index, address, bound: true })), rules: [], recovery: false };
  const looser = { ...policy, members: [A1, B1].map((address, index) => ({ index, address, bound: true })) };
  for (const kind of ["weakening", "recovery"]) {
    const S = { idv: { ops: OPS9, mine: { principalId: P } }, rv: { id: { policy, pending: { kind, appliesAtMs: String(NOW + 86400000), policy: looser } }, idFor: P } };
    const t = R.leavingWords(S, A1);
    assert.ok(t.endsWith(`Leaving changes your signing rules. Until you set new ones, each change they cover needs every wallet they name that stays. ${DROPPED}`), t);
  }
});

test("Remove a wallet says what removing the chosen wallet does to the signing rules", () => {
  const P = "0x" + "a1c4".repeat(16);
  const D1 = "0x9d10000000000000000000000000000000004e2b";
  const tree = (n) => ({ op: "all", of: [...Array(n).keys()].map((member) => ({ op: "member", member })) });
  const pol = (ws) => ({ version: 1, members: ws.map((address, index) => ({ index, address, bound: true })), rules: [{ class: "policy", tree: tree(ws.length), direct: true, fewest: ws.length, most: ws.length, alone: [] }], recovery: false });
  const screen = (policy, w, acct = A1, pending = null) => {
    const id = { principalId: P, wallets: [A1, B1, C1, D1] };
    const S = state({ path: "/identity/rules/remove", idv: { ops: OPS9, mine: id, tx: {} }, rv: { shared: {}, wallets: {}, id: { account: P, policy, pending }, idFor: P } });
    S.rf = { wallet: wallet(acct), account: acct, phase: "idle", msg: null, req: 0, form: { wallet: w }, ask: {}, pre: null, path: S.path };
    return textOf(R.rulesPage(S, actions()).main);
  };
  // a named member with two staying: every wallet they name that stays
  assert.match(screen(pol([A1, B1, C1]), C1), new RegExp(lit(`Removing it changes your signing rules. Until you set new ones, each change they cover needs every wallet they name that stays. ${DROPPED}`)));
  // one staying: it alone
  assert.match(screen(pol([A1, B1]), B1), new RegExp(lit(`Removing it changes your signing rules. Until you set new ones, 0x7a3f…c91e alone signs each change they cover. ${DROPPED}`)));
  // the last member still bound: the rules end (said for the wallet
  // chosen, whatever wallet is connected; Sign then waits on a member)
  assert.match(screen(pol([B1]), B1, D1), new RegExp(lit(`Removing it ends your signing rules. ${ENDED} ${DROPPED}`)));
  // only the waiting change names it: that change goes, the rules stay
  const waiting = (kind) => ({ kind, appliesAtMs: String(NOW + 86400000), policy: pol([A1, B1, C1]) });
  assert.match(screen(pol([A1, B1]), C1, A1, waiting("weakening")), /Only the waiting change of your signing rules names it\. Removing it drops that change, and the rules in force stay\./);
  assert.match(screen(pol([A1, B1]), C1, A1, waiting("recovery")), /Only the waiting recovery of your signing rules names it\. Removing it drops that recovery, and the rules in force stay\./);
  // a wallet neither names: nothing about the rules
  assert.doesNotMatch(screen(pol([A1, B1]), D1), /Removing it (changes|ends) your signing rules|Only the waiting/);
  assert.equal(R.rulesAfterGoing({ policy: pol([A1, B1]), pending: null }, D1, "Removing it"), null);
});

// The first rules under the identity control rule (chain-exec
// control.rs:10-27, chain-tx envelope.rs:1624-1650): each signer must be
// long-standing, more than half of them apply the rules at once. The
// node's reading of the draft still lists every wallet (chain-api
// policy.rs:783-785), so the screen asks every one of them, and stops
// when one isn't long-standing. It goes by the control read's
// controlRule, and by GET /chain's rule version (11) while that read is
// missing. The read decides at any rule version it reports.
test("Set signing rules under the control rule: the lede, the control read, and who signs", async () => {
  const P = "0x" + "a1c4".repeat(16);
  const CTL = `/api/v1/chain/id/identities/${P}/control?at=head`;
  const id = { principalId: P, wallets: [A1, B1] };
  const control = (o = {}) => ({ principalId: P, controlRule: true, decides: true, policyInForce: false, tdhDay: 20800,
    wallets: [A1, B1].map((wallet) => ({ wallet, standing: "senior" })), seniors: 2, atOnceSigners: 2, memberChangeDelayMs: 259200000, pending: [], lapsed: [], ...o });
  // ctl: the control read's data; null, the route not served (a 404);
  // "empty", a 200 whose data is null; "down", a 503
  const run = async (rv, ctl) => {
    serve();
    if (ctl === "empty") reply[CTL] = () => [200, { read: {}, data: null }];
    else if (ctl === "down") reply[CTL] = () => [503, { read: {}, error: { code: "unavailable", message: "the chain engine didn't answer in time" } }];
    else if (ctl) reply[CTL] = () => [200, { read: {}, data: ctl }];
    reply["/api/v1/chain/id/draft"] = () => [200, { read: {}, data: { txId: "0x" + "7d".repeat(32), unsigned: UNSIGNED, typedData: { primaryType: "PolicySet", message: { header: { principal: P, maxFee: "1000000000000000" }, body: {} } }, fee: { maxFee: "1000000000000000" }, feePayer: { kind: "identity", account: P } } }];
    reply["/api/v1/chain/id/describe"] = () => [200, { read: {}, data: { entry0: A1, rule: { kind: "every", wallets: [{ address: A1, signed: false }, { address: B1, signed: false }] }, signatures: [], complete: false, effect: null } }];
    const S = state({ path: "/identity/rules", chain: rv == null ? { ...CHAIN, rule_version: undefined } : { ...CHAIN, rule_version: rv }, idv: { ops: OPS9, mine: id, tx: {} },
      rv: { shared: {}, wallets: {}, id: { account: P, policy: null, pending: null, wallets: [A1, B1].map((address) => ({ address, proven: true })) }, idFor: P } });
    S.rf = { wallet: wallet(A1), account: A1, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: null, path: S.path };
    const A = actions();
    const signOn = (main) => all(main, "button").some((b) => /^Sign/.test(textOf(b)) && !b.hasAttribute("disabled"));
    const m0 = R.rulesPage(S, A).main;
    const first = textOf(m0), firstSign = signOn(m0);
    await settle(); R.rulesPage(S, A); await settle();
    const main = R.rulesPage(S, A).main;
    return { first, firstSign, t: textOf(main), sign: signOn(main) };
  };
  const LEDE = "Choose which wallets must sign. Your long-standing wallets set these first rules, and signed by more than half of them they apply at once.";
  const OLD = "Choose which wallets must sign. Every wallet signs these first rules, so one stolen wallet can't lock out the others.";
  // every wallet long-standing: the list, as the wallets it names
  let r = await run(16, control());
  assert.match(r.first, new RegExp(lit(`${LEDE}`)));
  assert.match(r.first, new RegExp(lit(R.CONTROL_READING)), "while the control read is out");
  assert.match(r.t, new RegExp(lit(LEDE)));
  assert.match(r.t, /These wallets sign these first rules: 0x7a3f…c91e and 0x5eed…a1b2\. You sign first, then the others, here or in their own app\./);
  // (the red stop names the wallet; the caption says it of any wallet)
  assert.doesNotMatch(r.t, /Every wallet of the identity signs|Every wallet signs these first rules|…[0-9a-f]{4} isn't long-standing|Checking which/);
  assert.ok(r.sign, "Sign is on");
  // the caption says what stops it on this page, not on the chain
  assert.equal(R.FIRST_NEEDS_ALL_CONTROL, "This page needs every wallet of the identity to sign the first rules, and each must be long-standing. A lost wallet, or a contract wallet that can't sign, stops it. Set them while you hold every wallet.");
  assert.ok(r.t.includes(R.FIRST_NEEDS_ALL_CONTROL) && !r.t.includes(R.FIRST_NEEDS_ALL));
  assert.doesNotMatch(r.t, /the first rules can't be set/);
  // one not long-standing yet: the red stop, Sign off
  r = await run(16, control({ wallets: [{ wallet: A1, standing: "senior" }, { wallet: B1, standing: "probation" }], seniors: 1, atOnceSigners: 1 }));
  assert.match(r.t, /This page asks every wallet of the identity to sign the first rules, and the 6529 Network takes them only from long-standing wallets\. 0x5eed…a1b2 isn't long-standing yet\./);
  assert.doesNotMatch(r.t, /These wallets sign these first rules/);
  assert.ok(!r.sign, "Sign is off");
  // nothing can be signed, so no fee and nothing to check in the wallet
  assert.doesNotMatch(r.t, /Fee: |Check this in|primaryType/);
  // the read failed: it says so, Sign off
  r = await run(16, null);
  assert.match(r.t, new RegExp(lit(R.CONTROL_UNREAD)));
  assert.ok(!r.sign, "Sign is off while the read failed");
  // the read's controlRule decides at any rule version GET /chain reports
  r = await run(9, control());
  assert.match(r.t, new RegExp(lit(LEDE)));
  assert.match(r.t, /These wallets sign these first rules/);
  // a chain without the rule, as its read says: the old words
  r = await run(16, control({ controlRule: false, decides: false }));
  assert.match(r.t, new RegExp(lit(OLD)));
  assert.match(r.t, /Every wallet of the identity signs these first rules: 0x7a3f…c91e and 0x5eed…a1b2\./);
  assert.ok(r.sign);
  assert.equal(R.FIRST_NEEDS_ALL, "This page needs every wallet of the identity to sign the first rules. A lost wallet, or a contract wallet that can't sign, stops it. Set them early, while you hold every wallet.");
  assert.ok(r.t.includes(R.FIRST_NEEDS_ALL) && !r.t.includes(R.FIRST_NEEDS_ALL_CONTROL));
  // before rule version 11, as the read says: the old words, Sign on
  r = await run(10, control({ controlRule: false, decides: false }));
  assert.match(r.t, new RegExp(lit(OLD)));
  assert.doesNotMatch(r.t, /long-standing/);
  assert.ok(r.sign);
  // the read out, failed (404 or 503) or empty, at any rule version or
  // none: Sign stays off. From 11 the rule version words the lede; before
  // it, or with no rule version, the lede says only what holds either way,
  // never the words from before the rule
  const NEUTRAL = /Choose which wallets must sign\.(?! Your long-standing| Every wallet)/;
  for (const rv of [16, 11, 10, null]) {
    for (const ctl of [null, "empty", "down"]) {
      r = await run(rv, ctl);
      const at = `rule version ${rv}, read ${ctl}`;
      assert.ok(!r.firstSign, `${at}: Sign off while the read is out`);
      assert.match(r.first, new RegExp(lit(R.CONTROL_READING)), at);
      assert.match(r.t, new RegExp(lit(R.CONTROL_UNREAD)), at);
      assert.ok(!r.sign, `${at}: Sign off`);
      assert.doesNotMatch(r.first + r.t, new RegExp(lit(OLD)), at);
      assert.doesNotMatch(r.t, /These wallets sign these first rules|Every wallet of the identity signs these first rules|…[0-9a-f]{4} isn't long-standing yet/, at);
      // nothing drafted while held: no fee, no table to check in the wallet
      assert.doesNotMatch(r.first + r.t, /Fee: |Check this in|primaryType/, at);
      assert.doesNotMatch(r.first + r.t, /the first rules can't be set/, at);
      if (rv != null && rv >= 11) assert.match(r.t, new RegExp(lit(LEDE)), at);
      else assert.match(r.first + r.t, NEUTRAL, at);
    }
  }
});

test("the first-rules stop and the control gate, word for word", () => {
  const ctl = { controlRule: true, wallets: [{ wallet: A1, standing: "senior" }, { wallet: B1, standing: "junior" }, { wallet: C1, standing: "probation" }] };
  const every = (ws) => ({ rule: { kind: "every", wallets: ws.map((address) => ({ address })) } });
  assert.equal(R.firstNotLongStanding(every([A1]), ctl), null);
  assert.equal(R.firstNotLongStanding(every([A1, B1]), ctl), "This page asks every wallet of the identity to sign the first rules, and the 6529 Network takes them only from long-standing wallets. 0x5eed…a1b2 isn't long-standing yet.");
  assert.match(R.firstNotLongStanding(every([A1, B1, C1]), ctl), /0x5eed…a1b2 and 0x3c9e…71d4 aren't long-standing yet\.$/);
  assert.equal(R.firstNotLongStanding(every([B1]), undefined), null, "while the read is out the screen holds Sign itself");
  assert.equal(R.firstNotLongStanding({ rule: { kind: "rule" } }, ctl), null);
  // the gate: the read's controlRule, else the rule version
  const S = (rv) => ({ chain: { ...CHAIN, rule_version: rv } });
  assert.equal(R.controlDecides(S(9), { controlRule: true }), true);
  assert.equal(R.controlDecides(S(16), { controlRule: false }), false);
  assert.equal(R.controlDecides(S(11), undefined), true);
  // a missing read before 11, or with no rule version: the page can't tell
  assert.equal(R.controlDecides(S(10), "?"), null);
  assert.equal(R.controlDecides(S(10), null), null);
  assert.equal(R.controlDecides({ chain: {} }, undefined), null);
  // the hold is the read's alone: out, failed or empty holds Sign
  for (const ctl of [undefined, null, "?"]) assert.equal(R.controlHeld(ctl), true);
  for (const ctl of [{ controlRule: true }, { controlRule: false }]) assert.equal(R.controlHeld(ctl), false);
  // a screen without the control read: the chain's rule version
  assert.equal(R.rulesNone(S(11)), "None. Each wallet signs on its own, but adding or removing another wallet needs your long-standing wallets.");
  assert.equal(R.rulesNone(S(10)), "None. Any one wallet of this identity signs each change.");
  assert.equal(R.rulesFirst(S(10)), R.RULES_FIRST);
  assert.equal(R.rulesFirst(S(11)), R.RULES_FIRST_CONTROL);
  for (const un of [{ chain: {} }, { chain: null }, {}]) {
    assert.equal(R.rulesNone(un), "None.");
    assert.equal(R.rulesFirst(un), "A wallet can take itself out on its own, and money at its own address stays its to spend.");
  }
  assert.doesNotMatch(R.RULES_FIRST_CONTROL, /always|remove only itself/);
});

test("the rules section and the screens with no rules say the control rule's words from rule version 11", () => {
  const P = "0x" + "a1c4".repeat(16);
  const id = { principalId: P, wallets: [A1, B1] };
  for (const [rv, control] of [[16, true], [11, true], [10, false], [null, null]]) {
    const S = state({ path: "/identity", chain: rv == null ? { ...CHAIN, rule_version: undefined } : { ...CHAIN, rule_version: rv }, idv: { ops: OPS9, mine: id, tx: {} }, rv: { shared: {}, wallets: {}, id: { account: P, policy: null, pending: null }, idFor: P } });
    const t = textOf(R.rulesSection(S, actions(), id));
    const sub = (path) => { const s2 = { ...S, path }; s2.rf = { wallet: wallet(A1), account: A1, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: null, path }; return textOf(R.rulesPage(s2, actions()).main); };
    if (control) {
      assert.match(t, /None\. Each wallet signs on its own, but adding or removing another wallet needs your long-standing wallets\./, `rule version ${rv}`);
      assert.match(t, new RegExp(lit(R.RULES_FIRST_CONTROL)));
      assert.doesNotMatch(t, /Any one wallet|remove only itself|Every wallet signs the first rules/);
      assert.match(sub("/identity/rules/remove"), /This identity has no signing rules\. Each wallet signs on its own, but adding or removing another wallet needs your long-standing wallets\./);
    } else if (control === false) {
      assert.match(t, /None\. Any one wallet of this identity signs each change\./);
      assert.match(t, new RegExp(lit(R.RULES_FIRST)));
      assert.doesNotMatch(t, /long-standing/);
      assert.match(sub("/identity/rules/remove"), /This identity has no signing rules\. Any one of its wallets signs each change\./);
    } else {
      // GET /chain not read: what holds with the rule and without it
      assert.match(t, /Signing rules ?Set signing rules ?None\. With signing rules/);
      assert.match(t, new RegExp(lit(R.RULES_FIRST_UNSURE)));
      assert.doesNotMatch(t, /Any one wallet|remove only itself|Every wallet signs|long-standing/);
      const s = sub("/identity/rules/remove");
      assert.match(s, /This identity has no signing rules\. Set them to choose which wallets must sign each kind of change\./);
      assert.doesNotMatch(s, /Any one of its wallets|long-standing/);
    }
  }
});

test("an account's page lists the requests this browser holds for it", () => {
  store.clear();
  K.keepRequest("0x" + "77".repeat(32), { unsigned: UNSIGNED, sigs: [SIG[A1]], until: NOW + 3600000, what: "Send 25.00 $fake6529 from shared wallet 0x5e5e…5e5e to 0x6c2a…19e7.", principal: SH });
  K.keepRequest("0x" + "78".repeat(32), { unsigned: UNSIGNED, sigs: [SIG[A1]], until: NOW + 3600000, what: "Another account's.", principal: "0x" + "99".repeat(32) });
  assert.equal(K.keptRequests(NOW, SH).length, 1);
  const acct = { account: SH, kind: "shared", status: "active", seq: "0", balance: { available: "0" },
    policy: { version: 1, members: [A1, B1, C1].map((address, index) => ({ index, address })), recovery: false, rules: ["money", "policy"].map((c) => ({ class: c, tree: R.thresholdTree(2, 3) })) }, pending: null };
  const S = state({ path: `/shared/${SH}`, rv: { shared: { [SH]: acct }, wallets: {} } });
  const t = textOf(R.rulesPage(S, actions()).main);
  assert.match(t, /Waiting for signatures in this browser Send 25\.00 \$fake6529 from shared wallet 0x5e5e…5e5e to 0x6c2a…19e7\. 1 signature so far\./);
  assert.doesNotMatch(t, /Another account's/);
});

// ---------------------------------------------------------------- a shared wallet's recovery person
test("a shared wallet's recovery person: in the recovery rule alone, never one of the signers", () => {
  const body = R.policyBody([A1, B1, C1], { money: 2, policy: 2, recovery: null }, OUT);
  assert.deepEqual(body.members.map((m) => "0x" + m.id.slice(-40)), [A1, B1, C1, OUT]);
  // spending and the rules over the first three; recovery the fourth alone
  assert.deepEqual(body.nodes.filter((n) => n.class === 1).map((n) => n.arg), ["0x00", "0x01", "0x02", "0x02"]);
  assert.deepEqual(body.nodes.filter((n) => n.class === 3), [{ class: 3, op: 1, inputs: [], arg: "0x03" }]);
  const P = R.policyFromBody(body);
  const policy = { members: P.members, rules: P.rules, recovery: true };
  assert.equal(R.recoveryPersonOf(policy), OUT);
  assert.equal(R.thresholdOf(P.rules[0].tree, 3), 2, "the signers' rule is 2 of the 3");
  // a recovery any member may start names no recovery person
  const plain = R.policyFromBody(R.policyBody([A1, B1, C1], { money: 2, policy: 2, recovery: 1 }));
  assert.equal(R.recoveryPersonOf({ members: plain.members, rules: plain.rules }), null);
  // the warnings: with a recovery person, no lock-out; without, it says so
  assert.equal(R.ruleWarnings({ n: 3, money: 2, policy: 2, recovery: null, person: OUT, kind: "shared" }).join(" "), "");
  assert.match(R.ruleWarnings({ n: 3, money: 2, policy: 2, recovery: null, kind: "shared" }).join(" "), /With no recovery person, if fewer than 2 members can still sign, the wallet is locked for good\./);
  assert.match(R.ruleWarnings({ n: 2, money: 2, policy: 2, recovery: null, kind: "shared" }).join(" "), /Add a recovery person\./);
});

test("creating a shared wallet: three members, 2 of 3 suggested, a recovery person only when asked", async () => {
  serve();
  store.clear();
  const P = "0x" + "a1c4".repeat(16);
  reply[`/api/v1/chain/id/identities/by-wallet/${A1}?at=head`] = () => [200, { read: {}, data: { principalId: P, handle: "sample_holder", wallets: [A1] } }];
  for (const w of [A1, B1, C1, OUT]) reply[`/api/v1/chain/id/policy/wallet/${w}?at=head`] = () => [200, { read: {}, data: { wallet: w, proven: true, boundTo: null } }];
  // none has wallet rules of its own: the route's own 404
  for (const w of [A1, B1, C1, OUT]) reply[`/api/v1/chain/id/wallets/${w}?at=head`] = () => [404, { read: {}, error: { code: "no_rules", message: "this wallet has no rules; its own key signs" } }];
  let asked = null;
  reply["/api/v1/chain/id/draft"] = (b) => { asked = b; return [503, { read: {}, error: { code: "unavailable", message: "later" } }]; };
  const w = wallet(A1);
  const S = state({ path: "/shared/create", chainMe: { wallet: A1 }, rv: { shared: {}, wallets: {} } });
  S.rf = { wallet: w, account: A1, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: null, path: S.path };
  const A = actions();
  R.rulesPage(S, A);
  await settle();
  assert.deepEqual(S.rf.form.rows, [A1, "", ""], "three rows, this validator's wallet first");
  S.rf.form.rows[1] = B1; S.rf.form.rows[2] = C1;
  R.rulesPage(S, A);
  await settle();
  let t = textOf(R.rulesPage(S, A).main);
  assert.match(t, /Spending Any one Any 2 of 3 All 3 Any 2 of/);
  assert.match(t, /With no recovery person, if fewer than 2 members can still sign, the wallet is locked for good\./);
  // a recovery person: never a member, checked with the chain
  press(R.rulesPage(S, A).main, "Add a recovery person");
  S.rf.form.person = B1;
  assert.match(textOf(R.rulesPage(S, A).main), /That wallet is a member\. The recovery person is someone else\./);
  S.rf.form.person = OUT;
  R.rulesPage(S, A);
  await settle();
  t = textOf(R.rulesPage(S, A).main);
  assert.match(t, /They can't spend or change the rules\. They can start a recovery that replaces the members and rules after 30 days, unless the members cancel it\./);
  assert.doesNotMatch(t, /locked for good/);
  await settle();
  assert.equal(asked.opType, "SHARED_CREATE");
  assert.equal(asked.principal, P);
  assert.deepEqual(asked.body.members.map((m) => "0x" + m.id.slice(-40)), [A1, B1, C1, OUT]);
});

test("the explorer's transaction (the node's decoded op and signers) reads as the same record lines", () => {
  // as node-api's TxView gives a co-signed transfer from a shared wallet:
  // the co-signer known by its role alone
  const t = { id: "0x" + "ab".repeat(32), kind: "0x0901", op: { type: "balance_transfer", amount: "25" },
    signers: [{ role: "signer", key_type: 1, key_id: C.addressWord(A1), wallet: A1 }, { role: "cosigner", key_type: 1, key_id: null, wallet: null }] };
  assert.deepEqual(R.recordDetails(t), ["Signed by 0x7a3f…c91e and 1 other member, meeting the rule for spending."]);
  // a new shared wallet: the members as the registry gives them, nodes counted
  const made = { id: "0xb0c3ca9137f75b93653f5459a372f8c9245ba392065f9c294fce4e7bf548395c", kind: "0x010a",
    op: { type: "shared_create", account: "0x15e9bf487b79f2785b7026f2949f2affad63173af06313474317113737581a97", version: 1, members: [A1, B1, C1].map((id) => ({ kind: "wallet", id })), nodes: 8 },
    signers: [{ role: "signer", key_type: 1, wallet: A1 }] };
  assert.deepEqual(R.recordDetails(made), ["Signed by 0x7a3f…c91e.", "Its ID is 0x15e9…1a97. 3 members."]);
  // where the read gives the nodes themselves, the rules in words
  const full = { ...made, op: { ...made.op, nodes: R.policyBody([A1, B1, C1], { money: 2, policy: 2, recovery: null }, OUT).nodes, members: [A1, B1, C1, OUT].map((id) => ({ kind: "wallet", id })) } };
  const lines = R.recordDetails(full);
  assert.equal(lines[1], "Its ID is 0x15e9…1a97. 3 members and a recovery person, 0x6c2a…19e7.");
  assert.ok(lines.includes("Recovery: 0x6c2a…19e7 (recovery person)."), lines.join(" | "));
});

// ---------------------------------------------------------------- the findings of 1 Dec
// The node's reading of a POLICY_SET by identity P under 2 of A, B and C
// that hands the whole identity to OUT alone: "any one" of one member.
function takeover(sigs, o = {}) {
  const P = "0x" + "a1c4".repeat(16);
  const body = R.policyBody([OUT], { money: 1, policy: 1, recovery: null });
  const typed = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: "PolicySet", types: TX_TYPES("PolicySet", [["version", "uint8"], ["members", "PolicyMember[]"], ["nodes", "PolicyNode[]"]], { PolicyMember: [["kind", "uint8"], ["id", "bytes32"]], PolicyNode: [["class", "uint8"], ["op", "uint8"], ["inputs", "uint8[]"], ["arg", "bytes"]] }),
    message: { header: { ...transferTyped().message.header, principal: P }, body } };
  const base = reading(sigs, { typed });
  const policy = { version: 1, members: [{ index: 0, address: OUT, bound: true }], rules: [{ class: "money", tree: { op: "member", member: 0 } }, { class: "policy", tree: { op: "member", member: 0 } }], recovery: false, body };
  return { ...base, opName: "POLICY_SET", principal: { id: P, kind: "identity", status: "active", handle: "sample_holder" }, class: "policy",
    rule: { ...base.rule, class: "policy" },
    effect: { kind: "policy_set", first: false, atOnce: false, appliesAtMs: String(NOW + 172800000), delayMs: "172800000", replacesWaiting: false, dropsWaiting: false, policy, fails: null, ...(o.effect || {}) } };
}

test("a co-signer sees the rules a request sets: every member whole, each rule, who leaves the rules", async () => {
  serve();
  store.clear();
  reply["/api/v1/chain/id/describe"] = (b) => [200, { read: {}, data: takeover(b.signatures.map((s) => s.sig)) }];
  const d = takeover([SIG[A1]]);
  const txId = d.txId.toLowerCase();
  K.keepRequest(txId, { unsigned: UNSIGNED, sigs: [SIG[A1]], until: NOW + 3600000 });
  const S = state({ path: `/transactions/sign/${txId}` });
  const A = actions();
  K.cos(S).sent[txId] = null;
  K.signPage(S, A);
  await settle();
  const t = textOf(K.signPage(S, A).main);
  assert.match(t, /Change the signing rules of identity sample_holder\./);
  // the one new member, written out whole and marked new
  assert.match(t, /The new rules: Member 1 0x6c2a0000000000000000000000000000000019e7 New/);
  assert.match(t, /Spending, delegations and primary address 0x6c2a…19e7./);
  assert.match(t, /Changing wallets and rules 0x6c2a…19e7\./);
  assert.match(t, /No recovery rule\./);
  // the members it takes out, whole
  assert.match(t, /After this, these wallets are no longer in the rules: 0x7a3f00000000000000000000000000000000c91e, 0x5eed00000000000000000000000000000000a1b2 and 0x3c9e0000000000000000000000000000000071d4\./);
  // what the wallet shows: one line a member, its address whole
  const lines = K.checkLines(d, "$fake6529");
  assert.deepEqual(lines.find(([k]) => k === "members[0].id"), ["members[0].id", "…19e7", "Member 1: 0x6c2a0000000000000000000000000000000019e7"]);
  assert.ok(!lines.some(([k, , m]) => k === "members" || /wallets, each id/.test(m)), "no count in place of the members");
});

test("a change its handler would refuse is never signed or sent, whoever signed", async () => {
  const refused = { effect: { fails: { code: "0x2206", name: "MEMBER_UNPROVEN" } } };
  const d = takeover([SIG[A1]], refused);
  const may = K.maySign(d, B1, NOW);
  assert.equal(may.ok, false);
  assert.match(may.words, /never signed anything on the 6529 chain.*Send any transaction from that wallet first\./);
  // signed as the rule needs, ready by the node's other checks: still not sendable
  const full = { ...takeover([SIG[A1], SIG[B1]], refused), complete: true, ready: true, submit: [{ role: 0, keyType: 1, sig: SIG[A1] }] };
  assert.equal(K.sendable(full), false);
  assert.equal(K.sendable({ ...full, effect: { ...full.effect, fails: null } }), true);
  serve();
  store.clear();
  reply["/api/v1/chain/id/describe"] = () => [200, { read: {}, data: full }];
  const txId = full.txId.toLowerCase();
  K.keepRequest(txId, { unsigned: UNSIGNED, sigs: [SIG[A1], SIG[B1]], until: NOW + 3600000 });
  const S = state({ path: `/transactions/sign/${txId}` });
  const A = actions();
  K.cos(S).sent[txId] = null;
  K.signPage(S, A);
  await settle();
  const main = K.signPage(S, A).main;
  const sendBtn = all(main, "button").find((b) => textOf(b).includes("Send it to the chain"));
  assert.ok(sendBtn && sendBtn.hasAttribute("disabled"), "Send is off");
  assert.match(textOf(main), /Send any transaction from that wallet first\./);
});

test("a pasted code keeps only the signatures the node takes, and says what it left out", async () => {
  serve();
  store.clear();
  reply["/api/v1/chain/id/describe"] = (b) => [200, { read: {}, data: reading(b.signatures.map((s) => s.sig)) }];
  const S = state();
  const A = actions();
  // A's, a stranger's (OUT is no member) and A's again
  K.cos(S).code = K.encodeRequest(UNSIGNED, [SIG[A1], SIG[OUT], SIG[A1]]);
  press(K.signPage(S, A).main, "Read the request");
  await settle();
  const txId = A.went.split("/").pop();
  assert.deepEqual(K.keptRequest(txId).sigs, [SIG[A1]], "only A's is kept");
  S.path = A.went;
  K.cos(S).sent[txId] = null;
  K.signPage(S, A);
  await settle();
  assert.match(textOf(K.signPage(S, A).main), /2 signatures in the code didn't count, so they were left out: a wallet that isn't a member and the same wallet twice\./);
  assert.equal(K.droppedWords(["not_member", "bad"]), "2 signatures in the code didn't count, so they were left out: a wallet that isn't a member and a signature that doesn't read.");
});

test("a request its first signer hasn't signed says so, and the first signer is named as the one who signs first", async () => {
  serve();
  store.clear();
  reply["/api/v1/chain/id/describe"] = (b) => [200, { read: {}, data: reading(b.signatures.map((s) => s.sig)) }];
  const d = reading([SIG[B1]]);
  const txId = d.txId.toLowerCase();
  K.keepRequest(txId, { unsigned: UNSIGNED, sigs: [SIG[B1]], until: NOW + 3600000 });
  const S = state({ path: `/transactions/sign/${txId}` });
  const A = actions();
  K.cos(S).sent[txId] = null;
  K.signPage(S, A);
  await settle();
  const t = textOf(K.signPage(S, A).main);
  assert.match(t, /0x7a3f00000000000000000000000000000000c91e signs first and hasn't signed it yet\. Nothing is sent until it does\./);
  assert.match(t, /0x7a3f00000000000000000000000000000000c91e Signs first/);
  assert.doesNotMatch(t, /Started it/);
});

test("cancel a waiting change: when it applies, and a wallet that can't pay the fee is told what it needs and who else can", async () => {
  serve();
  store.clear();
  const P = "0x" + "a1c4".repeat(16);
  const policy = { version: 1, members: [A1, B1, C1].map((address, index) => ({ index, address, bound: true })), recovery: false,
    rules: ["money", "policy"].map((c) => ({ class: c, tree: R.thresholdTree(2, 3), direct: true, fewest: 2, most: 2, alone: [] })) };
  const looser = { ...policy, rules: ["money", "policy"].map((c) => ({ class: c, tree: R.thresholdTree(1, 3), direct: true, fewest: 1, most: 1, alone: [0, 1, 2] })) };
  const id = { principalId: P, kind: "person", status: "active", handle: "sample_holder", anchor: A1, primary: A1, wallets: [A1, B1, C1] };
  const R0 = { account: P, kind: "identity", policy, pending: { kind: "weakening", appliesAtMs: String(NOW + 172800000), policy: looser }, seq: "1" };
  reply["/api/v1/chain/id/draft"] = (b) => {
    const typed = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: "PolicyCancel", types: TX_TYPES("PolicyCancel", [["kind", "uint8"], ["proposalId", "bytes32"]]),
      message: { header: { ...transferTyped().message.header, principal: P }, body: b.body } };
    return [200, { read: {}, data: { txId: C.eip712Digest(typed), opName: b.opType, typedData: typed, unsigned: UNSIGNED, fee: { maxFee: "640000000000000000" }, feePayer: { kind: "wallet", account: A1 } } }];
  };
  reply["/api/v1/chain/id/describe"] = () => [200, { read: {}, data: { ...reading([]), opName: "POLICY_CANCEL", effect: { kind: "policy_cancel", cancels: "weakening", fails: null } } }];
  reply[`/api/v1/chain/account/${A1}`] = () => [200, { available: "100000000000000000" }];
  reply[`/api/v1/chain/account/${B1}`] = () => [200, { available: "5000000000000000000" }];
  reply[`/api/v1/chain/account/${C1}`] = () => [404, {}];
  const w = wallet(A1);
  const S = state({ path: "/identity/rules/cancel", chainMe: { wallet: A1 }, idv: { ops: OPS9, mine: id, tx: {} }, rv: { shared: {}, wallets: {}, id: R0, idFor: P } });
  S.rf = { wallet: w, account: A1, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: null, path: S.path };
  const A = actions();
  for (let i = 0; i < 3; i++) { R.rulesPage(S, A); await settle(); }
  const main = R.rulesPage(S, A).main;
  const t = textOf(main);
  assert.match(t, /The change applies on .+ unless someone cancels it./);
  assert.match(t, /This wallet needs 0\.64 \$fake6529 to pay the fee, and it has 0\.1 \$fake6529\./);
  assert.match(t, /Get \$fake6529 first: send some to 0x7a3f00000000000000000000000000000000c91e from any wallet\./);
  // only the wallets that hold the fee
  assert.match(t, /Other wallets that can sign this first instead: 0x5eed…a1b2 \(holds 5 \$fake6529\)\./);
  assert.doesNotMatch(t, /0x3c9e…71d4 \(holds/);
  assert.match(t, /Looser rules wait|The change applies on/);
  const sign = all(main, "button").find((b) => textOf(b).includes("Sign with MetaMask"));
  assert.ok(sign && sign.hasAttribute("disabled"), "no signing while the fee can't be paid");
  assert.equal(w.calls.filter(([m]) => m === "eth_signTypedData_v4").length, 0);
  // with enough at the wallet, Sign is on
  reply[`/api/v1/chain/account/${A1}`] = () => [200, { available: "1000000000000000000" }];
  S.rf.ask = {};
  for (let i = 0; i < 2; i++) { R.rulesPage(S, A); await settle(); }
  const on = all(R.rulesPage(S, A).main, "button").find((b) => textOf(b).includes("Sign with MetaMask"));
  assert.ok(on && !on.hasAttribute("disabled"));
});

test("the Identity section: one wallet alone warned, the first rules explained, shared wallets and requests in reach", () => {
  const P = "0x" + "a1c4".repeat(16);
  const one = { version: 1, members: [A1, B1].map((address, index) => ({ index, address, bound: true })), recovery: false,
    rules: [{ class: "money", tree: R.thresholdTree(2, 2), alone: [] }, { class: "policy", tree: R.thresholdTree(1, 2), alone: [0, 1] }] };
  const id = { principalId: P, wallets: [A1, B1] };
  const S = state({ path: "/identity", idv: { ops: OPS9, mine: id, tx: {} }, rv: { shared: {}, wallets: {}, id: { account: P, policy: one, pending: null }, idFor: P } });
  const t = textOf(R.rulesSection(S, actions(), id));
  assert.match(t, /Any one of 0x7a3f…c91e or 0x5eed…a1b2 alone can change these rules and add or remove wallets\./);
  assert.match(t, /A shared wallet needs more than one person to sign ?Sign a request someone sent you/);
  // both are links in the page's link style, with the arrow
  const more = all(R.rulesSection(S, actions(), id), "p.rulemore")[0];
  assert.deepEqual(all(more, "a.idm-more").map((a) => a.getAttribute("href")), ["/shared", "/transactions/sign"]);
  const none = state({ path: "/identity", idv: { ops: OPS9, mine: id, tx: {} }, rv: { shared: {}, wallets: {}, id: { account: P, policy: null }, idFor: P } });
  const t2 = textOf(R.rulesSection(none, actions(), id));
  assert.match(t2, /None\. Any one wallet of this identity signs each change\. With signing rules, one stolen wallet can add or remove other wallets only if your rules let it sign those changes alone\. How signing rules work/);
  assert.match(t2, /money at its own address stays its to spend\. Every wallet signs the first rules, so set them while you hold every wallet\./);
  // a read that failed says so, never hangs
  const bad = state({ path: "/identity", idv: { ops: OPS9, mine: id, tx: {} }, rv: { shared: {}, wallets: {}, idErr: P } });
  assert.match(textOf(R.rulesSection(bad, actions(), id)), /^Signing rules\s*This page couldn't read your signing rules\. It asks again in a moment\./);
  // the waits are the chain's
  assert.equal(R.policyDelay({ idv: { ops: { policyDelayMs: "86400000" } } }), 86400000);
  assert.equal(R.waitText(R.recoveryDelay({ idv: { ops: {} } })), "30 days");
});

test("the reads: an identity's rules by its own id, the member scan only on Shared wallets", () => {
  const P = "0x" + "a1c4".repeat(16);
  const asked = [];
  const get = (name, path, ms) => asked.push([name, path, ms]);
  R.rulesReads(state({ path: "/identity", chainMe: { wallet: A1 }, idv: { ops: OPS9, mine: { principalId: P }, tx: {} } }), get);
  assert.ok(asked.some(([, p]) => p === `/api/v1/chain/id/policy/${P}?at=head`));
  assert.ok(!asked.some(([, p]) => /by-member/.test(p)), "no scan on Identity");
  asked.length = 0;
  R.rulesReads(state({ path: "/shared", chainMe: { wallet: A1 }, idv: { ops: OPS9, tx: {} } }), get);
  const scan = asked.find(([, p]) => /by-member/.test(p));
  assert.ok(scan && scan[2] >= 60000, "once a minute at most");
});

test("Identity's change under the rules: a reason not to sign turns Sign off before any wallet sees it", async () => {
  serve();
  store.clear();
  const X = await import("../assets/identity.js");
  const P = "0x" + "a1c4".repeat(16);
  const policy = { version: 1, members: [A1, B1, C1].map((address, index) => ({ index, address, bound: true })), recovery: false,
    rules: ["money", "policy"].map((c) => ({ class: c, tree: R.thresholdTree(2, 3), direct: true, fewest: 2, most: 2, alone: [] })) };
  const id = { principalId: P, kind: "person", status: "active", handle: "sample_holder", anchor: A1, primary: A1, primarySource: "anchor", wallets: [A1, B1, C1], rep: { total: "0", raters: 0 }, nic: { total: "0", raters: 0 }, level: { level: 3 } };
  const w = wallet(A1);
  const S = state({ path: "/identity/delegations/add", chainMe: { wallet: A1 }, awards: { account: A1 }, idPreMs: 0,
    idv: { ops: OPS9, membership: { import: { count: 1, next: 1, completed: true } }, mine: id, mineFor: A1, balance: { available: "3200000000000000000" }, tx: {} },
    rv: { shared: {}, wallets: {}, id: { account: P, kind: "identity", policy, pending: null, seq: "0" }, idFor: P },
    idf: { wallet: w, account: A1, phase: "idle", msg: null, req: 0, form: { delegate: OUT, useCase: "3", collection: "0x" + "88".repeat(20), covers: "identity" }, target: null, hold: null, ask: {} } });
  const A = actions();
  const spec = K.REQUEST_OPS.DELEGATION_SET;
  let typed = null;
  reply["/api/v1/chain/id/draft"] = (b) => {
    const body = Object.fromEntries(spec.body.map(([n, t]) => [n, /^uint(8|16|32)$/.test(t) ? Number(b.body[n]) : String(b.body[n]).toLowerCase()]));
    typed = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: "DelegationSet", types: TX_TYPES("DelegationSet", spec.body),
      message: { header: { ...transferTyped().message.header, principal: P, expiresAt: String(NOW + Number(b.validForMs || 3600000)) }, body } };
    return [200, { read: {}, data: { txId: C.eip712Digest(typed), opName: b.opType, typedData: typed, unsigned: UNSIGNED, fee: { maxFee: "640000000000000000" }, feePayer: { kind: "identity", account: P } } }];
  };
  // the node reads the connected wallet's signature as counting for nothing
  reply["/api/v1/chain/id/describe"] = (b) => {
    const d = reading(b.signatures.map((x) => x.sig), { typed });
    const members = d.rule.members.map((m) => ({ ...m, helps: m.address === A1 ? false : m.helps }));
    return [200, { read: {}, data: { ...d, opName: "DELEGATION_SET", rule: { ...d.rule, members }, principal: { id: P, kind: "identity", status: "active", handle: "sample_holder" }, effect: null } }];
  };
  X.identityPage(S, A);
  await settle();
  const main = X.identityPage(S, A).main;
  assert.match(textOf(main), /The connected wallet's signature doesn't count toward the rule for this change\./);
  const sign = all(main, "button").find((b) => textOf(b).includes("Sign with MetaMask"));
  assert.ok(sign && sign.hasAttribute("disabled"), "Sign is off");
  assert.equal(w.calls.filter(([m]) => m === "eth_signTypedData_v4").length, 0);
});

test("a wallet only the waiting change names can't leave by itself: a member removes it", () => {
  const P = "0x" + "a1c4".repeat(16);
  const policy = { version: 1, members: [A1, B1].map((address, index) => ({ index, address, bound: true })), rules: [], recovery: false };
  const waiting = { version: 1, members: [A1, B1, C1].map((address, index) => ({ index, address, bound: true })), rules: [], recovery: false };
  const S = state({ path: "/identity", idv: { ops: OPS9, mine: { principalId: P, wallets: [A1, B1, C1] }, tx: {} }, rv: { shared: {}, wallets: {}, id: { policy, pending: { kind: "weakening", appliesAtMs: String(NOW + 3600000), policy: waiting } }, idFor: P } });
  assert.equal(R.leavesOnlyByOthers(S, C1), true);
  assert.equal(R.leavesOnlyByOthers(S, A1), false, "a member of the rules in force leaves under the rule");
  assert.equal(R.leavingWords(S, C1), "A waiting change of your signing rules names this wallet, so it can't leave by itself. A member of the rules removes it under Remove a wallet. Removing it drops that change, and the rules in force stay.");
  const rec = { ...S, rv: { ...S.rv, id: { ...S.rv.id, pending: { ...S.rv.id.pending, kind: "recovery" } } } };
  assert.equal(R.leavingWords(rec, C1), "A waiting recovery of your signing rules names this wallet, so it can't leave by itself. A member of the rules removes it under Remove a wallet. Removing it drops that recovery, and the rules in force stay.");
  const A = actions();
  R.removeUnderRules(S, A, C1);
  assert.equal(A.went, "/identity/rules/remove");
  assert.equal(S.rf.form.wallet, C1, "that wallet chosen");
});

// A wallet the rules in force name but whose signature their rule for
// changing wallets and rules can't count: the chain takes its own leaving
// only under that rule by the minimal-set rule (chain-tx envelope.rs
// :1086-1102, :1186-1198; shared.rs minimal_set_ok :803-806), which no set
// with it meets, so a wallet the rules count removes it.
test("a wallet the rules name but don't count can't leave by itself: a wallet the rules count removes it", async () => {
  const P = "0x" + "a1c4".repeat(16);
  const m = (i) => ({ op: "member", member: i });
  const rulesWith = (tree) => ({ version: 1, members: [A1, B1, C1].map((address, index) => ({ index, address, bound: true })),
    rules: [{ class: "money", tree: { op: "atLeast", k: 2, of: [m(0), m(1), m(2)] } }, ...(tree ? [{ class: "policy", tree }] : [])], recovery: false });
  const at = (policy, path = "/identity") => state({ path, idv: { ops: OPS9, mine: { principalId: P, wallets: [A1, B1, C1] }, tx: {} }, rv: { shared: {}, wallets: {}, id: { policy, pending: null }, idFor: P } });
  // 2 of the first two: the third is named, never counted
  const two = at(rulesWith({ op: "atLeast", k: 2, of: [m(0), m(1)] }));
  assert.equal(R.leavesOnlyByOthers(two, C1), true);
  assert.equal(R.leavesOnlyByOthers(two, A1), false, "a wallet the rule counts leaves under it");
  assert.equal(R.RULES_UNCOUNTED, "Your signing rules don't count this wallet's signature, so it can't leave by itself. A wallet the rules count removes it under Remove a wallet.");
  assert.equal(R.leavingWords(two, C1), `${R.RULES_UNCOUNTED} Removing it changes your signing rules. Until you set new ones, each change they cover needs every wallet they name that stays. A rules change or recovery waiting to take effect is dropped.`);
  assert.equal(R.leavingWords(two, A1), "Your signing rules name it, so its leaving needs both 0x7a3f…c91e and 0x5eed…a1b2. It signs first, then the others, here or in their own app. Leaving changes your signing rules. Until you set new ones, each change they cover needs every wallet they name that stays. A rules change or recovery waiting to take effect is dropped.");
  // by itself: a rule its own signature meets, as "any one of 2"; no others to sign
  const one = at(rulesWith({ op: "any", of: [m(0), m(1)] }));
  assert.equal(R.RULES_LEAVE_ALONE, "Your signing rules let this wallet leave by signing for itself.");
  assert.equal(R.leavingWords(one, A1), `${R.RULES_LEAVE_ALONE} Leaving changes your signing rules. Until you set new ones, each change they cover needs every wallet they name that stays. A rules change or recovery waiting to take effect is dropped.`);
  assert.doesNotMatch(R.leavingWords(one, A1), /then the others/);
  assert.equal(R.leavesOnlyByOthers(one, A1), false);
  // in the tree but never needed: the first alone, or the first and the third
  const never = at(rulesWith({ op: "any", of: [m(0), { op: "all", of: [m(0), m(2)] }] }));
  assert.equal(R.leavesOnlyByOthers(never, C1), true);
  // counted: any 2 of the three, or either of the first and the third
  assert.equal(R.leavesOnlyByOthers(at(rulesWith({ op: "atLeast", k: 2, of: [m(0), m(1), m(2)] })), C1), false);
  assert.equal(R.leavesOnlyByOthers(at(rulesWith({ op: "any", of: [m(0), m(2)] })), C1), false);
  // no rule for changing wallets: as before
  assert.equal(R.leavesOnlyByOthers(at(rulesWith(null)), C1), false);
  // Leave on the identity page sends it to Remove a wallet, that wallet chosen
  const W = await import("../assets/idwallets.js");
  const A = actions();
  W.leaveWallet(two, A, C1);
  assert.equal(A.went, "/identity/rules/remove");
  assert.equal(two.rf.form.wallet, C1);
  // there, still connected as the wallet that pressed Leave: why, and whom to switch to
  const rm = at(rulesWith({ op: "atLeast", k: 2, of: [m(0), m(1)] }), "/identity/rules/remove");
  rm.rf = { wallet: wallet(C1), account: C1, phase: "idle", msg: null, req: 0, form: { wallet: C1 }, ask: {}, pre: null, path: rm.path };
  const rmText = textOf(R.rulesPage(rm, actions()).main);
  assert.ok(rmText.includes(R.leavingWords(rm, C1)), rmText.slice(0, 400));
  assert.match(rmText, /It isn't a member of this rule\. Switch in MetaMask to 0x7a3f…c91e or 0x5eed…a1b2\./);
  // in the tree but never needed: no "signs first" for it, and the wallets
  // to switch to are those the rule counts (memberWho as `uncounted`)
  const neverTree = { op: "any", of: [m(0), { op: "all", of: [m(0), m(2)] }] };
  assert.deepEqual(R.memberWho(rulesWith(neverTree), "policy", C1, "identity", "MetaMask"), { ok: false, words: "It isn't a member of this rule. Switch in MetaMask to 0x7a3f…c91e." });
  assert.deepEqual(R.memberWho(rulesWith(neverTree), "policy", A1, "identity", "MetaMask"), { ok: true, words: "A member of this rule, so it signs first." });
  // connected as a wallet the rules count: no such line
  const other = { ...rm, rf: { ...rm.rf, wallet: wallet(A1), account: A1 } };
  assert.ok(!textOf(R.rulesPage(other, actions()).main).includes(R.RULES_UNCOUNTED));
  // and the leave screen, opened as it is, says why and offers no Sign
  const X = await import("../assets/identity.js");
  const id = { principalId: P, kind: "person", status: "active", handle: "sample_holder", anchor: A1, primary: A1, primarySource: "anchor", wallets: [A1, B1, C1], rep: { total: "0", raters: 0 }, nic: { total: "0", raters: 0 }, level: { level: 3 } };
  const S = state({ path: "/identity/wallets/remove", chainMe: { wallet: C1 }, awards: { account: C1 }, idPreMs: 0,
    idv: { ops: OPS9, membership: { import: { count: 1, next: 1, completed: true } }, mine: id, mineFor: C1, tx: {} },
    rv: { shared: {}, wallets: {}, id: { account: P, kind: "identity", policy: rulesWith({ op: "atLeast", k: 2, of: [m(0), m(1)] }), pending: null, seq: "0" }, idFor: P },
    idf: { wallet: wallet(C1), account: C1, phase: "idle", msg: null, req: 0, form: {}, target: C1, hold: null, ask: {} } });
  const main = X.identityPage(S, actions()).main;
  assert.ok(textOf(main).includes(R.RULES_UNCOUNTED), textOf(main).slice(0, 300));
  assert.ok(all(main, "button").some((b) => textOf(b) === "Remove a wallet"));
  assert.ok(!all(main, "button").some((b) => /^Sign/.test(textOf(b))));
});

test("the reworded lines: airdrops, a first rule, a member leaving, when a request ran out, the allowance", () => {
  const d = (opName, body, o = {}) => ({ opName, typedData: { message: { body } }, principal: { kind: "identity", handle: "sample_holder" }, entry0: A1, ...o });
  assert.equal(K.requestTitle(d("DELEGATION_SET", { delegate: OUT, useCase: 3 }), { full: true }), "Send the airdrops of identity sample_holder to 0x6c2a0000000000000000000000000000000019e7.");
  assert.equal(K.requestTitle(d("DELEGATION_REVOKE", { delegate: OUT, useCase: 3 })), "Stop sending the airdrops of identity sample_holder to 0x6c2a…19e7.");
  assert.ok(!/use \d/.test(K.requestTitle(d("DELEGATION_SET", { delegate: OUT, useCase: 999 }))), "no use number on screen");
  // a member's removal: the rules after it, and any waiting change or recovery dropped
  assert.deepEqual(K.effectLines({ effect: { kind: "identity_remove", rulesAfter: { members: [] } } }), ["It is a member of the signing rules. Until you set new rules, every member that stays signs each change they cover.", "A rules change or recovery waiting to take effect is dropped."]);
  assert.deepEqual(K.effectLines({ effect: { kind: "identity_remove", rulesAfter: "none", dropsWaiting: true } }), ["No member of its rules is left, so its rules end. Each wallet then signs on its own, but adding or removing another wallet needs your long-standing wallets.", "A rules change or recovery waiting to take effect is dropped."]);
  // only the waiting change names it: that change goes, the rules in force stay
  assert.deepEqual(K.effectLines({ effect: { kind: "identity_remove", rulesAfter: null, dropsWaiting: true } }), ["The change that is waiting names this wallet, so it is dropped. The rules in force stay."]);
  assert.deepEqual(K.effectLines({ effect: { kind: "identity_remove", rulesAfter: null, dropsWaiting: false } }), []);
  for (const e of [{ rulesAfter: "none" }, { rulesAfter: { members: [] }, dropsWaiting: true }]) assert.ok(!K.effectLines({ effect: { kind: "identity_remove", ...e } }).some((x) => /any one wallet|signs again/i.test(x)));
  const over = { ...reading([SIG[A1]]), window: { expiresAt: String(NOW - 60000), state: "over" } };
  assert.match(K.maySign(over, B1, NOW).words, /^This request ran out on .+\. Start it again\.$/);
  // a first signer who isn't a member: no member is asked to sign
  const stranger = reading([SIG[A1]]);
  stranger.rule = { ...stranger.rule, entry0Member: false };
  assert.equal(K.maySign(stranger, B1, NOW).ok, false);
  assert.match(K.maySign(stranger, B1, NOW).words, /isn't a member of the rule for this change/);
  assert.match(R.allowanceWords({ chain: CHAIN, idv: { ops: { policyFeePerDay: "10000000000000000000" } } }), /^With rules set, fees your session keys spend, and fees your identity's balance pays for changes one wallet makes alone, are capped at 10 \$fake6529 a day\.$/);
  // new rules one wallet alone can change: warned on the request page too
  const policy = { members: [{ index: 0, address: OUT }], rules: [{ class: "policy", tree: { op: "member", member: 0 }, alone: [0] }] };
  assert.equal(K.aloneWords(policy, "identity"), "0x6c2a…19e7 alone can change these rules and add or remove wallets. Anyone who steals it can too.");
});

test("signing a request this browser no longer holds says so", async () => {
  serve();
  store.clear();
  reply["/api/v1/chain/id/describe"] = (b) => [200, { read: {}, data: reading(b.signatures.map((x) => x.sig)) }];
  const d = reading([SIG[A1]]);
  const txId = d.txId.toLowerCase();
  K.keepRequest(txId, { unsigned: UNSIGNED, sigs: [SIG[A1]], until: NOW + 3600000 });
  const S = state({ path: `/transactions/sign/${txId}` });
  const A = actions();
  K.cos(S).sent[txId] = null;
  K.signPage(S, A);
  await settle();
  const wb = wallet(B1);
  Object.assign(K.cos(S), { wallet: wb, account: B1 });
  const main = K.signPage(S, A).main;
  // another tab dropped it while this one was open
  wb.provider.request = async ({ method }) => { if (method === "eth_signTypedData_v4") K.dropRequest(txId); return method === "eth_requestAccounts" ? [B1] : SIG[B1]; };
  press(main, "Sign with MetaMask");
  await settle();
  assert.equal(K.cos(S).msg, "This request is no longer in this browser. Paste its code again on Sign a request.");
});

test("Transactions lists Sign a request, Shared wallets and the signing rules once the chain runs them", async () => {
  const T = await import("../assets/transactions.js");
  const page = (ops) => textOf(T.transactionsPage(state({ path: "/transactions", idv: { ops, tx: {} } }), actions(), () => true).main);
  const on = page(OPS9);
  assert.match(on, /Shared wallets and signing rules Sign a request .* Shared wallets .* Create a shared wallet /);
  assert.doesNotMatch(page({ ruleVersion: 8, ops: [{ name: "BALANCE_TRANSFER" }] }), /Shared wallets and signing rules/);
});

test("a co-signer's high-s signature is folded exactly as identity.js folds it; a low-s one passes through", async () => {
  const X = await import("../assets/identity.js");
  assert.equal(K.normalizeSig, X.normalizeSig, "one normalizer");
  const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
  // B's signature as a wallet may give it: the high-s twin, v flipped
  const s = BigInt("0x" + SIG[B1].slice(66, 130));
  const high = SIG[B1].slice(0, 66) + (N - s).toString(16).padStart(64, "0") + "1b";
  assert.equal(K.normalizeSig(high), X.normalizeSig(high));
  assert.equal(K.normalizeSig(high), SIG[B1], "the low-s twin, v flipped back");
  assert.equal(K.normalizeSig(SIG[B1]), SIG[B1], "a low-s signature unchanged");
  // signing a request: the wallet's high-s signature is kept folded
  serve();
  store.clear();
  reply["/api/v1/chain/id/describe"] = (b) => [200, { read: {}, data: reading(b.signatures.map((x) => x.sig)) }];
  const d = reading([SIG[A1]]);
  const txId = d.txId.toLowerCase();
  K.keepRequest(txId, { unsigned: UNSIGNED, sigs: [SIG[A1]], until: NOW + 3600000 });
  const S = state({ path: `/transactions/sign/${txId}` });
  const A = actions();
  K.cos(S).sent[txId] = null;
  K.signPage(S, A);
  await settle();
  const wb = wallet(B1);
  wb.provider.request = async ({ method }) => (method === "eth_requestAccounts" ? [B1] : high);
  Object.assign(K.cos(S), { wallet: wb, account: B1 });
  press(K.signPage(S, A).main, "Sign with MetaMask");
  await settle();
  const sub = sent.find(([p]) => p.endsWith("/submit"));
  assert.ok(sub, "sent");
  assert.deepEqual(sub[1].signatures.map((x) => x.sig), [SIG[A1], SIG[B1]]);
});

test("Add a wallet under the rules: an identity at the chain's most is told so, by its number only where the node gives it", async () => {
  serve();
  store.clear();
  const P = "0x" + "a1c4".repeat(16);
  const D1 = "0x9d10000000000000000000000000000000004e2b";
  const policy = { version: 1, members: [A1, B1, C1].map((address, index) => ({ index, address, bound: true })), recovery: false,
    rules: ["money", "policy"].map((c) => ({ class: c, tree: R.thresholdTree(2, 3), direct: true, fewest: 2, most: 2, alone: [] })) };
  const id = { principalId: P, kind: "person", status: "active", handle: "sample_holder", anchor: A1, primary: A1, primarySource: "anchor", wallets: [A1, B1, C1, D1] };
  // cap: GET ops' maxWalletsPerIdentity, 4 to 16 as the rule set sets it; undefined, a node that doesn't give it
  const at = (cap, path, wallets) => state({ path, chainMe: { wallet: A1 }, idv: { ops: cap === undefined ? OPS9 : { ...OPS9, maxWalletsPerIdentity: cap }, mine: wallets ? { ...id, wallets } : id, tx: {} },
    rv: { shared: {}, wallets: {}, id: { account: P, kind: "identity", policy, pending: null, seq: "0" }, idFor: P } });
  const draw = async (cap, wallets) => {
    const S = at(cap, "/identity/rules/add", wallets);
    S.rf = { wallet: wallet(A1), account: A1, phase: "idle", msg: null, req: 0, form: { wallet: OUT }, ask: {}, pre: null, path: S.path };
    const A = actions();
    R.rulesPage(S, A);
    await settle();
    return textOf(R.rulesPage(S, A).main);
  };
  const at4 = await draw(4);
  assert.match(at4, /^Add a wallet /);
  assert.match(at4, /An identity holds at most 4 wallets\./);
  assert.doesNotMatch(await draw(16), /holds at most|more wallets than/);
  // where the node gives none: 4 can join; at 16, the
  // most any rule set allows, refused with no number said
  assert.doesNotMatch(await draw(), /holds at most|more wallets than/);
  const sixteen = [A1, B1, C1, D1, ...Array.from({ length: 12 }, (_, i) => "0x" + (i + 1).toString(16).padStart(2, "0").repeat(20))];
  const at16 = await draw(undefined, sixteen);
  assert.match(at16, /That's more wallets than an identity can hold\./);
  assert.doesNotMatch(at16, /holds at most|\b16\b/);
  assert.doesNotMatch(await draw(undefined, sixteen.slice(0, 15)), /more wallets than/);
  // and the section on the Identity page offers Add a wallet only under the stop
  const section = (cap, wallets) => textOf(R.rulesSection(at(cap, "/identity", wallets), actions(), { ...id, wallets: wallets || id.wallets }));
  assert.match(section(undefined, sixteen.slice(0, 15)), /Add a wallet Remove a wallet/);
  assert.doesNotMatch(section(undefined, sixteen), /Add a wallet/);
  assert.match(section(undefined, sixteen), /Remove a wallet/);
  assert.doesNotMatch(section(4), /Add a wallet/);
  assert.match(section(16), /Add a wallet Remove a wallet/);
});

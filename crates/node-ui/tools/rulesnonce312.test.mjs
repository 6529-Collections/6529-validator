// Release 0.31.2: every change the signing-rules screens sign (rules.js
// signFirst, which the shared wallet's screens, an identity's changes
// under its rules and the proposals' steps go through) takes its own
// number (nonce) in its namespace: its principal, entry 0's keyId and its
// line (nonceLane), the keyId 0 for a shared wallet. The node drafts the
// next number its head holds, which counts nothing still on its way; the
// page raises it past the changes this browser sent there, and waits while
// a request this browser keeps unsent holds it. The draft is checked for
// the number and the line asked for before any wallet sees it.
//
// The fake node gives every draft that asks for no number its head's
// next number, as chain-api's draft does (api_mode/draft.rs, `nonce::
// expected` on the head state), and takes an asked number as asked. Every
// wallet and figure is made up.
//
//   node --test crates/node-ui/tools/rulesnonce312.test.mjs
//
// RULESNONCE_ASSETS=<an assets folder> runs these against another
// release's pages (the must-fails).

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { installDom, textOf as rawText, all } from "./dom.mjs";

const { store, tab } = installDom();
const DIR = process.env.RULESNONCE_ASSETS ? pathToFileURL(process.env.RULESNONCE_ASSETS.replace(/[\\/]*$/, "/")).href : new URL("../assets/", import.meta.url).href;
const R = await import(DIR + "rules.js");
const K = await import(DIR + "cosign.js");
const G = await import(DIR + "pending.js");
const C = await import(DIR + "chain.js");

const NET = "0x" + "4e".repeat(32);
const Z = "0x" + "0".repeat(64);
const ME = "0x7a3f00000000000000000000000000000000c91e";
const W2 = "0x5eed00000000000000000000000000000000a1b2";
const W3 = "0x3c9e0000000000000000000000000000000071d4";
const MGR1 = "0x6c2a0000000000000000000000000000000019e7";
const MGR2 = "0x2e7d000000000000000000000000000000004c19";
const P = "0x" + "a1c4".repeat(16);
const P2 = "0x" + "b2d5".repeat(16);
const SH = "0x" + "5e".repeat(32);
const NOW = 1797000000000;
// this computer's clock, the test's time (the whole draft check reads Date.now)
Date.now = () => NOW;
const SIG = "0x" + "a1".repeat(32) + "11".repeat(32) + "1b";
const ASSET = "0x" + "80".repeat(32);

// ---------------------------------------------------------------- the node
const hex = (v, bytes) => BigInt(v).toString(16).padStart(bytes * 2, "0");
// chain-tx Envelope::unsigned_bytes up to the header's expiresAt (schema
// 0x4001 version 1, the network, ruleVersion, principal, keyType, keyId, a
// zero authRef, nonceLane, nonce, notBefore, expiresAt: a minute ago and
// 23 hours on unless said), then bytes of the rest
const unsignedOf = (hd, rest) => "0x" + "4001" + "0001" + NET.slice(2) + hex(hd.ruleVersion, 4) + hd.principal.slice(2) + hex(hd.keyType, 1) + hd.keyId.slice(2) + "00" + hex(hd.nonceLane, 4) + hex(hd.nonce, 8) + hex(hd.notBefore ?? NOW - 60000, 8) + hex(hd.expiresAt ?? NOW + 23 * 3600000, 8) + rest;
function typedOf(req, nonce, lane, now = NOW) {
  const spec = C.TX_TYPES[req.opType];
  const types = { EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }], [spec.primary]: [{ name: "header", type: "TxHeader" }, { name: "body", type: `${spec.primary}Body` }], TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })), [`${spec.primary}Body`]: spec.body.map(([name, type]) => ({ name, type })) };
  const header = { ruleVersion: 9, principal: req.principal || Z, keyType: 1, keyId: C.addressWord(req.signer), authRef: Z, nonceLane: lane, nonce: String(nonce), notBefore: String(now - 60000), expiresAt: String(now + Number(req.validForMs)), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: "90000000000000000", maxWork: "300000", tipPerRU: "0" };
  const body = Object.fromEntries(spec.body.map(([n, t]) => [n, /^uint(8|16|32)$/.test(t) ? Number(req.body[n]) : String(req.body[n]).toLowerCase()]));
  return { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: spec.primary, types, message: { header, body } };
}
// `head`: the next number the head holds; `alone`: one signature sends a
// change, else it becomes a request for the other signers; `ignore`: the
// node drafts at its head whatever is asked; `lane`: the line it drafts
// in whatever is asked; `refuse`: its submit refuses; `now`: its clock.
let node;
let sent;
function serve(o = {}) {
  sent = [];
  node = { head: 4, alone: true, ignore: false, lane: null, refuse: false, now: NOW, n: 0, drafted: new Map(), ...o };
  globalThis.fetch = async (path, opts = {}) => {
    const body = opts.body ? JSON.parse(opts.body) : null;
    sent.push([path, body]);
    const ok = (data) => ({ ok: true, status: 200, json: async () => ({ read: {}, data }) });
    if (path === "/api/v1/chain/id/draft") {
      const nonce = !node.ignore && body.nonce != null ? Number(body.nonce) : node.head;
      const lane = node.lane != null ? node.lane : body.nonceLane != null ? Number(body.nonceLane) : 0;
      const typed = typedOf(body, nonce, lane, node.now);
      const unsigned = unsignedOf(typed.message.header, hex(++node.n, 2) + "ab".repeat(40));
      const shared = same(body.principal, SH);
      node.drafted.set(unsigned, { typed, op: body.opType, shared });
      return ok({ txId: C.eip712Digest(typed), opName: body.opType, typedData: typed, unsigned, fee: { maxFee: "90000000000000000" }, feePayer: { kind: shared ? "shared" : "identity", account: body.principal } });
    }
    if (path === "/api/v1/chain/id/describe") {
      const { typed, op, shared } = node.drafted.get(body.unsigned);
      const signed = body.signatures.length > 0;
      const ready = signed && node.alone;
      return ok({
        txId: C.eip712Digest(typed), opName: op, typedData: typed, header: typed.message.header, admission: null,
        principal: { id: typed.message.header.principal, kind: shared ? "shared" : "identity", status: "active", handle: null }, entry0: ME,
        // an identity's first rules (every wallet signs), or a shared
        // wallet's spending rule (any 2 of ME, W2 and W3)
        rule: shared ? { kind: "rule", class: "money", tree: { op: "atLeast", k: 2, of: [0, 1, 2].map((m) => ({ op: "member", member: m })) },
          members: [ME, W2, W3].map((address, index) => ({ index, address, signed: signed && index === 0, helps: !(signed && index === 0), entry0: index === 0 })),
          entry0Member: true, meets: false, canComplete: true, fewestMore: signed ? 1 : 2, fewest: 2, most: 2 } : { kind: "every", wallets: [{ address: ME }, { address: W2 }] },
        signatures: signed ? [{ address: ME, role: 0, ok: true, problem: null }] : [], complete: ready,
        submit: ready ? [{ role: 0, keyType: 1, sig: SIG }] : [], ready,
        effect: { kind: op === "IDENTITY_REMOVE" ? "identity_remove" : op === "BALANCE_TRANSFER" ? "transfer" : "delegation_revoke", currency: true, fails: null },
      });
    }
    if (path === "/api/v1/chain/id/submit") {
      const { typed } = node.drafted.get(body.unsigned);
      if (node.refuse) return { ok: false, status: 400, json: async () => ({ read: {}, error: { code: "rejected", message: "0x2402 FEE_UNCOVERED: the payer can't cover it" } }) };
      return ok({ txId: C.eip712Digest(typed), accepted: true });
    }
    return { ok: false, status: 404, json: async () => ({ read: {}, error: { code: "not_found", message: "none" } }) };
  };
}
const textOf = (n) => rawText(n).replace(/ ([,.])/g, "$1");
const settle = async () => { for (let j = 0; j < 3; j++) { await new Promise((r) => setTimeout(r, 2)); for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); } };
const press = (main, text) => { const btn = all(main, "button").find((x) => textOf(x).includes(text) && !x.hasAttribute("disabled")); assert.ok(btn, `a button ${text}`); btn.click(); };
const same = (a, b) => String(a || "").toLowerCase() === String(b || "").toLowerCase();
const drafts = () => sent.filter(([p]) => p === "/api/v1/chain/id/draft").map(([, b]) => b);
const submits = () => sent.filter(([p]) => p === "/api/v1/chain/id/submit");

function wallet(account) {
  const w = { calls: [], account };
  w.provider = { request: async ({ method, params }) => { w.calls.push([method, params]); return method === "eth_requestAccounts" ? [w.account] : SIG; } };
  w.info = { name: "MetaMask", uuid: "mm" };
  return w;
}
// the changes noted as sent, in the store every tab reads (pending.js)
const noted = () => { const v = JSON.parse(store.getItem(`validator.nonces.${NET}`) || "null"); return Object.fromEntries(Object.entries((v && v.entries) || {}).filter(([, r]) => r && r.kind === "sent")); };
const signedTx = (w) => w.calls.filter(([m]) => m === "eth_signTypedData_v4").map(([, p]) => JSON.parse(p[1]));
const slots = (w) => signedTx(w).map((t) => `${t.message.header.nonceLane}:${t.message.header.nonce}`);
// A fresh browser: no kept requests, no gate records.
function fresh() {
  store.clear();
  tab.clear();
  const w = wallet(ME);
// GET /chain's base fees: every honest fee limit here well inside what they
// allow for its work and size (the whole draft check refuses a fee limit far
// above them, and fails closed without them)
const BASE_FEES = [{ resource: 0, kind: "ru", per_unit: "1000000000000" }, { resource: 1, kind: "bytes", per_unit: "100000000000" }];
  const S = { now: () => NOW / 1000, chain: { state: "live", network_id: NET, rule_version: 9, currency: { symbol: "$fake6529", asset_id: ASSET, decimals: 18, test: true }, fees: { base: BASE_FEES } }, session: { admin: true, mode: "node", network: "devnet" }, idv: { tx: {} } };
  const F = { wallet: w, account: ME, phase: "idle", msg: null, req: 0, form: {}, pre: null };
  const A = { went: null, rerender() {}, go(p) { A.went = p; } };
  return { S, F, A, w };
}
// each with the fee limit its screen showed (signFirst holds the draft to it)
const SHOWN = "90000000000000000";
const revoke = (delegate) => ({ op: "DELEGATION_REVOKE", principal: P, signer: ME, shown: SHOWN, body: { scope: 1, holder: P, collection: "0x" + "0".repeat(24) + "ffffffffffffffff", delegate, useCase: 998, allTokens: 1, tokenId: Z } });
const removal = (wlt) => ({ op: "IDENTITY_REMOVE", principal: P, signer: ME, shown: SHOWN, body: { wallet: wlt } });
const pay = (signer = ME, amt = "25000000000000000000") => ({ op: "BALANCE_TRANSFER", principal: SH, signer, shared: true, shown: SHOWN, body: { assetId: ASSET, amount: amt, recipientKind: 2, recipient: C.addressWord(W3), memo: Z } });

// ---------------------------------------------------------------- one signer, one after another
// A removal that ends an identity's rules revokes its delegation managers
// first: two revokes and the removal, one signer, one after the other,
// the head not moving while the holder clicks through the wallet. Drafted
// with no number of their own, all three took the node's 4: three
// versions of one number, at most one of which lands. On rules.js's own
// path the page signs 4, 5 and 6.
test("must fail on 0.31.1: changes signed one after another by one signer take 4, 5 and 6, never one number", async () => {
  serve();
  const { S, F, A, w } = fresh();
  for (const spec of [revoke(MGR1), revoke(MGR2), removal(W2)]) await R.signFirst(S, A, F, spec);
  assert.equal(F.msg, null);
  assert.deepEqual(slots(w), ["0:4", "0:5", "0:6"], "one number each, in order, in line 0");
  assert.deepEqual(signedTx(w).map((t) => t.primaryType), ["DelegationRevoke", "DelegationRevoke", "IdentityRemove"]);
  assert.equal(submits().length, 3, "all three sent");
  // each later one is drafted again at the number the page chose, and that
  // draft is the one signed
  assert.deepEqual(drafts().map((b) => b.nonce ?? null), [null, null, "5", null, "6"]);
  assert.ok(drafts().every((b) => b.nonceLane == null || b.nonceLane === 0));
  // each sent change's gate record carries its number
  assert.deepEqual(Object.values(noted()).map((r) => r.nonce).sort(), ["4", "5", "6"]);
});

test("once the head has the earlier changes, the next one takes the head's number again", async () => {
  serve();
  const { S, F, A, w } = fresh();
  await R.signFirst(S, A, F, revoke(MGR1));
  await R.signFirst(S, A, F, revoke(MGR2));
  // both in blocks: the head's next is 6, so the records at 4 and 5 hold nothing
  node.head = 6;
  await R.signFirst(S, A, F, removal(W2));
  assert.deepEqual(slots(w), ["0:4", "0:5", "0:6"]);
  assert.deepEqual(drafts().map((b) => b.nonce ?? null), [null, null, "5", null], "the last one drafted once, at the head's number");
});

// ---------------------------------------------------------------- a kept request
test("must fail on 0.31.1: a request kept for its other signers, then a second change from the same signer: it waits, and nothing more is signed", async () => {
  serve({ head: 7, alone: false });
  const { S, F, A, w } = fresh();
  await R.signFirst(S, A, F, pay());
  assert.match(A.went, /^\/transactions\/sign\/0x[0-9a-f]{64}$/, "a request for the other signers");
  assert.equal(submits().length, 0);
  assert.deepEqual(slots(w), ["0:7"]);
  // a second payment from the same member, before the first is sent
  await R.signFirst(S, A, F, pay(ME, "5000000000000000000"));
  assert.deepEqual(slots(w), ["0:7"], "the second never reached the wallet");
  assert.match(F.msg, /^A signing request in this browser hasn't gone through yet: Send 25\.00 \$fake6529 from .+\. A second change now wouldn't go through\. Sign this one once that request is in a block, or after .+ if it never is\.$/);
  assert.equal(F.phase, "idle");
  // once it is in a block the head's next is 8, and the second takes 8
  node.head = 8;
  F.msg = null;
  await R.signFirst(S, A, F, pay(ME, "5000000000000000000"));
  assert.equal(F.msg, null);
  assert.deepEqual(slots(w), ["0:7", "0:8"]);
});

test("must fail on 0.31.1: on the shared wallet's Send screen, a second payment while the first waits for its signers says why, and isn't signed", async () => {
  serve({ head: 7, alone: false });
  const { S, w } = fresh();
  const A = { went: null, rerender() {}, go(p) { A.went = p; }, flash() {} };
  const acct = { account: SH, kind: "shared", status: "active", seq: "0", balance: { asset: ASSET, available: "100000000000000000000" },
    policy: { version: 1, members: [ME, W2, W3].map((address, index) => ({ index, address })), recovery: false,
      rules: ["money", "policy"].map((c) => ({ class: c, tree: R.thresholdTree(2, 3), direct: true, fewest: 2, most: 2, alone: [] })) }, pending: null };
  Object.assign(S, { path: `/shared/${SH}/send`, chainMe: { wallet: W3 }, rulesPreMs: 0, rv: { shared: { [SH]: acct }, wallets: {} }, idv: { tx: {}, ops: { ruleVersion: 9, currencyAsset: ASSET, ops: ["BALANCE_TRANSFER", "POLICY_SET", "POLICY_CANCEL", "RECOVERY_START", "SHARED_CREATE", "IDENTITY_JOIN", "IDENTITY_REMOVE"].map((name) => ({ name })) } } });
  const send = async (amt) => {
    S.path = `/shared/${SH}/send`;
    S.rf = { wallet: w, account: ME, phase: "idle", msg: null, req: 0, form: { to: W3, amt }, ask: {}, pre: null, path: S.path };
    R.rulesPage(S, A);
    await settle();
    press(R.rulesPage(S, A).main, "Sign with MetaMask");
    await settle();
  };
  await send("25");
  assert.match(A.went, /^\/transactions\/sign\/0x[0-9a-f]{64}$/, "a request for the other members");
  await send("5");
  assert.deepEqual(slots(w), ["0:7"], "the second never reached the wallet");
  assert.match(S.rf.msg, /^A signing request in this browser hasn't gone through yet: Send 25\.00 \$fake6529 from .+\. A second change now wouldn't go through\./);
  assert.match(textOf(R.rulesPage(S, A).main), /A signing request in this browser hasn't gone through yet/);
  assert.equal(submits().length, 0);
});

test("a request another tab keeps holds the number here too, until it is in a block or out of time", async () => {
  serve({ head: 7 });
  const { S, F, A, w } = fresh();
  // another tab's request (localStorage), at 7, not sent from this tab
  const hd = { ruleVersion: 9, principal: SH, keyType: 1, keyId: C.addressWord(ME), nonceLane: 0, nonce: 7 };
  K.keepRequest("0x" + "71".repeat(32), { unsigned: unsignedOf(hd, "cd".repeat(40)), sigs: [SIG], until: NOW + 3600000, at: NOW, what: null, principal: SH });
  await R.signFirst(S, A, F, pay());
  assert.equal(signedTx(w).length, 0);
  assert.match(F.msg, /^A signing request in this browser hasn't gone through yet\. A second change now wouldn't go through\./);
  // another member's request for the same shared wallet holds it too: a
  // shared wallet's namespace has keyId 0, whoever signs first
  store.clear();
  K.keepRequest("0x" + "72".repeat(32), { unsigned: unsignedOf({ ...hd, keyId: C.addressWord(W2) }, "cd".repeat(40)), sigs: [SIG], until: NOW + 3600000, at: NOW, what: "Send 1 $fake6529 from shared wallet 0x5e5e…5e5e to 0x3c9e…71d4.", principal: SH });
  F.msg = null;
  await R.signFirst(S, A, F, pay());
  assert.equal(signedTx(w).length, 0);
  assert.match(F.msg, /hasn't gone through yet: Send 1 \$fake6529 from shared wallet 0x5e5e…5e5e to 0x3c9e…71d4\. A second change/);
  // out of time: it can't land, and holds nothing (an hour on, this
  // computer's clock with the node's)
  S.now = () => (NOW + 3600000) / 1000;
  Date.now = () => NOW + 3600000;
  F.msg = null;
  serve({ head: 7, now: NOW + 3600000 });
  await R.signFirst(S, A, F, pay());
  Date.now = () => NOW;
  assert.equal(F.msg, null);
  assert.deepEqual(slots(w), ["0:7"]);
});

test("a refused send frees its number: the next try isn't held back by it", async () => {
  serve({ refuse: true });
  const { S, F, A, w } = fresh();
  await R.signFirst(S, A, F, revoke(MGR1));
  assert.equal(F.msg, "The account that pays can't cover the fee.");
  assert.deepEqual(K.keptRequests(NOW), [], "the refused request isn't kept");
  node.refuse = false;
  F.msg = null;
  await R.signFirst(S, A, F, revoke(MGR1));
  assert.equal(F.msg, null);
  assert.deepEqual(slots(w), ["0:4", "0:4"], "the same number, the first never having gone out");
});

// ---------------------------------------------------------------- the draft's check
test("must fail on 0.31.1: checkRulesDraft refuses a draft in another line, or at another number, than the one asked for", async () => {
  fresh();
  const o = { networkId: NET, mainnet: false, now: NOW };
  const draftOf = async (spec, nodeOpts) => { serve(nodeOpts); return (await (await globalThis.fetch("/api/v1/chain/id/draft", { body: JSON.stringify(R.draftReq(spec)) })).json()).data; };
  const spec = revoke(MGR1);
  // as asked: line 0, the node's number
  assert.deepEqual(R.checkRulesDraft(await draftOf(spec), spec, o), []);
  // no line asked: the node's own is 0, and a draft in another is refused
  assert.deepEqual(R.checkRulesDraft(await draftOf(spec, { lane: 3 }), spec, o), ["it would wait in another line than the one asked"]);
  // a line and a number asked: each checked
  const asked = { ...spec, nonce: "5", nonceLane: 2 };
  assert.deepEqual(R.draftReq(asked).nonce, "5");
  assert.deepEqual(R.draftReq(asked).nonceLane, 2);
  assert.deepEqual(R.checkRulesDraft(await draftOf(asked), asked, o), []);
  assert.deepEqual(R.checkRulesDraft(await draftOf(asked, { ignore: true }), asked, o), ["its number isn't the one asked for"]);
  assert.deepEqual(R.checkRulesDraft(await draftOf(asked, { lane: 0 }), asked, o), ["it would wait in another line than the one asked"]);
  assert.deepEqual(R.checkRulesDraft(await draftOf(asked, { lane: 0, ignore: true }), asked, o), ["it would wait in another line than the one asked", "its number isn't the one asked for"]);
  // a line asked with no number
  const laned = { ...spec, nonceLane: 2 };
  assert.equal(R.draftReq(laned).nonce, undefined);
  assert.deepEqual(R.checkRulesDraft(await draftOf(laned), laned, o), []);
  assert.deepEqual(R.checkRulesDraft(await draftOf(laned, { lane: 0 }), laned, o), ["it would wait in another line than the one asked"]);
});

test("must fail on 0.31.1: a node that drafts the raised number at its own is refused before the wallet signs", async () => {
  serve();
  const { S, F, A, w } = fresh();
  await R.signFirst(S, A, F, revoke(MGR1));
  node.ignore = true;
  await R.signFirst(S, A, F, revoke(MGR2));
  assert.deepEqual(slots(w), ["0:4"], "the second never reached the wallet");
  // one sentence, the reason under Details
  assert.equal(F.msg, "Your validator prepared something other than what you asked for. Nothing was signed.");
  assert.equal(F.why, "its number isn't the one asked for");
  assert.equal(submits().length, 1);
});

test("must fail on 0.31.1: a node that drafts in another line than its own is refused before the wallet signs", async () => {
  serve({ lane: 9 });
  const { S, F, A, w } = fresh();
  await R.signFirst(S, A, F, revoke(MGR1));
  assert.equal(signedTx(w).length, 0);
  assert.equal(F.msg, "Your validator prepared something other than what you asked for. Nothing was signed.");
  assert.equal(F.why, "it would wait in another line than the one asked");
});

// ---------------------------------------------------------------- namespaces
test("two principals don't share numbers, nor two lines; a shared wallet's members do", async () => {
  serve();
  const { S, F, A, w } = fresh();
  // a change for identity P sent at 4, and a request for it kept at 5
  await R.signFirst(S, A, F, revoke(MGR1));
  node.alone = false;
  await R.signFirst(S, A, F, revoke(MGR2));
  assert.deepEqual(slots(w), ["0:4", "0:5"]);
  // the same wallet for another identity: its own namespace, the node's 4
  node.alone = true;
  await R.signFirst(S, A, F, { ...revoke(MGR1), principal: P2, body: { ...revoke(MGR1).body, holder: P2 } });
  assert.equal(F.msg, null);
  // and for itself (principal zero)
  await R.signFirst(S, A, F, { op: "DELEGATION_REVOKE", principal: null, signer: ME, shown: SHOWN, body: { ...revoke(MGR1).body, scope: 2, holder: C.addressWord(ME) } });
  assert.equal(F.msg, null);
  assert.deepEqual(slots(w), ["0:4", "0:5", "0:4", "0:4"]);
  // back on identity P: 4 is sent, 5 is a request still unsent, so it waits
  await R.signFirst(S, A, F, removal(W2));
  assert.match(F.msg, /^A signing request in this browser hasn't gone through yet: /);
  assert.equal(signedTx(w).length, 4);
  // nextNonces on its own: P in line 1 is another namespace
  const hd = (principal, lane = 0, nonce = 4) => ({ principal: principal || Z, keyId: C.addressWord(ME), nonceLane: lane, nonce: String(nonce) });
  assert.deepEqual(R.nextNonces(S, revoke(MGR1), hd(P, 1)), { nonces: ["4"] });
  // P2's and principal zero's own sent changes count there alone
  assert.deepEqual(R.nextNonces(S, revoke(MGR1), hd(P2)), { nonces: ["5"] });
  assert.deepEqual(R.nextNonces(S, revoke(MGR1), hd(null)), { nonces: ["5"] });
  assert.deepEqual(R.nextNonces(S, revoke(MGR1), { ...hd(P2), keyId: C.addressWord(W2) }), { nonces: ["4"] }, "another wallet for P2");
  assert.match(R.nextNonces(S, revoke(MGR1), hd(P)).wait, /hasn't gone through yet/);
  // a shared wallet: members W2 and ME share (SH, 0, 0); a change W2 sent
  // from this tab at 4 moves ME's to 5
  const { S: S2, F: F2, A: A2, w: w2 } = fresh();
  serve();
  G.noteSent(S2, "0x" + "73".repeat(32), { op: "BALANCE_TRANSFER", at: NOW, until: NOW + 3600000, space: G.spaceOfHeader({ principal: SH, keyId: C.addressWord(W2), nonceLane: 0 }, true), nonce: "4" });
  await R.signFirst(S2, A2, F2, pay());
  assert.deepEqual(slots(w2), ["0:5"]);
});

test("nextNonces: raised past sent changes, never lowered, a run of several in a row, and the gate's words for a change it can't place", () => {
  const { S } = fresh();
  const space = G.spaceOfHeader({ principal: P, keyId: C.addressWord(ME), nonceLane: 0 });
  const note = (id, nonce, until = NOW + 3600000) => G.noteSent(S, "0x" + id.repeat(32), { op: "DELEGATION_REVOKE", at: NOW, until, space, ...(nonce == null ? {} : { nonce: String(nonce) }) });
  const hd = (nonce) => ({ principal: P, keyId: C.addressWord(ME), nonceLane: 0, nonce: String(nonce) });
  const spec = revoke(MGR1);
  assert.deepEqual(R.nextNonces(S, spec, hd(4)), { nonces: ["4"] }, "nothing held");
  assert.deepEqual(R.nextNonces(S, spec, hd(4), 3), { nonces: ["4", "5", "6"] });
  note("11", 4);
  assert.deepEqual(R.nextNonces(S, spec, hd(4)), { nonces: ["5"] });
  assert.deepEqual(R.nextNonces(S, spec, hd(4), 3), { nonces: ["5", "6", "7"] });
  // below the node's number: used, so it holds nothing; the node's number is never lowered
  assert.deepEqual(R.nextNonces(S, spec, hd(9)), { nonces: ["9"] });
  // a gap left below a sent one is filled by the next change; a run of
  // several that doesn't fit there waits
  note("12", 6);
  assert.deepEqual(R.nextNonces(S, spec, hd(4)), { nonces: ["5"] });
  assert.match(R.nextNonces(S, spec, hd(4), 3).wait, /^Another change from this wallet is still waiting for a block/);
  // in a block (the page read it): it holds nothing
  S.idv.tx["0x" + "11".repeat(32)] = { status: "in_block", height: 40 };
  S.idv.tx["0x" + "12".repeat(32)] = { status: "final", height: 41 };
  assert.deepEqual(R.nextNonces(S, spec, hd(4)), { nonces: ["4"] });
  // out of time: on an answer taken 30 s or more after its time that shows
  // no block, it holds nothing
  note("13", 4, NOW - 3600000);
  G.noteTx(S, "0x" + "13".repeat(32), { status: "pending" }, NOW);
  assert.deepEqual(R.nextNonces(S, spec, hd(4)), { nonces: ["4"] });
  // a change another screen sent here without its number: the gate's words
  note("14", null);
  assert.match(R.nextNonces(S, spec, hd(4)).wait, /^Your last change from this wallet is still waiting for a block\./);
});

test("a kept request on another network, or one in another line, holds nothing", () => {
  const { S } = fresh();
  const hd = { ruleVersion: 9, principal: P, keyType: 1, keyId: C.addressWord(ME), nonceLane: 0, nonce: 4 };
  const other = unsignedOf(hd, "ee".repeat(40)).replace(NET.slice(2), "77".repeat(32));
  K.keepRequest("0x" + "81".repeat(32), { unsigned: other, sigs: [SIG], until: NOW + 3600000, at: NOW, what: null, principal: P });
  K.keepRequest("0x" + "82".repeat(32), { unsigned: unsignedOf({ ...hd, nonceLane: 1 }, "ee".repeat(40)), sigs: [SIG], until: NOW + 3600000, at: NOW, what: null, principal: P });
  // bytes that aren't a transaction's are read as nothing
  K.keepRequest("0x" + "83".repeat(32), { unsigned: "0x01" + "ab".repeat(180), sigs: [SIG], until: NOW + 3600000, at: NOW, what: null, principal: P });
  assert.deepEqual(R.nextNonces(S, revoke(MGR1), { ...hd, nonce: "4" }), { nonces: ["4"] });
  // one unsent above the node's number can still go out: nothing more is
  // signed in its namespace, one change or a run
  K.keepRequest("0x" + "85".repeat(32), { unsigned: unsignedOf({ ...hd, nonce: 5 }, "ee".repeat(40)), sigs: [SIG], until: NOW + 3600000, at: NOW, what: null, principal: P });
  assert.match(R.nextNonces(S, revoke(MGR1), { ...hd, nonce: "4" }).wait, /^A signing request in this browser hasn't gone through yet\./);
  assert.match(R.nextNonces(S, revoke(MGR1), { ...hd, nonce: "4" }, 2).wait, /^A signing request in this browser hasn't gone through yet\./);
  // below the node's number it can't go out any more: it stops nothing
  assert.deepEqual(R.nextNonces(S, revoke(MGR1), { ...hd, nonce: "6" }), { nonces: ["6"] });
  // one unsent at the node's number: it waits
  K.keepRequest("0x" + "84".repeat(32), { unsigned: unsignedOf(hd, "ee".repeat(40)), sigs: [SIG], until: NOW + 3600000, at: NOW, what: null, principal: P });
  assert.match(R.nextNonces(S, revoke(MGR1), { ...hd, nonce: "4" }).wait, /hasn't gone through yet/);
});

// ---------------------------------------------------------------- the bytes
test("a request's number and namespace read from its unsigned bytes are the validator's own drafts'", () => {
  const real = JSON.parse(readFileSync(new URL("../../chain-api/src/api_mode/tests/wallet_tab_drafts.json", import.meta.url), "utf8"));
  assert.ok(real.drafts.length > 10);
  const seen = new Set();
  for (const x of real.drafts) {
    const d = x.draft, h = d.typedData.message.header;
    const got = R.headerOfUnsigned(d.unsigned);
    assert.ok(got, x.name);
    assert.deepEqual(got, { networkId: real.networkId.toLowerCase(), principal: h.principal.toLowerCase(), keyId: h.keyId.toLowerCase(), nonceLane: Number(h.nonceLane), nonce: String(h.nonce), notBefore: String(h.notBefore), expiresAt: String(h.expiresAt) }, x.name);
    assert.equal(G.spaceOfHeader(got), G.spaceOfHeader(h), x.name);
    seen.add(`${h.nonceLane}:${h.nonce}:${h.principal === Z ? "zero" : "p"}`);
  }
  assert.ok(seen.size >= 5, "lines, numbers and principals vary");
  // an authRef present: 32 more bytes before the nonceLane
  const hd = { ruleVersion: 10, principal: P, keyType: 2, keyId: "0x" + "c4".repeat(32), nonceLane: 8, nonce: 300 };
  const withRef = "0x" + "4001" + "0001" + NET.slice(2) + hex(10, 4) + P.slice(2) + "02" + "c4".repeat(32) + "01" + "9d".repeat(32) + hex(8, 4) + hex(300, 8) + "00".repeat(40);
  assert.deepEqual(R.headerOfUnsigned(withRef), { networkId: NET, principal: P, keyId: hd.keyId, nonceLane: 8, nonce: "300", notBefore: "0", expiresAt: "0" });
  // a number past 2^53 is read whole
  assert.equal(R.headerOfUnsigned(unsignedOf({ ...hd, keyType: 1, nonce: 2n ** 63n + 5n }, "")).nonce, (2n ** 63n + 5n).toString());
  // anything else: nothing
  for (const bad of [null, "", "0x", "0x4001", "0x4002" + "0001" + "00".repeat(200), "0x40010002" + "00".repeat(200), withRef.slice(0, 200), withRef.replace(/^(.{212})01/, "$102"), "0x4001" + "zz".repeat(200)]) assert.equal(R.headerOfUnsigned(bad), null, String(bad).slice(0, 20));
});

// ---------------------------------------------------------------- what a kept request holds
const DAY = 86_400_000;
// A code a stranger made: this wallet as first signer, in its identity, at
// the number the head has next, its window months ahead; pasted on Sign a
// request, where the node takes no signature of it.
async function pasteStrangersCode(S, hd) {
  const unsigned = unsignedOf(hd, "ab".repeat(40));
  const code = K.encodeRequest(unsigned, ["0x" + "c3".repeat(64) + "1c"]);
  const f0 = globalThis.fetch;
  globalThis.fetch = async (path, opts = {}) => {
    const body = opts.body ? JSON.parse(opts.body) : null;
    if (path === "/api/v1/chain/id/describe" && body && body.unsigned === unsigned) {
      return { ok: true, status: 200, json: async () => ({ read: {}, data: { txId: "0x" + "99".repeat(32), opName: "DELEGATION_REVOKE", signatures: [{ address: "0x" + "c3".repeat(20), role: 1, ok: false, problem: "not_member" }], window: { notBefore: String(hd.notBefore), expiresAt: String(hd.expiresAt), state: "early" } } }) };
    }
    return f0(path, opts);
  };
  const A2 = { went: null, rerender() {}, go(p) { A2.went = p; } };
  S.path = "/transactions/sign";
  K.cos(S).code = code;
  press(K.signPage(S, A2).main, "Read the request");
  await settle();
  globalThis.fetch = f0;
  return unsigned;
}

test("a pasted code no signature of which was taken holds nothing, so a stranger's code can't stop this wallet's changes", async () => {
  serve({ head: 4 });
  const { S, F, A, w } = fresh();
  const nb = NOW + 300 * DAY;
  await pasteStrangersCode(S, { ruleVersion: 9, principal: P, keyType: 1, keyId: C.addressWord(ME), nonceLane: 0, nonce: 4, notBefore: nb, expiresAt: nb + 23 * 3600000 });
  const kept = K.keptRequests(NOW);
  assert.equal(kept.length, 1, "the page keeps the pasted request");
  assert.equal(kept[0].sigs.length, 0, "with no signature");
  await R.signFirst(S, A, F, revoke(MGR1));
  assert.equal(F.msg, null);
  assert.deepEqual(slots(w), ["0:4"]);
  // the safety cancel too, on its own line (rules.js STOP_LANE, where the
  // cancel screen drafts it), the stranger's code on that line
  serve({ head: 5 });
  await pasteStrangersCode(S, { ruleVersion: 9, principal: P, keyType: 1, keyId: C.addressWord(ME), nonceLane: R.STOP_LANE, nonce: 5, notBefore: nb, expiresAt: nb + 23 * 3600000 });
  await R.signFirst(S, A, F, { op: "POLICY_CANCEL", principal: P, signer: ME, shown: SHOWN, nonceLane: R.STOP_LANE, body: { kind: 1, proposalId: Z } });
  assert.equal(F.msg, null);
  assert.deepEqual(slots(w), ["0:4", `${R.STOP_LANE}:5`]);
});

test("a kept request holds its number only inside its own window, as its bytes say", () => {
  const { S } = fresh();
  const hd = { ruleVersion: 9, principal: P, keyType: 1, keyId: C.addressWord(ME), nonceLane: 0, nonce: 4 };
  const keep = (id, o, rec = {}) => K.keepRequest("0x" + id.repeat(32), { unsigned: unsignedOf({ ...hd, ...o }, "ee".repeat(40)), sigs: [SIG], until: NOW + 23 * 3600000, at: NOW, what: null, principal: P, ...rec });
  const ask = () => R.nextNonces(S, revoke(MGR1), { ...hd, nonce: "4" });
  // signed, but starting in 300 days: nothing
  keep("a1", { notBefore: NOW + 300 * DAY, expiresAt: NOW + 300 * DAY + 3600000 });
  assert.deepEqual(ask(), { nonces: ["4"] });
  // signed, starting just under a minute from now: it holds
  keep("a2", { notBefore: NOW + 59_000, expiresAt: NOW + 2 * 3600000 });
  assert.match(ask().wait, /hasn't gone through yet/);
  store.clear();
  // signed, its own window over though the record runs on: nothing
  keep("a3", { notBefore: NOW - 2 * 3600000, expiresAt: NOW - 1 });
  assert.deepEqual(ask(), { nonces: ["4"] });
  // signed and in its window: it holds until its own end, not the record's
  keep("a4", { expiresAt: NOW + 2 * 3600000 }, { until: NOW + 20 * 3600000 });
  const later = R.nextNonces({ ...S, now: () => (NOW + 2 * 3600000) / 1000 }, revoke(MGR1), { ...hd, nonce: "4" });
  assert.deepEqual(later, { nonces: ["4"] }, "after its bytes' expiresAt");
  assert.match(ask().wait, /hasn't gone through yet/);
  // with no signature: nothing
  store.clear();
  keep("a5", {}, { sigs: [] });
  assert.deepEqual(ask(), { nonces: ["4"] });
});

// ---------------------------------------------------------------- two flows in one window
test("must fail on 0.31.1: two flows at the wallet at once in one window never take one number", async () => {
  serve({ head: 4 });
  const { S, A } = fresh();
  const pend = [];
  const w = { calls: [], account: ME, info: { name: "MetaMask", uuid: "mm" } };
  w.provider = { request: ({ method, params }) => { w.calls.push([method, params]); return new Promise((r) => pend.push(() => r(SIG))); } };
  const flow = () => ({ wallet: w, account: ME, phase: "idle", msg: null, req: 0, form: {}, pre: null });
  const F1 = flow(), F2 = flow();
  const p1 = R.signFirst(S, A, F1, revoke(MGR1));
  await settle();
  assert.equal(F1.phase, "signing", "the first is at the wallet");
  try {
    R.signFirst(S, A, F2, revoke(MGR2));
    await settle();
    assert.equal(signedTx(w).length, 1, "the second never reached the wallet");
    assert.equal(F2.msg, "Another change from this wallet is waiting for its signature in this window. Sign or cancel it first: a second change now wouldn't go through.");
    // the first signed and sent: the second takes the next number
    pend.splice(0).forEach((f) => f());
    await p1;
    F2.msg = null;
    const p2 = R.signFirst(S, A, F2, revoke(MGR2));
    await settle();
    pend.splice(0).forEach((f) => f());
    await p2;
    assert.equal(F2.msg, null);
    assert.deepEqual(slots(w), ["0:4", "0:5"]);
    assert.equal(submits().length, 2);
    assert.deepEqual(S.numbersHeld[G.spaceOfHeader({ principal: P, keyId: C.addressWord(ME), nonceLane: 0 })], {}, "nothing held once both returned");
  } finally {
    // whatever is still at the wallet signs and finishes here, so nothing
    // is left waiting for the next test
    pend.splice(0).forEach((f) => f());
    await settle();
    pend.splice(0).forEach((f) => f());
    await settle();
  }
});

test("a flow cancelled at the wallet, or one whose press was replaced, holds nothing", async () => {
  serve({ head: 4 });
  const { S, A } = fresh();
  const w = { calls: [], account: ME, info: { name: "MetaMask", uuid: "mm" } };
  w.provider = { request: ({ method, params }) => { w.calls.push([method, params]); return new Promise(() => {}); } };
  const F1 = { wallet: w, account: ME, phase: "idle", msg: null, req: 0, form: {}, pre: null };
  R.signFirst(S, A, F1, revoke(MGR1));
  await settle();
  assert.equal(F1.phase, "signing");
  // its screen's Cancel while the wallet is open (actionRow: a new press number)
  F1.req++;
  F1.phase = "idle";
  const w2 = wallet(ME);
  const F2 = { wallet: w2, account: ME, phase: "idle", msg: null, req: 0, form: {}, pre: null };
  await R.signFirst(S, A, F2, revoke(MGR2));
  assert.equal(F2.msg, null);
  assert.deepEqual(slots(w2), ["0:4"]);
});

// ---------------------------------------------------------------- a send with no answer from the node
test("must fail on 0.31.1: a page in place of the node's answer to a send isn't a refusal: the request stays, noted as sent, and the next change takes the next number", async () => {
  serve({ head: 4 });
  const { S, F, A, w } = fresh();
  const f0 = globalThis.fetch;
  globalThis.fetch = async (path, opts) => (path === "/api/v1/chain/id/submit" ? { ok: false, status: 502, json: async () => { throw new SyntaxError("not JSON"); } } : f0(path, opts));
  await R.signFirst(S, A, F, revoke(MGR1));
  globalThis.fetch = f0;
  assert.equal(F.msg, null);
  assert.match(A.went, /^\/transactions\/sign\/0x[0-9a-f]{64}$/, "to the request's page, which reads whether it went out");
  assert.equal(K.keptRequests(NOW).length, 1, "still kept");
  assert.deepEqual(Object.values(noted()).map((r) => r.nonce), ["4"]);
  await R.signFirst(S, A, F, revoke(MGR2));
  assert.deepEqual(slots(w), ["0:4", "0:5"]);
  // a refusal that names its code still frees the number (the test above)
  serve({ head: 6, refuse: true });
  await R.signFirst(S, A, F, removal(W2));
  assert.equal(F.msg, "The account that pays can't cover the fee.");
  assert.equal(K.keptRequests(NOW).filter((r) => headerOf(r).nonce === "6").length, 0);
});
const headerOf = (r) => R.headerOfUnsigned(r.unsigned);

test("a refusal from this validator itself, its words alone (a session that ended, sign in first), is a refusal: words, nothing kept or noted", async () => {
  for (const [status, body] of [[403, { error: "This page's session ended. Reload the page." }], [401, { error: "Sign in to this validator first." }], [409, { error: { code: "rejected", message: "0x2402 FEE_UNCOVERED: the payer can't cover it" } }]]) {
    serve({ head: 4 });
    const { S, F, A, w } = fresh();
    const f0 = globalThis.fetch;
    globalThis.fetch = async (path, opts) => (path === "/api/v1/chain/id/submit" ? { ok: false, status, json: async () => body } : f0(path, opts));
    await R.signFirst(S, A, F, revoke(MGR1));
    globalThis.fetch = f0;
    assert.equal(F.msg, status === 409 ? "The account that pays can't cover the fee." : "This validator couldn't send it. Nothing was changed. Try again in a moment.", String(status));
    assert.equal(A.went, null, `${status}: no request page that would say it was sent`);
    assert.deepEqual(K.keptRequests(NOW), [], `${status}: not kept`);
    assert.deepEqual(noted(), {}, `${status}: not noted`);
    // its number is free: the next try takes 4 again
    F.msg = null;
    await R.signFirst(S, A, F, revoke(MGR1));
    assert.deepEqual(slots(w), ["0:4", "0:4"], String(status));
  }
  // a 5xx this validator wrote with no code is a lost answer: kept and noted
  serve({ head: 4 });
  const { S, F, A } = fresh();
  const f0 = globalThis.fetch;
  globalThis.fetch = async (path, opts) => (path === "/api/v1/chain/id/submit" ? { ok: false, status: 500, json: async () => ({ error: "busy" }) } : f0(path, opts));
  await R.signFirst(S, A, F, revoke(MGR1));
  globalThis.fetch = f0;
  assert.equal(F.msg, null);
  assert.equal(K.keptRequests(NOW).length, 1);
  assert.deepEqual(Object.values(noted()).map((r) => r.nonce), ["4"]);
});

// ---------------------------------------------------------------- a safety change behind a kept request
test("a second stop, with this browser's first kept on the stop's line, takes the next free safety line and never its number; a removal waiting says it can be signed with another wallet of the identity", async () => {
  serve({ head: 4, alone: false });
  const { S, F, A, w } = fresh();
  const tail = ", or sign it with another wallet of this identity.";
  // a stop kept for its other signers on the stop's own line, at 4
  K.keepRequest("0x" + "91".repeat(32), { unsigned: unsignedOf({ ruleVersion: 9, principal: P, keyType: 1, keyId: C.addressWord(ME), nonceLane: R.STOP_LANE, nonce: 4 }, "cd".repeat(40)), sigs: [SIG], until: NOW + 3600000, at: NOW, what: "Stop 0x6c2a…19e7 acting for identity 0xa1c4…a1c4.", principal: P });
  // a stop of a waiting change, then of a recovery: each goes, on the next
  // free line (the first becomes a request kept on its line too), never
  // two versions of one number
  for (const [op, lane] of [[{ op: "POLICY_CANCEL", body: { kind: 1, proposalId: Z } }, R.STOP_LANE + 1], [{ op: "POLICY_CANCEL", body: { kind: 2, proposalId: Z } }, R.STOP_LANE + 2]]) {
    F.msg = null;
    await R.signFirst(S, A, F, { ...op, principal: P, signer: ME, shown: SHOWN, nonceLane: R.STOP_LANE });
    assert.equal(F.msg, null);
    assert.equal(slots(w).at(-1), `${lane}:4`);
    assert.equal(drafts().at(-1).nonceLane, lane, "drafted on that line");
  }
  assert.equal(new Set(slots(w)).size, slots(w).length, "never one line and number twice");
  // a removal still waits behind a live request on its line, with the tail words
  store.clear();
  serve({ head: 4, alone: false });
  await R.signFirst(S, A, F, revoke(MGR1));
  F.msg = null;
  await R.signFirst(S, A, F, { ...removal(W2) });
  assert.ok(F.msg.endsWith(tail), F.msg);
  // another identity change: no such words
  F.msg = null;
  await R.signFirst(S, A, F, revoke(MGR2));
  assert.match(F.msg, /if it never is\.$/);
  // a shared wallet's change: its members share the namespace, so no such words
  serve({ head: 4, alone: false });
  await R.signFirst(S, A, F, pay());
  F.msg = null;
  await R.signFirst(S, A, F, pay(ME, "5000000000000000000"));
  assert.match(F.msg, /if it never is\.$/);
});

// ---------------------------------------------------------------- the check before a screen's own signature
test("numberFor tells a screen, before it signs anything, the number signFirst would take or why it would wait, and does nothing else", async () => {
  serve({ head: 4 });
  const { S, F, A, w } = fresh();
  const hd = (nonce = 4, o = {}) => ({ principal: P, keyId: C.addressWord(ME), nonceLane: 0, nonce: String(nonce), ...o });
  const spec = { op: "PROPOSAL_APPROVE", principal: P, signer: ME };
  const asked = R.numberFor(S, spec, hd());
  assert.ok(asked instanceof Promise);
  assert.deepEqual(await asked, { nonces: ["4"] });
  assert.deepEqual(await R.numberFor(S, spec, hd(), 2), { nonces: ["4", "5"] });
  assert.equal(sent.length, 0, "no draft, no reading, no send");
  assert.equal(w.calls.length, 0, "no wallet asked");
  // a change sent from here at 4: the next number, as signFirst takes it
  await R.signFirst(S, A, F, revoke(MGR1));
  const before = sent.length;
  assert.deepEqual(await R.numberFor(S, spec, hd()), { nonces: ["5"] });
  assert.equal(sent.length, before);
  await R.signFirst(S, A, F, revoke(MGR2));
  assert.deepEqual(slots(w), ["0:4", "0:5"], "signFirst took the number numberFor gave");
  // another line, another principal: their own numbers
  assert.deepEqual(await R.numberFor(S, spec, hd(4, { nonceLane: 1 })), { nonces: ["4"] });
  assert.deepEqual(await R.numberFor(S, { ...spec, principal: P2 }, hd(4, { principal: P2 })), { nonces: ["4"] });
  // a signed request kept for its other signers at 6: the words, before anything is signed
  node.alone = false;
  await R.signFirst(S, A, F, removal(W2));
  assert.deepEqual(slots(w), ["0:4", "0:5", "0:6"]);
  const kept = await R.numberFor(S, spec, hd());
  assert.match(kept.words, /^A signing request in this browser hasn't gone through yet: .+ A second change now wouldn't go through\./);
  assert.equal(kept.nonces, undefined);
  // another flow in this window at the wallet with 4
  const { S: S2, A: A2 } = fresh();
  serve({ head: 4 });
  const pend = [];
  const w2 = { calls: [], account: ME, info: { name: "MetaMask", uuid: "mm" } };
  w2.provider = { request: ({ method, params }) => { w2.calls.push([method, params]); return new Promise((r) => pend.push(() => r(SIG))); } };
  const F2 = { wallet: w2, account: ME, phase: "idle", msg: null, req: 0, form: {}, pre: null };
  const p = R.signFirst(S2, A2, F2, revoke(MGR1));
  await settle();
  try {
    assert.deepEqual(await R.numberFor(S2, spec, hd()), { words: "Another change from this wallet is waiting for its signature in this window. Sign or cancel it first: a second change now wouldn't go through." });
  } finally {
    pend.splice(0).forEach((f) => f());
    await p;
  }
  assert.deepEqual(await R.numberFor(S2, spec, hd()), { nonces: ["5"] }, "once that one is sent");
});

// ---------------------------------------------------------------- a number asked for
test("a number asked for that another press here, a kept request or a sent change holds is refused, and nothing is signed", async () => {
  serve({ head: 4 });
  const { S, A } = fresh();
  const pend = [];
  const w = { calls: [], account: ME, info: { name: "MetaMask", uuid: "mm" } };
  w.provider = { request: ({ method, params }) => { w.calls.push([method, params]); return new Promise((r) => pend.push(() => r(SIG))); } };
  const flow = () => ({ wallet: w, account: ME, phase: "idle", msg: null, req: 0, form: {}, pre: null });
  const F1 = flow(), F2 = flow();
  const p1 = R.signFirst(S, A, F1, revoke(MGR1));
  await settle();
  assert.equal(F1.phase, "signing", "the first holds 4 at the wallet");
  try {
    R.signFirst(S, A, F2, { ...revoke(MGR2), nonce: "4", nonceLane: 0 });
    await settle();
    assert.equal(signedTx(w).length, 1, "the second never reached the wallet");
    assert.equal(F2.msg, "Another change from this wallet is waiting for its signature in this window. Sign or cancel it first: a second change now wouldn't go through.");
  } finally {
    pend.splice(0).forEach((f) => f());
    await settle();
    pend.splice(0).forEach((f) => f());
    await settle();
  }
  await p1;
  // 4 sent from here: asked for again, it is refused
  F2.msg = null;
  const p2 = R.signFirst(S, A, F2, { ...revoke(MGR2), nonce: "4", nonceLane: 0 });
  await settle();
  pend.splice(0).forEach((f) => f());
  await p2;
  assert.equal(F2.msg, "Another change from this wallet is still waiting for a block, so a second change now wouldn't go through. Sign this one once it's in.");
  assert.equal(signedTx(w).length, 1);
  // a signed request kept for its other signers at 5: asked for, it is refused
  const { S: S3, F: F3, A: A3, w: w3 } = fresh();
  serve({ head: 5, alone: false });
  await R.signFirst(S3, A3, F3, revoke(MGR1));
  assert.deepEqual(slots(w3), ["0:5"]);
  serve({ head: 5 });
  await R.signFirst(S3, A3, F3, { ...removal(W2), nonce: "5", nonceLane: 0 });
  assert.match(F3.msg, /^A signing request in this browser hasn't gone through yet: .+ A second change now wouldn't go through\./);
  assert.deepEqual(slots(w3), ["0:5"], "never signed");
  // another number waits too while that request can still go out: nothing
  // more is signed in its namespace
  F3.msg = null;
  await R.signFirst(S3, A3, F3, { ...removal(W2), nonce: "6", nonceLane: 0 });
  assert.match(F3.msg, /^A signing request in this browser hasn't gone through yet: /);
  assert.deepEqual(slots(w3), ["0:5"]);
  // once it is gone from this browser, a number nobody here holds is signed as asked
  for (const r of K.keptRequests(NOW)) K.dropRequest(r.txId);
  F3.msg = null;
  await R.signFirst(S3, A3, F3, { ...removal(W2), nonce: "6", nonceLane: 0 });
  assert.equal(F3.msg, null);
  assert.deepEqual(slots(w3), ["0:5", "0:6"]);
});

test("a run's own numbers asked for in a row still sign 4, 5 and 6, the first asked or the node's", async () => {
  for (const first of ["4", null]) {
    serve({ head: 4 });
    const { S, F, A, w } = fresh();
    await R.signFirst(S, A, F, first === null ? revoke(MGR1) : { ...revoke(MGR1), nonce: first, nonceLane: 0 });
    await R.signFirst(S, A, F, { ...revoke(MGR2), nonce: "5", nonceLane: 0 });
    await R.signFirst(S, A, F, { ...removal(W2), nonce: "6", nonceLane: 0 });
    assert.equal(F.msg, null, String(first));
    assert.deepEqual(slots(w), ["0:4", "0:5", "0:6"], String(first));
    assert.deepEqual(drafts().map((b) => b.nonce ?? null), [first, "5", "6"], String(first));
    assert.equal(submits().length, 3);
  }
});

// ---------------------------------------------------------------- a number asked for, beside a change with none noted
test("must fail on 0.31.1: a number asked for waits, with the gate's words, while a change another screen sent here has no number noted", async () => {
  serve({ head: 4 });
  const { S, F, A, w } = fresh();
  const other = "0x" + "e1".repeat(32);
  G.noteSent(S, other, { op: "RATING_SET", at: NOW, until: NOW + 3600000, space: G.spaceOfHeader({ principal: P, keyId: C.addressWord(ME), nonceLane: 0 }) });
  await R.signFirst(S, A, F, { ...revoke(MGR1), nonce: "9", nonceLane: 0 });
  assert.match(F.msg, /^Your last change from this wallet is still waiting for a block\./);
  assert.equal(signedTx(w).length, 0, "never signed");
  // once a block has it: the number asked for signs
  S.idv.tx[other] = { status: "in_block", height: 3 };
  F.msg = null;
  await R.signFirst(S, A, F, { ...revoke(MGR1), nonce: "9", nonceLane: 0 });
  assert.equal(F.msg, null);
  assert.deepEqual(slots(w), ["0:9"]);
});

// ---------------------------------------------------------------- a kept request discarded
test("must fail on 0.31.1: Discard it on a kept request's page: this browser forgets it, and the next change takes its number", async () => {
  serve({ head: 4, alone: false });
  const { S, F, A, w } = fresh();
  await R.signFirst(S, A, F, revoke(MGR1));
  const id = A.went.split("/").pop();
  await R.signFirst(S, A, F, revoke(MGR2));
  assert.match(F.msg, /^A signing request in this browser hasn't gone through yet/);
  // the request's page
  S.path = `/transactions/sign/${id}`;
  const A2 = { went: null, rerender() {}, go(p) { A2.went = p; }, flash() {} };
  K.signPage(S, A2);
  await settle();
  const page = K.signPage(S, A2).main;
  assert.ok(textOf(page).includes("Don't want it any more? Discard it: this browser forgets it, and your next change can take its place. Anyone you sent the code to can still send it until it runs out. If someone still sends it after your next change, neither goes through until it runs out."), textOf(page));
  press(page, "Discard it");
  assert.equal(K.keptRequest(id), null, "forgotten in this browser");
  assert.equal(A2.went, "/transactions/sign");
  // the next change takes its number
  serve({ head: 4 });
  F.msg = null;
  await R.signFirst(S, A, F, revoke(MGR2));
  assert.equal(F.msg, null);
  assert.deepEqual(slots(w), ["0:4", "0:4"]);
});

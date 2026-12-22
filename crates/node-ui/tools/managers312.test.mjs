// Release 0.31.2: a removal that ends an identity's signing rules revokes
// the delegation managers it would free first (rules.js managersNote, E26).
// A manager (use case 998) acts for an identity without signing rules
// under a later rule version's managers rule (today it acts for no one).
// When the wallet leaving is the last one the rules in force, or a waiting
// change of them, name, the screen lists the identity's managers in force
// and those of each wallet that stays (ADDRESS scope), not the leaving
// wallet's own; each has a DELEGATION_REVOKE ticked by default. The ticked
// ones go one by one, each at the next nonce of the signer's namespace and
// recorded in a block before the next step; the removal goes last, at the
// nonce after them. The fake node keeps a head nonce: a draft takes it
// unless the request names one, a submit at a nonce already used or held
// is refused, and the head moves only when a transaction is in a block.
// Every wallet and figure is made up.
//
//   node --test crates/node-ui/tools/managers312.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf as rawText, all } from "./dom.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.])/g, "$1");
const { store, tab } = installDom();
const X = await import("../assets/identity.js");
const R = await import("../assets/rules.js");
const K = await import("../assets/cosign.js");
const C = await import("../assets/chain.js");
R.RECORDING.pollMs = 1;

const NET = "0x" + "4e".repeat(32);
const Z = "0x" + "0".repeat(64);
const ME = "0x7a3f00000000000000000000000000000000c91e";
const W2 = "0x5eed00000000000000000000000000000000a1b2";
const MGR1 = "0x6c2a0000000000000000000000000000000019e7";
const MGR2 = "0x2e7d000000000000000000000000000000004c19";
const MGR3 = "0x1b9f00000000000000000000000000000000d3e2";
const P = "0x" + "a1c4".repeat(16);
const NOW = 1797000000000;
// this computer's clock, the test's time (the whole draft check reads Date.now)
Date.now = () => NOW;
const SIG = "0x" + "a1".repeat(32) + "11".repeat(32) + "1b";
const settle = async () => { for (let j = 0; j < 6; j++) { await new Promise((r) => setTimeout(r, 2)); for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); } };

// ---------------------------------------------------------------- the managers
const COLL = "0x33a4000000000000000000000000000000000c0d";
const sec = (ms) => String(Math.floor(ms / 1000));
const deleg = (o) => ({ scope: "identity", holder: P, collection: X.ALL_COLLECTIONS, delegate: MGR1, useCase: 998, allTokens: true, tokenId: Z, expiry: sec(NOW + 90 * 86400000), expired: false, source: "set", setHeight: 10, ...o });
// the identity's (one ended), one of W2's, which stays, and one of ME's own
const OWN = [deleg({}), deleg({ delegate: MGR2, collection: COLL, expiry: sec(NOW + 200 * 86400000) }), deleg({ delegate: MGR3, expiry: sec(NOW - 86400000) })];
const W2S = [deleg({ scope: "wallet", holder: W2, delegate: MGR3 })];
const MES = [deleg({ scope: "wallet", holder: ME, delegate: MGR2 })];
const member = (a, i) => ({ index: i, address: a, kind: 1 });
const one = { op: "member", member: 0 };
const policyOf = (named) => ({ members: named.map(member), rules: [{ class: "money", tree: one }, { class: "policy", tree: one }], recovery: false });
const rulesOf = (named, pending = null) => ({ account: P, kind: "identity", policy: policyOf(named), pending: pending ? { policy: policyOf(pending), kind: "weakening", appliesAtMs: String(NOW + 3600000) } : null, seq: "0" });
const OPS = { ruleVersion: 9, currencyAsset: "0x" + "80".repeat(32), rejoinWaitMs: 86400000, maxValidityMs: 86400000, ops: ["BALANCE_TRANSFER", "IDENTITY_CREATE", "HANDLE_CLAIM", "IDENTITY_JOIN", "IDENTITY_REMOVE", "DELEGATION_SET", "DELEGATION_REVOKE", "POLICY_SET", "POLICY_CANCEL", "RECOVERY_START"].map((name) => ({ name })) };
// GET /chain's rule version and base fees: every honest fee limit here well
// inside what they allow for its work and size (the whole draft check
// refuses a fee limit far above them, and fails closed without them)
const BASE_FEES = [{ resource: 0, kind: "ru", per_unit: "1000000000000" }, { resource: 1, kind: "bytes", per_unit: "100000000000" }];
const CHAIN = { state: "live", network_id: NET, rule_version: 9, currency: { symbol: "$fake6529", asset_id: "0x" + "80".repeat(32), decimals: 18, test: true }, fees: { base: BASE_FEES } };
const MB = { import: { fileHash: "0x" + "4f".repeat(32), count: 4096, next: 4096, startMs: NOW - 3600000, doneHeight: 900, completed: true } };
const ID = { principalId: P, kind: "person", status: "active", handle: "sample_holder", anchor: ME, primary: ME, primarySource: "anchor", wallets: [ME, W2], rep: { total: "0", raters: 0 }, nic: { total: "0", raters: 0 }, level: { level: 3 } };
function wallet(account) {
  const w = { calls: [], account };
  w.provider = { request: async ({ method, params }) => { w.calls.push([method, params]); return method === "eth_requestAccounts" ? [w.account] : SIG; } };
  w.info = { name: "MetaMask", uuid: "mm" };
  return w;
}
function state(o = {}) {
  store.clear();
  tab.clear();
  const w = wallet(ME);
  return {
    S: {
      idPreMs: 0, path: "/identity/wallets/remove", session: { admin: true, mode: "node", network: "devnet" }, chain: CHAIN, chainMe: { wallet: ME }, awards: { account: ME }, now: () => NOW / 1000,
      idv: { ops: OPS, membership: MB, mine: ID, mineFor: ME, balance: { available: "3200000000000000000" }, tx: {} },
      // W2's own wallet rules already read: none (the list waits for that
      // read; idextrasflow9 checks the wait)
      idf: { wallet: w, account: ME, phase: "idle", msg: null, req: 0, form: {}, target: ME, hold: null, ask: { ["hr:" + W2]: { at: Date.now(), value: null } } },
      rv: { shared: {}, wallets: {}, id: rulesOf(o.named || [ME], o.pending), idFor: P },
    },
    w,
  };
}
const actions = () => { const A = { went: null, rerender() {}, go(p) { A.went = p; }, flash() {} }; return A; };
const page = (S, A) => textOf(X.identityPage(S, A).main);

// ---------------------------------------------------------------- the node
function typedOf(req, nonce, maxFee = FEE) {
  const spec = C.TX_TYPES[req.opType];
  const types = { EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }], [spec.primary]: [{ name: "header", type: "TxHeader" }, { name: "body", type: `${spec.primary}Body` }], TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })), [`${spec.primary}Body`]: spec.body.map(([name, type]) => ({ name, type })) };
  const header = { ruleVersion: 9, principal: req.principal, keyType: 1, keyId: C.addressWord(req.signer), authRef: Z, nonceLane: Number(req.nonceLane || 0), nonce: String(nonce), notBefore: String(NOW - 60000), expiresAt: String(NOW + Number(req.validForMs)), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee, maxWork: "300000", tipPerRU: "0" };
  const body = Object.fromEntries(spec.body.map(([n, t]) => [n, /^uint(8|16|32)$/.test(t) ? Number(req.body[n]) : String(req.body[n]).toLowerCase()]));
  return { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: spec.primary, types, message: { header, body } };
}
// the fee limit the fake node drafts at, unless a case's o.fee says another
const FEE = "90000000000000000";
let sent = [];
let node = null;
// o: { lists (holder -> rows), pages (holder -> page size), stale (every
// draft at the first draft's nonce, whatever is asked), lane (the first
// revoke drafted on this lane, whatever is asked), fails (op, i) -> true,
// or the failing code, for a transaction that fails in its block, landed
// (a revoke that fails 0x2120 because an earlier one landed: its manager
// is gone from later reads), readFails (holder), cosign (a revoke needs
// other signers: it becomes a signing request), fee (body -> the fee limit
// this draft names, read when it is drafted), refuseRemoval (the removal's
// draft refused, as the node refuses a change it won't draft: by its
// nonce, or as [status, code, message] when it gives those) }
function serve(o = {}) {
  sent = [];
  node = { head: o.head ?? 4, first: null, held: new Map(), txs: new Map(), drafted: new Map(), included: [], revokes: 0, gone: new Set() };
  const lists = o.lists || { [P]: OWN, [W2]: W2S, [ME]: MES };
  globalThis.fetch = async (path, req = {}) => {
    const body = req.body ? JSON.parse(req.body) : null;
    sent.push([path, body]);
    const ok = (data, extra = {}) => ({ ok: true, status: 200, json: async () => ({ read: {}, data, ...extra }) });
    const err = (status, code, message) => ({ ok: false, status, json: async () => ({ read: {}, error: { code, message } }) });
    let m;
    if ((m = /^\/api\/v1\/chain\/id\/delegations\/by-holder\/(0x[0-9a-f]+)\?at=head&useCase=998&live=1(?:&after=(\d+))?$/.exec(path))) {
      if (o.readFails && o.readFails(m[1])) return err(503, "unavailable", "later");
      const rows = (lists[m[1]] || []).filter((r) => (r.expiry === "0" || Number(r.expiry) * 1000 > NOW) && !node.gone.has(r.delegate));
      const size = (o.pages || {})[m[1]] || 1000, from = Number(m[2] || 0);
      const next = from + size < rows.length ? String(from + size) : null;
      return ok(rows.slice(from, from + size), { next });
    }
    if (path === "/api/v1/chain/id/draft") {
      const refuse = o.refuseRemoval && body.opType === "IDENTITY_REMOVE" && o.refuseRemoval();
      if (refuse) return Array.isArray(refuse) ? err(...refuse) : err(400, "rejected", "0x1005 NONCE: not the next");
      const nonce = o.stale ? (node.first ?? node.head) : body.nonce != null ? Number(body.nonce) : node.head;
      if (node.first == null) node.first = nonce;
      const laned = o.lane != null && body.opType === "DELEGATION_REVOKE" && !node.laned;
      if (laned) node.laned = true;
      const maxFee = o.fee ? String(o.fee(body)) : FEE;
      const typed = typedOf(laned ? { ...body, nonceLane: o.lane } : body, nonce, maxFee);
      const unsigned = "0x" + (node.drafted.size + 1).toString(16).padStart(4, "0") + "ab".repeat(40);
      node.drafted.set(unsigned, { typed, op: body.opType, nonce });
      return ok({ txId: C.eip712Digest(typed), opName: body.opType, typedData: typed, unsigned, fee: { maxFee }, feePayer: { kind: "identity", account: P } });
    }
    if (path === "/api/v1/chain/id/describe") {
      const { typed, op } = node.drafted.get(body.unsigned);
      const signed = body.signatures.length > 0;
      const alone = signed && !(o.cosign && op === "DELEGATION_REVOKE");
      return ok({
        txId: C.eip712Digest(typed), opName: op, typedData: typed, header: typed.message.header, admission: null,
        principal: { id: P, kind: "identity", status: "active", handle: "sample_holder" }, entry0: ME,
        rule: { kind: "every", wallets: [{ address: ME }, { address: W2 }] },
        signatures: signed ? [{ address: ME, role: 0, ok: true, problem: null }] : [], complete: alone,
        submit: alone ? [{ role: 0, keyType: 1, sig: SIG }] : [], ready: alone, effect: { kind: op === "IDENTITY_REMOVE" ? "identity_remove" : "delegation_revoke", fails: null },
      });
    }
    if (path === "/api/v1/chain/id/submit") {
      const { op, typed, nonce } = node.drafted.get(body.unsigned);
      // a nonce already used, or held by another transaction, is refused
      if (nonce < node.head || node.held.has(nonce)) return err(400, "rejected", "0x1005 NONCE: used or held");
      const id = C.eip712Digest(typed);
      const i = op === "DELEGATION_REVOKE" ? node.revokes++ : -1;
      node.held.set(nonce, id);
      node.txs.set(id, { op, nonce, polls: 0, fails: (o.fails && o.fails(op, i)) || false, delegate: typed.message.body.delegate });
      return ok({ txId: id, accepted: true });
    }
    if ((m = /^\/api\/v1\/chain\/id\/tx\/(0x[0-9a-f]{64})$/.exec(path))) {
      const t = node.txs.get(m[1]);
      if (!t) return err(404, "not_found", "none");
      // pending on the first read, then in a block (or failed there)
      if (t.polls++ < 1) return ok({ txId: m[1], status: "pending" });
      if (!t.done) {
        t.done = true;
        node.held.delete(t.nonce);
        node.head = Math.max(node.head, t.nonce + 1);
        node.included.push([m[1], sent.length - 1]);
        if (o.landed && t.fails === "0x2120") node.gone.add(t.delegate);
      }
      return ok({ txId: m[1], status: t.fails ? "failed" : "in_block", height: 12, result: typeof t.fails === "string" ? { code: t.fails } : null });
    }
    return err(404, "not_found", "none");
  };
}
serve();
const drafts = () => sent.filter(([p]) => p === "/api/v1/chain/id/draft").map(([, b]) => b);
const submits = () => sent.filter(([p]) => p === "/api/v1/chain/id/submit");
// Presses Sign (twice with `twice`); returns the drafts made from then on
// (the screen drafts the removal before, for its fee).
async function signIt(S, A, twice = false) {
  X.identityPage(S, A);
  await settle();
  // a revoke's fee shows first: each revoke is held to it
  X.identityPage(S, A);
  await settle();
  const sign = all(X.identityPage(S, A).main, "button").find((b) => /^Sign with/.test(textOf(b).trim()) && !b.hasAttribute("disabled"));
  assert.ok(sign, "Sign is offered");
  const from = drafts().length;
  sign.listeners.click[0]({});
  // a second press at once, while the first is under way
  if (twice) sign.listeners.click[0]({});
  for (let i = 0; i < 6; i++) await settle();
  return drafts().slice(from);
}

// ---------------------------------------------------------------- which, and their words
test("only a removal that ends the rules, in force or waiting, lists the managers", () => {
  serve();
  assert.equal(R.endsRules(state().S, ID, ME), true, "ME is the last wallet the rules name");
  assert.equal(R.endsRules(state({ named: [ME, W2] }).S, ID, ME), false, "W2 still named and in the identity");
  assert.equal(R.endsRules(state({ named: [ME, W2], pending: [ME] }).S, ID, ME), true, "a waiting change that names ME alone ends them too");
});

test("the managers: the identity's in force, over every page, and each staying wallet's; not the leaving wallet's own", async () => {
  serve({ pages: { [P]: 1 } });
  const { S } = state();
  const A = actions();
  assert.equal(R.managersOf(S, A, ID, ME), null, "read first");
  await settle();
  const rows = R.managersOf(S, A, ID, ME);
  assert.deepEqual(rows.map((r) => [r.scope, r.delegate]), [["identity", MGR1], ["identity", MGR2], ["wallet", MGR3]]);
  const reads = sent.filter(([p]) => p.includes("/delegations/by-holder/")).map(([p]) => p);
  assert.ok(reads.some((p) => p.includes(`/${P}?`) && p.includes("&after=1")), "the next page followed");
  assert.ok(!reads.some((p) => p.includes(`/${ME}?`)), "the leaving wallet's own aren't read");
});

test("only managers that can act are listed: none imported, with no end, past the term, ended, or for one token", async () => {
  const odd = [
    deleg({ delegate: MGR2, source: "imported" }),
    deleg({ delegate: MGR2, expiry: "0" }),
    deleg({ delegate: MGR2, expiry: sec(NOW + 400 * 86400000) }),
    deleg({ delegate: MGR2, expired: true }),
    deleg({ delegate: MGR2, allTokens: false }),
  ];
  serve({ lists: { [P]: [deleg({}), ...odd], [W2]: W2S } });
  const { S } = state();
  const A = actions();
  R.managersOf(S, A, ID, ME);
  await settle();
  const rows = R.managersOf(S, A, ID, ME);
  assert.deepEqual(rows.map((r) => [r.scope, r.delegate]), [["identity", MGR1], ["wallet", MGR3]]);
});

test("the leave screen: each manager in full, whose it is, ticked by default", async () => {
  serve();
  const { S } = state();
  const A = actions();
  X.identityPage(S, A);
  await settle();
  const t = page(S, A);
  assert.ok(t.includes(R.MANAGERS_WORDS), t);
  assert.ok(t.includes(`Revoke ${MGR1}, for your identity, for any collection, until `), t);
  assert.ok(t.includes(`Revoke ${MGR2}, for your identity, for 0x33a4…0c0d, until `), t);
  assert.ok(t.includes(`Revoke ${MGR3}, set by wallet 0x5eed…a1b2, for any collection, until `), t);
  assert.ok(t.includes("These 3 are revoked first, each signed in your wallet and recorded on the chain before the next, then the wallet leaves."), t);
  const boxes = all(X.identityPage(S, A).main, "input").filter((x) => x.getAttribute("type") === "checkbox");
  assert.equal(boxes.length, 3);
  assert.ok(boxes.every((b) => b.getAttribute("checked") !== null && b.getAttribute("checked") !== "false"), "ticked by default");
});

test("a read that fails says so and offers nothing to sign", async () => {
  serve({ readFails: (holder) => holder === W2 });
  const { S } = state();
  const A = actions();
  X.identityPage(S, A);
  await settle();
  const t = page(S, A);
  assert.ok(t.includes("This validator couldn't read the delegation managers this change would free, so nothing is offered to sign."), t);
  const sign = all(X.identityPage(S, A).main, "button").find((b) => /^Sign with/.test(textOf(b).trim()));
  assert.ok(!sign || sign.hasAttribute("disabled"));
});

// ---------------------------------------------------------------- the sequence
test("Sign: each revoke at the next nonce, recorded before the next step; the removal last, at the nonce after them", async () => {
  serve();
  const { S, w } = state();
  const A = actions();
  const d = await signIt(S, A);
  assert.deepEqual(d.map((b) => [b.opType, b.nonce ?? null]), [["DELEGATION_REVOKE", null], ["DELEGATION_REVOKE", "5"], ["DELEGATION_REVOKE", "6"], ["IDENTITY_REMOVE", "7"]]);
  // the identity's under p; the staying wallet's under p too, scope 2
  assert.deepEqual(d[0].body, X.revokeBody({ ...OWN[0], holder: P }));
  assert.deepEqual([d[2].body.scope, d[2].body.holder, d[2].principal], [2, C.addressWord(W2), P]);
  // each step drafted only after the one before was in a block
  const draftIdx = sent.reduce((a, [p], i) => (p === "/api/v1/chain/id/draft" ? [...a, i] : a), []).slice(-4);
  assert.equal(node.included.length, 3, "every revoke in a block before the removal went");
  for (let k = 0; k < 3; k++) assert.ok(node.included[k][1] < draftIdx[k + 1], `revoke ${k + 1} recorded before step ${k + 2} was drafted`);
  assert.equal(submits().length, 4, "every step sent, none contesting a nonce");
  assert.equal(w.calls.filter(([m]) => m === "eth_signTypedData_v4").length, 4);
  assert.equal(S.idf.managers, null);
});

test("a node that drafts every step at the first nonce is refused before the wallet signs again", async () => {
  serve({ stale: true });
  const { S, w } = state();
  const A = actions();
  const d = await signIt(S, A);
  assert.deepEqual(d.map((b) => b.opType), ["DELEGATION_REVOKE", "DELEGATION_REVOKE"], "no removal");
  // the whole draft check's one sentence, the reason under Details
  assert.match(S.idf.msg, /^Your validator prepared something other than what you asked for\. Nothing was signed\. /);
  assert.match(S.idf.why, /its number isn't the one asked for/);
  assert.match(S.idf.msg, /1 of 3 managers was revoked before it stopped\. The wallet wasn't removed\./);
  assert.equal(w.calls.filter(([m]) => m === "eth_signTypedData_v4").length, 1, "the second revoke never reached the wallet");
});

test("a revoke that fails in its block stops it: nothing more, the manager not marked revoked", async () => {
  serve({ fails: (op, i) => op === "DELEGATION_REVOKE" && i === 1 });
  const { S } = state();
  const A = actions();
  const d = await signIt(S, A);
  assert.deepEqual(d.map((b) => b.opType), ["DELEGATION_REVOKE", "DELEGATION_REVOKE"]);
  assert.equal(S.idf.msg, "A revoke failed on the chain. 1 of 3 managers was revoked before it stopped. The wallet wasn't removed.");
  // again: the one recorded isn't revoked twice; the failed one is. The
  // chain has the first press's two revokes (4, and 5 that failed there),
  // so its next number is 6
  serve({ head: 6 });
  const again = await signIt(S, A);
  assert.deepEqual(again.map((b) => [b.opType, b.body.delegate || null]), [["DELEGATION_REVOKE", MGR2], ["DELEGATION_REVOKE", MGR3], ["IDENTITY_REMOVE", null]]);
});

test("every step asks for lane 0, the first too; a node that drafts the first on another lane is refused before the wallet signs", async () => {
  serve();
  const { S: S0 } = state();
  const honest = await signIt(S0, actions());
  assert.deepEqual(honest.map((b) => [b.opType, b.nonce ?? null, b.nonceLane]), [["DELEGATION_REVOKE", null, 0], ["DELEGATION_REVOKE", "5", 0], ["DELEGATION_REVOKE", "6", 0], ["IDENTITY_REMOVE", "7", 0]]);
  serve({ lane: 5 });
  const { S, w } = state();
  const A = actions();
  // the revoke's fee is drafted in line 0 first; this node drafts it in
  // another, so no fee shows and Sign is never offered
  X.identityPage(S, A);
  await settle();
  X.identityPage(S, A);
  await settle();
  const page = X.identityPage(S, A).main;
  assert.ok(!all(page, "button").some((b) => /^Sign with/.test(textOf(b).trim()) && !b.hasAttribute("disabled")), "Sign isn't offered");
  assert.match(textOf(page), /This validator couldn't work out a revoke's fee, so nothing is offered to sign\./);
  assert.ok(drafts().some((b) => b.opType === "DELEGATION_REVOKE" && b.nonceLane === 0), "the revoke's fee asked in line 0");
  assert.equal(w.calls.filter(([m]) => m === "eth_signTypedData_v4").length, 0, "it never reached the wallet");
  assert.equal(submits().length, 0);
});

test("a revoke of a manager already revoked (an earlier press's, recorded late) fails as DELEGATION_ABSENT: counted as revoked, and the steps go on", async () => {
  serve({ fails: (op, i) => op === "DELEGATION_REVOKE" && i === 0 && "0x2120", landed: true });
  const { S } = state();
  const A = actions();
  const d = await signIt(S, A);
  assert.deepEqual(d.map((b) => [b.opType, b.nonce ?? null]), [["DELEGATION_REVOKE", null], ["DELEGATION_REVOKE", "5"], ["DELEGATION_REVOKE", "6"], ["IDENTITY_REMOVE", "7"]]);
  assert.equal(submits().length, 4, "the removal sent");
  assert.equal(S.idf.alreadyRevoked, 1);
  assert.ok(!/failed|stopped/.test(S.idf.msg || ""), String(S.idf.msg));
  // any other failure in a block still stops it
  serve({ fails: (op, i) => op === "DELEGATION_REVOKE" && i === 0 && "0x2121" });
  const { S: S2 } = state();
  const d2 = await signIt(S2, actions());
  assert.deepEqual(d2.map((b) => b.opType), ["DELEGATION_REVOKE"]);
  assert.equal(S2.idf.msg, "A revoke failed on the chain. Nothing was changed.");
});

test("a revoke that fails as DELEGATION_ABSENT while the manager is still in force (the read gave another key) stops: no removal", async () => {
  // the read gives the manager with a token id the chain's record doesn't
  // carry: the revoke the wallet signs names that key, the chain's record is
  // another, and the revoke fails 0x2120 while the manager stays (a record
  // for one token appoints no manager, so it isn't listed at all)
  const wrong = { ...OWN[0], tokenId: "0x" + "07".repeat(32) };
  serve({ lists: { [P]: [wrong], [W2]: [], [ME]: [] }, fails: (op, i) => op === "DELEGATION_REVOKE" && i === 0 && "0x2120" });
  const { S, w } = state();
  const d = await signIt(S, actions());
  assert.deepEqual(d.filter((b) => b.nonceLane != null).map((b) => b.opType), ["DELEGATION_REVOKE"], "no removal drafted");
  assert.equal(S.idf.msg, `A revoke didn't match manager ${MGR1}'s record on the chain, so that manager is still in force. Nothing was changed.`);
  assert.equal(w.calls.filter(([m]) => m === "eth_signTypedData_v4").length, 1);
  assert.ok(!S.idf.alreadyRevoked);
  // and a read that fails then says so, and stops too
  serve({ lists: { [P]: [wrong], [W2]: [], [ME]: [] }, fails: (op, i) => op === "DELEGATION_REVOKE" && i === 0 && "0x2120", readFails: () => node.revokes > 0 });
  const { S: S2 } = state();
  const d2 = await signIt(S2, actions());
  assert.deepEqual(d2.filter((b) => b.nonceLane != null).map((b) => b.opType), ["DELEGATION_REVOKE"]);
  assert.match(S2.idf.msg, /couldn't read the managers again to tell whether it was already revoked\. Nothing was changed\.$/);
});

test("when only a waiting change would end the rules, the words say the removal can end them", async () => {
  serve();
  assert.equal(R.endsHow(state().S, ID, ME), "now");
  assert.equal(R.endsHow(state({ named: [ME, W2] }).S, ID, ME), null);
  const { S } = state({ named: [ME, W2], pending: [ME] });
  assert.equal(R.endsHow(S, ID, ME), "waiting");
  const A = actions();
  X.identityPage(S, A);
  await settle();
  const t = page(S, A);
  assert.ok(t.includes(R.MANAGERS_WORDS_WAITING), t);
  assert.ok(!t.includes(R.MANAGERS_WORDS), "never that it ends them");
});

test("a second press while the steps run starts nothing more", async () => {
  serve();
  const { S } = state();
  const A = actions();
  const d = await signIt(S, A, true);
  assert.equal(d.filter((b) => b.opType === "DELEGATION_REVOKE").length, 3);
  assert.equal(d.filter((b) => b.opType === "IDENTITY_REMOVE").length, 1);
});

test("an unticked manager stays", async () => {
  serve();
  const { S } = state();
  const A = actions();
  X.identityPage(S, A);
  await settle();
  const box = all(X.identityPage(S, A).main, "input").find((x) => x.getAttribute("aria-label") === `Revoke manager ${MGR2}`);
  box.listeners.change[0]({ target: { checked: false } });
  const d = await signIt(S, A);
  assert.deepEqual(d.map((b) => [b.opType, b.body.delegate || null]), [["DELEGATION_REVOKE", MGR1], ["DELEGATION_REVOKE", MGR3], ["IDENTITY_REMOVE", null]]);
});

test("an identity-scope revoke names the identity itself, whatever holder the read gives", async () => {
  const odd = OWN.map((r) => ({ ...r, holder: "0x" + "99".repeat(32) }));
  serve({ lists: { [P]: odd, [W2]: [] } });
  const { S } = state();
  const A = actions();
  const d = await signIt(S, A);
  const revokes = d.filter((b) => b.opType === "DELEGATION_REVOKE");
  assert.equal(revokes.length, 2);
  assert.ok(revokes.every((b) => b.body.scope === 1 && b.body.holder === P), "holder p");
});

// ---------------------------------------------------------------- a number held elsewhere
// chain-tx Envelope::unsigned_bytes up to the header's window (schema
// 0x4001 version 1, the network, ruleVersion, principal, keyType, keyId, a
// zero authRef, nonceLane, nonce, notBefore a minute ago, expiresAt an
// hour on), then bytes of the rest
const hexOf = (v, bytes) => BigInt(v).toString(16).padStart(bytes * 2, "0");
const unsignedAt = (nonce) => "0x" + "4001" + "0001" + NET.slice(2) + hexOf(9, 4) + P.slice(2) + hexOf(1, 1) + C.addressWord(ME).slice(2) + "00" + hexOf(0, 4) + hexOf(nonce, 8) + hexOf(NOW - 60000, 8) + hexOf(NOW + 3600000, 8) + "cd".repeat(40);

test("a request this browser keeps unsent at the second revoke's number stops the steps before the first: nothing signed, and why", async () => {
  serve();
  const { S, w } = state();
  const A = actions();
  // a request of the identity, signed by ME, kept for its other signers at 5
  K.keepRequest("0x" + "74".repeat(32), { unsigned: unsignedAt(5), sigs: [SIG], until: NOW + 3600000, at: NOW, what: "Remove wallet 0x5eed…a1b2.", principal: P });
  const d = await signIt(S, A);
  // it can still go out, so nothing more is signed in its namespace: the
  // first revoke waits for it, before the wallet signs anything
  assert.equal(w.calls.filter(([m]) => m === "eth_signTypedData_v4").length, 0, "nothing signed");
  assert.equal(submits().length, 0);
  assert.ok(!d.some((b) => b.opType === "IDENTITY_REMOVE" && b.nonce != null), "no removal drafted at a number");
  assert.match(S.idf.msg, /A signing request in this browser hasn't gone through yet: Remove wallet 0x5eed…a1b2\./);
  assert.doesNotMatch(S.idf.msg, /revoked before it stopped/);
  assert.equal(S.idf.managers, null);
});

test("a revoke that needs other signers becomes a signing request and the steps stop there: no later step signed above it", async () => {
  serve({ cosign: true });
  const { S, w } = state();
  const A = actions();
  const d = await signIt(S, A);
  assert.deepEqual(d.map((b) => b.opType), ["DELEGATION_REVOKE"], "the first revoke alone");
  assert.equal(w.calls.filter(([m]) => m === "eth_signTypedData_v4").length, 1);
  assert.equal(submits().length, 0);
  assert.equal(K.keptRequests(NOW).length, 1, "kept as a signing request for its other signers");
  assert.equal(A.went, null, "the screen stays");
  assert.equal(S.idf.msg, "This revoke needs other signers, so it became a signing request. Nothing was changed.");
  assert.equal(S.idf.managers, null);
});

// ---------------------------------------------------------------- a stop after the revokes
test("the removal stopped after the revokes are on the chain says they were: never that nothing changed", async () => {
  serve();
  const { S, w } = state();
  const A = actions();
  // the wallet signs the three revokes, then the removal is cancelled in it
  const sign = w.provider.request;
  w.provider.request = async (q) => {
    if (q.method === "eth_signTypedData_v4" && JSON.parse(q.params[1]).primaryType === "IdentityRemove") {
      w.calls.push([q.method, q.params]);
      throw Object.assign(new Error("denied"), { code: 4001 });
    }
    return sign(q);
  };
  await signIt(S, A);
  assert.equal(node.included.length, 3, "the three revokes in blocks");
  assert.equal(submits().length, 3, "the removal never sent");
  assert.match(S.idf.msg, /^You cancelled in MetaMask\. 3 managers were revoked first\. The wallet wasn't removed\.$/);
  assert.doesNotMatch(S.idf.msg, /Nothing was changed/);
});

// A change no signing rules govern, after a step that went first: what
// that step left on the chain (revokeManagers' `nothing`) is said with any
// stop of the change itself.
test("a change signed alone after a step that went first: its stops say what the step left on the chain", async () => {
  const WENT = "3 managers were revoked first. The wallet wasn't removed.";
  const form = { ready: true, spec: () => ({ op: "IDENTITY_REMOVE", principal: P, signer: ME, body: { wallet: ME }, validMs: 3600000, shown: FEE }), before: async () => ({ nonce: "7", nothing: WENT }) };
  const alone = () => { const st = state(); st.S.rv.id = null; return st; };
  // a node that drafts it at another number: the whole check refuses it
  serve({ stale: true });
  let { S, w } = alone();
  await X.startChange(S, actions(), ID, form);
  await settle();
  assert.equal(S.idf.msg, `Your validator prepared something other than what you asked for. Nothing was signed. ${WENT}`);
  assert.match(S.idf.why, /its number isn't the one asked for/);
  assert.equal(S.idf.whyOf, S.idf.msg, "the reason under Details");
  // a request this browser keeps at that number: the change waits for it
  serve();
  ({ S, w } = alone());
  K.keepRequest("0x" + "75".repeat(32), { unsigned: unsignedAt(7), sigs: [SIG], until: NOW + 3600000, at: NOW, what: "Remove wallet 0x5eed…a1b2.", principal: P });
  await X.startChange(S, actions(), ID, form);
  await settle();
  assert.match(S.idf.msg, /A signing request in this browser hasn't gone through yet: Remove wallet 0x5eed…a1b2\./);
  assert.ok(S.idf.msg.endsWith(` ${WENT}`), S.idf.msg);
  // fees that went up meanwhile
  serve({ fee: () => 120000000000000000n });
  ({ S, w } = alone());
  await X.startChange(S, actions(), ID, form);
  await settle();
  assert.match(S.idf.msg, /^Fees went up while you filled this in\. /);
  assert.ok(S.idf.msg.endsWith(` ${WENT}`), S.idf.msg);
  assert.equal(w.calls.filter(([m]) => m === "eth_signTypedData_v4").length, 0);
});

// ---------------------------------------------------------------- the fee each step is held to
// A screen that draws again on each change, as the page does (so the
// card's own reads run while the steps do).
function live(S, draw) {
  const A = actions();
  let drawing = false;
  A.rerender = () => { if (drawing) return; drawing = true; try { draw(S, A); } finally { drawing = false; } };
  return A;
}
const signedFees = (w) => w.calls.filter(([m]) => m === "eth_signTypedData_v4").map(([, q]) => { const t = JSON.parse(q[1]); return [t.primaryType, BigInt(t.message.header.maxFee)]; });
// the revokes' fee asked in the background: a revoke drafted at no number
// after the first step's own
const quotes = (d) => d.filter((b) => b.opType === "DELEGATION_REVOKE" && b.nonce == null).length - 1;
const LOW = 80000000000000000n, HIGH = 120000000000000000n;

test("every revoke of a press is held to the fee the card showed at the press: a figure drafted while they run never replaces it", async () => {
  // fees fall once the first revoke goes out, and are back at the press's
  // figure once the second has: the third is drafted at the figure shown
  serve({ fee: () => (node.revokes === 1 ? LOW : BigInt(FEE)) });
  const { S, w } = state();
  const A = live(S, X.identityPage);
  const d = await signIt(S, A);
  assert.ok(!/Fees went up/.test(S.idf.msg || ""), String(S.idf.msg));
  assert.deepEqual(signedFees(w).map(([t]) => t), ["DelegationRevoke", "DelegationRevoke", "DelegationRevoke", "IdentityRemove"]);
  assert.ok(signedFees(w).every(([, f]) => f <= BigInt(FEE)), "none above the figure shown at the press");
  assert.equal(submits().length, 4);
  assert.equal(quotes(d), 0, "the revoke's fee isn't asked again while the revokes run");
});

test("a revoke's fee that hasn't come back while the revokes run never stops them, and nothing is held to another figure", async () => {
  // every revoke's fee asked after the first went out never answers
  serve();
  const fetch0 = globalThis.fetch;
  globalThis.fetch = (path, req = {}) => {
    const b = req.body ? JSON.parse(req.body) : null;
    if (path === "/api/v1/chain/id/draft" && b.opType === "DELEGATION_REVOKE" && b.nonce == null && node.revokes > 0) { sent.push([path, b]); return new Promise(() => {}); }
    return fetch0(path, req);
  };
  const { S, w } = state();
  const A = live(S, X.identityPage);
  const d = await signIt(S, A);
  assert.ok(!/fee yet/.test(S.idf.msg || ""), String(S.idf.msg));
  assert.equal(submits().length, 4, "every revoke and the removal sent");
  assert.ok(signedFees(w).every(([, f]) => f <= BigInt(FEE)));
  assert.equal(quotes(d), 0, "nothing asked while they run");
});

// The signing rules' Remove a wallet, of W2: the rules in force name ME
// too, a waiting change names W2 alone, so the removal ends that change.
// Its managers: the identity's and ME's, which stays.
function rulesState(o = {}) {
  const st = state({ named: [ME, W2], pending: [W2] });
  Object.assign(st.S, { path: "/identity/rules/remove", rulesPreMs: 0, idv: { ...st.S.idv, wdeleg: { [W2]: [] } } });
  st.S.rf = { wallet: st.w, account: ME, phase: "idle", msg: null, req: 0, form: { wallet: W2 }, ask: {}, pre: null, path: "/identity/rules/remove" };
  return st;
}
async function rulesSign(S, A) {
  // the managers read, the revoke's fee, then the removal's own
  for (let i = 0; i < 6; i++) { R.rulesPage(S, A); await settle(); }
  const sign = all(R.rulesPage(S, A).main, "button").find((b) => /^Sign with/.test(textOf(b).trim()) && !b.hasAttribute("disabled"));
  assert.ok(sign, "Sign is offered");
  const from = drafts().length;
  sign.listeners.click[0]({});
  for (let i = 0; i < 6; i++) await settle();
  return drafts().slice(from);
}

test("the signing rules' Remove a wallet: the revokes, then the removal held to the fee shown when Sign was pressed", async () => {
  // the screen as it was at the press: the removal goes after the revokes
  serve();
  let { S, w } = rulesState();
  const d = await rulesSign(S, actions());
  assert.deepEqual(d.filter((b) => b.nonce != null || b.opType === "DELEGATION_REVOKE").map((b) => [b.opType, b.nonce ?? null]).slice(-4),
    [["DELEGATION_REVOKE", null], ["DELEGATION_REVOKE", "5"], ["DELEGATION_REVOKE", "6"], ["IDENTITY_REMOVE", "7"]]);
  assert.ok(!/fee yet/.test(S.rf.msg || ""), String(S.rf.msg));
  assert.deepEqual(signedFees(w).map(([t]) => t), ["DelegationRevoke", "DelegationRevoke", "DelegationRevoke", "IdentityRemove"]);
  assert.equal(submits().length, 4, "the removal sent after the revokes");
  // drawn again as the steps run, its fee drafted again higher: the
  // removal is held to the figure shown at the press, so it stops and
  // says the revokes went
  serve({ fee: (b) => (b.opType === "IDENTITY_REMOVE" && node.revokes > 0 ? HIGH : BigInt(FEE)) });
  ({ S, w } = rulesState());
  await rulesSign(S, live(S, R.rulesPage));
  assert.ok(!signedFees(w).some(([t, f]) => t === "IdentityRemove" && f > BigInt(FEE)), "never signed above the figure shown");
  assert.match(S.rf.msg, /^Fees went up while you filled this in\. .*3 managers were revoked first\. The wallet wasn't removed\.$/);
  assert.equal(submits().length, 3);
});

test("a revoke's fee that went up stops the press, the card shows the new figure, and the next press is held to it", async () => {
  let fee = BigInt(FEE);
  serve({ fee: () => fee });
  const { S, w } = state();
  const A = live(S, X.identityPage);
  X.identityPage(S, A);
  await settle();
  assert.match(page(S, A), /Each revoke can cost up to 0\.09 /);
  fee = HIGH;
  await signIt(S, A);
  assert.match(S.idf.msg, /^Fees went up while you filled this in\. The fee can now be as much as 0\.12 \$fake6529\. Check it, then sign again\.$/);
  assert.equal(submits().length, 0);
  // asked again: the card shows the new figure, and the next press signs at it
  for (let i = 0; i < 3; i++) { X.identityPage(S, A); await settle(); }
  assert.match(page(S, A), /Each revoke can cost up to 0\.12 /);
  await signIt(S, A);
  assert.equal(submits().length, 4, String(S.idf.msg));
  assert.ok(signedFees(w).every(([, f]) => f <= HIGH));
});

test("a revoke's fee stands a minute; after that it is asked again, the figure before shown until the answer", async () => {
  let fee = BigInt(FEE);
  serve({ fee: () => fee });
  const { S } = state();
  const A = live(S, X.identityPage);
  X.identityPage(S, A);
  await settle();
  const asked = () => drafts().filter((b) => b.opType === "DELEGATION_REVOKE").length;
  const once = asked();
  assert.equal(once, 1);
  fee = HIGH;
  for (let i = 0; i < 2; i++) { X.identityPage(S, A); await settle(); }
  assert.equal(asked(), once, "not asked again within the minute");
  assert.match(page(S, A), /Each revoke can cost up to 0\.09 /);
  try {
    Date.now = () => NOW + R.REVOKE_FEE_MS + 1000;
    assert.match(page(S, A), /Each revoke can cost up to 0\.09 /, "the figure before, while asked");
    assert.equal(asked(), once + 1, "asked again");
    await settle();
    assert.match(page(S, A), /Each revoke can cost up to 0\.12 /);
  } finally {
    Date.now = () => NOW;
  }
});

test("a removal whose draft is refused after the revokes are on the chain says they were", async () => {
  // the node refuses the removal's draft once the three revokes are in; a
  // wallet with managers to free leaves under the rules (rules.js
  // signFirst). Identity's own draft path, for a change no signing rules
  // govern, is the next test's (identity.js refused)
  serve({ refuseRemoval: () => node.revokes >= 3 });
  const { S, w } = state();
  const A = actions();
  await signIt(S, A);
  assert.equal(node.included.length, 3, "the three revokes in blocks");
  assert.equal(w.calls.filter(([m]) => m === "eth_signTypedData_v4").length, 3, "the removal never reached the wallet");
  assert.match(S.idf.msg, /3 managers were revoked first\. The wallet wasn't removed\.$/);
  assert.doesNotMatch(S.idf.msg, /Nothing was changed/);
});

// Identity's own draft path (a change no signing rules govern) refused by
// the node after a step that went first: what the step left on the chain
// is said in place of "Nothing was changed." (identity.js refused)
test("a change signed alone whose draft is refused after a step that went first: what the step left stands in place of \"Nothing was changed.\"", async () => {
  const WENT = "3 managers were revoked first. The wallet wasn't removed.";
  const form = { ready: true, spec: () => ({ op: "IDENTITY_REMOVE", principal: P, signer: ME, body: { wallet: ME }, validMs: 3600000, shown: FEE }), before: async () => ({ nonce: "7", nothing: WENT }) };
  const cases = [
    [[503, "unavailable", "later"], `This validator didn't answer in time. ${WENT} Try again in a minute.`],
    [[422, "not_admitted", "rule version 9 doesn't run it"], `The chain's rules don't run this change yet. ${WENT}`],
    [null, `Another change from this identity went first. Try again. ${WENT}`],
  ];
  for (const [refusal, words] of cases) {
    serve({ refuseRemoval: () => refusal || true });
    const { S, w } = state();
    S.rv.id = null;
    await X.startChange(S, actions(), ID, form);
    await settle();
    assert.equal(S.idf.msg, words);
    assert.doesNotMatch(S.idf.msg, /nothing was changed/i);
    assert.equal(drafts().length, 1, "the removal's draft, asked once");
    assert.equal(w.calls.filter(([m]) => m === "eth_signTypedData_v4").length, 0);
    assert.equal(submits().length, 0);
  }
});

// Release 0.31.1: a lost computer that may be in someone else's hands. The
// wallet's lock never stops its Auto-approve key, so the Wallet tab's lost
// steps for it also turn off Auto-approve with the recovery code: every
// live grant of the identity (the chain doesn't record which computer made
// one), each revoked by the code alone, on a safety lane, in the identity's
// own numbering, after the lock; whatever happens to them, the recovery
// goes on, and the page says what's still on and offers to try again.
//
//   node --test crates/node-ui/tools/walletstolen311.test.mjs
//
// WALLETDRAFT_ASSETS=<a folder of assets> runs it against another
// release's page: against 0.31.0's, or the page just before this change,
// the tests marked "must fail" fail; the guards pass on the page before it.

import { test } from "node:test";
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { installDom, all, textOf } from "./dom.mjs";
import { honestDraft, CHAIN, NOW } from "./walletdraft.mjs";

installDom();
globalThis.location.hostname = "localhost";
globalThis.location.port = "3101";
globalThis.location.origin = "http://localhost:3101";
globalThis.location.hash = "";
globalThis.PublicKeyCredential = function PublicKeyCredential() {};
globalThis.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async () => true;
Date.now = () => NOW;

const DIR = process.env.WALLETDRAFT_ASSETS ? pathToFileURL(process.env.WALLETDRAFT_ASSETS.replace(/[\\/]*$/, "/")).href : new URL("../assets/", import.meta.url).href;
const C = await import(DIR + "chain.js");
const API = await import(DIR + "wallet-api.js");
const R = await import(DIR + "wallet-rules.js");
const WL = await import(DIR + "wallet.js");
const P256 = await import(DIR + "p256.js");
const K = await import(DIR + "passkey.js");

const KEY = "6529.wallets.v1";
const RAW = Uint8Array.from({ length: 16 }, (_, i) => 5 * i + 3);
const CODE = API.codeSigner(RAW).keyAddress.toLowerCase();
const BEN = "0x" + "be".repeat(20);
const P = "0x" + "9a".repeat(32);
const G1 = "0x" + "11".repeat(32), G2 = "0x" + "22".repeat(32), G3 = "0x" + "33".repeat(32), G4 = "0x" + "44".repeat(32);
const DAY = 86_400_000;
const REVOKE = 0x0303, LOCK = 0x0140, RECOVERY = 0x0106;
const STOLEN_AUTO = "Your recovery code also turns off Auto-approve on every computer where it's on, including this one if it is, so the lost computer can't keep acting for you. You can turn it on again once your recovery is done.";
const AUTO_SENT = "Turning off Auto-approve is sent too. It's off once a block on the 6529 network has it.";
const AUTO_UNREAD = "This computer couldn't check Auto-approve: your validator didn't answer. Your recovery code can still turn it off: try again.";
const settle = async () => { for (let i = 0; i < 60; i++) await new Promise((r) => setImmediate(r)); };
const AA = { rerender() {}, go() {}, flash() {} };
const inputOf = (v, label) => all(v.main, "input").find((x) => x.getAttribute("aria-label") === label);
const press = (v, label) => { const b = all(v.main, "button").filter((x) => textOf(x).trim() === label).pop(); assert.ok(b, `a ${label} button`); b.click(); };
const lcx = (x) => String(x).toLowerCase();

function authenticator(d) {
  const q = P256.publicOf(d);
  const der = (r, s) => {
    const int = (n) => { let x = [...P256.bytesOf(n)]; while (x.length > 1 && x[0] === 0) x.shift(); if (x[0] & 0x80) x.unshift(0); return [2, x.length, ...x]; };
    const body = [...int(r), ...int(s)];
    return Uint8Array.from([0x30, body.length, ...body]);
  };
  const calls = [], made = [];
  const get = async (o) => {
    calls.push(o);
    const ch = new Uint8Array(o.publicKey.challenge);
    const cd = new TextEncoder().encode(`{"type":"webauthn.get","challenge":"${K.b64url(ch)}","origin":"http://localhost:3101","crossOrigin":false}`);
    const ad = P256.concat(P256.sha256(new TextEncoder().encode("localhost")), [K.UP | K.UV], [0, 0, 0, 7]);
    const { r, s } = P256.signRaw(d, P256.concat(ad, P256.sha256(cd)));
    return { rawId: new Uint8Array([9, 9]).buffer, response: { authenticatorData: ad.buffer, clientDataJSON: cd.buffer, signature: der(r, s).buffer } };
  };
  Object.defineProperty(globalThis, "navigator", { value: { userAgent: "Mozilla/5.0 (Windows NT 10.0)", credentials: { create: async () => { made.push(1); return null; }, get } }, configurable: true });
  const kd = K.keyDesc6(q, 1, "localhost");
  return { calls, made, kept: { keyType: 6, credentialId: "0909", x: "0x" + q[0].toString(16), y: "0x" + q[1].toString(16), keyAddress: K.keyAddress(6, kd).toLowerCase(), rpId: "localhost", label: "This computer" } };
}
// The new computer's passkey, made in the recovery.
function newPasskey(seed) {
  authenticator(seed);
  const q = P256.publicOf(seed);
  const credId = new Array(20).fill(0x5b);
  const cose = [0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20, ...P256.bytesOf(q[0]), 0x22, 0x58, 0x20, ...P256.bytesOf(q[1])];
  const ad = [...P256.sha256(new TextEncoder().encode("localhost")), K.UP | K.UV | K.AT | K.BE, 0, 0, 0, 0, ...new Array(16).fill(0x3c), 0, credId.length, ...credId, ...cose];
  globalThis.navigator.credentials.create = async () => ({ rawId: Uint8Array.from(credId).buffer, response: { getAuthenticatorData: () => Uint8Array.from(ad).buffer } });
}
// A live grant, as the keys route lists it.
const grant = (grantId, version, o = {}) => ({ keyId: "0x" + grantId.slice(4, 6).repeat(32), status: "active", grant: { grantId, version, expiresAt: NOW + 30 * DAY, live: true, ...o } });
// The node: drafts honestly, numbering the identity's lane from 40 (the
// wallet's own from 7); answers the keys route with `keys` (a list, 404
// for a wallet in no identity, or "silent"); `refuse(draft index among the
// turn-offs)` gives the chain's refusal for one; `lie(req, typedData)` edits
// a turn-off's draft.
function node(o = {}) {
  const log = [], drafted = [];
  let tag = 0;
  globalThis.fetch = async (path, opt = {}) => {
    const body = opt.body ? JSON.parse(opt.body) : null;
    log.push([path, body]);
    const reply = (status, data) => ({ ok: status < 400, status, json: async () => data });
    if (String(path).endsWith("/keys?at=head")) {
      const k = typeof o.keys === "function" ? o.keys() : o.keys;
      if (k === "silent") throw new Error("no answer");
      if (k === "garbled") return reply(200, { data: { keys: "none" } });
      if (k === 404) return reply(404, { error: { code: "no_identity", message: "no identity" } });
      return reply(200, { data: { principalId: P, timeMs: NOW, keys: k || [], more: false } });
    }
    if (path === API.DRAFT) {
      const req = body.nonce === undefined && body.principal ? { ...body, nonce: "40" } : body;
      const d = honestDraft(req, { change: (td) => { if (o.lie && Number(body.opType) === REVOKE) o.lie(body, td); } }, C.eip712Digest);
      // each draft its own bytes, so a submit names the draft it sends
      d.unsigned = "0x" + (++tag).toString(16).padStart(4, "0") + d.unsigned.slice(6);
      drafted.push({ req: body, d });
      return reply(200, { data: d });
    }
    if (path === API.SUBMIT) {
      const it = drafted.find((x) => x.d.unsigned === body.unsigned);
      const revokes = drafted.filter((x) => Number(x.req.opType) === REVOKE).map((x) => x.d.unsigned);
      const no = it && Number(it.req.opType) === REVOKE && o.refuse ? o.refuse(revokes.indexOf(it.d.unsigned)) : null;
      if (no) return reply(409, { error: { code: "refused", message: no } });
      return reply(200, { data: { txId: it ? it.d.txId : "0x" + "00".repeat(32) } });
    }
    return reply(200, {});
  };
  const sentOps = () => log.filter(([p]) => p === API.SUBMIT).map(([, b]) => drafted.find((x) => x.d.unsigned === b.unsigned)).map((x) => Number(x.req.opType));
  const reqs = (op) => drafted.filter((x) => Number(x.req.opType) === op).map((x) => x.req);
  const submits = (op) => log.filter(([p]) => p === API.SUBMIT).map(([, b]) => ({ b, x: drafted.find((y) => y.d.unsigned === b.unsigned) })).filter(({ x }) => Number(x.req.opType) === op);
  return { log, drafted, sentOps, reqs, submits, keysAsked: () => log.filter(([p]) => String(p).endsWith("/keys?at=head")).length };
}
// The lost page for the wallet `au` made, its rules `policy`; `stolen`
// answered; with `contact`, the contact this browser added.
function lostAt(au, policy, { contact = null, stolen = true } = {}) {
  const mine = { address: au.kept.keyAddress, handle: null, signers: [au.kept, { keyType: 5, keyAddress: CODE, label: "Recovery code" }, ...(contact ? [{ keyType: 6, keyAddress: contact, label: "Ben", contact: true }] : [])],
    codeCheckedMs: NOW, activity: [], rulesHere: NOW, rulesRec: { limit: R.DEFAULT_LIMIT.toString(), days: R.DEFAULT_RECOVERY_DAYS, solo: contact ? R.SOLO_NONE : 0, kind: contact ? R.HELPER : null, from: NOW, prev: null } };
  window.localStorage.setItem(KEY, JSON.stringify({ wallets: [mine] }));
  const S = { path: "/wallet/lost", chain: CHAIN, session: { wallets: { wallets: [mine] } }, now: () => NOW / 1000 };
  WL.resetWallet(S);
  WL.walletPage(S, AA);
  S.wl.reads[au.kept.keyAddress] = { known: true, balance: (142n * R.BASE).toString(), policy, lock: null, pending: null, everyday: { used: "0", atMs: NOW } };
  S.wl.flow.lost = { wallet: au.kept.keyAddress, stolen, handle: "" };
  return S;
}
// Recovers with the code: the solo path's one button, or the contact
// path's "Lock now, then recover with Ben".
async function recoverAt(seed, o) {
  const au = authenticator(seed);
  const policy = o.contact ? R.defaultPolicy([au.kept.keyAddress], CODE, BEN) : R.twoSignerPolicy([au.kept.keyAddress], CODE);
  const S = lostAt(au, policy, { contact: o.contact ? BEN : null, stolen: o.stolen !== false });
  newPasskey(seed + 7n);
  const n = node(o);
  const v = WL.walletPage(S, AA);
  inputOf(v, "Your recovery code").value = K.recoveryCode(RAW);
  press(v, o.contact ? "Lock now, then recover with Ben (2 days)" : "Use your recovery code");
  await settle();
  const acts = () => (API.walletOf(S.wl.mem, au.kept.keyAddress) || {}).activity || [];
  return { au, S, n, acts, text: () => textOf(WL.walletPage(S, AA).main) };
}
// A turn-off's request: the code alone, for the identity, on a safety lane.
function codeAloneRevoke(req, wallet, grantId, version) {
  assert.equal(Number(req.opType), REVOKE);
  assert.equal(lcx(req.principal), P, "for the identity");
  assert.equal(lcx(req.signer), lcx(wallet), "the wallet's own key");
  assert.equal(req.keyType, 5, "signed by the recovery code");
  assert.equal(lcx(req.member), CODE, "the recovery code");
  assert.deepEqual(req.cosigners, [], "the code alone");
  assert.equal(Number(req.nonceLane), 8, "a safety lane");
  assert.deepEqual(req.body, { grantId, expectedVersion: version, p2pSeqCutoff: null });
}

test("must fail on 0.31.0: a stolen computer's recovery by the code alone also turns off every live Auto-approve, after the lock, by the code alone", async () => {
  const keys = [grant(G1, 3), grant(G2, 1, { expiresAt: NOW - DAY }), grant(G3, 2, { live: false }), { ...grant(G4, 1), status: "revoked" }];
  const { au, S, n, acts, text } = await recoverAt(40404n, { keys });
  assert.deepEqual(n.sentOps(), [RECOVERY, LOCK, REVOKE], "the recovery, the lock, then the turn-off");
  const [req] = n.reqs(REVOKE);
  codeAloneRevoke(req, au.kept.keyAddress, G1, 3);
  assert.equal(req.nonce, undefined, "its first number is the node's, not the lock's");
  const [{ b }] = n.submits(REVOKE);
  assert.deepEqual(b.signatures.map((e) => [e.role, e.keyType]), [[0, 5]], "the recovery code's signature alone");
  const rec = acts().find((x) => x.kind === "autoapprove-ended");
  assert.ok(rec, "recorded");
  assert.equal(rec.state, "sent", "sent, not done, until a block has it");
  assert.equal(lcx(rec.txId), lcx(n.submits(REVOKE)[0].x.d.txId));
  assert.equal(S.wl.msg && S.wl.msg[1], `Sent. Confirming your recovery with the 6529 network… ${AUTO_SENT}`);
  assert.equal(S.wl.flow.autoLeft, null);
  S.path = "/wallet";
  assert.doesNotMatch(text(), /Auto-approve is still on/);
});

test("must fail on 0.31.0: with a recovery contact, the lock, then a turn-off of each live grant in the identity's own numbering, then the recovery", async () => {
  const { au, n, S } = await recoverAt(41414n, { contact: true, keys: [grant(G1, 3), grant(G2, 5)] });
  const ops = n.drafted.map((x) => Number(x.req.opType));
  assert.deepEqual(ops.slice(0, 3), [LOCK, REVOKE, REVOKE], "the lock first, then each turn-off");
  assert.ok(ops.slice(3).length && ops.slice(3).every((op) => op === RECOVERY), "then the recovery");
  assert.deepEqual(n.sentOps(), [LOCK, REVOKE, REVOKE], "the recovery waits for the contact's app");
  const [r1, r2] = n.reqs(REVOKE);
  codeAloneRevoke(r1, au.kept.keyAddress, G1, 3);
  codeAloneRevoke(r2, au.kept.keyAddress, G2, 5);
  // the identity's own numbering: the node's first, the next after it, never the lock's
  const lockNonce = n.drafted[0].d.typedData.message.header.nonce;
  assert.equal(r1.nonce, undefined);
  assert.equal(n.drafted[1].d.typedData.message.header.nonce, "40");
  assert.equal(r2.nonce, "41");
  assert.notEqual(String(lockNonce), "40");
  assert.ok(S.wl.flow.lost.link, "the link for the contact");
  assert.match(textOf(WL.walletPage(S, AA).main), /Send this to Ben/);
});

test("guard, as before this change: the lock keeps its place, kind, line and signer", async () => {
  let { n } = await recoverAt(42424n, { keys: [grant(G1, 3)] });
  const [rec, lock] = n.drafted;
  assert.deepEqual([Number(rec.req.opType), Number(lock.req.opType)], [RECOVERY, LOCK], "solo: the recovery, then the lock");
  assert.equal(Number(lock.req.nonceLane), 8);
  assert.equal(lock.req.principal, null);
  assert.equal(lock.req.keyType, 5);
  assert.equal(lcx(lock.req.member), CODE);
  assert.deepEqual(lock.req.body, { action: 1 });
  assert.equal(lock.req.nonce, (BigInt(rec.d.typedData.message.header.nonce) + 1n).toString(), "the lock follows the recovery");
  ({ n } = await recoverAt(43434n, { contact: true, keys: [grant(G1, 3)] }));
  const first = n.drafted[0];
  assert.equal(Number(first.req.opType), LOCK, "with a contact: the lock first");
  assert.equal(Number(first.req.nonceLane), 9);
  assert.equal(first.req.principal, null);
  assert.equal(first.req.keyType, 5);
  assert.deepEqual(first.req.body, { action: 1 });
  assert.equal(n.sentOps()[0], LOCK);
});

test("must fail on 0.31.0: with no live grant, or a wallet in no identity, Auto-approve is read and nothing is turned off", async () => {
  for (const keys of [[], [grant(G1, 3, { live: false }), grant(G2, 1, { expiresAt: NOW - 1 })], 404]) {
    const { S, n } = await recoverAt(44444n, { keys });
    assert.equal(n.keysAsked(), 1, `Auto-approve read fresh (${JSON.stringify(keys)})`);
    assert.deepEqual(n.sentOps(), [RECOVERY, LOCK], "no turn-off");
    assert.equal(S.wl.msg && S.wl.msg[1], "Sent. Confirming your recovery with the 6529 network…", "the words as before");
    assert.equal(S.wl.flow.autoLeft, null);
  }
});

test("guard, as before this change: a lost computer no one else has sends no turn-off", async () => {
  for (const contact of [false, true]) {
    const au = authenticator(45454n);
    const policy = contact ? R.defaultPolicy([au.kept.keyAddress], CODE, BEN) : R.twoSignerPolicy([au.kept.keyAddress], CODE);
    const S = lostAt(au, policy, { contact: contact ? BEN : null, stolen: false });
    newPasskey(45461n);
    const n = node({ keys: [grant(G1, 3)] });
    const v = WL.walletPage(S, AA);
    assert.doesNotMatch(textOf(v.main), /turns off Auto-approve/);
    inputOf(v, "Your recovery code").value = K.recoveryCode(RAW);
    press(v, contact ? "Use your recovery code and ask Ben (2 days)" : "Use your recovery code");
    await settle();
    assert.equal(n.reqs(REVOKE).length, 0, "no turn-off drafted");
    assert.ok(!n.sentOps().includes(REVOKE));
    assert.ok(n.drafted.some((x) => Number(x.req.opType) === RECOVERY), "the recovery went on");
  }
});

test("must fail on 0.31.0: the page says before approval that Auto-approve turns off everywhere", () => {
  for (const contact of [false, true]) {
    const au = authenticator(46464n);
    const policy = contact ? R.defaultPolicy([au.kept.keyAddress], CODE, BEN) : R.twoSignerPolicy([au.kept.keyAddress], CODE);
    const v = WL.walletPage(lostAt(au, policy, { contact: contact ? BEN : null }), AA);
    assert.ok(textOf(v.main).includes(STOLEN_AUTO), "the words, before the button");
    assert.ok(all(v.main, "button").length, "a button to approve");
  }
});

test("must fail on 0.31.0: a turn-off the chain refuses stops nothing: the recovery goes on, the page says what's still on, and the recovery code tries again", async () => {
  // with a contact: the first refused, so the second isn't sent; the recovery still goes
  let refuse = (i) => (i === 0 ? "0x0214 fee allowance spent" : null);
  const { au, S, n, acts } = await recoverAt(47474n, { contact: true, keys: [grant(G1, 3), grant(G2, 5)], refuse: (i) => refuse(i) });
  assert.deepEqual(n.sentOps(), [LOCK, REVOKE], "the lock, then the refused turn-off");
  assert.ok(S.wl.flow.lost.link, "the recovery went on");
  const left = S.wl.flow.autoLeft;
  assert.ok(left, "what's still on");
  assert.match(left.words, /^Auto-approve couldn't be turned off yet\. Your wallet has used today's fee allowance\. Try again tomorrow\. Still on: Auto-approve until [^,]+, Auto-approve until [^,]+\.$/);
  assert.equal(acts().filter((x) => x.kind === "autoapprove-ended").length, 0, "nothing recorded as sent");
  let v = WL.walletPage(S, AA);
  assert.match(textOf(v.main), /Auto-approve is still on/);
  // later: the code again, a fresh read, both sent
  refuse = () => null;
  inputOf(v, "Your recovery code").value = K.recoveryCode(RAW);
  press(v, "Try again");
  await settle();
  const again = n.reqs(REVOKE).slice(2);
  assert.equal(again.length, 2, "both drafted again");
  codeAloneRevoke(again[0], au.kept.keyAddress, G1, 3);
  assert.equal(n.keysAsked(), 2, "read fresh");
  assert.equal(S.wl.flow.autoLeft, null);
  assert.equal(acts().filter((x) => x.kind === "autoapprove-ended" && x.state === "sent").length, 2);
  v = WL.walletPage(S, AA);
  assert.doesNotMatch(textOf(v.main), /Auto-approve is still on/);
  // alone: the fee can't be paid; the recovery and the lock went first
  const r2 = await recoverAt(48484n, { keys: [grant(G1, 3)], refuse: () => "0x0305 can't pay the fee" });
  assert.deepEqual(r2.n.sentOps(), [RECOVERY, LOCK, REVOKE]);
  assert.equal(r2.S.wl.msg && r2.S.wl.msg[1], "Sent. Confirming your recovery with the 6529 network…");
  assert.match(r2.S.wl.flow.autoLeft.words, /^Auto-approve couldn't be turned off yet\. Your wallet can't pay the fee right now\. Add some \$fake6529 to it, then try again\. Still on: Auto-approve until [^,.]+\.$/);
  r2.S.path = "/wallet";
  assert.match(r2.text(), /Auto-approve is still on/);
  // rules under which the code alone can't use a safety lane: what to do instead
  const r3 = await recoverAt(48585n, { keys: [grant(G1, 3)], refuse: () => "0x0212 signer threshold (header field 6)" });
  assert.deepEqual(r3.n.sentOps(), [RECOVERY, LOCK, REVOKE]);
  assert.match(r3.S.wl.flow.autoLeft.words, /^Auto-approve couldn't be turned off yet\. Your recovery code alone can't turn it off under this wallet's rules\. Once your recovery is done, turn it off from this computer\. Still on: Auto-approve until [^,.]+\.$/);
});

test("must fail on 0.31.0: the turn-off drafts are checked like every other draft before the code signs", async () => {
  const lies = [
    (req, td) => { td.message.body.grantId = G4; },
    (req, td) => { td.message.header.principal = "0x" + "77".repeat(32); },
    (req, td) => { td.message.header.nonceLane = 0; },
    (req, td) => { td.message.header.keyType = 6; },
  ];
  for (const lie of lies) {
    const { S, n } = await recoverAt(49494n, { contact: true, keys: [grant(G1, 3)], lie });
    assert.equal(n.reqs(REVOKE).length, 1, "drafted");
    assert.ok(!n.sentOps().includes(REVOKE), "never sent");
    assert.equal(n.submits(REVOKE).length, 0);
    assert.ok(S.wl.flow.lost.link, "the recovery went on");
    assert.match(S.wl.flow.autoLeft.words, /^Auto-approve couldn't be turned off yet\. /);
  }
});

test("must fail on 0.31.0: when the validator doesn't answer about Auto-approve, the page says so, the recovery goes on, and the code tries again", async () => {
  let keys = "silent";
  const { au, S, n } = await recoverAt(50505n, { keys: () => keys });
  assert.deepEqual(n.sentOps(), [RECOVERY, LOCK]);
  assert.equal(S.wl.flow.autoLeft.words, AUTO_UNREAD);
  S.path = "/wallet";
  const v = WL.walletPage(S, AA);
  assert.match(textOf(v.main), /Auto-approve is still on/);
  keys = [grant(G1, 3)];
  inputOf(v, "Your recovery code").value = K.recoveryCode(RAW);
  press(v, "Try again");
  await settle();
  codeAloneRevoke(n.reqs(REVOKE)[0], au.kept.keyAddress, G1, 3);
  assert.deepEqual(n.sentOps(), [RECOVERY, LOCK, REVOKE]);
  assert.equal(S.wl.flow.autoLeft, null);
  // an answer it can't use: it says it couldn't check, not that none came
  const g = await recoverAt(50606n, { keys: "garbled" });
  assert.deepEqual(g.n.sentOps(), [RECOVERY, LOCK]);
  assert.equal(g.S.wl.flow.autoLeft.words, "This computer couldn't check Auto-approve. Your recovery code can still turn it off: try again.");
});

test("must fail on 0.31.0: an error while turning off Auto-approve, after the recovery or the lock is sent, still says they were sent and keeps their records", async () => {
  // an answer the page can't read (a grant that is null) throws while the grants are sorted
  const keys = [null, grant(G1, 3)];
  const LEFT = "This computer couldn't check Auto-approve. Your recovery code can still turn it off: try again.";
  // alone: the recovery and the lock were sent, and say so
  let r = await recoverAt(51515n, { keys });
  assert.deepEqual(r.n.sentOps(), [RECOVERY, LOCK]);
  assert.equal(r.S.wl.msg && r.S.wl.msg[1], "Sent. Confirming your recovery with the 6529 network…");
  assert.deepEqual(r.acts().filter((x) => x.kind === "recovery" || x.kind === "lock").map((x) => [x.kind, x.state]), [["recovery", "sent"], ["lock", "sent"]]);
  assert.equal(r.S.wl.flow.autoLeft && r.S.wl.flow.autoLeft.words, LEFT);
  r.S.path = "/wallet";
  let v = WL.walletPage(r.S, AA);
  assert.match(textOf(v.main), /Auto-approve is still on/);
  assert.ok(all(v.main, "button").some((b) => textOf(b).trim() === "Try again"), "a retry");
  // with a contact: the lock was sent, and the recovery still goes on
  r = await recoverAt(52525n, { contact: true, keys });
  assert.deepEqual(r.n.sentOps(), [LOCK]);
  assert.ok(r.n.drafted.some((x) => Number(x.req.opType) === RECOVERY), "the recovery went on");
  assert.ok(r.S.wl.flow.lost.link, "the link for the contact");
  assert.deepEqual(r.acts().filter((x) => x.kind === "lock").map((x) => x.state), ["sent"]);
  assert.equal(r.S.wl.flow.autoLeft && r.S.wl.flow.autoLeft.words, LEFT);
  v = WL.walletPage(r.S, AA);
  assert.match(textOf(v.main), /Auto-approve is still on/);
  assert.ok(all(v.main, "button").some((b) => textOf(b).trim() === "Try again"), "a retry");
});

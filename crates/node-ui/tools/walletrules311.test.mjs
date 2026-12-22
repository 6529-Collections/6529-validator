// Release 0.31.1, E33: the Wallet tab never signs rules whose members came
// from the node's read of the wallet. Every rules body it signs comes from
// its own templates (wallet-rules.js twoSignerPolicy, defaultPolicy), the
// read giving only the daily limit, the recovery delay and the solo stop's
// place; the read's rules must be exactly that template over keys this
// browser knows itself (its own storage, never the node's copy) or the
// recovery code typed now, or nothing is signed. Also: a request for this
// computer's approval is never for one of its own wallets (SHOULD-1), and
// the node's time is checked against this computer's clock (SHOULD-4).
//
//   node --test crates/node-ui/tools/walletrules311.test.mjs
//
// WALLETDRAFT_ASSETS=<a folder of assets> runs it against another
// release's page: against 0.31.0's, the tests marked "must fail" fail.

import { test } from "node:test";
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { installDom, all, textOf } from "./dom.mjs";
import { honestDraft, ctx, CHAIN, NOW } from "./walletdraft.mjs";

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

const UNKNOWN = "Your validator lists a signer for this wallet that this computer doesn't know, so nothing was signed. If you added it on another computer, make this change there. If you didn't add it, don't change your rules on this computer.";
const UNKNOWN_CONTACT = "This wallet has a recovery contact this computer doesn't know. Add your recovery contact again on this computer to change these rules.";
const UNKNOWN_CONTACT_RECOVERY = "This wallet has a recovery contact this computer doesn't know. Choose \"Use your recovery code and ask your recovery contact\" instead.";
const UNKNOWN_CONTACT_REPLACE = "This wallet has a recovery contact this computer doesn't know. Replace your recovery code on the computer you added your contact from. If you no longer have that computer, recover your wallet with your recovery contact.";
const EVIL = "0x" + "ee".repeat(20), BEN = "0x" + "be".repeat(20), OTHER = "0x" + "d0".repeat(20);
const RAW = Uint8Array.from({ length: 16 }, (_, i) => 5 * i + 3);
const CODE = API.codeSigner(RAW).keyAddress;
const KEY = "6529.wallets.v1";
const settle = async () => { for (let i = 0; i < 40; i++) await new Promise((r) => setImmediate(r)); };
const AA = { rerender() {}, go() {}, flash() {} };

function authenticator(d, port = 3101) {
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
    const cd = new TextEncoder().encode(`{"type":"webauthn.get","challenge":"${K.b64url(ch)}","origin":"http://localhost:${port}","crossOrigin":false}`);
    const ad = P256.concat(P256.sha256(new TextEncoder().encode("localhost")), [K.UP | K.UV], [0, 0, 0, 7]);
    const { r, s } = P256.signRaw(d, P256.concat(ad, P256.sha256(cd)));
    return { rawId: new Uint8Array([9, 9]).buffer, response: { authenticatorData: ad.buffer, clientDataJSON: cd.buffer, signature: der(r, s).buffer } };
  };
  Object.defineProperty(globalThis, "navigator", { value: { userAgent: "Mozilla/5.0 (Windows NT 10.0)", credentials: { create: async () => { made.push(1); return null; }, get } }, configurable: true });
  const kd = K.keyDesc6(q, 1, "localhost");
  return { calls, made, kept: { keyType: 6, credentialId: "0909", x: "0x" + q[0].toString(16), y: "0x" + q[1].toString(16), keyAddress: K.keyAddress(6, kd).toLowerCase(), rpId: "localhost", label: "This computer" } };
}
// The node: drafts honestly; it lies, when it does, in its read of the wallet.
function node() {
  const sent = [];
  globalThis.fetch = async (path, o = {}) => {
    const body = o.body ? JSON.parse(o.body) : null;
    sent.push([path, body]);
    const reply = (status, data) => ({ ok: status < 400, status, json: async () => data });
    if (path === API.DRAFT) return reply(200, { data: honestDraft(body, {}, C.eip712Digest) });
    if (path === API.SUBMIT) return reply(200, { data: { txId: "0x" + "00".repeat(32) } });
    return reply(200, {});
  };
  return sent;
}
const drafts = (sent) => sent.filter(([p]) => p === API.DRAFT);
// This browser made the wallet: its passkey and its code in its own
// storage (and a contact it added, when `contact`); the node's copy says
// `nodeSigners` too; the node reads its rules as `policy`.
// `record`: the rules values this browser wrote (by default the tab's own:
// the default limit and delay, the solo stop on the first device, or none
// with a contact); null for none at all.
function walletAt(path, au, policy, { contact = null, nodeSigners = [], own = true, record, complete = true, extra = [] } = {}) {
  const rec = record !== undefined ? record : { limit: R.DEFAULT_LIMIT.toString(), days: R.DEFAULT_RECOVERY_DAYS, solo: contact ? R.SOLO_NONE : 0, kind: contact ? R.HELPER : null, from: NOW, prev: null };
  const mine = { address: au.kept.keyAddress, handle: null, signers: [au.kept, { keyType: 5, keyAddress: CODE, label: "Recovery code" }, ...(contact ? [{ keyType: 6, keyAddress: contact, label: "Ben", contact: true }] : []), ...extra], codeCheckedMs: NOW, activity: [],
    ...(complete ? { rulesHere: NOW } : {}), ...(rec ? { rulesRec: rec } : {}) };
  if (own) window.localStorage.setItem(KEY, JSON.stringify({ wallets: [mine] })); else window.localStorage.removeItem(KEY);
  const S = { path, chain: CHAIN, session: { wallets: { wallets: [{ ...mine, signers: [...mine.signers, ...nodeSigners] }] } }, now: () => NOW / 1000 };
  WL.resetWallet(S);
  WL.walletPage(S, AA);
  S.wl.reads[au.kept.keyAddress] = { known: true, balance: (142n * R.BASE).toString(), policy, lock: null, pending: null, everyday: { used: "0", atMs: NOW } };
  return S;
}
const inputOf = (v, label) => all(v.main, "input").find((x) => x.getAttribute("aria-label") === label);
const press = (v, label) => { const b = all(v.main, "button").filter((x) => textOf(x).trim() === label).pop(); assert.ok(b, `a ${label} button`); b.click(); };
const nothing = (S, au, sent, words, what) => {
  assert.equal(drafts(sent).length, 0, `${what}: drafted`);
  assert.equal(au.calls.length, 0, `${what}: the passkey was asked`);
  assert.equal(au.made.length, 0, `${what}: a passkey was made`);
  assert.equal(S.wl.msg && S.wl.msg[1], words, what);
};

async function limitWith(au, policy, o) {
  const S = walletAt("/wallet/limit", au, policy, o);
  const sent = node();
  S.wl.flow.limit = { amt: "200" };
  const v = WL.walletPage(S, AA);
  inputOf(v, "Your recovery code").value = K.recoveryCode(RAW);
  press(v, "Approve");
  await settle();
  return { S, sent };
}

// ---------------------------------------------------------------- the daily limit
test("must fail on 0.31.0 (finding 1): a read naming another key as the only member is never signed", async () => {
  const au = authenticator(9191n);
  const lie = R.makePolicy2([[R.WALLET, EVIL], [R.WALLET, CODE]], [[R.MONEY, ["M", 0]], [R.POLICY, ["M", 0]], [R.RECOVERY, ["M", 1]], [R.EVERYDAY, ["M", 0]], [R.STOP, ["M", 0]]], 100n * R.BASE, 7, 0);
  const { S, sent } = await limitWith(au, lie);
  nothing(S, au, sent, UNKNOWN, "EVIL alone");
  assert.equal(sent.filter(([p]) => p === API.SUBMIT).length, 0);
});

test("control, 0.31.0 did it too: the honest read: the new limit is drafted from the tab's own template, approved and sent", async () => {
  const au = authenticator(9292n);
  const { S, sent } = await limitWith(au, R.twoSignerPolicy([au.kept.keyAddress], CODE));
  const req = drafts(sent)[0][1];
  assert.deepEqual(req.body, R.twoSignerPolicy([au.kept.keyAddress], CODE, { dailyLimit: 200n * R.BASE }));
  assert.equal(au.calls.length, 1);
  assert.equal(sent.filter(([p]) => p === API.SUBMIT).length, 1);
  assert.notEqual(S.wl.msg && S.wl.msg[0], true);
});

test("must fail on 0.31.0: a read that adds a device, swaps the code or adds a contact this browser doesn't know is refused", async () => {
  const au = authenticator(9393n);
  const me = au.kept.keyAddress;
  const cases = [
    ["a second everyday device", R.twoSignerPolicy([me, EVIL], CODE), UNKNOWN],
    ["another device in its place", R.twoSignerPolicy([EVIL], CODE), UNKNOWN],
    ["another code", R.twoSignerPolicy([me], EVIL), missing("your recovery code")],
    ["a contact", R.defaultPolicy([me], CODE, EVIL), UNKNOWN_CONTACT],
    ["rules the tab doesn't write", R.makePolicy2([[R.WALLET, me], [R.WALLET, CODE]], [[R.MONEY, ["M", 0]], [R.POLICY, ["M", 0]], [R.RECOVERY, ["M", 1]], [R.EVERYDAY, ["M", 0]], [R.STOP, ["M", 1]]], 100n * R.BASE, 7, 0), UNKNOWN],
  ];
  for (const [what, policy, words] of cases) {
    const a2 = authenticator(9393n);
    const { S, sent } = await limitWith(a2, policy);
    nothing(S, a2, sent, words, what);
  }
});

test("must fail on 0.31.0: the node's copy of this browser's memory never vouches for a key", async () => {
  const au = authenticator(9494n);
  const planted = { keyType: 6, keyAddress: EVIL, label: "This computer" };
  // nothing in this browser's own storage, the node's copy names EVIL
  let r = await limitWith(au, R.twoSignerPolicy([EVIL], CODE), { own: false, nodeSigners: [planted] });
  nothing(r.S, au, r.sent, "Change these rules on the computer you set them up on, or add a recovery contact on this one first.", "the node's copy alone");
  // this browser's record, saved after a merge with the node's copy: the
  // node's signer stays marked as the node's
  const merged = API.mergeMemory({ wallets: [{ address: au.kept.keyAddress, signers: [au.kept] }] }, { wallets: [{ address: au.kept.keyAddress, signers: [planted, { ...au.kept, label: "Edited" }] }] });
  const ks = API.knownSigners(merged.wallets[0]).map((x) => x.keyAddress);
  assert.deepEqual(ks, [au.kept.keyAddress], "only this browser's own signer is known");
  assert.equal(merged.wallets[0].signers.find((x) => x.keyAddress === EVIL).fromNode, true);
  const fresh = API.mergeMemory({ wallets: [] }, { wallets: [{ address: W0, signers: [planted] }] });
  assert.deepEqual(API.knownSigners(fresh.wallets[0]), [], "a wallet only the node knows: no known signer");
});
const W0 = "0x" + "a1".repeat(20);

// ---------------------------------------------------------------- adding a contact
test("must fail on 0.31.0: adding a contact: a read with a device this browser doesn't know is refused before drafting", async () => {
  const au = authenticator(9595n);
  const lie = R.twoSignerPolicy([au.kept.keyAddress, EVIL], CODE);
  const S = walletAt("/wallet/contact", au, lie);
  const sent = node();
  const me = { keyType: 6, keyAddress: BEN, rpId: "localhost" };
  const req = WL.contactRequest({ wallet: au.kept.keyAddress, kt: 6, ka: au.kept.keyAddress }, lie, me, NOW);
  S.wl.flow.contact = { name: "Ben", answer: WL.encodeAsk({ v: 1, ask: "contact-yes", req, txId: "0x" + "11".repeat(32), contact: { keyType: 6, keyAddress: BEN }, sig: { keyType: 6, sig: "0x00", proof: "0x00" } }) };
  const v = WL.walletPage(S, AA);
  inputOf(v, "Your recovery code").value = K.recoveryCode(RAW);
  press(v, "Approve");
  await settle();
  nothing(S, au, sent, UNKNOWN, "adding a contact");
});

// ---------------------------------------------------------------- recovery
function lostAt(au, policy, o = {}) {
  const S = walletAt("/wallet/lost", au, policy, o);
  S.wl.flow.lost = { wallet: au.kept.keyAddress, stolen: false, handle: "" };
  return S;
}
test("must fail on 0.31.0: a recovery by the code alone never carries on a contact this browser doesn't know", async () => {
  const au = authenticator(9696n);
  const S = lostAt(au, R.defaultPolicy([au.kept.keyAddress], CODE, EVIL));
  const sent = node();
  const v = WL.walletPage(S, AA);
  inputOf(v, "Your recovery code").value = K.recoveryCode(RAW);
  press(v, "Use your recovery code alone (7 days)");
  await settle();
  nothing(S, au, sent, UNKNOWN_CONTACT_RECOVERY, "a contact the read made up");
});

test("control, 0.31.0 did it too: a recovery by the code alone carries on the contact this browser added, and one with the contact carries on the contact who signs it", async () => {
  const au = authenticator(9797n);
  // known: the recovery goes on to make this computer's new passkey
  let S = lostAt(au, R.defaultPolicy([au.kept.keyAddress], CODE, BEN), { contact: BEN });
  let v = WL.walletPage(S, AA);
  inputOf(v, "Your recovery code").value = K.recoveryCode(RAW);
  press(v, "Use your recovery code alone (7 days)");
  await settle();
  assert.equal(au.made.length, 1, "a new passkey asked for");
  // with the contact: the chain takes it only with their signature, so it
  // goes on whoever this browser knows
  const a2 = authenticator(9898n);
  S = lostAt(a2, R.defaultPolicy([a2.kept.keyAddress], CODE, BEN));
  v = WL.walletPage(S, AA);
  inputOf(v, "Your recovery code").value = K.recoveryCode(RAW);
  press(v, "Use your recovery code and ask your recovery contact (2 days)");
  await settle();
  assert.equal(a2.made.length, 1, "a new passkey asked for");
});

// ---------------------------------------------------------------- a new recovery code
test("must fail on 0.31.0: a new recovery code: a contact or device this browser doesn't know is refused before drafting", async () => {
  for (const [what, policy, words] of [["an unknown contact", (me) => R.defaultPolicy([me], CODE, EVIL), UNKNOWN_CONTACT_REPLACE], ["an unknown device", (me) => R.defaultPolicy([me, EVIL], CODE, BEN), UNKNOWN]]) {
    const au = authenticator(9999n);
    const S = walletAt("/wallet/replace", au, policy(au.kept.keyAddress), { contact: BEN });
    const raw = Uint8Array.from({ length: 16 }, (_, i) => 3 * i + 7);
    S.wl.flow.replace = { what: "code", raw, written: true };
    const sent = node();
    const v = WL.walletPage(S, AA);
    inputOf(v, "Your recovery code").value = K.recoveryCode(raw);
    press(v, "Approve");
    await settle();
    nothing(S, au, sent, words, what);
  }
});

// ---------------------------------------------------------------- removing a device
async function removing(au, policy, gone) {
  const S = walletAt("/wallet/devices", au, policy);
  const sent = node();
  S.wl.flow.dev = { remove: gone };
  const v = WL.walletPage(S, AA);
  inputOf(v, "Your recovery code").value = K.recoveryCode(RAW);
  // the open row's Remove: the one after its Cancel
  const bs = all(v.main, "button");
  bs[bs.findIndex((x) => textOf(x).trim() === "Cancel") + 1].click();
  await settle();
  return { S, sent };
}
test("must fail on 0.31.0: removing a device keeps only devices this browser knows; the one removed needn't be", async () => {
  const au = authenticator(10101n);
  const me = au.kept.keyAddress;
  // three devices, OTHER removed, EVIL kept: refused
  let r = await removing(au, R.twoSignerPolicy([me, OTHER, EVIL], CODE), OTHER);
  nothing(r.S, au, r.sent, UNKNOWN, "an unknown device kept");
  // OTHER, a device this browser never saw, removed: drafted from the template
  const a2 = authenticator(10101n);
  r = await removing(a2, R.twoSignerPolicy([a2.kept.keyAddress, OTHER], CODE), OTHER);
  assert.deepEqual(drafts(r.sent)[0][1].body, R.twoSignerPolicy([a2.kept.keyAddress], CODE));
});

// ---------------------------------------------------------------- SHOULD-1: never this computer's own wallet
test("must fail on 0.31.0 (finding 2): a request link for this computer's own wallet is never approved", async () => {
  const au = authenticator(7373n);
  const me = au.kept.keyAddress;
  const attackerCode = API.codeSigner(Uint8Array.from({ length: 16 }, (_, i) => 200 - i));
  const body = R.defaultPolicy([me], attackerCode.keyAddress, BEN);
  const req = API.draftRequest({ op: API.OP.POLICY_SET, opVersion: 2, wallet: me, signer: { keyType: 6, keyAddress: me, rpId: "localhost" }, cosigners: [{ keyType: 6, keyAddress: BEN }], newSigners: [attackerCode], lane: API.LANE.EVERYDAY, nonce: "4", notBefore: NOW - 60000, expiresAt: NOW + 3_600_000, maxWork: "425300", body });
  globalThis.location.hash = "#" + WL.encodeAsk({ v: 1, ask: "cosign", owner: null, req, txId: honestDraft(req, {}, C.eip712Digest).txId, sigs: [], need: { role: API.ROLE.SIGNER, keyAddress: me } });
  const S = walletAt("/wallet/join", au, R.defaultPolicy([me], CODE, BEN));
  S.wl.flow.cosign = { cur: R.defaultPolicy([me], CODE, BEN) };
  const sent = node();
  const v = WL.walletPage(S, AA);
  assert.match(textOf(v.main), /This request changes your own wallet\. Nothing was approved\./);
  assert.ok(!all(v.main, "button").some((x) => textOf(x).trim() === "Approve"), "no Approve");
  assert.equal(au.calls.length, 0);
  assert.equal(drafts(sent).length, 0);
  // a wallet this computer never agreed to help
  globalThis.location.hash = "#" + WL.encodeAsk({ v: 1, ask: "cosign", owner: null, req: { ...req, signer: EVIL }, txId: "0x" + "11".repeat(32), sigs: [], need: { role: API.ROLE.SIGNER, keyAddress: me } });
  const T = walletAt("/wallet/join", au, R.defaultPolicy([me], CODE, BEN));
  T.wl.flow.cosign = { cur: R.defaultPolicy([EVIL], CODE, me) };
  assert.match(textOf(WL.walletPage(T, AA).main), /This request is for a wallet this computer hasn't agreed to help\. Nothing was approved\./);
  globalThis.location.hash = "";
});

// ---------------------------------------------------------------- SHOULD-4: the node's clock
test("must fail on 0.31.0 (finding 3): a node whose time is 30 days ahead of this computer's is refused", () => {
  const W = "0x" + "a1".repeat(20);
  const req = API.draftRequest({ op: API.OP.WALLET_LOCK, wallet: W, signer: { keyType: 6, keyAddress: W, rpId: "localhost" }, lane: API.LANE.SAFETY, body: { action: 1 } });
  const later = NOW + 30 * 86_400_000;
  const d = honestDraft(req, { now: later }, C.eip712Digest);
  assert.deepEqual(API.checkDraft(d, req, ctx({ now: later, clock: NOW })), ["your validator's clock is more than ten minutes from this computer's"]);
  assert.deepEqual(API.checkDraft(honestDraft(req, {}, C.eip712Digest), req, ctx({ clock: NOW + 9 * 60_000 })), [], "within ten minutes");
});

test("must fail on 0.31.0 (finding 7): the screens give the draft this computer's clock, whatever the node says of its network or clock", async () => {
  const au = authenticator(11111n);
  const S = walletAt("/wallet/lock", au, R.twoSignerPolicy([au.kept.keyAddress], CODE));
  S.now = () => (NOW + 30 * 86_400_000) / 1000;
  let sent = node();
  press(WL.walletPage(S, AA), "Lock");
  await settle();
  assert.equal(au.calls.length, 0, "refused: the node's time is 30 days ahead");
  assert.match(S.wl.msg[1], /your validator's clock is more than ten minutes from this computer's/);
  // a node that says its network isn't the main one and its clock runs
  // scaled: the check still holds
  const T = walletAt("/wallet/lock", au, R.twoSignerPolicy([au.kept.keyAddress], CODE));
  T.session = { ...T.session, network: "fakenet" };
  T.status = { clock: { scale: 2 }, now_unix: (NOW + 30 * 86_400_000) / 1000 };
  T.now = () => (NOW + 30 * 86_400_000) / 1000;
  sent = node();
  press(WL.walletPage(T, AA), "Lock");
  await settle();
  assert.equal(au.calls.length, 0, "refused: scaled or not, the node's time is 30 days ahead");
  assert.match(T.wl.msg[1], /your validator's clock is more than ten minutes from this computer's/);
});

// ---------------------------------------------------------------- nits
test("must fail on 0.31.0: nothing is drafted before the chain is read, and a checked draft can't be changed", async () => {
  const au = authenticator(12121n);
  const S = walletAt("/wallet/lock", au, R.twoSignerPolicy([au.kept.keyAddress], CODE));
  S.chain = { ...CHAIN, network_id: null };
  const sent = node();
  press(WL.walletPage(S, AA), "Lock");
  await settle();
  assert.equal(drafts(sent).length, 0);
  assert.equal(S.wl.msg[1], "This app is still reading the 6529 network. Try again in a moment.");
  const W = "0x" + "a1".repeat(20);
  const req = API.draftRequest({ op: API.OP.WALLET_LOCK, wallet: W, signer: { keyType: 6, keyAddress: W, rpId: "localhost" }, lane: API.LANE.SAFETY, body: { action: 1 } });
  node();
  const d = await API.draft(req, ctx({ clock: NOW }));
  assert.ok(Object.isFrozen(d) && Object.isFrozen(d.typedData) && Object.isFrozen(d.typedData.message.header));
  assert.throws(() => { "use strict"; d.typedData.primaryType = "BalanceTransfer"; });
});

test("must fail on 0.31.0: each refusal for a contact this computer doesn't know says what to do next, and promises no time", () => {
  assert.equal(WL.UNKNOWN_CONTACT, UNKNOWN_CONTACT);
  assert.equal(WL.UNKNOWN_CONTACT_RECOVERY, UNKNOWN_CONTACT_RECOVERY);
  assert.equal(WL.UNKNOWN_CONTACT_REPLACE, UNKNOWN_CONTACT_REPLACE);
  for (const w of [WL.UNKNOWN_CONTACT, WL.UNKNOWN_CONTACT_RECOVERY, WL.UNKNOWN_CONTACT_STOLEN, WL.UNKNOWN_CONTACT_REPLACE, WL.UNKNOWN_SIGNER, WL.FRESH_RULES, WL.FRESH_RULES_CONTACT, WL.STALE_RULES, WL.STALE_RULES_CONTACT]) {
    assert.doesNotMatch(w, /\bdays?\b|\bhours?\b|\bsoon\b|\blater\b|\bnext update\b/i, w);
  }
});

// ---------------------------------------------------------------- E33, the other way: nothing this browser remembers is left out
const STALE = "These rules aren't the ones this computer last set, so nothing was signed. Change them on the computer that set them, or add a recovery contact on this computer.";
const FRESH = "Change these rules on the computer you set them up on, or add a recovery contact on this one first.";
const missing = (name) => `Your validator doesn't list ${name}, which this computer added, so nothing was signed. If you changed your wallet on another computer, make this change on that computer. If you didn't, don't change your rules on this computer until your validator lists ${name} again.`;
test("must fail on 0.31.0 (finding 8): a read that leaves out the contact this browser added is refused, and nothing is drafted", async () => {
  const au = authenticator(13131n);
  const { S, sent } = await limitWith(au, R.twoSignerPolicy([au.kept.keyAddress], CODE), { contact: BEN, record: null });
  nothing(S, au, sent, missing("your recovery contact Ben"), "the contact left out");
});
test("must fail on 0.31.0: a read that leaves out a device or the code this browser remembers is refused", async () => {
  // a second device this browser added ("Laptop"), left out of the read
  const au = authenticator(14141n);
  const lap = { keyType: 6, keyAddress: OTHER, label: "Laptop" };
  const S = walletAt("/wallet/limit", au, R.twoSignerPolicy([au.kept.keyAddress], CODE));
  const own = JSON.parse(window.localStorage.getItem(KEY));
  own.wallets[0].signers.push(lap);
  window.localStorage.setItem(KEY, JSON.stringify(own));
  let sent = node();
  S.wl.flow.limit = { amt: "200" };
  let v = WL.walletPage(S, AA);
  inputOf(v, "Your recovery code").value = K.recoveryCode(RAW);
  press(v, "Approve");
  await settle();
  nothing(S, au, sent, missing("Laptop"), "a device left out");
  // the code this browser saved (and the person types), the read listing another
  const a2 = authenticator(15151n);
  const r = await limitWith(a2, R.twoSignerPolicy([a2.kept.keyAddress], EVIL));
  nothing(r.S, a2, r.sent, missing("your recovery code"), "the code left out");
});
test("control: the honest read with everything this browser remembers passes, and removing a device may leave that device out", async () => {
  const au = authenticator(16161n);
  const { sent } = await limitWith(au, R.defaultPolicy([au.kept.keyAddress], CODE, BEN), { contact: BEN });
  assert.equal(drafts(sent).length, 1);
  assert.deepEqual(drafts(sent)[0][1].body, R.defaultPolicy([au.kept.keyAddress], CODE, BEN, { dailyLimit: 200n * R.BASE }));
  // the device the removal names is the one exception
  const a2 = authenticator(17171n);
  const S = walletAt("/wallet/devices", a2, R.twoSignerPolicy([a2.kept.keyAddress, OTHER], CODE));
  const own = JSON.parse(window.localStorage.getItem(KEY));
  own.wallets[0].signers.push({ keyType: 6, keyAddress: OTHER, label: "Laptop" });
  window.localStorage.setItem(KEY, JSON.stringify(own));
  const s2 = node();
  S.wl.flow.dev = { remove: OTHER };
  const v = WL.walletPage(S, AA);
  inputOf(v, "Your recovery code").value = K.recoveryCode(RAW);
  const bs = all(v.main, "button");
  bs[bs.findIndex((x) => textOf(x).trim() === "Cancel") + 1].click();
  await settle();
  assert.deepEqual(drafts(s2)[0][1].body, R.twoSignerPolicy([a2.kept.keyAddress], CODE));
});

// ---------------------------------------------------------------- a browser with no complete record
test("must fail on 0.31.0: a browser that didn't set the wallet's signers changes no rules; adding a contact, Pay and Lock go on", async () => {
  const au = authenticator(18181n);
  const pol = R.twoSignerPolicy([au.kept.keyAddress], CODE);
  // found again on this browser: its passkey and code, no record of the rules
  const r = await limitWith(au, pol, { complete: false, record: null });
  nothing(r.S, au, r.sent, FRESH, "no complete record");
  // Lock goes on
  const L = walletAt("/wallet/lock", au, pol, { complete: false, record: null });
  let sent = node();
  press(WL.walletPage(L, AA), "Lock");
  await settle();
  assert.equal(drafts(sent).length, 1, "Lock drafts");
  // adding a contact goes on: it sets the whole signer set
  const a2 = authenticator(19191n);
  const Cp = walletAt("/wallet/contact", a2, R.twoSignerPolicy([a2.kept.keyAddress], CODE), { complete: false, record: null });
  sent = node();
  const me = { keyType: 6, keyAddress: BEN, rpId: "localhost" };
  const req = WL.pinned(WL.contactRequest({ wallet: a2.kept.keyAddress, kt: 6, ka: a2.kept.keyAddress }, R.twoSignerPolicy([a2.kept.keyAddress], CODE), me, NOW), honestDraft(WL.contactRequest({ wallet: a2.kept.keyAddress, kt: 6, ka: a2.kept.keyAddress }, R.twoSignerPolicy([a2.kept.keyAddress], CODE), me, NOW), {}, C.eip712Digest));
  Cp.wl.flow.contact = { name: "Ben", answer: WL.encodeAsk({ v: 1, ask: "contact-yes", req, txId: honestDraft(req, {}, C.eip712Digest).txId, contact: { keyType: 6, keyAddress: BEN }, sig: { keyType: 6, sig: "0x00", proof: "0x00" } }) };
  const v = WL.walletPage(Cp, AA);
  assert.match(textOf(v.main), /After this change: Pays on its own, up to the daily limit: this computer\. Daily limit: 100 \$fake6529 a day\. Recovery code: the recovery code you keep at home\. Recovery contact: Ben\. A recovery by your code alone waits 7 days\. Stops a recovery: your recovery code, or this computer with Ben\./);
  inputOf(v, "Your recovery code").value = K.recoveryCode(RAW);
  press(v, "Approve");
  await settle();
  assert.equal(drafts(sent).length, 1, "adding the contact drafts");
});

// ---------------------------------------------------------------- the values this browser wrote
test("must fail on 0.31.0 (findings 5 and 6): a read's recovery delay, limit or solo stop that this browser didn't write is refused", async () => {
  const au = authenticator(20202n);
  const me = au.kept.keyAddress;
  // a shorter delay rides along on a lower limit
  let r = await limitWith(au, R.twoSignerPolicy([me], CODE, { days: 2 }));
  nothing(r.S, au, r.sent, STALE, "a 2-day delay");
  // the solo stop moved to another device
  const a2 = authenticator(21212n);
  r = await limitWith(a2, R.twoSignerPolicy([a2.kept.keyAddress], CODE, { dailyLimit: 999n * R.BASE }));
  nothing(r.S, a2, r.sent, STALE, "another limit");
  // trustedRules itself never takes them
  const own = { address: me, signers: [au.kept, { keyType: 6, keyAddress: OTHER, label: "Laptop" }, { keyType: 5, keyAddress: CODE, label: "Recovery code" }], rulesHere: NOW };
  assert.equal(WL.trustedRules(own, R.twoSignerPolicy([me, OTHER], CODE, { dailyLimit: 1n << 95n, days: 2 }), CODE), null);
  assert.ok(WL.trustedRules(own, R.twoSignerPolicy([me, OTHER], CODE), CODE), "with no record: the tab's own values");
});
test("must fail on 0.31.0: rules changed on another computer: refused in plain words, never the read's values or defaults", async () => {
  const au = authenticator(22222n);
  // this browser last wrote 50 a day; the read says 100
  const rec = { limit: (50n * R.BASE).toString(), days: 7, solo: 0, kind: null, from: NOW - 86_400_000, prev: null };
  const r = await limitWith(au, R.twoSignerPolicy([au.kept.keyAddress], CODE), { record: rec });
  nothing(r.S, au, r.sent, STALE, "a stale record");
  // a raise this browser made, still waiting on the chain: the old limit stands until then
  const a2 = authenticator(23232n);
  const raised = { limit: (300n * R.BASE).toString(), days: 7, solo: 0, kind: null, from: NOW + 86_400_000, prev: { limit: R.DEFAULT_LIMIT.toString(), days: 7, solo: 0, kind: null } };
  const r2 = await limitWith(a2, R.twoSignerPolicy([a2.kept.keyAddress], CODE), { record: raised });
  assert.equal(drafts(r2.sent).length, 1, "the waiting raise's old values are taken");
});
test("must fail on 0.31.0: a recovery takes the limit this browser wrote, else never more than the default, and always the tab's delay", () => {
  const pol = R.twoSignerPolicy(["0x" + "a1".repeat(20)], CODE, { dailyLimit: 5000n * R.BASE, days: 2 });
  assert.match(WL.recoveryLines(null, pol, null).join(" "), /Daily limit: 100 \$fake6529 a day\. Recovery code: the recovery code you type here\. Recovery contact: none\. A recovery by your code alone waits 7 days\./);
  assert.match(WL.recoveryLines({ rulesRec: { limit: (40n * R.BASE).toString() } }, pol, "Ben").join(" "), /Daily limit: 40 \$fake6529 a day\..*Recovery contact: Ben\./);
  const low = R.twoSignerPolicy(["0x" + "a1".repeat(20)], CODE, { dailyLimit: 5n * R.BASE });
  assert.match(WL.recoveryLines(null, low, null).join(" "), /Daily limit: 5 \$fake6529 a day/, "a lower read limit stands");
});

// ---------------------------------------------------------------- the confirm screens and the home page
test("must fail on 0.31.0: each rules-change screen shows the whole rule set the change leaves", async () => {
  const au = authenticator(24242n);
  const S = walletAt("/wallet/limit", au, R.defaultPolicy([au.kept.keyAddress], CODE, BEN), { contact: BEN });
  S.wl.flow.limit = { amt: "250" };
  assert.match(textOf(WL.walletPage(S, AA).main), /After this change: Pays on its own, up to the daily limit: this computer\. Daily limit: 250 \$fake6529 a day\. Recovery code: the recovery code you keep at home\. Recovery contact: Ben\. A recovery by your code alone waits 7 days\. Stops a recovery: your recovery code, or this computer with Ben\./);
  // removing a device: the one removed isn't in it, and the solo stop is named
  const D = walletAt("/wallet/devices", au, R.twoSignerPolicy([au.kept.keyAddress, OTHER], CODE));
  D.wl.flow.dev = { remove: OTHER };
  assert.match(textOf(WL.walletPage(D, AA).main), /After this change: Pays on its own, up to the daily limit: this computer\. Daily limit: 100 \$fake6529 a day\. Recovery code: the recovery code you keep at home\. Recovery contact: none\. A recovery by your code alone waits 7 days\. Stops a recovery: this computer with your recovery code, or this computer alone, once in 30 days\./);
  // a new recovery code
  const P = walletAt("/wallet/replace", au, R.defaultPolicy([au.kept.keyAddress], CODE, BEN), { contact: BEN });
  P.wl.flow.replace = { what: "code", raw: Uint8Array.from({ length: 16 }, (_, i) => i), written: true };
  assert.match(textOf(WL.walletPage(P, AA).main), /After this change: .*Recovery code: your new recovery code\. Recovery contact: Ben\./);
  // the lost page
  const Lp = lostAt(au, R.defaultPolicy([au.kept.keyAddress], CODE, BEN), { contact: BEN });
  assert.match(textOf(WL.walletPage(Lp, AA).main), /After this change: Pays on its own, up to the daily limit: this computer, with the new passkey it saves\. Daily limit: 100 \$fake6529 a day\./);
  // rules this browser can't trust: no summary (the Approve says why)
  const X = walletAt("/wallet/limit", au, R.twoSignerPolicy([au.kept.keyAddress, EVIL], CODE));
  assert.doesNotMatch(textOf(WL.walletPage(X, AA).main), /After this change/);
});
test("must fail on 0.31.0: the home page offers adding the recovery contact again when this computer doesn't know them", () => {
  const au = authenticator(25252n);
  const S = walletAt("/wallet", au, R.defaultPolicy([au.kept.keyAddress], CODE, EVIL));
  const t = textOf(WL.walletPage(S, AA).main);
  assert.match(t, /This computer doesn't know your recovery contact\. To change your wallet's rules on this computer, add your recovery contact again\. Add your recovery contact again/);
  const K2 = walletAt("/wallet", au, R.defaultPolicy([au.kept.keyAddress], CODE, BEN), { contact: BEN });
  assert.doesNotMatch(textOf(WL.walletPage(K2, AA).main), /add your recovery contact again/i);
});

test("the unknown-signer and left-out-signer refusals give a next step for either case", () => {
  assert.equal(WL.UNKNOWN_SIGNER, "Your validator lists a signer for this wallet that this computer doesn't know, so nothing was signed. If you added it on another computer, make this change there. If you didn't add it, don't change your rules on this computer.");
  assert.equal(WL.missingWords({ keyType: 6, keyAddress: OTHER, label: "Laptop" }), "Your validator doesn't list Laptop, which this computer added, so nothing was signed. If you changed your wallet on another computer, make this change on that computer. If you didn't, don't change your rules on this computer until your validator lists Laptop again.");
});

// ---------------------------------------------------------------- the re-read of 9d9ebc87a
test("must fail on 0.31.0 (J9-f): a stolen computer's refusal names the button its screen shows", async () => {
  const au = authenticator(26262n);
  const S = lostAt(au, R.defaultPolicy([au.kept.keyAddress], CODE, EVIL));
  S.wl.flow.lost.stolen = true;
  const sent = node();
  const v = WL.walletPage(S, AA);
  const labels = all(v.main, "button").map((b) => textOf(b).trim());
  inputOf(v, "Your recovery code").value = K.recoveryCode(RAW);
  press(v, "Use your recovery code alone (7 days)");
  await settle();
  nothing(S, au, sent, "This wallet has a recovery contact this computer doesn't know. Choose \"Lock now, then recover with your recovery contact\" instead.", "stolen");
  const named = /Choose "([^"]+)"/.exec(S.wl.msg[1])[1];
  assert.ok(labels.some((l) => l.startsWith(named)), `a button "${named}": ${JSON.stringify(labels)}`);
  // the computer-lost path keeps its own button
  const T = lostAt(au, R.defaultPolicy([au.kept.keyAddress], CODE, EVIL));
  const v2 = WL.walletPage(T, AA);
  const labels2 = all(v2.main, "button").map((b) => textOf(b).trim());
  inputOf(v2, "Your recovery code").value = K.recoveryCode(RAW);
  press(v2, "Use your recovery code alone (7 days)");
  await settle();
  assert.ok(labels2.some((l) => l.startsWith(/Choose "([^"]+)"/.exec(T.wl.msg[1])[1])));
});

// The stop screen: this computer and the code stop the waiting change.
async function stopping(au, policy, o) {
  const S = walletAt("/wallet/stop", au, policy, o);
  S.wl.reads[au.kept.keyAddress].pending = { kind: "weakening", id: "0x" + "5c".repeat(32), appliesAtMs: NOW + 86_400_000 };
  const sent = node();
  const v = WL.walletPage(S, AA);
  inputOf(v, "Your recovery code").value = K.recoveryCode(RAW);
  press(v, "Stop this change");
  await settle();
  assert.equal(drafts(sent)[0][1].opType, API.OP.POLICY_CANCEL);
  return S;
}
test("must fail on 0.31.0 (J9-g): a raise this computer made and then stopped: the next limit change goes through", async () => {
  const au = authenticator(27272n);
  const old = R.DEFAULT_LIMIT.toString(), raised = (500n * R.BASE).toString();
  const rec = { limit: raised, days: 7, solo: 0, kind: null, from: NOW + 86_400_000, prev: { limit: old, days: 7, solo: 0, kind: null } };
  await stopping(au, R.twoSignerPolicy([au.kept.keyAddress], CODE), { record: rec });
  const kept = JSON.parse(window.localStorage.getItem(KEY)).wallets[0];
  assert.equal(kept.rulesRec.limit, old, "the record is back to the limit before the raise");
  assert.equal(kept.rulesRec.prev, null);
  // two days on, the chain kept the old limit: a change goes through
  const S = walletAt("/wallet/limit", au, R.twoSignerPolicy([au.kept.keyAddress], CODE), { record: { ...kept.rulesRec } });
  const sent = node();
  S.wl.flow.limit = { amt: "50" };
  const v = WL.walletPage(S, AA);
  inputOf(v, "Your recovery code").value = K.recoveryCode(RAW);
  Date.now = () => NOW + 3 * 86_400_000;
  S.now = () => (NOW + 3 * 86_400_000) / 1000;
  try {
    press(v, "Approve");
    await settle();
  } finally { Date.now = () => NOW; }
  assert.equal(drafts(sent).length, 1, String(S.wl.msg && S.wl.msg[1]));
});
test("must fail on 0.31.0 (J9-g): a contact this computer added and then stopped: the record drops them, and a limit change goes through", async () => {
  const au = authenticator(28282n);
  const ben = { keyType: 6, keyAddress: BEN, label: "Ben", contact: true, from: NOW + 86_400_000 };
  const rec = { limit: R.DEFAULT_LIMIT.toString(), days: 7, solo: R.SOLO_NONE, kind: R.HELPER, from: NOW + 86_400_000, prev: { limit: R.DEFAULT_LIMIT.toString(), days: 7, solo: 0, kind: null } };
  // Ben added here, waiting a day; the chain still has no contact
  await stopping(au, R.twoSignerPolicy([au.kept.keyAddress], CODE), { record: rec, extra: [ben] });
  const kept = JSON.parse(window.localStorage.getItem(KEY)).wallets[0];
  assert.ok(!kept.signers.some((x) => x.keyAddress === BEN), "the contact it added is gone");
  assert.deepEqual([kept.rulesRec.solo, kept.rulesRec.kind, kept.rulesRec.prev], [0, null, null]);
  // three days on, the chain kept the wallet without a contact: a limit change goes through
  const S = { path: "/wallet/limit", chain: CHAIN, session: { wallets: { wallets: [kept] } }, now: () => (NOW + 3 * 86_400_000) / 1000 };
  WL.resetWallet(S);
  WL.walletPage(S, AA);
  S.wl.reads[au.kept.keyAddress] = { known: true, balance: "1", policy: R.twoSignerPolicy([au.kept.keyAddress], CODE), lock: null, pending: null, everyday: { used: "0", atMs: NOW } };
  const sent = node();
  S.wl.flow.limit = { amt: "50" };
  const v = WL.walletPage(S, AA);
  inputOf(v, "Your recovery code").value = K.recoveryCode(RAW);
  Date.now = () => NOW + 3 * 86_400_000;
  try {
    press(v, "Approve");
    await settle();
  } finally { Date.now = () => NOW; }
  assert.equal(drafts(sent).length, 1, String(S.wl.msg && S.wl.msg[1]));
});
test("must fail on 0.31.0 (J9-e): a record made before this release takes only the limit its records carry", () => {
  const au = authenticator(29292n);
  const me = au.kept.keyAddress;
  const own = { address: me, signers: [au.kept, { keyType: 6, keyAddress: OTHER, label: "Laptop" }, { keyType: 5, keyAddress: CODE, label: "Recovery code" }], activity: [{ kind: "rules", limit: R.DEFAULT_LIMIT.toString() }] };
  assert.ok(WL.recordComplete(own));
  assert.equal(WL.trustedRules(own, R.twoSignerPolicy([me, OTHER], CODE, { dailyLimit: 1n << 95n }), CODE), null, "2^95 a day refused");
  assert.equal(WL.afterLines(own, R.twoSignerPolicy([me, OTHER], CODE, { dailyLimit: 1n << 95n }), { removing: OTHER }), null);
  assert.ok(WL.trustedRules(own, R.twoSignerPolicy([me, OTHER], CODE), CODE), "the sign-up's limit taken");
  // a limit changed here later: its value; a raise still waiting: the one before too
  const lowered = { ...own, activity: [{ kind: "limit", raise: false, limit: (40n * R.BASE).toString(), at: NOW - 1000 }, ...own.activity] };
  assert.ok(WL.trustedRules(lowered, R.twoSignerPolicy([me, OTHER], CODE, { dailyLimit: 40n * R.BASE }), CODE));
  assert.equal(WL.trustedRules(lowered, R.twoSignerPolicy([me, OTHER], CODE), CODE), null);
  // 0.31.0 stamps an entry with when it was made, so a raise made a day ago still waits
  const raising = { ...own, activity: [{ kind: "limit", raise: true, limit: (300n * R.BASE).toString(), at: NOW - 86_400_000 }, ...own.activity] };
  assert.ok(WL.trustedRules(raising, R.twoSignerPolicy([me, OTHER], CODE), CODE), "the old limit while the raise waits");
  assert.ok(WL.trustedRules(raising, R.twoSignerPolicy([me, OTHER], CODE, { dailyLimit: 300n * R.BASE }), CODE), "the raised limit");
  assert.equal(WL.trustedRules(raising, R.twoSignerPolicy([me, OTHER], CODE, { dailyLimit: 1n << 95n }), CODE), null);
  const raised = { ...own, activity: [{ kind: "limit", raise: true, limit: (300n * R.BASE).toString(), at: NOW - 3 * 86_400_000 }, ...own.activity] };
  assert.equal(WL.trustedRules(raised, R.twoSignerPolicy([me, OTHER], CODE), CODE), null, "the old limit once the raise applied");
  assert.ok(WL.trustedRules(raised, R.twoSignerPolicy([me, OTHER], CODE, { dailyLimit: 300n * R.BASE }), CODE));
});
test("must fail on 0.31.0: the words say 'add your recovery contact again' only when the wallet has one", async () => {
  const au = authenticator(30303n);
  let r = await limitWith(au, R.defaultPolicy([au.kept.keyAddress], CODE, BEN), { contact: BEN, complete: false, record: null });
  nothing(r.S, au, r.sent, "Change these rules on the computer you set them up on, or add your recovery contact again on this one first.", "fresh, with a contact");
  const a2 = authenticator(31313n);
  r = await limitWith(a2, R.defaultPolicy([a2.kept.keyAddress], CODE, BEN, { dailyLimit: 7n * R.BASE }), { contact: BEN });
  nothing(r.S, a2, r.sent, "These rules aren't the ones this computer last set, so nothing was signed. Change them on the computer that set them, or add your recovery contact again on this computer.", "stale, with a contact");
});

// ---------------------------------------------------------------- sent, then in a block (0.31.1)
// The validator taking a change is no more than "sent": a recovery has
// started, and a wallet is locked, only once a block holds that
// transaction (its /tx answer in_block or final). Each is confirmed on its
// own; a refusal in its block, a transaction gone, or no answer never says
// started or locked, and says what to do next.
const lcx = (x) => String(x).toLowerCase();
function newPasskey(seed) {
  const q = P256.publicOf(seed);
  const credId = new Array(20).fill(0x5b);
  const cose = [0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20, ...P256.bytesOf(q[0]), 0x22, 0x58, 0x20, ...P256.bytesOf(q[1])];
  const ad = [...P256.sha256(new TextEncoder().encode("localhost")), K.UP | K.UV | K.AT | K.BE, 0, 0, 0, 0, ...new Array(16).fill(0x3c), 0, credId.length, ...credId, ...cose];
  globalThis.navigator.credentials.create = async () => ({ rawId: Uint8Array.from(credId).buffer, response: { getAuthenticatorData: () => Uint8Array.from(ad).buffer } });
}
// The validator's /tx answers, by transaction: an object, 404, or nothing (no answer).
const statusGet = (answer) => (key, url, ms, ok, err) => {
  const m = /\/tx\/(0x[0-9a-f]{64})$/.exec(url);
  if (!m) return;
  const a = answer(m[1]);
  if (a === 404) err({ status: 404 });
  else if (a === 503) err({ status: 503 });
  else if (a) ok({ data: a });
};
async function stolenRecovery(seed) {
  const au = authenticator(seed);
  const S = lostAt(au, R.twoSignerPolicy([au.kept.keyAddress], CODE));
  S.wl.flow.lost.stolen = true;
  // the new computer's passkey: made here, and it approves as a new signer
  authenticator(seed + 7n);
  newPasskey(seed + 7n);
  const sent = node();
  const v = WL.walletPage(S, AA);
  inputOf(v, "Your recovery code").value = K.recoveryCode(RAW);
  press(v, "Use your recovery code");
  await settle();
  const acts = () => API.walletOf(S.wl.mem, au.kept.keyAddress).activity;
  const rec = () => acts().find((x) => x.kind === "recovery"), lock = () => acts().find((x) => x.kind === "lock");
  return { au, S, sent, rec, lock };
}
const home = (S) => { S.path = "/wallet"; return textOf(WL.walletPage(S, AA).main); };

test("must fail on 5447ea1a8: a stolen computer's recovery the network took but its block refused never says it started", async () => {
  const { S, sent, rec, lock } = await stolenRecovery(32323n);
  assert.equal(sent.filter(([p]) => p === API.SUBMIT).length, 2, `the recovery and the lock sent: ${JSON.stringify(S.wl.msg)}`);
  assert.equal(S.wl.msg && S.wl.msg[1], "Sent. Confirming your recovery with the 6529 network…");
  assert.deepEqual([rec().state, lock().state], ["sent", "sent"], "nothing recorded as done before its block");
  assert.notEqual(rec().txId, lock().txId);
  // in the pool still: still only sent
  WL.walletReads(S, statusGet(() => ({ status: "pending" })));
  let text = home(S);
  assert.doesNotMatch(text, /has started|is locked/);
  assert.match(text, /Sent\. Confirming your recovery with the 6529 network…/);
  assert.match(text, /Sent\. Confirming the lock with the 6529 network…/);
  // its block refused the recovery; the lock went in
  const r = lcx(rec().txId);
  WL.walletReads(S, statusGet((id) => (id === r ? { status: "failed", result: { name: "WEAKENING_PENDING" } } : { status: "in_block", height: 9 })));
  assert.deepEqual([rec().state, lock().state], ["failed", "in"], "each confirmed on its own");
  text = home(S);
  assert.doesNotMatch(text, /has started/);
  assert.match(text, /Your recovery didn't go through: a change to this wallet's rules is already waiting\. Your wallet's rules are unchanged\. Start your recovery again\./);
});

test("must fail on 5447ea1a8: a recovery a block holds says it started; one gone or unanswered never does", async () => {
  const { S, rec, lock } = await stolenRecovery(33333n);
  WL.walletReads(S, statusGet(() => ({ status: "in_block", height: 9 })));
  assert.deepEqual([rec().state, lock().state], ["in", "in"]);
  assert.match(S.wl.msg[1], /^Your recovery has started\. This computer takes over on .+, unless it's stopped\./);
  assert.doesNotMatch(home(S), /Sent\. Confirming/);
  // gone: neither a block nor the pool holds it, two minutes on
  const g = await stolenRecovery(34343n);
  WL.walletReads(g.S, statusGet(() => 404));
  assert.equal(g.rec().state, "sent", "a moment after sending, not yet gone");
  Date.now = () => NOW + WL.SENT_GONE_MS;
  try {
    WL.walletReads(g.S, statusGet(() => 404));
    assert.deepEqual([g.rec().state, g.lock().state], ["gone", "gone"]);
    const text = home(g.S);
    assert.doesNotMatch(text, /has started|is locked/);
    assert.match(text, /Your recovery didn't reach a block: the 6529 network no longer has it\. Your wallet's rules are unchanged\. Start your recovery again\./);
    assert.match(text, /The lock didn't reach a block: the 6529 network no longer has it\. Your wallet isn't locked\. Lock it again\./);
  } finally { Date.now = () => NOW; }
  // no answer at all, past the change's window
  const n = await stolenRecovery(35353n);
  Date.now = () => NOW + WL.SENT_UNANSWERED_MS;
  try {
    // back after the window, before this session has heard: being checked
    assert.match(home(n.S), /Checking with the 6529 network…/);
    assert.doesNotMatch(home(n.S), /isn't confirmed/);
    // a read that fails is no answer: still being checked
    WL.walletReads(n.S, statusGet(() => 503));
    assert.equal(n.rec().state, "sent");
    let text = home(n.S);
    assert.match(text, /Checking with the 6529 network…/);
    assert.doesNotMatch(text, /isn't confirmed|has started|is locked/);
    // the validator answers, still not in a block: not confirmed
    WL.walletReads(n.S, statusGet(() => ({ status: "pending" })));
    assert.equal(n.rec().state, "sent");
    text = home(n.S);
    assert.doesNotMatch(text, /has started|is locked/);
    assert.match(text, /Your recovery isn't confirmed: your validator hasn't said whether a block has it\. Your wallet's rules are unchanged\. Start your recovery again\./);
  } finally { Date.now = () => NOW; }
});

test("a lock from the Lock page is sent, then locked only once a block has it", async () => {
  const au = authenticator(36363n);
  const S = walletAt("/wallet/lock", au, R.twoSignerPolicy([au.kept.keyAddress], CODE));
  node();
  const v = WL.walletPage(S, AA);
  press(v, "Lock");
  await settle();
  const lock = () => API.walletOf(S.wl.mem, au.kept.keyAddress).activity.find((x) => x.kind === "lock");
  assert.equal(lock().state, "sent");
  assert.match(home(S), /Sent\. Confirming the lock with the 6529 network…/);
  WL.walletReads(S, statusGet(() => ({ status: "failed", result: { name: "WALLET_LOCKED" } })));
  assert.equal(lock().state, "failed");
  assert.match(home(S), /The lock didn't go through: the wallet is locked\. Your wallet isn't locked\. Lock it again\./);
});

test("must fail on 5447ea1a8: a recovery of this browser's that its block refused never hides one that is waiting", async () => {
  const W = await import(DIR + "wallet-words.js");
  const p = { kind: "recovery", id: "0x" + "5c".repeat(32), appliesAtMs: NOW + 7 * 86_400_000 };
  const mine = (state) => ({ activity: [{ kind: "recovery", at: NOW + 7 * 86_400_000 - 60_000, txId: "0x" + "11".repeat(32), ...(state ? { state, sentAt: NOW } : {}) }] });
  assert.equal(W.ownRecovery(p, mine(undefined)), true, "a record from before this release");
  assert.equal(W.ownRecovery(p, mine("in")), true);
  assert.equal(W.ownRecovery(p, mine("failed")), false, "refused in its block: the one waiting is someone else's");
  assert.equal(W.ownRecovery(p, mine("gone")), false);
  assert.equal(W.ownRecovery(p, mine("sent")), true, "its own, sent: the read shows it as soon as a block has it");
  assert.equal(W.ownRecovery(p, mine("asked")), false, "the contact hasn't sent it");
  // by its transaction where the read names one
  assert.equal(W.ownRecovery({ ...p, txId: "0x" + "11".repeat(32) }, mine("in")), true);
  assert.equal(W.ownRecovery({ ...p, txId: "0x" + "22".repeat(32) }, mine("in")), false, "another transaction at the same time");
});

test("must fail on 1d5033996: a stolen computer's recovery that asks the contact waits for them, and has started only once a block has it", async () => {
  const W = await import(DIR + "wallet-words.js");
  const run = async (seed) => {
    const au = authenticator(seed);
    const S = lostAt(au, R.defaultPolicy([au.kept.keyAddress], CODE, BEN), { contact: BEN });
    S.wl.flow.lost.stolen = true;
    authenticator(seed + 7n);
    newPasskey(seed + 7n);
    const sent = node();
    const v = WL.walletPage(S, AA);
    inputOf(v, "Your recovery code").value = K.recoveryCode(RAW);
    const b = all(v.main, "button").find((x) => textOf(x).trim().startsWith("Lock now, then recover with"));
    assert.ok(b, "the stolen path's button with the contact");
    b.click();
    await settle();
    const acts = () => API.walletOf(S.wl.mem, au.kept.keyAddress).activity;
    return { S, sent, rec: () => acts().find((x) => x.kind === "recovery"), lock: () => acts().find((x) => x.kind === "lock"), mem: () => API.walletOf(S.wl.mem, au.kept.keyAddress) };
  };
  const { S, sent, rec, lock, mem } = await run(37373n);
  assert.equal(sent.filter(([p]) => p === API.SUBMIT).length, 1, `only the lock is sent here: ${JSON.stringify(S.wl.msg)}`);
  assert.equal(lock().state, "sent");
  assert.equal(rec().state, "asked", "asked of the contact, not started");
  assert.equal(rec().contact, "Ben");
  assert.ok(rec().until > NOW);
  S.path = "/wallet/activity";
  let text = textOf(WL.walletPage(S, AA).main);
  assert.match(text, /Waiting for Ben to approve your recovery\./);
  assert.doesNotMatch(text, /Recovery started|has started/);
  const pend = { kind: "recovery", appliesAtMs: rec().at };
  assert.equal(W.ownRecovery(pend, mem()), false, "an asked recovery doesn't hide one waiting");
  // the contact hasn't sent it: a 404 is normal
  WL.walletReads(S, statusGet(() => 404));
  assert.equal(rec().state, "asked");
  // a block has it: started
  WL.walletReads(S, statusGet(() => ({ status: "in_block", height: 9 })));
  assert.equal(rec().state, "in");
  assert.match(S.wl.msg[1], /^Your recovery has started\./);
  assert.equal(W.ownRecovery(pend, mem()), true);
  // past the link's end, still not sent: the contact didn't approve in time
  const late = await run(38383n);
  Date.now = () => late.rec().until;
  try {
    // back past the link's end, before this session has asked: being checked
    assert.match(home(late.S), /Checking with the 6529 network…/);
    assert.doesNotMatch(home(late.S), /didn't approve in time/);
    // a read that fails is no answer: still being checked, never "didn't approve in time"
    WL.walletReads(late.S, statusGet(() => 503));
    assert.equal(late.rec().state, "asked");
    assert.match(home(late.S), /Checking with the 6529 network…/);
    assert.doesNotMatch(home(late.S), /didn't approve in time/);
    WL.walletReads(late.S, statusGet(() => 404));
    assert.equal(late.rec().state, "expired");
    text = home(late.S);
    assert.doesNotMatch(text, /has started/);
    assert.match(text, /Your recovery contact didn't approve in time\. Your wallet's rules are unchanged\. Start your recovery again\./);
  } finally { Date.now = () => NOW; }
});

test("a code-alone recovery the read shows waiting before the poll marks it in is the person's own: no Stop", async () => {
  const { au, S, rec } = await stolenRecovery(39393n);
  assert.equal(rec().state, "sent");
  // a block has it: the read shows it waiting, before this page's next poll
  S.wl.reads[lcx(au.kept.keyAddress)].pending = { kind: "recovery", id: "0x" + "5c".repeat(32), appliesAtMs: rec().at, policy: R.twoSignerPolicy([au.kept.keyAddress], CODE) };
  const text = home(S);
  assert.doesNotMatch(text, /Didn't start this\? Stop it/);
});

test("a locked wallet's home lines leave out \"Pay again\", as its activity list does", () => {
  const au = authenticator(37373n);
  const S = walletAt("/wallet", au, R.twoSignerPolicy([au.kept.keyAddress], CODE));
  const a = au.kept.keyAddress;
  // locked, by the node's read of the wallet at the head
  S.wl.reads[a].lock = { confirmed: true, locker: a };
  // a payment refused in its block, settled: its fee was taken
  const mem = API.walletOf(S.wl.mem, a);
  const pay = { kind: "payment", txId: "0x" + "71".repeat(32), state: "failed", why: "WALLET_LOCKED", settled: true, sentAt: NOW - 60_000, at: NOW - 60_000, until: NOW + 60_000, amount: "1", to: "0x" + "ab".repeat(20) };
  S.wl.mem = API.upsertWallet(S.wl.mem, { ...mem, activity: [pay, ...(mem.activity || [])] });
  const t = home(S);
  assert.match(t, /The payment didn't go through: the wallet is locked. Its fee was still taken./);
  assert.doesNotMatch(t, /Pay again/, t);
  // unlocked, the same line offers to pay again
  S.wl.reads[a].lock = null;
  assert.match(home(S), /The payment didn't go through: the wallet is locked. Its fee was still taken. Pay again./);
  // locked, and then a read of the wallet fails: the page shows the view
  // for a wallet without its rules read, the read kept as it was, so the
  // wallet is still locked there and the line still offers no "Pay again"
  S.wl.reads[a] = { ...S.wl.reads[a], lock: { confirmed: true, locker: a }, known: false, failed: true };
  const f = home(S);
  assert.match(f, /This app didn't get an answer about your wallet./);
  assert.match(f, /The payment didn't go through: the wallet is locked. Its fee was still taken./);
  assert.doesNotMatch(f, /Pay again/, f);
  S.wl.reads[a].lock = null;
  assert.match(home(S), /The payment didn't go through: the wallet is locked. Its fee was still taken. Pay again./);
});

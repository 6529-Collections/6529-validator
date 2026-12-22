// Release 0.31.2: a sign-up's gap. The sign-up signs its rules and its
// identity at two numbers in a row of the wallet's own (0, wallet, 0) in one
// passkey prompt. When the rules never reach the 6529 network (their answer
// lost, or the pool let them go) while the identity went out, the identity
// waits behind the rules' number, and nothing but the rules can take that
// place: a wallet's own numbers are never skipped. The page says so, and
// finish setting up sends the rules again: the bytes this browser kept,
// inside their window, as they are, with no code and no prompt; else drafted
// again from that try's own record, its code typed back from the paper.
// Only this browser's own records, by their txIds, and the node's answers
// about those txIds make the gap.
//
//   node --test crates/node-ui/tools/signupgap312.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, all, textOf } from "./dom.mjs";
import { honestDraft, CHAIN, NOW } from "./walletdraft.mjs";

const { store } = installDom();
globalThis.location.hostname = "localhost";
globalThis.location.port = "3101";
globalThis.location.origin = "http://localhost:3101";
globalThis.location.hash = "";

const C = await import("../assets/chain.js");
const K = await import("../assets/passkey.js");
const API = await import("../assets/wallet-api.js");
const Wd = await import("../assets/wallet-words.js");
const WL = await import("../assets/wallet.js");
const R = await import("../assets/wallet-rules.js");
const P256 = await import("../assets/p256.js");

const settle = async () => { for (let i = 0; i < 40; i++) await new Promise((r) => setImmediate(r)); };
Date.now = () => NOW;
const ONE = 10n ** 18n;
const lc = (a) => String(a || "").toLowerCase();
const RAW = Uint8Array.from({ length: 16 }, (_, i) => 11 * i + 5);
const CODE_TEXT = K.recoveryCode(RAW);
const OTHER_RAW = Uint8Array.from({ length: 16 }, (_, i) => 5 * i + 9);
const A = { rerender() {}, go() {}, flash() {} };
const box = (v) => all(v.main, "input").find((x) => x.getAttribute("aria-label") === "Your recovery code");
const press = (v, label) => { const b = all(v.main, "button").find((x) => textOf(x).trim() === label); assert.ok(b, `a ${label} button`); b.click(); };
const buttons = (S) => all(WL.walletPage(S, A).main, "button").map((x) => textOf(x).trim());
const words = (S) => textOf(WL.walletPage(S, A).main);
const ops = (sent, path) => sent.filter(([p]) => p === path).map(([, b]) => b);
const DONE = /Wallet protected|Your wallet is ready/;

// A software authenticator that signs as a browser does (newcomerclaim.test.mjs's).
function authenticator(d) {
  const q = P256.publicOf(d);
  const der = (r, s) => {
    const int = (n) => { let x = [...P256.bytesOf(n)]; while (x.length > 1 && x[0] === 0) x.shift(); if (x[0] & 0x80) x.unshift(0); return [2, x.length, ...x]; };
    const body = [...int(r), ...int(s)];
    return Uint8Array.from([0x30, body.length, ...body]);
  };
  const calls = [];
  const out = { calls };
  out.get = async (o) => {
    calls.push(o);
    const ch = new Uint8Array(o.publicKey.challenge);
    const cd = new TextEncoder().encode(`{"type":"webauthn.get","challenge":"${K.b64url(ch)}","origin":"http://localhost:3101","crossOrigin":false}`);
    const ad = P256.concat(P256.sha256(new TextEncoder().encode("localhost")), [K.UP | K.UV], [0, 0, 0, 7]);
    const { r, s } = P256.signRaw(d, P256.concat(ad, P256.sha256(cd)));
    return { rawId: new Uint8Array([9, 9]).buffer, response: { authenticatorData: ad.buffer, clientDataJSON: cd.buffer, signature: der(r, s).buffer } };
  };
  const kd = K.keyDesc6(q, 1, "localhost");
  out.kept = { keyType: 6, credentialId: "0909", x: "0x" + q[0].toString(16), y: "0x" + q[1].toString(16), keyAddress: K.keyAddress(6, kd), rpId: "localhost", label: "This computer" };
  return out;
}
globalThis.PublicKeyCredential = function PublicKeyCredential() {};
globalThis.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async () => true;
const NAV = (au) => Object.defineProperty(globalThis, "navigator", { value: { userAgent: "Mozilla/5.0 (Windows NT 10.0)", credentials: { create: async () => null, get: au.get } }, configurable: true });

// The node: drafts as chain-api's do (the page's own check takes them),
// each transaction's place by `status(id)`, a submit answered by `submit`
// ("ok", "lost": the answer never arrives, or a refusal's message).
function node(o = {}) {
  const sent = [];
  const st = { spendable: ONE.toString(), status: () => null, submit: () => "ok", ...o };
  globalThis.fetch = async (path, x = {}) => {
    const body = x.body ? JSON.parse(x.body) : null;
    sent.push([path, body]);
    const reply = (status, data) => ({ ok: status < 400, status, json: async () => data });
    if (path === API.DRAFT) return reply(200, { data: honestDraft(body, {}, C.eip712Digest) });
    if (path === API.SUBMIT) {
      const how = st.submit(body);
      if (how === "lost") throw new TypeError("Failed to fetch");
      return how === "ok" ? reply(200, { data: { txId: "0x" + "00".repeat(32) } }) : reply(400, { error: { code: "rejected", message: how } });
    }
    let m;
    if ((m = /^\/api\/v1\/chain\/account\/(0x[0-9a-f]{40})$/.exec(path))) return reply(200, { address: m[1], spendable: st.spendable });
    if (/^\/api\/v1\/chain\/id\/held\//.test(path)) return reply(404, {});
    if ((m = /^\/api\/v1\/chain\/id\/tx\/(0x[0-9a-f]{64})$/.exec(path))) { const s = st.status(m[1]); return s ? reply(200, { data: { txId: m[1], ...s } }) : reply(404, {}); }
    return reply(404, {});
  };
  return { sent, st };
}
// The node's answers about the transactions the home page asks after.
const look = (S, status) => WL.walletReads(S, (key, path, ttl, ok, bad) => {
  const m = /\/tx\/(0x[0-9a-f]{64})$/.exec(path);
  if (!m) return;
  const s = status(m[1]);
  if (s) ok({ data: { txId: m[1], ...s } }); else bad({ status: 404 });
});
// The node reads the wallet with its rules in force (a 200 with them).
const rulesRead = (S, a, policy) => WL.walletReads(S, (key, path, ttl, ok) => { if (path === `${API.WALLETS}/${a}?at=head`) ok({ data: { policy, lock: null, pending: null } }); });
const at = (ms, f) => { const was = Date.now; Date.now = () => ms; try { return f(); } finally { Date.now = was; } };

// A sign-up on the type-back screen, its code typed, approved: the rules'
// answer lost (they never reached the pool), the identity taken. Then the
// home page, the wallet without rules on the node.
async function signedUpWithGap(seed) {
  const au = authenticator(seed);
  NAV(au);
  store.clear();
  const n = node();
  const S = { path: "/wallet/new", chain: CHAIN, session: {}, now: () => NOW / 1000 };
  WL.resetWallet(S);
  WL.walletPage(S, A);
  S.wl.flow.su = { step: 5, handle: "", raw: Uint8Array.from(RAW), pk: { ...API.passkeyOf(au.kept), keyAddress: au.kept.keyAddress, userName: "6529 wallet, made 3 Dec 2026" }, watching: true };
  await WL.signupLook(S, A);
  const v = WL.walletPage(S, A);
  box(v).value = K.recoveryShown(CODE_TEXT);
  press(v, "Next");
  await settle();
  const F = S.wl.flow.su;
  const first = { rules: F.rulesDraft, identity: F.identityDraft, requests: ops(n.sent, API.DRAFT) };
  // the first submit (the rules) never answers
  let lost = true;
  n.st.submit = () => (lost ? ((lost = false), "lost") : "ok");
  press(WL.walletPage(S, A), "Approve");
  await settle();
  const subs = ops(n.sent, API.SUBMIT);
  const a = lc(au.kept.keyAddress);
  S.path = "/wallet";
  // the page reads the wallet as a node answers one with no rules: 404
  // `no_rules` (getJson's error for it), and its balance from the account
  // route, through walletReads, never a read set by hand
  delete S.wl.reads[a];
  WL.walletReads(S, (key, path, ttl, ok, bad) => {
    if (path === `${API.WALLETS}/${a}?at=head`) bad({ status: 404, code: "no_rules" });
    else if (path === `/api/v1/chain/account/${a}`) ok({ address: a, spendable: ONE.toString() });
  });
  assert.deepEqual([S.wl.reads[a].noRules, S.wl.reads[a].policy, S.wl.reads[a].balance], [true, null, ONE.toString()], "no rules, as the node said it");
  return { au, n, S, a, first, subs, rulesTx: lc(first.rules.txId), idTx: lc(first.identity.txId) };
}
// Past SENT_GONE_MS: the node has never heard of the rules, and its pool holds the identity.
const gapAnswers = (g) => at(NOW + WL.SENT_GONE_MS + 1000, () => look(g.S, (id) => (id === g.rulesTx ? null : id === g.idTx ? { status: "pending" } : null)));
const record = (g, kind) => (API.walletOf(g.S.wl.mem, g.a).activity || []).find((x) => x.kind === kind);

test("must fail on 0.31.1: in the gap, finish setting up sends the kept rules again as they are: no code, no prompt, no draft", async () => {
  const g = await signedUpWithGap(9301n);
  assert.equal(g.au.calls.length, 1, "the sign-up's one prompt");
  assert.deepEqual(g.first.requests.map((r) => [r.opType, r.nonce ?? null]), [[API.OP.POLICY_SET, null], [API.OP.IDENTITY_CREATE, "8"]]);
  // the records keep each one's number and window end, and the rules' signed bytes
  const rules0 = record(g, "rules"), id0 = record(g, "identity");
  assert.deepEqual([rules0.nonce, id0.nonce], ["7", "8"]);
  assert.equal(id0.until, Number(g.first.identity.typedData.message.header.expiresAt));
  assert.equal(rules0.unsigned, g.first.rules.unsigned);
  assert.deepEqual(rules0.signatures, g.subs[0].signatures, "the signature list sent the first time");
  gapAnswers(g);
  assert.equal(record(g, "rules").state, "gone");
  const t = words(g.S);
  assert.ok(t.includes("Your identity is waiting for your wallet's rules, which didn't go out. To send them again, finish setting up: your identity goes through after them."), t);
  assert.ok(!t.includes(Wd.SIGNUP.notInPlace), "the gap's line says what comes next");
  const before = g.n.sent.length;
  press(WL.walletPage(g.S, A), "Finish setting up");
  await settle();
  const after = g.n.sent.slice(before);
  assert.deepEqual(after.filter(([p]) => p === API.DRAFT), [], "nothing drafted");
  assert.equal(g.au.calls.length, 1, "no prompt");
  const again = after.filter(([p]) => p === API.SUBMIT).map(([, b]) => b);
  assert.equal(again.length, 1);
  assert.deepEqual(again[0], { unsigned: g.first.rules.unsigned, signatures: g.subs[0].signatures }, "the very bytes and signatures of the first try");
  assert.equal(g.S.wl.msg[1], "Your wallet's rules are sent again. Your identity goes through after them.");
  assert.equal(record(g, "rules").state, "sent");
  assert.equal(g.S.wl.flow.su, null, "no code asked for");
  // a node that already holds them takes them as sent: a lost answer too
  const g2 = await signedUpWithGap(9302n);
  gapAnswers(g2);
  g2.n.st.submit = () => "lost";
  press(WL.walletPage(g2.S, A), "Finish setting up");
  await settle();
  assert.equal(record(g2, "rules").state, "sent");
  assert.equal(g2.S.wl.msg[0], false);
});

test("must fail on 0.31.1: with the kept bytes gone, the rules are drafted again from that try's own record; a wrong code drafts and signs nothing", async () => {
  const g = await signedUpWithGap(9303n);
  // the kept bytes gone
  const wl = API.walletOf(g.S.wl.mem, g.a);
  g.S.wl.mem = API.upsertWallet(g.S.wl.mem, { ...wl, activity: wl.activity.map((x) => (x.kind === "rules" ? (({ unsigned, signatures, ...rest }) => rest)(x) : x)) });
  gapAnswers(g);
  press(WL.walletPage(g.S, A), "Finish setting up");
  await settle();
  const F = g.S.wl.flow.su;
  assert.equal(F.step, 5);
  assert.equal(F.mode, "resend");
  assert.equal(F.raw, null, "no new code");
  let t = words(g.S);
  assert.ok(t.includes("Type the recovery code from that try, from its sheet."), t);
  assert.ok(t.includes(`If you don't have that paper, come back after ${Wd.when(record(g, "identity").until)}: the waiting identity lapses then, and finishing starts with a new code.`), t);
  // a wrong code: refused, nothing drafted, nothing signed, nothing kept of it
  const before = g.n.sent.length;
  let v = WL.walletPage(g.S, A);
  box(v).value = K.recoveryShown(K.recoveryCode(OTHER_RAW));
  press(v, "Next");
  await settle();
  assert.equal(F.step, 5);
  assert.match(words(g.S), /That recovery code doesn't belong to this wallet\./);
  assert.equal(g.n.sent.length - before, 0, "nothing asked of the node");
  assert.equal(g.au.calls.length, 1, "no prompt");
  assert.ok(!JSON.stringify(API.walletOf(g.S.wl.mem, g.a)).includes(lc(API.codeSigner(OTHER_RAW).keyAddress).slice(2)), "nothing of the wrong code kept");
  // that try's code: its rules alone, at their own number, the same in content
  v = WL.walletPage(g.S, A);
  box(v).value = K.recoveryShown(CODE_TEXT);
  press(v, "Next");
  await settle();
  const drafts = ops(g.n.sent.slice(before), API.DRAFT);
  assert.deepEqual(drafts.map((r) => r.opType), [API.OP.POLICY_SET], "the rules alone: no claim, no second identity");
  const firstRules = g.first.requests[0];
  assert.equal(drafts[0].nonce, "7", "at the rules' own number, the one the identity waits behind");
  assert.deepEqual(drafts[0].body, firstRules.body, "the first try's body");
  assert.deepEqual([drafts[0].signer, drafts[0].newSigners, drafts[0].nonceLane, drafts[0].keyType], [firstRules.signer, firstRules.newSigners, firstRules.nonceLane, firstRules.keyType]);
  t = words(g.S);
  assert.ok(t.includes("this step: your wallet's rules"), t);
});

test("must fail on 0.31.1: the identity goes through after the rules sent again, and it is the identity those rules take", async () => {
  // the kept bytes again: rules and identity both in a block, the sign-up done
  const g = await signedUpWithGap(9304n);
  gapAnswers(g);
  press(WL.walletPage(g.S, A), "Finish setting up");
  await settle();
  look(g.S, () => ({ status: "in_block" }));
  assert.deepEqual(API.walletOf(g.S.wl.mem, g.a).activity.filter((x) => x.kind !== "taken").map((x) => [x.kind, x.state]), [["identity", "in"], ["rules", "in"]]);
  assert.equal(record(g, "rules").unsigned, undefined, "the kept bytes go once a block has them");
  rulesRead(g.S, g.a, R.twoSignerPolicy([g.a], API.codeSigner(RAW).keyAddress));
  assert.match(words(g.S), DONE);
  // drafted again: approved in one prompt; the waiting identity is that try's,
  // co-signed by the very code the drafted rules name, at the next number
  const h = await signedUpWithGap(9305n);
  const wl = API.walletOf(h.S.wl.mem, h.a);
  const firstIdentity = wl.identity;
  assert.match(String(firstIdentity), /^0x[0-9a-f]{64}$/);
  h.S.wl.mem = API.upsertWallet(h.S.wl.mem, { ...wl, activity: wl.activity.map((x) => (x.kind === "rules" ? (({ unsigned, signatures, ...rest }) => rest)(x) : x)) });
  gapAnswers(h);
  press(WL.walletPage(h.S, A), "Finish setting up");
  await settle();
  let v = WL.walletPage(h.S, A);
  box(v).value = K.recoveryShown(CODE_TEXT);
  press(v, "Next");
  await settle();
  await WL.signupLook(h.S, A);
  const before = h.n.sent.length;
  press(WL.walletPage(h.S, A), "Approve");
  await settle();
  assert.equal(h.au.calls.length, 2, "one more prompt");
  const subs = ops(h.n.sent.slice(before), API.SUBMIT);
  assert.equal(subs.length, 1, "the rules alone");
  const mem = API.walletOf(h.S.wl.mem, h.a);
  const rules = mem.activity.find((x) => x.kind === "rules"), id = mem.activity.find((x) => x.kind === "identity");
  assert.equal(id.txId.toLowerCase(), h.idTx, "the first try's identity, still waiting");
  assert.equal(id.state, "sent");
  assert.equal(rules.nonce, "7", "the rules at their own number again");
  assert.deepEqual(rules.template.policy, h.first.requests[0].body, "the first try's rules, the same in content");
  assert.equal(BigInt(id.nonce), BigInt(rules.nonce) + 1n, "the identity's number right after the rules'");
  const policy = rules.template.policy;
  assert.equal(WL.signupCodeOf(policy, h.a), lc(API.codeSigner(RAW).keyAddress), "the rules name the code that co-signed the identity");
  assert.deepEqual(h.first.requests[1].cosigners.map((x) => x.signer), [lc(API.codeSigner(RAW).keyAddress)], "the identity's co-signer");
  assert.equal(mem.identity, firstIdentity, "the wallet's identity is the waiting one's");
  assert.equal(h.S.wl.flow.su, null);
  assert.equal(h.S.wl.mem.pending, null, "done: null, so the stored copy and the node drop it too");
  look(h.S, () => ({ status: "in_block" }));
  rulesRead(h.S, h.a, policy);
  assert.match(words(h.S), DONE);
});

test("must fail on 0.31.1: only this browser's own records and the node's answers about them make a gap; a planted read makes none", async () => {
  // the real gap, for contrast
  const g = await signedUpWithGap(9306n);
  gapAnswers(g);
  assert.ok(words(g.S).includes("Your identity is waiting for your wallet's rules"));
  // the node says the identity is in its pool, but the rules aren't gone by
  // their own txId yet (inside SENT_GONE_MS): no gap
  const h = await signedUpWithGap(9307n);
  look(h.S, (id) => (id === h.idTx ? { status: "pending" } : null));
  assert.equal(record(h, "rules").state, "sent");
  assert.ok(!words(h.S).includes("Your identity is waiting for your wallet's rules"));
  // the node holds the rules after all: no gap
  const j = await signedUpWithGap(9308n);
  at(NOW + WL.SENT_GONE_MS + 1000, () => look(j.S, () => ({ status: "pending" })));
  assert.equal(record(j, "rules").state, "sent");
  assert.ok(!words(j.S).includes("Your identity is waiting for your wallet's rules"));
  // records without their numbers (an older page's): no gap, so no resend,
  // and no new code while that identity is out either
  const k = await signedUpWithGap(9309n);
  const wl = API.walletOf(k.S.wl.mem, k.a);
  k.S.wl.mem = API.upsertWallet(k.S.wl.mem, { ...wl, activity: wl.activity.map(({ nonce, until, unsigned, signatures, template, ...rest }) => rest) });
  gapAnswers(k);
  assert.ok(!words(k.S).includes("Your identity is waiting for your wallet's rules"));
  assert.ok(!buttons(k.S).includes("Finish setting up"), "no resend from a read, and no new code with that identity out");
  // the identity's window over: no gap either
  const m = await signedUpWithGap(9310n);
  at(record(m, "identity").until + 1, () => {
    look(m.S, (id) => (id === m.rulesTx ? null : id === m.idTx ? { status: "pending" } : null));
    assert.ok(!words(m.S).includes("Your identity is waiting for your wallet's rules"));
  });
});

test("must fail on 0.31.1: no new code while that try's identity is still out; finishing starts fresh once the node no longer has it", async () => {
  const g = await signedUpWithGap(9311n);
  // past the identity's window, the node still holding it: no new code yet
  const end = record(g, "identity").until;
  at(end + 1000, () => look(g.S, (id) => (id === g.idTx ? { status: "pending" } : null)));
  at(end + 1000, () => {
    const t = words(g.S);
    // past its end: no time already gone, whatever the validator answered
    assert.ok(t.includes(Wd.SIGNUP.identityOutUnheard), t);
    assert.ok(!t.includes(Wd.when(end)), t);
    assert.ok(!buttons(g.S).includes("Finish setting up"));
    assert.ok(!t.includes(Wd.SIGNUP.notInPlace), "the identity's words say what comes next");
  });
  // the node no longer has it, past its own window: finishing starts with a new code
  at(end + 1000, () => look(g.S, () => null));
  assert.equal(record(g, "identity").state, "gone");
  const was = Date.now;
  Date.now = () => end + 1000;
  try {
    press(WL.walletPage(g.S, A), "Finish setting up");
    await settle();
  } finally { Date.now = was; }
  assert.equal(g.S.wl.flow.su.step, 4, "a new recovery code");
  // a sign-up left open (pending) takes the same way: Finish it waits while
  // that identity is out
  const h = await signedUpWithGap(9312n);
  h.S.wl.mem = { ...h.S.wl.mem, pending: { address: h.a, startedMs: NOW } };
  look(h.S, () => ({ status: "pending" }));
  press(WL.walletPage(h.S, A), "Finish it");
  await settle();
  assert.match(h.S.wl.msg[1], /^Your identity from that try can still go through on the 6529 network\./);
  assert.ok(!h.S.wl.flow.su || h.S.wl.flow.su.step !== 4, "no new code");
});

test("must fail on 0.31.1: an identity this node no longer has can still go through elsewhere: no new code until its own window ends", async () => {
  const g = await signedUpWithGap(9313n);
  const end = record(g, "identity").until;
  // this node lost both (404 past SENT_GONE_MS), well inside the identity's window
  at(NOW + WL.SENT_GONE_MS + 1000, () => look(g.S, () => null));
  assert.deepEqual([record(g, "rules").state, record(g, "identity").state], ["gone", "gone"]);
  let t = words(g.S);
  assert.ok(t.includes(`Your identity from that try can still go through on the 6529 network. You can finish setting up once it does, or once it lapses after ${Wd.when(end)}.`), t);
  assert.ok(!buttons(g.S).includes("Finish setting up"), "no new code while it can still go through");
  // a sign-up left open: Finish it waits the same way
  g.S.wl.mem = { ...g.S.wl.mem, pending: { address: g.a, startedMs: NOW } };
  press(WL.walletPage(g.S, A), "Finish it");
  await settle();
  assert.match(g.S.wl.msg[1], /^Your identity from that try can still go through on the 6529 network\./);
  assert.ok(!g.S.wl.flow.su || g.S.wl.flow.su.step !== 4, "no new code");
  // past its own window: the fresh path opens
  delete g.S.wl.mem.pending;
  g.S.wl.flow.su = null;
  g.S.wl.msg = null;
  const was = Date.now;
  Date.now = () => end + 1;
  try {
    t = words(g.S);
    assert.ok(!t.includes("can still go through"), t);
    press(WL.walletPage(g.S, A), "Finish setting up");
    await settle();
  } finally { Date.now = was; }
  assert.equal(g.S.wl.flow.su.step, 4, "a new recovery code");
  // a record from before the page kept its window: "about" the time, an hour
  // and ten minutes after it was sent
  const rec = { kind: "identity", txId: "0x" + "ab".repeat(32), state: "gone", sentAt: NOW, at: NOW };
  assert.equal(Wd.SIGNUP.identityOut("then", true), "Your identity from that try can still go through on the 6529 network. You can finish setting up once it does, or once it lapses after about then.");
  void rec;
});

test("an hour on, this node has neither the rules nor the identity, which can still go through: its words once, with about, and nothing says to finish setting up", async () => {
  const g = await signedUpWithGap(9320n);
  // records from before the page kept their windows: the identity's end is
  // "about" an hour and ten minutes after it was sent
  const wl = API.walletOf(g.S.wl.mem, g.a);
  g.S.wl.mem = API.upsertWallet(g.S.wl.mem, { ...wl, activity: wl.activity.map(({ until, ...rest }) => rest) });
  const HOUR = NOW + 3_600_000;
  // the node answers 404 for both, an hour on: inside the identity's window
  at(HOUR, () => look(g.S, () => null));
  assert.deepEqual([record(g, "rules").state, record(g, "identity").state], ["gone", "gone"]);
  const ow = Wd.SIGNUP.identityOut(Wd.when(record(g, "identity").sentAt + API.DRAFT_VALID_MS + 600_000), true);
  at(HOUR, () => {
    const t = words(g.S);
    assert.ok(!t.includes("Finish setting up your wallet."), t);
    assert.ok(!buttons(g.S).includes("Finish setting up"), "no Finish while it can still go through");
    assert.equal(t.split(ow).length - 1, 1, `its words once: ${t}`);
    assert.match(ow, /lapses after about /);
    assert.ok(!t.includes("Your identity didn't reach a block"), "never gone and still able to go through at once");
    // the rules, which that identity waits for, haven't reached a block yet:
    // said once, not again as the message the change of state left
    const rules = "Your wallet's rules haven't reached a block.";
    assert.equal(t.split(rules).length - 1, 1, `once: ${t}`);
    assert.ok(!t.includes("the 6529 network no longer has it"), t);
    assert.ok(!(g.S.wl.msg && /Finish setting up your wallet\./.test(g.S.wl.msg[1])), String(g.S.wl.msg));
  });
  // a sign-up left open: Finish it says the same words, and the page shows them once
  g.S.wl.mem = { ...g.S.wl.mem, pending: { address: g.a, startedMs: NOW } };
  const was = Date.now;
  Date.now = () => HOUR;
  try {
    press(WL.walletPage(g.S, A), "Finish it");
    await settle();
    assert.equal(g.S.wl.msg[1], ow);
    delete g.S.wl.mem.pending;
    const t = words(g.S);
    assert.equal(t.split(ow).length - 1, 1, `once, not again as the message: ${t}`);
    assert.ok(!t.includes("Finish setting up your wallet."), t);
  } finally { Date.now = was; }
  // the activity list says the same of each, with no step to take
  at(HOUR, () => {
    g.S.path = "/wallet/activity";
    const t = words(g.S);
    g.S.path = "/wallet";
    assert.ok(t.includes("Your wallet's rules haven't reached a block."), t);
    assert.ok(t.includes(ow), t);
    assert.ok(!t.includes("Finish setting up your wallet."), t);
  });
});

test("a message left from while the identity was out says what that record's line says now, once the identity's end has passed", async () => {
  const g = await signedUpWithGap(9322n);
  const wl = API.walletOf(g.S.wl.mem, g.a);
  g.S.wl.mem = API.upsertWallet(g.S.wl.mem, { ...wl, activity: wl.activity.map(({ until, ...rest }) => rest) });
  // an hour on, both answered 404: the rules haven't reached a block, the identity is out
  at(NOW + 3_600_000, () => look(g.S, () => null));
  assert.equal(g.S.wl.msg[1], "Your wallet's rules haven't reached a block.");
  // past the identity's end, nothing heard since: the rules' line says they
  // didn't, with the step, once; the old message's words don't stay above it
  const end = record(g, "identity").sentAt + API.DRAFT_VALID_MS + 600_000;
  at(end + 60_000, () => {
    const t = words(g.S);
    assert.ok(!t.includes("haven't reached a block"), t);
    const line = "Your wallet's rules didn't reach a block: the 6529 network no longer has it. Finish setting up your wallet.";
    assert.equal(t.split(line).length - 1, 1, `once: ${t}`);
    assert.ok(buttons(g.S).includes("Finish setting up"));
  });
});

test("past the identity's end with no answer about it from the validator: its words name no time already gone", async () => {
  const g = await signedUpWithGap(9321n);
  const end = record(g, "identity").until;
  // the node no longer has the rules; about the identity, no answer ever
  at(NOW + WL.SENT_GONE_MS + 1000, () => WL.walletReads(g.S, (key, path, ttl, ok, bad) => { if (path.endsWith(`/tx/${g.rulesTx}`)) bad({ status: 404 }); }));
  assert.deepEqual([record(g, "rules").state, record(g, "identity").state], ["gone", "sent"]);
  // inside its window: when it lapses
  at(end - 60_000, () => assert.ok(words(g.S).includes(Wd.SIGNUP.identityOut(Wd.when(end))), words(g.S)));
  // past it, still unanswered: no time already gone, no Finish
  at(end + 60_000, () => {
    const t = words(g.S);
    assert.ok(t.includes(Wd.SIGNUP.identityOutUnheard), t);
    assert.ok(!t.includes(Wd.when(end)), "no time already gone");
    assert.ok(!t.includes("Finish setting up your wallet."), t);
    assert.ok(!buttons(g.S).includes("Finish setting up"));
  });
  // the validator's answers, even one that fails, don't bring back a time
  // already gone: an error is no answer about the identity
  at(end + 60_000, () => WL.walletReads(g.S, (key, path, ttl, ok, bad) => { if (path.endsWith(`/tx/${g.idTx}`)) bad({ status: 503 }); }));
  at(end + 60_000, () => {
    const t = words(g.S);
    assert.ok(t.includes(Wd.SIGNUP.identityOutUnheard), t);
    assert.ok(!t.includes(Wd.when(end)), t);
  });
  at(end + 60_000, () => look(g.S, (id) => (id === g.idTx ? { status: "pending" } : null)));
  at(end + 60_000, () => assert.ok(words(g.S).includes(Wd.SIGNUP.identityOutUnheard) && !words(g.S).includes(Wd.when(end)), words(g.S)));
});

test("the gap's words are plain", () => {
  for (const t of [Wd.SIGNUP.gapIdentity, Wd.SIGNUP.resent, Wd.SIGNUP.gapPaper("Thu 3 Dec, 13:00"), Wd.SIGNUP.identityOut("Thu 3 Dec, 13:00"), Wd.SIGNUP.identityOutUnheard, Wd.SIGNUP.cantResend]) {
    assert.doesNotMatch(t, /pending|nonce|principal|batch|draft|lane|signature|gap|mempool|pool/i, t);
    assert.match(t, /finish setting up|sent again|that try|this app/, t);
  }
});

test("the rules sent again stay sent in this browser's storage: a reload reads them sent and finds no gap, and a tab's older copy can't put them back to gone", async () => {
  const g = await signedUpWithGap(9311n);
  gapAnswers(g);
  assert.equal(record(g, "rules").state, "gone");
  const storedRules = () => (API.walletOf(API.ownMemory(), g.a).activity || []).find((x) => x.kind === "rules");
  assert.equal(storedRules().state, "gone");
  // a tab opened while they were gone keeps its copy
  const older = JSON.parse(JSON.stringify(API.ownMemory()));
  // a minute later, finish setting up sends them again
  const later = NOW + WL.SENT_GONE_MS + 60_000;
  const was = Date.now;
  Date.now = () => later;
  try {
    press(WL.walletPage(g.S, A), "Finish setting up");
    await settle();
    assert.equal(record(g, "rules").state, "sent");
    assert.equal(storedRules().state, "sent", "stored as sent");
    // a reload: a new tab from this browser's storage, the identity still in the pool
    const R = { path: "/wallet", chain: CHAIN, session: {}, now: () => later / 1000 };
    WL.resetWallet(R);
    WL.walletPage(R, A);
    R.wl.reads[g.a] = { known: true, balance: ONE.toString(), policy: null, lock: null, pending: null };
    const mine = (API.walletOf(R.wl.mem, g.a).activity || []).find((x) => x.kind === "rules");
    assert.equal(mine.state, "sent", "the reload reads them sent");
    look(R, (id) => (id === g.idTx ? { status: "pending" } : null));
    assert.equal(WL.signupGap(R, API.walletOf(R.wl.mem, g.a), later), null, "no gap: the rules are out again");
    assert.doesNotMatch(words(R), /didn't go out/);
    // the older tab saves its copy: the rules stay sent
    await API.saveMemory(null, older);
    assert.equal(storedRules().state, "sent", "an older copy can't put gone back");
  } finally { Date.now = was; }
});

test("merging two tabs' copies: a record sent again wins over its gone copy only when it was sent later, never a payment, and never over a settled, cancelled, refused or in-a-block copy", () => {
  const a = "0x" + "a1".repeat(20), tx = "0x" + "77".repeat(32);
  const pick = (mine, old) => API.mergeStored({ wallets: [{ address: a, activity: [mine] }] }, { wallets: [{ address: a, activity: [old] }] }).wallets[0].activity[0];
  const rec = (kind, state, sentAt, extra = {}) => ({ kind, txId: tx, at: NOW, state, sentAt, ...extra });
  // the rules sent again, either side of the merge
  assert.equal(pick(rec("rules", "sent", NOW + 2), rec("rules", "gone", NOW + 1)).state, "sent");
  assert.equal(pick(rec("rules", "gone", NOW + 1), rec("rules", "sent", NOW + 2)).state, "sent");
  // an older sent copy, from before it was gone: gone stays
  assert.equal(pick(rec("rules", "sent", NOW + 1), rec("rules", "gone", NOW + 1)).state, "gone");
  assert.equal(pick(rec("rules", "gone", NOW + 1), rec("rules", "sent", NOW)).state, "gone");
  // a payment keeps the plain order
  assert.equal(pick(rec("payment", "sent", NOW + 2), rec("payment", "gone", NOW + 1)).state, "gone");
  // settled, cancelled, refused or in a block stay ahead of a later sent
  for (const old of [rec("rules", "gone", NOW + 1, { settled: true }), rec("payment", "cancelled", NOW + 1), rec("rules", "failed", NOW + 1), rec("rules", "in", NOW + 1)]) {
    assert.deepEqual(pick(rec(old.kind, "sent", NOW + 5), old), old, `${old.kind} ${old.state}${old.settled ? " settled" : ""}`);
  }
});

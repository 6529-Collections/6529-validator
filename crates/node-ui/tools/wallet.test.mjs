// The 6529 wallet's screens and pipeline (DESIGN.md Part C): the words each
// state shows, the draft requests in the API's shapes, one passkey prompt
// for a batch with a software authenticator that signs as a browser does,
// the recovery code's signatures, the draft check, and the sign-up and home
// pages drawn on the test DOM.
//
//   node --test crates/node-ui/tools/wallet.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { useLanguage, language } from "../assets/language.js";
import { installDom, textOf, all } from "./dom.mjs";

installDom();
globalThis.location.hostname = "localhost";
globalThis.location.port = "3101";
globalThis.location.origin = "http://localhost:3101";
globalThis.location.hash = "";

const C = await import("../assets/p256.js");
const K = await import("../assets/passkey.js");
const R = await import("../assets/wallet-rules.js");
const Wd = await import("../assets/wallet-words.js");
const API = await import("../assets/wallet-api.js");
const WL = await import("../assets/wallet.js");
const { eip712Digest } = await import("../assets/chain.js");
const { honestDraft, ctx: draftCtx } = await import("./walletdraft.mjs");
// A draft as this page holds it once checked (wallet-api.js draft): the
// node's honest draft of `req`, through the page's own check. Only such a
// draft is ever signed (approveDrafts, idOf).
async function checkedDraft(req) {
  const before = globalThis.fetch;
  globalThis.fetch = async () => ({ ok: true, status: 200, json: async () => ({ data: honestDraft(req, {}, eip712Digest) }) });
  try { return await API.draft(req, draftCtx()); } finally { globalThis.fetch = before; }
}
// The at-sign test handles are built with (scripts/scrub_check.py).
const AT = "@";
// EIP-55's own example address, built from its parts (scripts/scrub_check.py).
const EIP55 = "0x" + "5290840009852788" + "6e0f7030069857d2e4169ee7";

const UTC = { utc: true };
const A0 = "0x" + "a1".repeat(20), B0 = "0x" + "b2".repeat(20), R0 = "0x" + "c3".repeat(20);
const T0 = Date.UTC(2026, 11, 3, 12, 0, 0);   // Thu 3 Dec 2026, 12:00 UTC

// ---------------------------------------------------------------- a software authenticator
// Signs as a browser's platform authenticator does, for rpId localhost on
// port 3101: authenticatorData, clientDataJSON with Chrome's crossOrigin
// member, a DER signature (here high or low s as it falls).
function authenticator(d, { rpId = "localhost", port = 3101, flags = K.UP | K.UV, tail = "}" } = {}) {
  const q = C.publicOf(d);
  const der = (r, s) => {
    const int = (n) => { let x = [...C.bytesOf(n)]; while (x.length > 1 && x[0] === 0) x.shift(); if (x[0] & 0x80) x.unshift(0); return [2, x.length, ...x]; };
    const body = [...int(r), ...int(s)];
    return Uint8Array.from([0x30, body.length, ...body]);
  };
  const calls = [];
  const get = async (o) => {
    calls.push(o);
    const ch = new Uint8Array(o.publicKey.challenge);
    const cd = new TextEncoder().encode(`{"type":"webauthn.get","challenge":"${K.b64url(ch)}","origin":"http://localhost:${port}","crossOrigin":false${tail}`);
    const ad = C.concat(C.sha256(new TextEncoder().encode(rpId)), [flags], [0, 0, 0, 7]);
    const { r, s } = C.signRaw(d, C.concat(ad, C.sha256(cd)));
    return { rawId: new Uint8Array([9, 9]).buffer, response: { authenticatorData: ad.buffer, clientDataJSON: cd.buffer, signature: der(r, s).buffer } };
  };
  const kd = K.keyDesc6(q, 1, rpId);
  return { q, get, calls, kept: { keyType: 6, credentialId: "0909", x: "0x" + q[0].toString(16), y: "0x" + q[1].toString(16), keyAddress: K.keyAddress(6, kd), rpId, label: "This computer" } };
}

// ---------------------------------------------------------------- words
test("the prompt line says what the prompt shows and what it doesn't", () => {
  assert.equal(Wd.promptLine("windows", "alice"), `Windows Hello will ask for your face, fingerprint or PIN. It shows 'localhost' and '${AT}alice - 6529 wallet', not this payment. What you approve is what this page says. Any program on this computer can ask this passkey to approve, and the prompt looks the same, so approve only what you started in this app.`);
  assert.match(Wd.promptLine("mac", "alice", "this change"), /^Touch ID will ask .* not this change\./);
});

test("sign-up's words are Part C's, word for word", () => {
  assert.equal(Wd.SIGNUP.intro, "Make a wallet this computer can approve for, with a recovery code you keep at home. About five minutes. You'll need a pen and paper, or a printer.");
  assert.equal(Wd.SIGNUP.start("windows"), "Make a wallet with Windows Hello");
  assert.equal(Wd.SIGNUP.start("mac"), "Make a wallet with Touch ID");
  assert.equal(Wd.SIGNUP.save("windows", "alice"), `Windows will ask to save a passkey. It shows 'localhost', which is this app, and '${AT}alice - 6529 wallet'.`);
  assert.equal(Wd.SIGNUP.approve(R.DEFAULT_LIMIT), "This computer pays up to 100 $fake6529 a day on its own. Anything more, and any change to your wallet, needs this computer and your recovery code. If you lose this computer, your recovery code alone can put a new one in place; that takes 7 days.");
  assert.equal(Wd.SIGNUP.contactCard(R.DEFAULT_LIMIT), "Add a recovery contact before you hold more than 100 $fake6529. Until you do: if someone takes your recovery code, they could take this wallet; you'd see it in the app and could stop the first attempt from this computer, but not a second one, and if you lose the code, you can't change anything.");
  assert.equal(Wd.FIRST_FEE, "Your wallet needs about 0.01 $fake6529 for its first fees. Send some from a wallet you have, or ask someone to send it to the address below. No one to ask? Your passkey is saved. Come back when someone can send you a little $fake6529; the wallet waits for you.");
  assert.doesNotMatch(Wd.FIRST_FEE, /\bwave\b|Sat|Saturday|sponsor/, "no wave, no promised day (R2)");
  assert.equal(Wd.SIGNUP.opensOnArrival, "Approve opens once it arrives.");
  assert.equal(Wd.FLAGS.sponsoredFees, false, "no sponsored fees before rule version 11");
  for (const t of [...Object.values(Wd.SIGNUP).filter((x) => typeof x === "string"), ...Wd.SIGNUP.codeBullets]) {
    assert.doesNotMatch(t, /faucet|seed phrase|nonce|key type|policy|principal|co-signer/i, t);
  }
});

const memOf = (o = {}) => ({ address: A0, handle: "alice", signers: [{ keyType: 6, keyAddress: A0, label: "This computer" }, { keyType: 5, keyAddress: B0, label: "Recovery code" }, ...(o.contact ? [{ keyType: 6, keyAddress: R0, label: "Ben", contact: true }] : [])], codeCheckedMs: T0, ...o });
const readOf = (o = {}) => ({
  known: true, balance: (142n * R.BASE).toString(),
  policy: o.contact === false ? R.twoSignerPolicy([A0], B0) : R.defaultPolicy([A0], B0, R0),
  lock: null, pending: null, everyday: { used: (40n * R.BASE).toString(), atMs: T0 }, ...o,
});

test("translated button labels keep every wallet action and signer address", async () => {
  const read = (path) => JSON.parse(readFileSync(new URL(".." + path, import.meta.url), "utf8"));
  const choices = (contact) => {
    const m = Wd.homeModel(readOf({ contact }), memOf({ contact }), T0, UTC);
    return m.cards.map(({ key, address, action, actions }) => ({ key, address, action, actions }));
  };
  const two = choices(false);
  const three = choices(true);
  assert.ok(two.some((item) => item.actions?.includes("Add a recovery contact")));
  assert.ok(three.some((item) => item.actions?.includes("Replace a signer")));
  try {
    for (const tag of ["ar", "eu-ES", "ja-JP", "pl-PL"]) {
      await useLanguage(tag, [], read);
      assert.equal(language().locale, tag);
      assert.deepEqual(choices(false), two);
      assert.deepEqual(choices(true), three);
    }
  } finally {
    await useLanguage("en-US", [], read);
  }
});

test("the home page with three signers: who can move the money, in names", () => {
  const m = Wd.homeModel(readOf(), memOf({ contact: true }), T0, UTC);
  assert.equal(m.headline, "Your 6529 wallet");
  assert.equal(m.line, "This computer pays up to 100 a day. Anything more needs this computer and your recovery code.");
  assert.deepEqual(m.nodes.map((n) => [n.name, n.caption]), [["This computer", "pays every day"], ["Recovery code", "at home"], ["Ben", "recovery contact"]]);
  assert.equal(m.ringWords, "60 left of 100. Refills over 24 hours; full again at 21:36.");
  const who = m.cards.find((c) => c.key === "who");
  assert.equal(who.words, "This computer alone: up to 100 a day. This computer with your recovery code: anything. Ben alone: never. Ben with your recovery code: could take over in 2 days.");
  assert.equal(m.cards.find((c) => c.key === "limit").words, "100 a day. 60 left now; it refills over 24 hours.");
  assert.ok(!m.cards.some((c) => c.key === "contact"));
  assert.ok(!m.cards.some((c) => c.key === "check"), "the code was checked today");
  assert.doesNotMatch(JSON.stringify(m, (_k, v) => (typeof v === "bigint" ? v.toString() : v)), /0x[0-9a-f]{4}…|\.\.\./, "never a shortened address");
});

test("two signers: the contact card says what's at stake; the code check comes after 90 days", () => {
  const m = Wd.homeModel(readOf({ contact: false }), memOf({ codeCheckedMs: T0 - 91 * R.DAY_MS }), T0, UTC);
  assert.ok(m.nodes.some((n) => n.empty && n.name === "Add a recovery contact"));
  assert.equal(m.cards.find((c) => c.key === "contact").words, Wd.SIGNUP.contactCard(R.DEFAULT_LIMIT));
  assert.equal(m.cards.find((c) => c.key === "check").words, "Check your recovery code still works.");
  assert.equal(m.cards.find((c) => c.key === "who").words, "This computer alone: up to 100 a day. This computer with your recovery code: anything.");
});

test("locked by one signer: the date it ends, and who can unlock sooner", () => {
  const lock = { locker: R0, confirmed: 0, sinceMs: T0, lapseAtMs: T0 + R.LOCK_MS };
  const m = Wd.homeModel(readOf({ lock }), memOf({ contact: true }), T0 + 1000, UTC);
  assert.ok(m.locked);
  assert.equal(m.cards.find((c) => c.key === "lock").words, "Locked until Thu 10 Dec, 12:00. If a recovery is waiting then, it stays locked until the recovery is done. This computer and your recovery code can unlock it sooner.");
  assert.ok(m.nodes[0].locked);
  const later = Wd.homeModel(readOf({ lock }), memOf({ contact: true }), T0 + R.LOCK_MS + 1, UTC);
  assert.ok(!later.locked, "a single signer's lock ends by itself");
});

test("a waiting change says when, and who can stop it", () => {
  const pending = { kind: "weakening", words: "Ben becomes a signer", appliesAtMs: Date.UTC(2026, 11, 5, 15, 0) };
  const m = Wd.homeModel(readOf({ pending }), memOf({ contact: true }), T0, UTC);
  const c = m.cards[0];
  assert.equal(c.key, "waiting");
  assert.equal(c.words, "Ben becomes a signer Sat 5 Dec, 15:00, unless it's stopped.");
  assert.equal(c.stop, "Your recovery code alone can stop this, or this computer with Ben. This computer alone can't, so a stolen computer can't block your recovery.");
  assert.equal(Wd.stopWords(false), "This computer and your recovery code together can stop this.");
});

test("paying: within what is left, and more than is left in Part C's order", () => {
  assert.deepEqual(Wd.payReview({ amount: 20n * R.BASE, to: `${AT}carol`, fee: 34n * 10n ** 14n, left: 60n * R.BASE }),
    [`Pay 20 $fake6529 to ${AT}carol.`, "Fee at most 0.0034 $fake6529, paid from your wallet.", "This computer approves this alone. You'll have 40 left today."]);
  assert.equal(Wd.payReview({ amount: 1n, to: "x", fee: 34n * 10n ** 14n + 1n, left: 2n })[1], "Fee at most 0.0035 $fake6529, paid from your wallet.", "a fee limit is rounded up");
  const bucket = { dailyLimit: 100n * R.BASE, used: 60n * R.BASE, atMs: T0 };
  const o = Wd.overLimit({ amount: 60n * R.BASE, bucket, now: T0, backup: { isCode: true }, contactName: "Ben", o: UTC });
  assert.equal(o.lead, "You have 40 left today. This payment is 60.");
  assert.deepEqual(o.choices.map((c) => c.key), ["later", "backup"]);
  assert.equal(o.choices[0].label, "Pay at 16:48 with just this computer");
  assert.equal(o.choices[0].words, "Your 6529 app sends this at 16:48 while this computer is on.");
  assert.equal(o.choices[1].label, "Use your recovery code");
  assert.equal(o.contact, "Ben can't approve payments.");
  const big = Wd.overLimit({ amount: 200n * R.BASE, bucket, now: T0, backup: { isCode: false, name: "your security key" }, o: UTC });
  assert.deepEqual(big.choices.map((c) => c.label), ["Raise your daily limit (takes 2 days)", "Use your security key"]);
});

test("a recovery contact's words on both sides", () => {
  assert.equal(Wd.contactAsk("Ben"), "Ben can't pay from your wallet. With your recovery code, Ben could replace this computer and take over in 2 days. Pick someone who doesn't live with you, and keep the code where they can't reach it.");
  assert.match(Wd.contactInvite(`${AT}alice`), /^\x40alice asks you to be a recovery contact for their wallet\. You can't pay from their wallet\./);
  assert.doesNotMatch(Wd.contactInvite(`${AT}alice`) + Wd.contactSurprise(`${AT}alice`), new RegExp("\b(her|she|him|he)\b"));
  assert.match(Wd.contactInvite(`${AT}alice`), /Never ask for or keep \x40alice's recovery code\.$/);
  assert.equal(Wd.addSignerReview("Ben", Date.UTC(2026, 11, 5, 15, 0), UTC), "Ben becomes a signer on Sat 5 Dec, 15:00, unless it's stopped. Why the wait: a new signer could later help take over your wallet, so you get 2 days to notice and stop it with your recovery code.");
});

test("records: one plain line per change, kinds on the explorer", () => {
  assert.equal(Wd.recordWords({ kind: "rules", limit: R.DEFAULT_LIMIT }), "Wallet protected. This computer pays up to 100 a day; your recovery code approves the rest.");
  assert.equal(Wd.recordWords({ kind: "rules", limit: R.DEFAULT_LIMIT }, { explorer: true }), "Wallet rules set: an everyday signer up to 100 a day, and a backup");
  assert.equal(Wd.recordWords({ kind: "payment", amount: 60n * R.BASE, to: `${AT}carol`, fee: 34n * 10n ** 14n }), `Paid 60 $fake6529 to ${AT}carol. Fee 0.0034 $fake6529.`);
  assert.equal(Wd.recordWords({ kind: "lock", by: "Ben", lapseAtMs: Date.UTC(2026, 11, 14, 19, 0) }, UTC), "Locked by Ben until Mon 14 Dec, 19:00 (longer if a recovery is waiting then).");
  assert.equal(Wd.recordWords({ kind: "welcome", amount: 5n * R.BASE }), "Welcome gift: 5 $fake6529.");
  const mem = memOf();
  assert.equal(Wd.approvedWith([{ keyType: 6, keyAddress: A0 }, { keyType: 5, keyAddress: B0 }], mem), "Approved with this computer's passkey and your recovery code");
  assert.equal(Wd.approvedWith([{ keyType: 6, keyAddress: A0, rpId: "localhost" }, { keyType: 5 }], {}, { explorer: true }), "Approved with a computer's passkey and a recovery code");
});

test("public approvals never attribute another client's passkey to a particular website", () => {
  for (const rpId of ["wallet.example", "other.example", undefined]) {
    const approval = [{ keyType: 6, keyAddress: A0, rpId }];
    assert.equal(Wd.approvedWith(approval, memOf(), { explorer: true }), "Approved with a passkey");
  }
});

test("local recovery guidance needs no website", () => {
  assert.match(Wd.SIGNUP.codeBullets.join(" "), /Enter it only in the 6529 app/);
  const unknown = memOf({ signers: [{ keyType: 6, keyAddress: A0, label: "This computer" }] });
  const card = Wd.homeModel(readOf(), unknown, T0, UTC).cards.find((c) => c.key === "works");
  assert.equal(card.words, "Add a recovery code so you can get back in from another computer.");
});

test("addresses are shown whole, in groups of four", () => {
  assert.equal(Wd.grouped("0x" + "ab".repeat(20)), "0x abab abab abab abab abab abab abab abab abab abab");
});

// ---------------------------------------------------------------- the pipeline
test("draft requests in the API's shapes: W as signer, the member, proof sizes, ascending co-signers", () => {
  const P = { keyType: 6, keyAddress: A0, rpId: "localhost" };
  const code = { keyType: 5, keyAddress: B0 };
  const r = API.draftRequest({ op: API.OP.POLICY_SET, opVersion: 2, wallet: A0, signer: P, newSigners: [code], batch: 3, body: { x: 1 } });
  assert.equal(r.signer, A0);
  assert.equal(r.member, undefined, "entry 0 is W's own key");
  assert.equal(r.keyType, 6);
  assert.equal(r.proofBytes, 4 + 44 + 1 + 4 + 1 + 2 + 4 + 96 + 4 + 160);
  assert.deepEqual(r.newSigners, [{ signer: B0, keyType: 5, proofBytes: 33 }]);
  const s = API.draftRequest({ op: API.OP.POLICY_CANCEL, wallet: A0, signer: code, cosigners: [{ keyType: 6, keyAddress: R0, rpId: "localhost" }, { keyType: 1, keyAddress: "0x" + "01".repeat(20) }], body: {} });
  assert.equal(s.member, B0);
  assert.deepEqual(s.cosigners.map((x) => x.signer), ["0x" + "01".repeat(20), R0]);
});

test("one prompt approves a batch; every signature is checked as the chain checks it", async () => {
  const au = authenticator(12345678901234567890n);
  const ids = ["0x" + "33".repeat(32), "0x" + "11".repeat(32), "0x" + "22".repeat(32)];
  const out = await K.approve(API.passkeyOf(au.kept), ids, { port: 3101, get: au.get });
  assert.equal(au.calls.length, 1, "one prompt");
  assert.equal(au.calls[0].publicKey.userVerification, "required");
  assert.equal(au.calls[0].publicKey.rpId, "localhost");
  assert.deepEqual(out.map((x) => x.txId), ids, "in the order asked");
  for (const x of out) assert.equal(K.verify6(C.fromHex(x.txId), C.fromHex(x.sig), C.fromHex(x.proof)).keyAddress, au.kept.keyAddress);
});

test("approveDrafts: the passkey's one prompt and the code's signatures, in the chain's entry order", async () => {
  const au = authenticator(987654321n);
  const raw = Uint8Array.from({ length: 16 }, (_, i) => i + 1);
  const code = API.codeSigner(raw);
  const P = { ...API.passkeySigner(au.kept) };
  const lock = (action, nonce) => API.draftRequest({ op: API.OP.WALLET_LOCK, wallet: A0, signer: P, cosigners: [code], lane: API.LANE.SAFETY, nonce, body: { action } });
  const ds = [await checkedDraft(lock(1, "4")), await checkedDraft(lock(2, "5"))];
  assert.notEqual(ds[0].txId, ds[1].txId);
  const plans = [{ signer: P, newSigners: [code] }, { signer: P, cosigners: [code] }];
  const sigs = await API.approveDrafts(ds, plans, { port: 3101, get: au.get });
  assert.equal(au.calls.length, 1);
  assert.deepEqual(sigs.map((l) => l.map((e) => [e.role, e.keyType])), [[[0, 6], [6, 5]], [[0, 6], [2, 5]]], "NEW_SIGNER is role 6");
  for (let i = 0; i < 2; i++) {
    assert.equal(K.verify6(C.fromHex(ds[i].txId), C.fromHex(sigs[i][0].sig), C.fromHex(sigs[i][0].proof)).keyAddress, au.kept.keyAddress);
    assert.equal(K.verify5(C.fromHex(ds[i].txId), C.fromHex(sigs[i][1].sig), C.fromHex(sigs[i][1].proof)), code.keyAddress);
  }
  code.code.forget();
});

test("an assertion from another site's passkey, or without user verification, never leaves the page", async () => {
  const other = authenticator(5555n, { rpId: "example.com" });
  const mine = { ...API.passkeyOf(other.kept), rpId: "localhost" };
  await assert.rejects(K.approve(mine, ["0x" + "44".repeat(32)], { port: 3101, get: other.get }), (e) => e.words === K.BROWSER_WORDS);
  const noUv = authenticator(6666n, { flags: K.UP });
  await assert.rejects(K.approve(API.passkeyOf(noUv.kept), ["0x" + "44".repeat(32)], { port: 3101, get: noUv.get }), (e) => e.code === "0x0211");
  const cancelled = { ...API.passkeyOf(noUv.kept) };
  await assert.rejects(K.approve(cancelled, ["0x" + "44".repeat(32)], { port: 3101, get: async () => { throw Object.assign(new Error("no"), { name: "NotAllowedError" }); } }), (e) => e.kind === "cancelled");
  assert.equal(API.refusalWords({ kind: "cancelled" }), "Not approved. Nothing was sent and nothing was charged.");
});

test("checkDraft: the id is the typed data's digest, and every field asked for is there (walletdraft311.test.mjs has the rest)", () => {
  const req = API.draftRequest({ op: API.OP.WALLET_LOCK, wallet: A0, signer: { keyType: 6, keyAddress: A0 }, lane: API.LANE.SAFETY, body: { action: 1 } });
  const d = honestDraft(req, {}, eip712Digest);
  assert.deepEqual(API.checkDraft(honestDraft({ ...req, nonceLane: 0 }, {}, eip712Digest), { ...req, nonceLane: 0 }, draftCtx()), ["it would wait in another line than this kind of change uses"], "a lock on the everyday lane");
  assert.deepEqual(API.checkDraft(d, req, draftCtx()), []);
  assert.deepEqual(API.checkDraft(d, { ...req, body: { action: 2 } }, draftCtx()), ["it isn't the lock or unlock you asked for"]);
  assert.deepEqual(API.checkDraft({ ...d, txId: "0x" + "00".repeat(32) }, req, draftCtx()), ["what you would approve isn't this change"]);
  assert.deepEqual(API.checkDraft(d, { ...req, signer: B0 }, draftCtx()), ["it acts for another wallet"]);
});

test(`sign-up's two transactions: the rules, then the identity; never an ${AT}name claim a new wallet can't win`, async () => {
  const pk = { keyAddress: A0, rpId: "localhost" };
  const code = { keyType: 5, keyAddress: B0 };
  const plan = WL.signupPlan({ pk, code, policy: R.twoSignerPolicy([A0], B0) });
  // the claim of money sent before the wallet signed is newcomerclaim.test.mjs's; with none waiting there is none
  assert.deepEqual(Object.keys(plan), ["batch", "claim", "rules", "rulesAt", "identity"], "no HANDLE_CLAIM: from rule version 8 it fails with 0x2132 and is charged");
  assert.equal(plan.claim, null);
  assert.equal(plan.batch, 2);
  assert.equal(plan.rules.req.opType, API.OP.POLICY_SET);
  assert.equal(plan.rules.req.opVersion, 2);
  assert.deepEqual(plan.rules.req.newSigners.map((x) => x.signer), [B0]);
  assert.equal(plan.rules.req.proofBytes, API.proofBytesOf({ keyType: 6, rpId: "localhost" }, 2), "one prompt for the two");
  const id = plan.identity("1");
  assert.equal(id.req.opType, API.OP.IDENTITY_CREATE);
  assert.equal(id.req.nonce, "1");
  assert.deepEqual(id.req.body, { legacyId: null, handle: "", profileDocCid: "0x" }, "an identity without a handle");
  assert.deepEqual(id.req.cosigners.map((x) => x.signer), [B0]);
  const { readFileSync } = await import("node:fs");
  assert.doesNotMatch(readFileSync(new URL("../assets/wallet.js", import.meta.url), "utf8"), /OP\.HANDLE_CLAIM/, `the wallet's screens send no ${AT}name claim`);
  assert.ok(WL.handleOk("alice") && !WL.handleOk("al") && !WL.handleOk("Alice!"));
});

test(`when an ${AT}name becomes possible: the figures are the node's rules, never the page's`, () => {
  const a = Wd.nameLimitWords({ minTdh: "1000", seasonDays: 30, claimWaitDays: 30, shortNamesOpen: false, minLength: 5 });
  assert.equal(a, `Your wallet starts without an ${AT}name. You need 1,000 eligible TDH for a name. You earn TDH by holding 6529 art. A newly linked wallet counts after 30 daily TDH updates. People can pay you now with a payment request or your wallet's address.`);
  assert.doesNotMatch(a, /kept for|held for/);
  const b = Wd.nameLimitWords({ minTdh: "2500", seasonDays: 45, claimWaitDays: 10, shortNamesOpen: true, minLength: 3 });
  assert.match(b, /You need 2,500 eligible TDH for a name\./);
  assert.match(b, /A newly linked wallet counts after 45 daily TDH updates\./);
  assert.match(b, /People can pay you now with a payment request or your wallet's address\./);
  assert.notEqual(a, b, "other rules, other words");
  assert.match(Wd.nameLimitWords({ minTdh: 1234567, seasonDays: 1 }), /1,234,567 eligible TDH for a name\. You earn TDH by holding 6529 art\. A newly linked wallet counts after 1 daily TDH update\./);
  for (const none of [undefined, null, {}, { minTdh: "1000" }, { seasonDays: 30 }, { minTdh: "x", seasonDays: 30 }, { minTdh: "1000", seasonDays: 0 }]) {
    assert.equal(Wd.nameLimitWords(none), `A new wallet starts without an ${AT}name. People pay you with a payment request or your wallet's address.`, JSON.stringify(none));
  }
  assert.doesNotMatch(String(Wd.nameLimitWords) + Wd.SIGNUP.nameLater, /1,?000|\b30\b/, "no figure of its own");
  assert.equal(Wd.recordWords({ kind: "identity", handle: null }), "Your wallet is ready. Your picture and bio go on your identity.");
  assert.equal(Wd.recordWords({ kind: "identity", handle: "alice" }), `${AT}alice is yours.`);
  // the passkey's name (S4), and the save step says it
  assert.equal(Wd.walletPasskeyName(Date.UTC(2026, 11, 3, 12), UTC), "6529 wallet, made 3 Dec 2026");
  assert.equal(Wd.SIGNUP.save("windows", null, "6529 wallet, made 3 Dec 2026"), "Windows will ask to save a passkey. It shows 'localhost', which is this app, and '6529 wallet, made 3 Dec 2026'.");
  assert.equal(API.passkeyNameOf({ signers: [{ keyType: 6, label: "This computer", userName: "6529 wallet, made 3 Dec 2026" }] }), "6529 wallet, made 3 Dec 2026");
  // the home page's no-@name cards (S2, E3), the figures from the read
  const nn = { ...memOf(), handle: null };
  const S = { path: "/wallet", chain: { currency: { asset_id: "0x" + "0".repeat(64) } }, session: { wallets: { wallets: [nn] } } };
  WL.resetWallet(S);
  WL.walletPage(S, AA);
  S.wl.reads[A0] = readOf();
  S.wl.hr = { minTdh: "2500", seasonDays: 45, claimWaitDays: 10, shortNamesOpen: true, minLength: 3 };
  const v = WL.walletPage(S, AA);
  const t = textOf(v.main);
  assert.ok(t.includes(`No ${AT}name yet ` + b), t);
  assert.ok(t.includes(`Your wallet's address ${Wd.groupedCase(A0)} Copy ${Wd.WRONG_NETWORK} Send a payment request: it carries your address, so no one has to type it. Ask for $fake6529`), t);
  assert.equal(all(all(v.main, ".wl-address")[0], "svg.qr").length, 1, "with a QR of the address");
  S.wl.hr = "none";
  assert.ok(page(S).includes(`No ${AT}name yet A new wallet starts without an ${AT}name. People pay you with a payment request or your wallet's address.`));
  // a MetaMask wallet's address has an Ethereum key: no E1 line
  const mm = { address: A0, signers: [{ keyType: 1, keyAddress: A0, label: "MetaMask" }, { keyType: 5, keyAddress: B0, label: "Recovery code" }] };
  assert.equal(Wd.homeModel(readOf({ contact: false }), mm, T0, UTC).cards.find((c) => c.key === "address").wrongNetwork, null);
  assert.ok(!Wd.homeModel(readOf(), memOf(), T0, UTC).cards.some((c) => c.key === "noname" || c.key === "address"), `a wallet with an ${AT}name`);
  // sign-up: no name step; the first-money card carries the E1 line
  const N = { path: "/wallet/new", chain: {}, session: {} };
  WL.resetWallet(N);
  assert.doesNotMatch(page(N), /Pick your @name/);
  N.wl.flow.su = { step: 6, pk: { keyAddress: A0, userName: "6529 wallet, made 3 Dec 2026" } };
  const n6 = WL.walletPage(N, AA);
  assert.ok(textOf(n6.main).includes(`${Wd.groupedCase(A0)} ${Wd.WRONG_NETWORK}`));
  assert.match(textOf(all(n6.main, ".wlwhy")[0]), /'6529 wallet, made 3 Dec 2026', not these two steps: your wallet's rules and your identity\./);
  // a passkey wallet's payment request carries E1 too
  const Q = { path: "/wallet/request", chain: {}, session: { wallets: { wallets: [nn] } } };
  WL.resetWallet(Q);
  WL.walletPage(Q, AA);
  Q.wl.flow.req = { link: "http://localhost:3101/wallet/pay#x" };
  assert.ok(page(Q).includes(Wd.WRONG_NETWORK));
  assert.equal(API.HANDLE_RULES, "/api/v1/chain/id/handle-rules?at=head");
});

test("recovery by address: the whole address with its check letters, as the sheet prints them", () => {
  for (const addr of [A0, B0, "0x" + "e5".repeat(20), EIP55]) {
    assert.deepEqual(WL.whoOf(Wd.groupedCase(addr)), { address: addr }, addr);
    assert.deepEqual(WL.whoOf(Wd.groupedCase(addr).replace(/ /g, "")), { address: addr }, "spaces are fine");
    // M1: one case carries no check (EIP-55's own rule); mixed case must match
    assert.deepEqual(WL.whoOf(Wd.grouped(addr)), { address: addr }, "lower case accepted");
    assert.deepEqual(WL.whoOf(Wd.grouped(addr).toUpperCase().replace("0X", "0x")), { address: addr }, "upper case accepted");
  }
  assert.equal(Wd.groupedCase(EIP55), "0x 5290 8400 0985 2788 6E0F 7030 0698 57D2 E416 9EE7", "EIP-55's own example");
  assert.equal(Wd.ADDRESS_WRONG, "That address doesn't match your sheet. Check each group, and which letters are capitals.");
  const ek = Wd.groupedCase(EIP55);
  assert.deepEqual(WL.whoOf(ek.replace("6E0F", "6e0F")), { wrong: Wd.ADDRESS_WRONG }, "a mixed-case mismatch refused");
  assert.equal(WL.whoOf("0x a1a1 a1a1"), null, "never a partial match");
  assert.deepEqual(WL.whoOf(` ${AT}Alice `), { handle: "alice" });
  assert.equal(WL.whoOf("al"), null);
  // the sheet: the address labelled, with its check letters, a QR and E1
  const code = K.recoveryCode(Uint8Array.from({ length: 16 }, (_, i) => i));
  const sheet = WL.recoverySheet(code, null, A0);
  assert.ok(textOf(sheet).includes(`${Wd.SHEET_ADDRESS} ${Wd.groupedCase(A0)}`));
  assert.ok(textOf(sheet).includes(Wd.WRONG_NETWORK));
  assert.equal(all(sheet, "svg").length, 1);
  assert.equal(Wd.SHEET_ADDRESS, "Your wallet's address. You need it to get your wallet back.");
  assert.ok(!textOf(WL.recoverySheet(code, "", A0, false)).includes(Wd.WRONG_NETWORK), "MetaMask's sheet: no E1");
});

test(`E2: no ${AT}name: the link's name is a claim, and the contact's own name is used after`, () => {
  // Alice's side: her name, as Ben knows her, goes in the link
  const nn = { ...memOf(), handle: null };
  const S = { path: "/wallet/contact", chain: {}, session: { wallets: { wallets: [nn] } } };
  WL.resetWallet(S);
  WL.walletPage(S, AA);
  S.wl.reads[A0] = readOf({ contact: false });
  S.wl.flow.contact = { name: "Ben", answer: "", from: "Alice" };
  const v = WL.walletPage(S, AA);
  assert.match(textOf(v.main), /Your name, as Ben knows you/);
  const li = all(v.main, "input.linkin")[0];
  const ask = WL.decodeAsk(li.value || li.getAttribute("value"));
  assert.equal(ask.from, "Alice");
  assert.equal(ask.handle, null);
  // Ben's side: a claim, his own name for her, and her whole address
  globalThis.location.hash = "#" + WL.encodeAsk(ask);
  const J = { path: "/wallet/join", chain: {}, session: {} };
  WL.resetWallet(J);
  const t = page(J);
  globalThis.location.hash = "";
  assert.match(t, /'Alice' asks for your help/);
  assert.ok(t.includes("Never ask for or keep Alice's recovery code."), "quotes only in the title and the claim line");
  assert.doesNotMatch(t, /'Alice''s|'Alice' asks you/);
  assert.ok(t.includes("This link says it's from 'Alice'. Anyone can type a name, so call Alice before you approve."));
  assert.ok(t.includes(`Their wallet: ${Wd.groupedCase(A0)}`));
  assert.ok(t.includes("Who is this? Your own name for them. It stays on this computer."));
  // later screens: his name for her, matched by wallet, never a link's text
  const hp = { wallet: A0, handle: null, name: "My sister", agreedMs: T0, keyAddress: R0 };
  assert.equal(Wd.helpCard(hp, readOf(), T0).title, "You help My sister");
  const C = { path: "/wallet/join", chain: {}, session: {} };
  WL.resetWallet(C);
  WL.walletPage(C, AA);
  C.wl.mem = { ...C.wl.mem, helps: [hp] };
  globalThis.location.hash = "#" + WL.encodeAsk({ v: 1, ask: "cosign", owner: `${AT}mallory`, req: { opType: API.OP.RECOVERY_START, signer: A0, body: {} }, txId: "0x" + "12".repeat(32), sigs: [], need: { role: 2, keyAddress: R0 } });
  const ct = page(C);
  globalThis.location.hash = "";
  assert.match(ct, /My sister asks for your approval/);
  assert.doesNotMatch(ct, /mallory/);
});

test("helping someone: only a wallet this computer agreed to help, the name and date it agreed under, a check another way first", () => {
  const W2 = "0x" + "e5".repeat(20);
  const H = { path: "/wallet/help", chain: {}, session: {} };
  WL.resetWallet(H);
  WL.walletPage(H, AA);
  H.wl.mem = { ...H.wl.mem, helps: [{ wallet: W2, handle: null, name: "My sister", agreedMs: T0, keyAddress: R0 }] };
  assert.ok(WL.helpedOf(H, W2.toUpperCase().replace("0X", "0x")));
  assert.equal(WL.helpedOf(H, A0), null);
  H.wl.flow.help = { wallet: A0 };
  assert.ok(page(H).includes(Wd.HELP_ONLY_AGREED), "refused before anything is signed");
  H.wl.flow.help = { wallet: W2 };
  H.wl.reads[W2] = readOf({ policy: R.defaultPolicy([A0], B0, R0) });
  const t = page(H);
  assert.match(t, /You agreed to help My sister on \w{3} \d{1,2} \w{3}\. Their wallet: 0x [0-9a-fA-F ]{49}\. Check with them another way first: a call or in person\. /);
  assert.ok(t.indexOf(Wd.CHECK_FIRST) < t.indexOf("Their recovery code, typed from their paper"), "the check comes before the code");
  assert.equal(Wd.helpAgreed("My sister", T0, W2, UTC), `You agreed to help My sister on Thu 3 Dec. Their wallet: ${Wd.groupedCase(W2)}.`);
  assert.equal(Wd.HELP_ONLY_AGREED, "This computer didn't agree to help that wallet, so it can't start its recovery. They can get their wallet back on a computer of their own.");
});

test("M1: the recovery code is checked against the wallet before anything is made or signed", () => {
  const raw = Uint8Array.from({ length: 16 }, (_, i) => 9 * i + 1), other = Uint8Array.from({ length: 16 }, (_, i) => 7 * i + 2);
  const mine = API.codeSigner(raw);
  const r = readOf({ policy: R.defaultPolicy([A0], mine.keyAddress, R0) });
  mine.code.forget();
  const ok = WL.codeFor(r, K.recoveryShown(K.recoveryCode(raw)));
  assert.ok(ok.code && ok.member, "the wallet's own code");
  ok.code.code.forget();
  assert.deepEqual(WL.codeFor(r, K.recoveryShown(K.recoveryCode(other))), { words: "That recovery code doesn't belong to this wallet. Check the address and the code against your sheet." });
  assert.deepEqual(WL.codeFor(r, "not a code"), { words: Wd.SIGNUP.typedWrong });
});

test("M2: the address goes down beside a hand-written code, on the code check and on a contact's card", () => {
  const N = { path: "/wallet/new", chain: {}, session: {} };
  WL.resetWallet(N);
  WL.walletPage(N, AA);
  N.wl.flow.su = { step: 4, pk: { keyAddress: A0 }, raw: Uint8Array.from({ length: 16 }, (_, i) => i) };
  assert.ok(page(N).includes(`Write your wallet's address down too. Without an ${AT}name, you need it to get your wallet back. ${Wd.groupedCase(A0)}`));
  const nn = { ...memOf({ codeCheckedMs: T0 - 91 * R.DAY_MS }), handle: null };
  assert.equal(Wd.homeModel(readOf(), nn, T0, UTC).cards.find((c) => c.key === "check").words, "Check your recovery code still works. Keep your wallet's address with the code.");
  assert.equal(Wd.homeModel(readOf(), memOf(), T0, UTC).cards.find((c) => c.key === "works").words, "You can use your recovery code in the 6529 app on another computer of yours or on your recovery contact's computer.");
  const H = { path: "/wallet", chain: {}, session: {} };
  WL.resetWallet(H);
  WL.walletPage(H, AA);
  H.wl.mem = { ...H.wl.mem, helps: [{ wallet: B0, handle: null, name: "My sister", agreedMs: T0, keyAddress: R0 }] };
  assert.ok(page(H).includes(`You help My sister`) && page(H).includes(`Their wallet: ${Wd.groupedCase(B0)}`), page(H));
});

test(`M3: no ${AT}name: no link to send until the owner's name is typed`, () => {
  const nn = { ...memOf(), handle: null };
  const S = { path: "/wallet/contact", chain: {}, session: { wallets: { wallets: [nn] } } };
  WL.resetWallet(S);
  WL.walletPage(S, AA);
  S.wl.reads[A0] = readOf({ contact: false });
  S.wl.flow.contact = { name: "Ben", answer: "", from: "" };
  const v = WL.walletPage(S, AA);
  const box = all(v.main, "input.linkin")[0];
  const copy = all(v.main, "button").find((b) => textOf(b) === "Copy the link");
  assert.equal(box.value || box.getAttribute("value") || "", "", "the link box is empty");
  assert.ok(copy.disabled === true || copy.hasAttribute("disabled"), "Copy is off");
  assert.ok(textOf(v.main).includes("Type your name first, so Ben knows who's asking."));
  // with the name typed: the link, with it, and Copy on
  S.wl.flow.contact.from = "Alice";
  const v1 = WL.walletPage(S, AA);
  const box1 = all(v1.main, "input.linkin")[0];
  assert.equal(WL.decodeAsk(box1.value || box1.getAttribute("value")).from, "Alice");
  const copy1 = all(v1.main, "button").find((b) => textOf(b) === "Copy the link");
  assert.ok(!(copy1.disabled === true || copy1.hasAttribute("disabled")), "Copy is on");
  assert.equal(Wd.nameFirst(null), "Type your name first, so they know who's asking.");
  // a wallet with an at-name needs none
  const S2 = { path: "/wallet/contact", chain: {}, session: { wallets: { wallets: [memOf()] } } };
  WL.resetWallet(S2);
  WL.walletPage(S2, AA);
  S2.wl.reads[A0] = readOf({ contact: false });
  const v2 = WL.walletPage(S2, AA);
  const b2 = all(v2.main, "input.linkin")[0];
  assert.ok((b2.value || b2.getAttribute("value") || "").includes("/wallet/join#"));
  assert.doesNotMatch(textOf(v2.main), /Type your name first/);
});

test("should 4: a wallet helped before names were kept is 'their wallet', never 'Someone'", () => {
  const hp = { wallet: B0, keyAddress: R0 };
  const c = Wd.helpCard(hp, readOf(), T0);
  assert.equal(c.title, "A wallet you help");
  assert.match(c.words, /^You can't pay from their wallet\./);
  assert.equal(c.whose, "their wallet");
  assert.equal(Wd.helpCard(hp, readOf({ pending: { kind: "recovery", appliesAtMs: T0 + 7 * R.DAY_MS, starters: [B0] } }), T0).words, "A recovery of their wallet started. Call them; lock their wallet if you can't reach them.");
  assert.match(Wd.helperLocked(null, T0 + R.LOCK_MS, UTC), /^You locked their wallet until Thu 10 Dec, 12:00\./);
  const cur = R.defaultPolicy([A0], B0, R0);
  assert.equal(Wd.cosignWords({ owner: null, cur, req: { opType: API.OP.RECOVERY_START, body: { ...R.defaultPolicy(["0x" + "e5".repeat(20)], B0, R0), starters: 0b110 } } }),
    "You're asked to approve a recovery of their wallet: new signers take the old ones' place 2 days after you approve, unless it's stopped. Did they ask you, in person or on a call? If not, don't approve.");
  for (const t of [c.title, c.words, Wd.helpAgreed(null, T0, B0, UTC)]) assert.doesNotMatch(t, /Someone/, t);
});

test(`helping by ${AT}name: every wallet of the identity is matched, not only its first`, () => {
  const W2 = "0x" + "e5".repeat(20), W3 = "0x" + "f6".repeat(20);
  const H = { path: "/wallet/help", chain: {}, session: {} };
  WL.resetWallet(H);
  WL.walletPage(H, AA);
  H.wl.mem = { ...H.wl.mem, helps: [{ wallet: W2, handle: "alice", name: "Alice's laptop wallet", agreedMs: T0, keyAddress: R0 }] };
  // the helped wallet is the identity's second: still found
  assert.deepEqual(WL.helpedWallets(H, [A0, W2.toUpperCase().replace("0X", "0x")]).map((x) => x.wallet), [W2]);
  // none of them: refused
  assert.deepEqual(WL.helpedWallets(H, [A0, B0]), []);
  // two of them: listed by this computer's own names, each with its whole address
  H.wl.mem = { ...H.wl.mem, helps: [...H.wl.mem.helps, { wallet: W3, handle: "alice", name: "Alice's savings", agreedMs: T0, keyAddress: R0 }] };
  assert.deepEqual(WL.helpedWallets(H, [W3, A0, W2]).map((x) => x.wallet), [W3, W2], "in the identity's order");
  H.wl.flow.help = { who: `${AT}alice`, choices: [W3, W2] };
  const t = page(H);
  assert.ok(t.includes(`${Wd.HELP_WHICH} Alice's savings: ${Wd.groupedCase(W3)} Alice's laptop wallet: ${Wd.groupedCase(W2)}`), t);
  // one helped before names were kept: "Their wallet", never "null"
  H.wl.mem = { ...H.wl.mem, helps: [...H.wl.mem.helps, { wallet: A0, keyAddress: R0 }] };
  H.wl.flow.help = { who: `${AT}alice`, choices: [W3, A0] };
  const t2 = page(H);
  assert.ok(t2.includes(`Alice's savings: ${Wd.groupedCase(W3)} Their wallet: ${Wd.groupedCase(A0)}`), t2);
  assert.doesNotMatch(t2, /null/);
});

test("a contact's answer code travels whole and decodes to the same request", () => {
  const o = { v: 1, ask: "contact-yes", req: { opType: 261, body: { dailyLimit: "100" } }, txId: "0x" + "ab".repeat(32) };
  const code = WL.encodeAsk(o);
  assert.match(code, /^[A-Za-z0-9_-]+$/);
  assert.deepEqual(WL.decodeAsk(code), o);
  assert.deepEqual(WL.decodeAsk("http://localhost:3101/wallet/join#" + code), o);
  assert.equal(WL.decodeAsk("not a code"), null);
});

// ---------------------------------------------------------------- devices, the solo stop, helping, requests
test("devices: one row per everyday device, its Auto-approve, and removal in one batch", () => {
  const M2 = "0x" + "d4".repeat(20);
  const r = { policy: R.defaultPolicy([A0, M2], B0, R0), grants: [{ grantId: "0x" + "61".repeat(32), version: 3, grantor: M2, expiresAt: Date.UTC(2027, 2, 1) }, { grantId: "0x" + "62".repeat(32), grantor: A0, expiresAt: T0 - 1 }] };
  const mem = memOf({ contact: true, signers: [...memOf({ contact: true }).signers, { keyType: 6, keyAddress: M2, label: "MacBook" }] });
  const rows = Wd.deviceRows(r, mem, T0, UTC);
  assert.deepEqual(rows.map((x) => [x.title, x.removable]), [["This computer", false], ["MacBook", true]]);
  assert.deepEqual(rows[1].lines, ["Pays every day", "Auto-approve until Mon 1 Mar: ratings, votes, picture and bio. Never payments."]);
  assert.deepEqual(rows[0].lines, ["Pays every day"], "an ended Auto-approve isn't listed");
  assert.equal(Wd.removeAsk(rows[1]), "Remove MacBook? It stops paying, and its Auto-approve ends. Needs this computer and your recovery code. Happens at once.");
  const steps = WL.removalSteps(r, rows[1]);
  assert.deepEqual(steps.map((s) => s.op), [API.OP.POLICY_SET, API.OP.CAPABILITY_REVOKE], "the signer's removal before the revoke");
  assert.deepEqual(steps[0].body, R.defaultPolicy([A0], B0, R0));
  assert.deepEqual(steps[1].body, { grantId: "0x" + "61".repeat(32), expectedVersion: 3, p2pSeqCutoff: null });
  assert.ok(steps[1].solo, "the revoke is signed by this computer alone");
  const only = Wd.deviceRows({ policy: R.defaultPolicy([A0], B0, R0) }, memOf({ contact: true }), T0);
  assert.ok(!only[0].removable, "never the only device that pays every day");
});

test("the solo stop: on the recovery's last day, at most once in 30 days, two signers only", () => {
  const pending = { kind: "recovery", appliesAtMs: T0 + 7 * R.DAY_MS, starters: [B0] };
  const r = readOf({ contact: false, pending });
  const s = Wd.soloStopOf(r, memOf(), T0);
  assert.ok(s.can);
  assert.equal(s.stopAt, T0 + 6 * R.DAY_MS);
  assert.ok(s.until < pending.appliesAtMs && s.until - s.stopAt <= R.DAY_MS);
  assert.equal(Wd.soloStopWords(s.stopAt, s.earliestNext, UTC), "You didn't start this? Someone has your recovery code. This computer can stop it alone, once in 30 days. It stops it on Wed 9 Dec, the last day, so a second try can't finish before Wed 16 Dec, 12:00. Open the 6529 app after Tue 8 Dec, 12:00 and leave it open on this computer until this record says it was sent. Meanwhile, move your money to a new wallet: a second try can't be stopped from this computer.");
  assert.equal(Wd.soloUsed(), "This computer stopped a recovery alone in the last 30 days, so it can't stop this one alone. This computer with your recovery code can.");
  assert.ok(!Wd.soloStopOf({ ...r, lastSoloStopMs: T0 - 10 * R.DAY_MS }, memOf(), T0).can);
  assert.equal(Wd.soloStopOf(readOf({ pending }), memOf({ contact: true }), T0), null, "with a contact, the STOP rule does it");
  assert.equal(API.LANE.SOLO_STOP < 8, true, "not a safety lane");
});

test("the contact's card: what they can do, and a recovery they didn't start", () => {
  const hp = { wallet: A0, handle: "alice", keyAddress: R0 };
  const calm = Wd.helpCard(hp, readOf(), T0);
  assert.equal(calm.title, `You help ${AT}alice`);
  assert.ok(calm.canLock);
  assert.match(calm.words, /^You can't pay from \x40alice's wallet\./);
  const surprise = Wd.helpCard(hp, readOf({ pending: { kind: "recovery", appliesAtMs: T0 + 7 * R.DAY_MS, starters: [B0] } }), T0);
  assert.equal(surprise.words, `A recovery of ${AT}alice's wallet started. Call ${AT}alice; lock their wallet if you can't reach them.`);
  const mine = Wd.helpCard(hp, readOf({ lock: { locker: R0, confirmed: 0, sinceMs: T0, lapseAtMs: T0 + R.LOCK_MS } }), T0, UTC);
  assert.equal(mine.words, `You locked ${AT}alice's wallet until Thu 10 Dec, 12:00. If a recovery is waiting then, it stays locked until the recovery is done.`);
  assert.ok(!mine.canLock);
});

test("the contact's approval of a recovery: this page's words, the chain's signature order", () => {
  const cur = R.defaultPolicy([A0], B0, R0);
  const next = R.defaultPolicy(["0x" + "e5".repeat(20)], B0, R0);
  const rec = (starters) => ({ opType: API.OP.RECOVERY_START, body: { ...next, starters } });
  assert.equal(Wd.cosignWords({ owner: `${AT}alice`, cur, req: rec(0b110) }), `${AT}alice asks you to approve a recovery of their wallet: new signers take the old ones' place 2 days after you approve, unless it's stopped. Did ${AT}alice ask you, in person or on a call? If not, don't approve.`);
  assert.match(Wd.cosignWords({ owner: `${AT}alice`, cur, req: rec(0b100) }), /14 days after/, "the contact alone: twice the delay");
  assert.match(Wd.cosignWords({ owner: `${AT}alice`, cur, req: rec(0b010) }), /7 days after/);
  const newCode = R.defaultPolicy([A0], "0x" + "f6".repeat(20), R0);
  assert.match(Wd.cosignWords({ owner: `${AT}alice`, cur, req: { opType: API.OP.POLICY_SET, body: newCode } }), /a new recovery code for their wallet: it replaces their old one 2 days after/);
  assert.match(Wd.cosignWords({ owner: `${AT}alice`, cur, req: { opType: API.OP.POLICY_SET, body: next } }), /can't put it in words, so don't approve it\.$/, "a new everyday signer is not a new code");
  assert.match(Wd.cosignWords({ owner: `${AT}alice`, cur, req: { opType: API.OP.BALANCE_TRANSFER, body: {} } }), /can't put it in words, so don't approve it\.$/);
  const order = WL.signatureOrder([{ role: 6, keyAddress: "0x02" }, { role: 2, keyAddress: "0x09" }, { role: 0, keyAddress: "0x05" }, { role: 2, keyAddress: "0x01" }]);
  assert.deepEqual(order.map((e) => [e.role, e.keyAddress]), [[0, "0x05"], [2, "0x01"], [2, "0x09"], [6, "0x02"]]);
  // the limits pinned are the signed header's, never the node's unsigned figures
  const d = { typedData: { message: { header: { nonce: "4", notBefore: "100", expiresAt: "200", maxWork: "900", maxFee: "77" } } }, fee: { maxWork: "901", maxFee: "78" } };
  assert.deepEqual(WL.pinned({ opType: 262, body: {} }, d), { opType: 262, body: {}, nonce: "4", notBefore: "100", expiresAt: "200", maxWork: "900", maxFee: "77" });
});

test("a payment request: signed once by the payee's passkey, checked by the payer against the wallet's signers", async () => {
  const au = authenticator(2468n);
  const o = { wallet: A0, asset: "0x" + "0".repeat(64), amount: (12n * R.BASE).toString(), until: T0 + 6 * 3_600_000, id: "0x" + "ab".repeat(16), note: "Lunch" };
  const [sig] = await K.approve(API.passkeyOf(au.kept), [C.hex0x(WL.requestDigest(o))], { port: 3101, get: au.get });
  const ask = { ask: "pay", ...o, sig: sig.sig, proof: sig.proof };
  const wallet = async () => ({ policy: R.defaultPolicy([au.kept.keyAddress], B0, R0) });
  assert.deepEqual(await WL.checkRequest(ask, wallet, T0), { ok: true });
  assert.equal((await WL.checkRequest(ask, wallet, T0 + 7 * 3_600_000)).words, "This request ended. Ask for a new one.");
  assert.equal((await WL.checkRequest({ ...ask, amount: (13n * R.BASE).toString() }, wallet, T0)).words, "This request wasn't made by the wallet it names, so it can't be paid from here.");
  assert.equal((await WL.checkRequest(ask, async () => ({ policy: R.defaultPolicy([A0], B0, R0) }), T0)).words, "This request wasn't signed by the wallet it asks you to pay.");
  assert.equal(Wd.requestWords({ owner: `${AT}carol`, amount: o.amount, note: "Lunch", until: Date.UTC(2026, 10, 30, 18, 0) }, UTC), `${AT}carol asks for 12 $fake6529. Their note: 'Lunch'. Signed by ${AT}carol's wallet. Open until Mon 30 Nov, 18:00.`);
  assert.equal(Wd.requestPaid(Date.UTC(2026, 10, 30, 12, 2), UTC), "You paid this request on Mon 30 Nov at 12:02.");
});

// ---------------------------------------------------------------- the pages
globalThis.PublicKeyCredential = function PublicKeyCredential() {};
globalThis.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async () => true;
Object.defineProperty(globalThis, "navigator", { value: { userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", credentials: { create: async () => null, get: async () => null } }, configurable: true });
const AA = { rerender() {}, go() {}, flash() {} };
const page = (S) => textOf(WL.walletPage(S, AA).main);

test("a wallet open across activation discards the old handle rules even if they arrive last", async (t) => {
  const before = { minTdh: "1000", seasonDays: 30, claimWaitDays: 30, shortNamesOpen: false, minLength: 5 };
  const after = { minTdh: null, seasonDays: 0, claimWaitDays: 7, shortNamesOpen: false, minLength: 5,
    minLevel: 6, testPrefix: "t-", testDisplayPrefix: "T-", testMinSuffix: 8, testMaxSuffix: 13 };
  const fetchBefore = globalThis.fetch, reads = [];
  t.after(() => { globalThis.fetch = fetchBefore; });
  globalThis.fetch = (path) => {
    assert.equal(path, API.HANDLE_RULES);
    return new Promise((resolve) => reads.push((data) => resolve({ ok: true, status: 200, json: async () => ({ data }) })));
  };
  const S = { path: "/wallet", chain: { rule_version: 20 }, session: { wallets: { wallets: [memOf({ handle: null })] } } };
  WL.resetWallet(S);
  WL.walletPage(S, AA);
  S.wl.reads[A0] = readOf();
  assert.doesNotMatch(page(S), /Level 6|8–13/);
  S.chain.rule_version = 21;
  page(S);
  assert.equal(reads.length, 2);
  reads[1](after);
  await new Promise((r) => setImmediate(r));
  assert.match(page(S), /T-.*8–13.*Level 6.*7 days/);
  reads[0](before);
  await new Promise((r) => setImmediate(r));
  assert.match(page(S), /T-.*8–13.*Level 6.*7 days/);
  assert.doesNotMatch(page(S), /30 daily|eligible TDH/);
  assert.equal(reads.length, 2);
});

test("Pay reviews the resolved test handle and its primary address before any approval", async (t) => {
  const handle = "t-test_123", to = AT + "T-test_123";
  const recipient = { handle, primary: R0, wallets: [B0, R0] };
  const seen = [];
  const fetchBefore = globalThis.fetch;
  t.after(() => { globalThis.fetch = fetchBefore; });
  globalThis.fetch = async (path) => {
    seen.push(path);
    return { status: 200, ok: true, json: async () => ({ data: recipient }) };
  };
  const review = async (rule_version, recipients = [], edit = false, typed = to) => {
    const S = { path: "/wallet/pay", chain: { rule_version }, session: { wallets: { wallets: [memOf({ signers: [], recipients })] } } };
    WL.resetWallet(S);
    WL.walletPage(S, AA);
    S.wl.reads[A0] = readOf();
    S.wl.flow.pay = { to: typed, amt: "1" };
    const v = WL.walletPage(S, AA);
    all(v.main, "button").find((b) => textOf(b) === "Review").click();
    if (edit) S.wl.flow.pay.to = B0;
    await new Promise((r) => setImmediate(r));
    return S;
  };
  assert.ok(!(await review(20)).wl.flow.pay.review);
  assert.deepEqual(seen, []);
  const S = await review(21);
  assert.equal(S.wl.flow.pay.review.to, R0);
  assert.ok(page(S).includes(to));
  assert.ok(page(S).includes(Wd.groupedCase(R0)));
  assert.ok(!(await review(21, [{ name: to, address: B0 }])).wl.flow.pay.review);
  assert.ok(!(await review(21, [], true)).wl.flow.pay.review);
  recipient.handle = "test_123";
  assert.ok(!(await review(21)).wl.flow.pay.review);
  assert.equal(seen.length, 3);
  assert.ok(seen.every((path) => path.endsWith("/identities/by-handle/" + handle + "?at=head")));
  recipient.handle = handle;
  for (const typed of ["test_123", AT + "test_123"]) {
    assert.ok(!(await review(21, [], false, typed)).wl.flow.pay.review);
    assert.ok(seen.at(-1).endsWith("/identities/by-handle/test_123?at=head"));
  }
  delete recipient.handle;
  assert.equal((await review(21, [], false, "test_123")).wl.flow.pay.review.to, B0);
});

test("the wallet page with no wallet: the sign-up's first screen", () => {
  const S = { path: "/wallet", chain: { currency: { asset_id: "0x" + "0".repeat(64) } }, session: {} };
  const t = page(S);
  assert.match(t, /Your 6529 wallet/);
  assert.match(t, /Make a wallet this computer can approve for, with a recovery code you keep at home\. About five minutes\./);
  assert.match(t, /Make a wallet with Windows Hello/);
  assert.match(t, /I already use a wallet app: set a daily limit on that wallet instead/);
});

test("sign-up's code screen: 7 groups of 4, no copy button, a sheet to print", () => {
  const S = { path: "/wallet/new", chain: {}, session: {} };
  WL.resetWallet(S);
  WL.walletPage(S, AA);
  S.wl.flow.su = { step: 4, handle: "alice", raw: Uint8Array.from({ length: 16 }, (_, i) => i), pk: { keyAddress: A0 } };
  const v = WL.walletPage(S, AA);
  const groups = all(v.main, ".wlgroup").map(textOf);
  assert.equal(groups.length, 7);
  assert.ok(groups.every((g) => /^[0-9A-HJKMNP-TV-Z]{4}$/.test(g)));
  assert.equal(groups.join(""), K.recoveryCode(Uint8Array.from({ length: 16 }, (_, i) => i)));
  const t = textOf(v.main);
  assert.match(t, /Your recovery code: keep it on paper, away from this computer\./);
  assert.match(t, /Print a recovery sheet/);
  assert.doesNotMatch(t, /Copy/);
  assert.equal(all(v.main, ".wlprint").length, 1);
});

test("the home page draws the graphic first, then the headline, the line and the cards", () => {
  const S = { path: "/wallet", chain: { currency: { asset_id: "0x" + "0".repeat(64) } }, session: { wallets: { wallets: [memOf({ contact: true })] } } };
  WL.resetWallet(S);
  WL.walletPage(S, AA);
  S.wl.reads[A0] = readOf();
  const v = WL.walletPage(S, AA);
  const kids = v.main.firstChild.children;
  assert.ok(kids[0].classList.contains("wlgraphic"), "the graphic is first");
  const t = textOf(v.main);
  assert.match(t, /Your 6529 wallet This computer pays up to 100 a day\. Anything more needs this computer and your recovery code\./);
  assert.match(t, /Ben alone: never\. Ben with your recovery code: could take over in 2 days\./);
  assert.match(t, /Pay Ask for \$fake6529/);
  assert.doesNotMatch(t, /Spend|Buy|Add money/);
  assert.match(t, /You'll see it next time you open the app\. Open it at least once a week\./);
});

test(`a new computer: the lost and help pages start from the ${AT}name, with no wallet remembered`, () => {
  const S = { path: "/wallet/lost", chain: {}, session: {} };
  WL.resetWallet(S);
  assert.match(page(S), /Get your wallet back Type your \x40name, or your wallet's address from your recovery sheet\. Spaces are fine\./);
  const H = { path: "/wallet/help", chain: {}, session: {} };
  WL.resetWallet(H);
  assert.match(page(H), /Help someone get their wallet back They type their recovery code on this computer\. It's used once and not kept\./);
});

test("the explorer names the wallet's operations in plain words", () => {
  assert.equal(Wd.opTitle("0x0105"), "Wallet rules set");
  assert.equal(Wd.opTitle("0x0140"), "Wallet lock");
  assert.equal(Wd.opTitle("0x0106"), "Recovery started");
  assert.equal(Wd.opTitle("0x0901"), null);
});

test("the wallets route's shapes: soloStop null, a judged lock, a waiting change in words", () => {
  const two = R.twoSignerPolicy([A0], B0);
  const fromRoute = { ...two, soloStop: null, members: two.members.map((m, i) => ({ index: i, kind: m.kind, kindName: "wallet", id: m.id, address: R.wordAddress(m.id) })) };
  assert.equal(Wd.soloStopOf({ policy: fromRoute, pending: { kind: "recovery", appliesAtMs: T0 + R.DAY_MS * 7 } }, memOf(), T0), null);
  assert.deepEqual(R.policyBody(fromRoute, { dailyLimit: "5" }), { ...two, soloStop: R.SOLO_NONE, dailyLimit: "5" }, "the body the chain takes, nothing more");
  const lock = { locker: R0, confirmed: 0, sinceMs: T0, lapseAtMs: T0 + R.LOCK_MS, live: true, heldByRecovery: true };
  assert.ok(R.lockState(lock, { appliesAtMs: T0 + 9 * R.DAY_MS }, T0 + R.LOCK_MS + 1).locked, "held by a recovery the route says holds it");
  assert.ok(!R.lockState({ ...lock, heldByRecovery: false }, { appliesAtMs: T0 + 9 * R.DAY_MS }, T0 + R.LOCK_MS + 1).locked);
  const cur = R.twoSignerPolicy([A0], B0);
  const withBen = R.defaultPolicy([A0], B0, R0);
  const mem = memOf({ contact: true });
  assert.equal(Wd.waitingWords({ kind: "weakening", appliesAtMs: Date.UTC(2026, 11, 5, 15, 0), policy: withBen }, null, UTC, cur, mem), "Ben becomes a signer Sat 5 Dec, 15:00, unless it's stopped.");
  assert.equal(Wd.changeWords(withBen, R.defaultPolicy([A0], "0x" + "f6".repeat(20), R0), mem), "Your new recovery code takes over");
  assert.equal(Wd.changeWords(cur, R.twoSignerPolicy([A0], B0, { dailyLimit: 200n * R.BASE }), mem), "Your daily limit rises to 200");
});

test("the contact's own approval isn't called a surprise", () => {
  const appliesAtMs = T0 + 2 * R.DAY_MS;
  const hp = { wallet: A0, handle: "alice", keyAddress: R0, approved: [{ txId: "0x" + "77".repeat(32), appliesAtMs: appliesAtMs - 60000 }] };
  const c = Wd.helpCard(hp, readOf({ pending: { kind: "recovery", appliesAtMs } }), T0);
  assert.doesNotMatch(c.words, /started\. Call/);
});

test("replacing a signer starts by asking which one", () => {
  const S = { path: "/wallet/replace", chain: {}, session: { wallets: { wallets: [memOf({ contact: true })] } } };
  WL.resetWallet(S);
  WL.walletPage(S, AA);
  S.wl.reads[A0] = readOf();
  const t = page(S);
  assert.match(t, /Replace a signer Which one did you lose\? This computer My recovery code/);
});

test("a held payment's line: waiting with Cancel, sent, refused for the limit, or forgotten by a restart", () => {
  const x = { txId: "0x" + "12".repeat(32), sendAt: T0 + 600000 };
  const p = { ...x, amount: (60n * R.BASE).toString(), to: `${AT}carol` };
  assert.deepEqual(Wd.heldState(p, [{ txId: x.txId, state: "waiting" }], T0, UTC), { words: `Paying 60 $fake6529 to ${AT}carol at 12:10.`, cancel: true });
  assert.deepEqual(Wd.heldState(p, [{ txId: x.txId, state: "sent" }], T0 + 700000, UTC), { words: `Paid 60 $fake6529 to ${AT}carol.`, sent: true }, "Paid only once sent");
  assert.equal(Wd.heldState(p, [{ txId: x.txId, state: "refused", answer: { body: { error: { message: "0x0217 OVER_DAILY_LIMIT" } } } }], T0 + 700000, UTC).words, "Not paid at 12:10: it was more than this wallet could send then. Either its daily limit hadn't refilled enough, or paying would have left less in the wallet than its rules keep back.");
  assert.deepEqual(Wd.heldState(p, [], T0 + 700000, UTC), { words: "Not paid: this computer was off at 12:10. Send now?", again: true }, "the node restarted and forgot it");
  assert.deepEqual(Wd.heldState(p, [], T0 + 600000 + Wd.HELD_VALID_MS + 1, UTC), { words: "Not paid: this computer was off at 12:10." }, "past its end it can't be sent");
  assert.deepEqual(Wd.heldState({ ...p, cancelled: true }, [], T0, UTC), { words: `Cancelled: 60 $fake6529 to ${AT}carol. Nothing was sent; it stops being valid at 12:25.` });
  const toAddr = { ...p, to: "0x" + "ab".repeat(20) };
  assert.equal(Wd.heldState(toAddr, [{ txId: x.txId, state: "waiting" }], T0, UTC).words, "Paying 60 $fake6529 to 0x abab abab abab abab abab abab abab abab abab abab at 12:10.", "an address whole, in groups");
  assert.equal(Wd.HELD_VALID_MS, 15 * 60000, "held payments run out 15 minutes after their time (S2)");
});

test("every Approve screen says one sentence, and Why? opens the longer line", () => {
  assert.equal(Wd.APPROVE_LINE, "Approve only what you started in this app.");
  const S = { path: "/wallet/lock", chain: {}, session: { wallets: { wallets: [memOf({ contact: true })] } } };
  WL.resetWallet(S);
  WL.walletPage(S, AA);
  S.wl.reads[A0] = readOf();
  const v = WL.walletPage(S, AA);
  const t = textOf(v.main);
  assert.match(t, /Approve only what you started in this app\. Why\?/);
  const why = all(v.main, ".wlwhy");
  assert.equal(why.length, 1);
  assert.match(textOf(why[0]), /It shows 'localhost' and '\x40alice - 6529 wallet', not this lock\./);
});

test("the explorer's approval lines come from the node's signers: kinds, never devices", () => {
  assert.equal(Wd.explorerApprovals(null), null);
  assert.equal(Wd.explorerApprovals([{ role: "signer", key_type: 1, wallet: A0 }]), null, "one Ethereum wallet: today's page says it already");
  assert.deepEqual(Wd.explorerApprovals([{ role: "signer", key_type: 6 }, { role: "cosigner", key_type: 5 }, { role: "new_signer", key_type: 6 }]),
    { approved: "Approved with a passkey and a recovery code", added: "a passkey" });
  assert.equal(Wd.opTitle("policy_set"), "Wallet rules set");
});

test("Auto-approve rows from the keys route: live grants only, each with its end date", () => {
  const keys = { principalId: "0x" + "15".repeat(32), keys: [
    { keyId: "0x" + "01".repeat(32), status: "active", grant: { grantId: "0x" + "61".repeat(32), version: 2, expiresAt: Date.UTC(2027, 2, 1), live: true } },
    { keyId: "0x" + "02".repeat(32), status: "revoked", grant: { grantId: "0x" + "62".repeat(32), version: 1, expiresAt: Date.UTC(2027, 2, 1), live: false } },
    { keyId: "0x" + "03".repeat(32), status: "active", grant: null },
  ] };
  assert.deepEqual(Wd.autoApproveRows(keys, T0, UTC), [{ grantId: "0x" + "61".repeat(32), version: 2, keyId: "0x" + "01".repeat(32), title: "Auto-approve until Mon 1 Mar", words: "Ratings, votes, picture and bio. Never payments." }]);
  assert.deepEqual(Wd.autoApproveRows(null, T0), []);
});

test("what this computer remembers fits the node's 32 KiB: old records go first, settled holds are dropped", () => {
  const act = Array.from({ length: 400 }, (_, i) => ({ kind: "payment", amount: "1", to: `${AT}carol`, fee: "1", txId: "0x" + String(i).padStart(64, "0"), at: i }));
  const mem = { wallets: [{ address: A0, activity: act, held: [{ txId: "0x01", cancelled: true }, { txId: "0x02", submit: {} }] }] };
  const m = API.fitMemory(mem);
  assert.ok(new TextEncoder().encode(JSON.stringify(m)).length <= API.MEMORY_MOST);
  assert.equal(m.wallets[0].activity[0].txId, act[0].txId, "the newest kept");
  assert.deepEqual(m.wallets[0].held.map((x) => x.txId), ["0x02"]);
});

test("the node keeps the public part of what this computer remembers (S4); this browser keeps the rest", () => {
  const mem = {
    pending: { startedMs: T0 }, helps: [{ wallet: R0, handle: "ben" }],
    wallets: [{
      address: A0.toUpperCase().replace("0X", "0x"), handle: "alice", startedMs: T0, codePays: 2, paid: [], paidRequests: [],
      signers: [
        { keyType: 6, keyAddress: A0, label: "This computer", credentialId: "0a0b", x: "0x1f", y: "0x2e", rpId: "localhost", aaguid: "ad".repeat(16), synced: true, createdMs: T0 },
        { keyType: 5, keyAddress: B0, label: "Recovery code" },
        { keyType: 6, keyAddress: R0, label: "ABCD 1234 EFGH 5678", contact: true },
        { keyType: 3, keyAddress: "0x" + "99".repeat(20) },
      ],
      recipients: [{ address: B0, name: "Carol", source: "a payment you made", savedMs: T0 }, { address: "nope" }],
      activity: [{ kind: "payment", amount: "1", to: `${AT}carol`, fee: "1", txId: "0x01", at: T0 }],
      held: [{ txId: "0x02", submit: { unsigned: "0x", signatures: [] }, sendAt: T0 }],
    }],
  };
  const pub = API.projectMemory(mem);
  // no helps; a sign-up in progress only as its wallet and start, and this one names none
  assert.deepEqual(Object.keys(pub), ["wallets", "pending"], "no helps");
  assert.equal(pub.pending, null);
  assert.deepEqual(API.projectMemory({ wallets: [], pending: { address: A0, startedMs: T0 } }).pending, { address: A0.toLowerCase(), startedMs: T0 });
  const w = pub.wallets[0];
  assert.deepEqual(Object.keys(w).sort(), ["address", "handle", "recipients", "signers"]);
  assert.equal(w.address, A0);
  assert.deepEqual(w.signers[0], { keyType: 6, keyAddress: A0, label: "This computer", createdMs: T0, credentialId: "0x0a0b", x: "0x1f", y: "0x2e", rpId: "localhost", aaguid: "ad".repeat(16), synced: true });
  assert.deepEqual(w.signers[1], { keyType: 5, keyAddress: B0, label: "Recovery code" });
  assert.deepEqual(w.signers[2], { keyType: 6, keyAddress: R0, contact: true }, "a label that reads as a code isn't sent");
  assert.equal(w.signers.length, 3, "kinds other than 1, 5 and 6 aren't sent");
  assert.deepEqual(w.recipients, [{ address: B0, name: "Carol", savedMs: T0 }]);
  assert.ok(!API.nameOk("a".repeat(41)) && !API.nameOk("x\u0007") && !API.nameOk("ab".repeat(16)) && API.nameOk("Desk Mac") && API.nameOk("Recovery code"));
  // loading merges the node's into this browser's, by wallet address
  const node = { wallets: [{ address: A0, handle: "alice", signers: [{ keyType: 6, keyAddress: "0x" + "e5".repeat(20), label: "MacBook" }], recipients: [] }, { address: "0x" + "f6".repeat(20), handle: "alice2", signers: [], recipients: [] }] };
  const m = API.mergeMemory(mem, node);
  assert.equal(m.wallets.length, 2);
  assert.equal(m.wallets[0].activity.length, 1, "this browser's records stay");
  assert.equal(m.wallets[0].held.length, 1);
  assert.deepEqual(m.wallets[0].signers.map((x) => x.label), ["MacBook", "This computer", "Recovery code", "ABCD 1234 EFGH 5678", undefined], "the node's MacBook, and this browser's own labels");
  assert.deepEqual(m.helps, mem.helps);
  window.localStorage.setItem("6529.wallets.v1", JSON.stringify(mem));
  try {
    const L = API.loadMemory({ session: { wallets: node } });
    assert.equal(L.wallets[0].activity.length, 1, "loadMemory no longer drops this browser's records");
    assert.equal(L.wallets[1].handle, "alice2");
    assert.equal(API.loadMemory({ session: {} }).wallets[0].held.length, 1);
  } finally { window.localStorage.removeItem("6529.wallets.v1"); }
  assert.deepEqual(API.loadMemory({ session: { wallets: node } }).wallets.map((x) => x.handle), ["alice", "alice2"], "a new browser: the node's public part");
});

// The node can't tell a credential id or an AAGUID from a secret of the same
// size (the S4 fixes), so the page puts there only what the
// browser's create() and get() returned: never the recovery code, a key
// derived from it, or anything typed.
test("credentialId and aaguid in the wallet record come only from the browser's create() and get()", async () => {
  const { readFileSync } = await import("node:fs");
  const asc = (t) => [...new TextEncoder().encode(t)];
  const hex = (b) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
  const raw = Uint8Array.from({ length: 16 }, (_, i) => 17 * i + 3);
  const codeText = K.recoveryCode(raw);
  const dCode = K.recoveryKey(raw);
  // create(): a passkey whose id and AAGUID are bytes nothing else has
  const d = 9191n, q = C.publicOf(d);
  const credId = new Array(20).fill(0x5a), aag = new Array(16).fill(0x3c);
  const cose = [0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20, ...C.bytesOf(q[0]), 0x22, 0x58, 0x20, ...C.bytesOf(q[1])];
  const ad = [...C.sha256(Uint8Array.from(asc("localhost"))), K.UP | K.UV | K.AT | K.BE, 0, 0, 0, 0, ...aag, 0, credId.length, ...credId, ...cose];
  const old = globalThis.navigator.credentials;
  globalThis.navigator.credentials = { create: async () => ({ rawId: Uint8Array.from(credId).buffer, response: { getAuthenticatorData: () => Uint8Array.from(ad).buffer } }), get: old.get };
  let pk;
  try { pk = await K.createPasskey({ handle: "alice" }); } finally { globalThis.navigator.credentials = old; }
  const code = API.codeSigner(raw);
  const mem = { wallets: [{ address: pk.keyAddress, handle: "alice", signers: [API.keepPasskey(pk, "This computer"), { keyType: 5, keyAddress: code.keyAddress, label: "Recovery code" }], recipients: [] }] };
  code.code.forget();
  const pub = API.projectMemory(mem);
  const [p6, p5] = pub.wallets[0].signers;
  assert.equal(p6.credentialId, "0x" + hex(credId), "the id create() returned");
  assert.equal(p6.aaguid, hex(aag), "the AAGUID in create()'s authenticator data");
  assert.deepEqual(Object.keys(p5).sort(), ["keyAddress", "keyType", "label"], "the code's signer: its key address only");
  const sent = JSON.stringify(pub).toLowerCase();
  for (const secret of [hex(raw), codeText.toLowerCase(), dCode.toString(16).padStart(64, "0"), hex(C.bytesOf(dCode))]) assert.ok(!sent.includes(secret), "no code or code key in the record");
  // get(): finding a passkey again keeps the id get() returned, and no AAGUID
  const au = authenticator(d);
  const getRaw = new Array(24).fill(0x6b);
  const found = await K.findPasskey({ get: async (o) => ({ ...(await au.get(o)), rawId: Uint8Array.from(getRaw).buffer }) });
  const again = API.projectMemory({ wallets: [{ address: A0, signers: found.map((c) => API.keepPasskey(c, "This computer")) }] }).wallets[0].signers;
  assert.ok(again.length >= 1 && again.every((x) => x.credentialId === "0x" + hex(getRaw) && x.aaguid === null));
  // and no other way in: every place the assets set either field
  const src = (f) => readFileSync(new URL(`../assets/${f}`, import.meta.url), "utf8");
  const sets = (f) => (src(f).match(/(credentialId|aaguid)\s*(:|=(?!=))[^,;\n}]*/g) || []).map((x) => x.replace(/\s+/g, " ").trim());
  assert.deepEqual(sets("wallet.js"), [], "the pages never set them");
  assert.deepEqual(sets("passkey.js"), [
    "credentialId: toHex(new Uint8Array(cred.rawId))", "aaguid: parsed.aaguid",
    "aaguid: null", "aaguid = toHex(ad.subarray(37",
    "credentialId: toHex(new Uint8Array(a.rawId))",
  ], "passkey.js reads them from create()'s and get()'s results only");
  assert.deepEqual(sets("wallet-api.js"), [
    "credentialId = \"0x\" + x.credentialId.toLowerCase()", "credentialId = x.credentialId", "aaguid = x.aaguid",
    "credentialId: pk.credentialId", "aaguid: pk.aaguid || null", "credentialId: kept.credentialId",
  ], "wallet-api.js copies them from a passkey record only");
  // keepPasskey is only ever given a passkey create() or get() returned
  const w = src("wallet.js");
  assert.deepEqual([...w.matchAll(/keepPasskey\(([^,]+),/g)].map((m) => m[1]), ["F.pk", "F.pk", "c", "pk", "pk", "pk"]);
  assert.deepEqual([...w.matchAll(/\b(F\.pk|pk|cands)\s*=\s*([^;]*?)\(/g)].map((m) => m[2]).sort(), ["await PK.createPasskey", "await PK.createPasskey", "await PK.createPasskey", "await PK.createPasskey", "await PK.findPasskey"].sort());
  assert.match(w, /pk: \{ \.\.\.API\.passkeyOf\(kept\), keyAddress: kept\.keyAddress \}/, "a sign-up resumed from its own kept record");
});

test("M1: without a contact the rules always name a solo stop, two devices included", () => {
  const M2 = "0x" + "d4".repeat(20);
  assert.equal(R.twoSignerPolicy([A0, M2], B0).soloStop, 0, "the first by default");
  assert.equal(R.twoSignerPolicy([A0, M2], B0, { solo: 1 }).soloStop, 1, "the device making the change");
  assert.throws(() => R.twoSignerPolicy([A0], B0, { solo: 1 }), /everyday device/);
  // a two-device wallet with no contact: removing one keeps the solo stop on this computer
  const r = { policy: R.twoSignerPolicy([M2, A0], B0, { solo: 1 }) };
  const mem = memOf({ signers: [...memOf().signers, { keyType: 6, keyAddress: M2, label: "MacBook" }] });
  const rows = Wd.deviceRows(r, mem, T0);
  const steps = WL.removalSteps(r, rows.find((x) => x.address === M2), A0);
  assert.equal(steps[0].body.soloStop, 0, "this computer, now the only device, is the solo stop");
  assert.deepEqual(steps[0].body, R.twoSignerPolicy([A0], B0));
  // the page draws the removal for the other device
  const S = { path: "/wallet/devices", chain: {}, session: { wallets: { wallets: [mem] } } };
  WL.resetWallet(S);
  WL.walletPage(S, AA);
  S.wl.reads[A0] = { known: true, policy: r.policy, everyday: { used: "0", atMs: T0 } };
  assert.match(page(S), /MacBook Pays every day Remove This computer Pays every day/);
});

test("S5: every passkey's proof is sized for its batch, its rpId and the longest tail", () => {
  assert.equal(API.proofBytesOf({ keyType: 6, rpId: "localhost" }), 224);
  assert.equal(API.proofBytesOf({ keyType: 6 }), 279, "an rpId this computer doesn't know: the longest");
  assert.equal(API.proofBytesOf({ keyType: 6 }, 8), 535, "the spec's largest proof");
  assert.equal(API.proofBytesOf({ keyType: 6, rpId: "localhost" }, 3), 224 + 96);
  const req = API.draftRequest({ op: API.OP.POLICY_SET, opVersion: 2, wallet: A0, signer: { keyType: 5, keyAddress: B0 }, cosigners: [{ keyType: 6, keyAddress: R0 }], newSigners: [{ keyType: 6, keyAddress: "0x" + "e5".repeat(20), rpId: "localhost" }], body: {} });
  assert.equal(req.cosigners[0].proofBytes, 279, "the contact's passkey");
  assert.equal(req.newSigners[0].proofBytes, 224);
  assert.equal(req.proofBytes, 33);
});

test("a wallet app's wallet with a daily limit: the saved \"MetaMask\" of old records is \"your wallet app\", Pay on the Send page", async () => {
  const mm = { address: A0, signers: [{ keyType: 1, keyAddress: A0, label: "MetaMask" }, { keyType: 5, keyAddress: B0, label: "Recovery code" }] };
  const m = Wd.homeModel(readOf({ contact: false }), mm, T0, UTC);
  assert.equal(m.line, "Your wallet app pays up to 100 a day. Anything more needs your wallet app and your recovery code.");
  assert.equal(m.nodes[0].name, "Your wallet app");
  assert.equal(m.cards.find((c) => c.key === "pay").words, "Pay from this wallet on the Send page, with your wallet app.");
  assert.equal(Wd.lockAsk(T0 + R.LOCK_MS, Wd.devOf(mm), UTC), "Lock this wallet? Your wallet app won't be able to pay alone until Thu 10 Dec, 12:00. Your wallet app and your recovery code can unlock it sooner.");
  // a name the browser announced and this computer saved: that app by name
  const rabby = { ...mm, signers: [{ ...mm.signers[0], label: "Rabby" }, mm.signers[1]] };
  assert.equal(Wd.homeModel({ policy: R.twoSignerPolicy([A0], B0), everyday: { used: "0", atMs: 0 } }, rabby, T0).line, "Rabby pays up to 100 a day. Anything more needs Rabby and your recovery code.");
  assert.equal(Wd.recordWords({ kind: "rules", limit: R.DEFAULT_LIMIT }, { dev: Wd.devOf(mm) }), "Wallet protected. Your wallet app pays up to 100 a day; your recovery code approves the rest.");
  const S = { path: "/wallet/pay", chain: {}, session: { wallets: { wallets: [mm] } } };
  WL.resetWallet(S);
  WL.walletPage(S, AA);
  S.wl.reads[A0] = readOf({ contact: false });
  assert.match(page(S), /Pay from this wallet on the Send page, with your wallet app\. Open Send/);
  const raw = Uint8Array.from({ length: 16 }, (_, i) => 3 * i);
  const code = API.codeSigner(raw);
  const M = { keyType: 1, keyAddress: A0, ethSign: async (d) => "0x" + "ab".repeat(64) + "1b" };
  const d = await checkedDraft(API.draftRequest({ op: API.OP.WALLET_LOCK, wallet: A0, signer: M, cosigners: [code], lane: API.LANE.SAFETY, body: { action: 2 } }));
  const sigs = await API.approveDrafts([d], [{ signer: M, cosigners: [code] }]);
  assert.deepEqual(sigs[0].map((e) => [e.role, e.keyType, e.proof === undefined]), [[0, 1, true], [2, 5, false]]);
  code.code.forget();
});

test("the person's own recovery shows no Stop; one they didn't start says so", () => {
  const p = { kind: "recovery", appliesAtMs: T0 + 2 * R.DAY_MS };
  const own = Wd.homeModel(readOf({ pending: p }), memOf({ contact: true, activity: [{ kind: "recovery", at: p.appliesAtMs - 1000 }] }), T0, UTC);
  assert.equal(own.line, "Your recovery: this computer takes over on Sat 5 Dec, 12:00. Until then nothing can be paid from this wallet; you can still receive money.", "the home line (R4)");
  assert.ok(!own.cards.some((c) => c.key === "waiting" || c.action === "Didn't start this? Stop it"), "no Stop button");
  assert.equal(own.canPay, false, "no Pay");
  assert.equal(own.ringWords, null);
  assert.equal(own.cards.find((c) => c.key === "limit").words, "100 a day.", "nothing 'left now'");
  assert.deepEqual(own.nodes[0], { name: "This computer", caption: "being replaced", ring: null, locked: false });
  // the new device stays: only the old one is being replaced
  const NEW = "0x" + "e5".repeat(20);
  const both = Wd.homeModel(readOf({ pending: { ...p, policy: R.defaultPolicy([A0, NEW], B0, R0) }, policy: R.defaultPolicy([A0, NEW], B0, R0) }), memOf({ contact: true, activity: [{ kind: "recovery", at: p.appliesAtMs }] }), T0, UTC);
  assert.deepEqual(both.nodes.slice(0, 2).map((n) => n.caption), ["pays every day", "pays every day"]);
  // this browser's own record (the node's copy holds only the public part)
  const recM = memOf({ contact: true, activity: [{ kind: "recovery", at: p.appliesAtMs }] });
  window.localStorage.setItem("6529.wallets.v1", JSON.stringify({ wallets: [recM] }));
  const S = { path: "/wallet", chain: { currency: { asset_id: "0x" + "0".repeat(64) } }, session: { wallets: { wallets: [recM] } } };
  WL.resetWallet(S);
  WL.walletPage(S, AA);
  S.wl.reads[A0] = readOf({ pending: p });
  const t = page(S);
  assert.match(t, /Your recovery: this computer takes over on/);
  assert.doesNotMatch(t, /\bPay\b Request/, "the page draws no Pay");
  assert.match(t, /being replaced/);
  S.path = "/wallet/pay";
  assert.match(page(S), /Pay Your recovery: this computer takes over on/);
  window.localStorage.removeItem("6529.wallets.v1");
  const theirs = Wd.homeModel(readOf({ pending: p }), memOf({ contact: true }), T0, UTC);
  assert.equal(theirs.cards[0].action, "Didn't start this? Stop it");
});

// 0x0217 by the field its detail names, as chain-api writes it: body
// field 2 is 131072, body field 4 262144, body field 6 393216, header
// field 13 (maxFee) 17629184. The currency is the app's own (CUR).
const DAILY = `That's more than this wallet can send right now. It's either over what's left of its daily limit, or it would leave less in the wallet than its rules keep back. Send less, wait until the daily limit refills, or add ${API.CUR} to the wallet.`;
const FEE_RESERVE = `The fee would leave less in this wallet than its rules keep back. Add ${API.CUR} to the wallet, then try again.`;
const NO_ROOM = "Not paid at 12:10: it was more than this wallet could send then. Either its daily limit hadn't refilled enough, or paying would have left less in the wallet than its rules keep back.";
const DETAILS = [131072, 262144, 393216, 17629184];
const over = (detail) => ({ data: { error: { message: `0x0217 OVER_DAILY_LIMIT${detail === undefined ? "" : `, detail ${detail}`}` } } });

test("a send past what its wallet's limit lets it send now: the Wallet page says the 0x042F sentence, in either case of the code", () => {
  const OVER = "That's more than this wallet can send at once, so nothing was sent. Send a smaller amount, or wait until its sending limit refills.";
  assert.equal(API.OVER_WINDOW_WORDS, OVER);
  // the node's refusal as it writes it, and the code in lower case
  assert.equal(API.refusalWords({ data: { error: { message: "0x042F OVER_WINDOW, detail 131072" } } }), OVER);
  assert.equal(API.refusalWords({ message: "0x042f OVER_WINDOW, detail 131072" }), OVER);
  assert.equal(API.refusalWords({ message: "0x042F OVER_WINDOW" }, "MetaMask"), OVER);
  // the daily limit keeps its own words
  assert.equal(API.refusalWords({ message: "0x0217 OVER_DAILY_LIMIT" }), DAILY);
});

test("the Wallet page, 0x0217 naming body field 2 (a payment's amount): over the daily limit or above the reserve, in one sentence", () => {
  assert.equal(API.refusalWords(over(131072)), DAILY);
  assert.equal(API.refusalWords({ message: "0x0217 OVER_DAILY_LIMIT, detail 131072" }, "MetaMask"), DAILY);
});

test("the Wallet page, 0x0217 naming body field 4 (a payment's amount): the payment's sentence", () => {
  assert.equal(API.refusalWords(over(262144)), DAILY);
});

test("the Wallet page, 0x0217 naming body field 6 (a buy order's price): the payment's sentence", () => {
  assert.equal(API.refusalWords(over(393216)), DAILY);
});

test("the Wallet page, 0x0217 naming header field 13 (the fee): what the rules keep back, and nothing about the daily limit", () => {
  const s = API.refusalWords(over(17629184));
  assert.equal(s, FEE_RESERVE);
  assert.equal(API.refusalWords({ message: "0x0217 OVER_DAILY_LIMIT, detail 17629184: some words" }), FEE_RESERVE);
  assert.doesNotMatch(s, /daily limit/);
});

test("the Wallet page, 0x0217 with no detail, or one that can't be read: the payment's sentence", () => {
  for (const e of [over(undefined), over("x"), { message: "0x0217" }]) assert.equal(API.refusalWords(e), DAILY);
});

test("Auto-approve still on after a 0x0217: the fee's sentence, the Wallet page's same string, and 0x0305 keeps its own", () => {
  assert.equal(Wd.autoLeftWords("0x0217", null, ["Auto-approve until 9 May"]), `Auto-approve couldn't be turned off yet. ${FEE_RESERVE} Still on: Auto-approve until 9 May.`);
  assert.equal(API.feeReserveWords(), API.refusalWords(over(17629184)));
  assert.equal(Wd.autoLeftWords("0x0305", null, []), `Auto-approve couldn't be turned off yet. Your wallet can't pay the fee right now. Add some ${API.CUR} to it, then try again.`);
});

test("a held payment refused 0x0217, whatever field it names: not paid, for the limit or the reserve, in one sentence; the stop keeps its own", () => {
  const x = { txId: "0x" + "12".repeat(32), sendAt: T0 + 600000 };
  const p = { ...x, amount: (60n * R.BASE).toString(), to: `${AT}carol` };
  for (const d of [undefined, ...DETAILS]) {
    const list = [{ txId: x.txId, state: "refused", answer: { body: { error: { message: over(d).data.error.message } } } }];
    assert.equal(Wd.heldState(p, list, T0 + 700000, UTC).words, NO_ROOM, String(d));
  }
  assert.match(Wd.heldWords({ ...x, kind: "stop" }, UTC).noRoom, /^Not sent on .+\.$/);
});

test("the copy check: names, capitals, the stolen Mac on every computer, MetaMask in refusals", () => {
  assert.equal(Wd.recordWords({ kind: "signer-removed", name: "another device" }), "Another device removed: it can't pay, and its Auto-approve ended.");
  assert.equal(Wd.recordWords({ kind: "payment", amount: 60n * R.BASE, to: "0x" + "ab".repeat(20), fee: 34n * 10n ** 14n }), "Paid 60 $fake6529 to 0x abab abab abab abab abab abab abab abab abab abab. Fee 0.0034 $fake6529.");
  assert.match(Wd.STOLEN_MAC, /^If the stolen computer was a Mac, first remove it from your Apple account/);
  assert.equal(API.refusalWords({ message: "0x0212 POLICY_UNMET" }), "This needs another signer too: this computer with your recovery code. Nothing was sent.");
  assert.equal(API.refusalWords({ message: "0x0212 POLICY_UNMET" }, "MetaMask"), "This needs another signer too: MetaMask with your recovery code. Nothing was sent.");
  assert.equal(API.refusalWords({ message: "0x2212 POLICY_ON_MEMBER" }), "Your identity's own rules already cover this wallet, so it can't have rules of its own. Nothing was sent.");
  assert.equal(Wd.promptLine("windows", null, `${AT}alice's change`, Wd.contactPasskeyName(`${AT}alice`)).includes(`'${AT}alice's recovery contact'`), true);
  assert.match(Wd.promptLine("windows", null, "this recovery"), /It shows 'localhost' and '6529 wallet'/, `never '${AT}you'`);
  const m = Wd.homeModel(readOf({ contact: false }), memOf(), T0, UTC);
  assert.deepEqual(m.cards.find((c) => c.key === "who").actions, ["Add a recovery contact", "Replace a signer"]);
  assert.deepEqual(Wd.homeModel(readOf(), memOf({ contact: true }), T0, UTC).cards.find((c) => c.key === "who").actions, ["Replace a signer"]);
  // the stolen-computer page shows the Mac step on Windows too
  const S = { path: "/wallet/lost", chain: {}, session: { wallets: { wallets: [memOf({ contact: true })] } } };
  WL.resetWallet(S);
  WL.walletPage(S, AA);
  S.wl.reads[A0] = readOf();
  S.wl.flow.lost.stolen = true;
  const t = page(S);
  assert.match(t, /If the stolen computer was a Mac, first remove it/);
  assert.match(t, /Lock now, then recover with Ben \(2 days\)/);
  assert.match(textOf(all(WL.walletPage(S, AA).main, ".wlwhy")[0]), /'\x40alice - 6529 wallet', not this recovery\./);
  // a contact who has no wallet: the approval line names the passkey made for helping
  globalThis.location.hash = "#" + WL.encodeAsk({ v: 1, ask: "contact", wallet: A0, handle: "alice", name: "Ben", kt: 6 });
  const J = { path: "/wallet/join", chain: {}, session: {} };
  WL.resetWallet(J);
  const jt = textOf(all(WL.walletPage(J, AA).main, ".wlwhy")[0]);
  globalThis.location.hash = "";
  assert.match(jt, /It shows 'localhost' and '\x40alice's recovery contact', not \x40alice's change\./);
});

const valOf = (e) => e.value || e.getAttribute("value");
test("R1: a MetaMask wallet adds a recovery contact: the link names its signer's kind, MetaMask approves", async () => {
  const mm = { address: A0, handle: "alice", signers: [{ keyType: 1, keyAddress: A0, label: "MetaMask" }, { keyType: 5, keyAddress: B0, label: "Recovery code" }] };
  const S = { path: "/wallet/contact", chain: {}, session: { wallets: { wallets: [mm] } } };
  WL.resetWallet(S);
  WL.walletPage(S, AA);
  S.wl.reads[A0] = readOf({ contact: false });
  const v = WL.walletPage(S, AA);
  const link = valOf(all(v.main, "input.linkin")[0]);
  const ask = WL.decodeAsk(link);
  assert.equal(ask.kt, 1, "the link names MetaMask");
  assert.match(textOf(v.main), /Your wallet app will ask you to approve this change\./);
  assert.doesNotMatch(textOf(v.main), /Why\?/, "no passkey prompt line");
  // Ben's app drafts it for MetaMask: keyType 1, no member, no proof size
  const me = { keyType: 6, keyAddress: R0, rpId: "localhost" };
  const req = WL.contactRequest(ask, R.twoSignerPolicy([A0], B0), me, T0);
  assert.equal(req.keyType, 1);
  assert.equal(req.member, undefined);
  assert.equal(req.proofBytes, undefined);
  assert.deepEqual(req.body, R.defaultPolicy([A0], B0, R0));
  assert.deepEqual(req.newSigners.map((x) => [x.signer, x.keyType]), [[R0, 6]]);
  // Alice's side approves with MetaMask, and refuses a reply made for a passkey
  const P = WL.everydaySigner(mm);
  assert.equal(P.keyType, 1);
  assert.deepEqual(WL.everydayKey(mm), { keyType: 1, keyAddress: A0 });
  assert.deepEqual(WL.everydayKey(memOf({ contact: true })), { keyType: 6, keyAddress: A0 }, "this computer, never the contact");
  assert.ok(WL.replyFits(req, P));
  assert.ok(!WL.replyFits(WL.contactRequest({ ...ask, kt: 6 }, R.twoSignerPolicy([A0], B0), me, T0), P), "an old link's reply, drafted for a passkey");
  const asked = [];
  globalThis.window.ethereum = { request: async (o) => { asked.push(o.method); return "0x" + "ab".repeat(64) + "1b"; } };
  const code = API.codeSigner(Uint8Array.from({ length: 16 }, (_, i) => 5 * i));
  const d = await checkedDraft(API.draftRequest({ op: API.OP.WALLET_LOCK, wallet: A0, signer: P, cosigners: [code], lane: API.LANE.SAFETY, body: { action: 2 } }));
  const sigs = await API.approveDrafts([d], [{ signer: P, cosigners: [code], newSigners: [] }]);
  code.code.forget();
  delete globalThis.window.ethereum;
  assert.deepEqual(asked, ["eth_signTypedData_v4"]);
  assert.deepEqual(sigs[0].map((e) => [e.role, e.keyType]), [[0, 1], [2, 5]]);
  // a passkey wallet's link keeps the passkey kind
  const S6 = { path: "/wallet/contact", chain: {}, session: { wallets: { wallets: [memOf()] } } };
  WL.resetWallet(S6);
  WL.walletPage(S6, AA);
  S6.wl.reads[A0] = readOf({ contact: false });
  assert.equal(WL.decodeAsk(valOf(all(WL.walletPage(S6, AA).main, "input.linkin")[0])).kt, 6);
  assert.equal(WL.contactRequest({ wallet: A0 }, R.twoSignerPolicy([A0], B0), me, T0).keyType, 6, "a link without a kind: a passkey");
  // two devices: drafted for the device whose link it is
  const M2 = "0x" + "d4".repeat(20);
  const two = WL.contactRequest({ wallet: A0, kt: 6, ka: M2 }, R.twoSignerPolicy([A0, M2], B0), me, T0);
  assert.equal(two.member, M2);
  assert.ok(WL.replyFits(two, { keyType: 6, keyAddress: M2 }));
  // replacing the code without a contact names MetaMask
  const Rp = { path: "/wallet/replace", chain: {}, session: { wallets: { wallets: [mm] } } };
  WL.resetWallet(Rp);
  WL.walletPage(Rp, AA);
  Rp.wl.reads[A0] = readOf({ contact: false });
  Rp.wl.flow.replace = { what: "code" };
  assert.match(page(Rp), /Your wallet app still pays up to your daily limit each day/);
});

test("R3: the solo stop's record: its date until it is sent, MetaMask wallets too", () => {
  const x = { txId: "0x" + "34".repeat(32), sendAt: T0 + 6 * R.DAY_MS, until: T0 + 7 * R.DAY_MS - 30 * 60000, kind: "stop" };
  assert.deepEqual(Wd.heldState(x, [], T0, UTC), { words: "The stop goes on Wed 9 Dec, 12:00. Not sent yet.", cancel: true });
  assert.deepEqual(Wd.heldState(x, [{ txId: x.txId, state: "sent" }], x.sendAt + 1000, UTC), { words: "The stop was sent.", sent: true });
  assert.deepEqual(Wd.heldState(x, [], x.sendAt + 3 * 3_600_000, UTC), { words: "Not sent: this computer was off on Wed 9 Dec, 12:00. Send now?", again: true }, "still valid until its own end");
  assert.equal(Wd.cancelStopAsk({ ...x, recoveryAt: T0 + 7 * R.DAY_MS }, UTC), "Cancel the stop? Then the recovery goes through on Thu 10 Dec, 12:00, and whoever has your recovery code takes this wallet.");
  assert.equal(Wd.cancelStopAsk(x, UTC), Wd.cancelStopAsk({ ...x, recoveryAt: T0 + 7 * R.DAY_MS }, UTC), "an older stop: from its end");
  // the Transactions page: "Cancel the stop", then a question with "Keep the stop" first
  const held = { ...x, recoveryAt: T0 + 7 * R.DAY_MS };
  // this browser's own record (the node's copy holds only the public part)
  const recM = memOf({ held: [held], activity: [{ kind: "stopped", by: "this computer alone", txId: x.txId, at: T0, sendAt: x.sendAt }] });
  window.localStorage.setItem("6529.wallets.v1", JSON.stringify({ wallets: [recM] }));
  const S = { path: "/wallet", chain: { currency: { asset_id: "0x" + "0".repeat(64) } }, session: { wallets: { wallets: [recM] } } };
  // the page's clock (wallet.js now(), Date.now, read by heldState for
  // a waiting stop): an hour after the stop was made, before it goes at
  // sendAt, Wed 9 Dec 12:00 UTC; the real clock is put back after
  const realNow = Date.now, R3_NOW = T0 + 3_600_000;
  Date.now = () => R3_NOW;
  try {
    assert.equal(Date.now(), R3_NOW, "the page's clock is the fixed one");
    WL.resetWallet(S);
    WL.walletPage(S, AA);
    S.wl.flow.heldList = [];
    S.path = "/wallet/activity";
    assert.match(page(S), /The stop goes on .* Not sent yet\. Cancel the stop Details/);
    assert.doesNotMatch(page(S), /Cancel Details|\bCancel\b(?! the stop)/, "never a plain Cancel");
    S.wl.flow.askCancel = x.txId;
    const v = WL.walletPage(S, AA);
    assert.match(textOf(v.main), /Cancel the stop\? Then the recovery goes through on .*, and whoever has your recovery code takes this wallet\. Keep the stop Cancel the stop/);
    assert.equal(all(v.main, "[autofocus]").length, 1, "Keep the stop is the default");
  } finally { Date.now = realNow; }
  window.localStorage.removeItem("6529.wallets.v1");
  const mm = { address: A0, signers: [{ keyType: 1, keyAddress: A0, label: "MetaMask" }, { keyType: 5, keyAddress: B0, label: "Recovery code" }] };
  const pending = { kind: "recovery", appliesAtMs: T0 + 7 * R.DAY_MS };
  assert.ok(Wd.soloStopOf(readOf({ contact: false, pending }), mm, T0).can, "MetaMask is the solo stop of a MetaMask wallet");
});

test("no chain words on the wallet's screens", () => {
  for (const s of [Wd.SIGNUP.intro, Wd.FIRST_FEE, K.BROWSER_WORDS, Wd.lockAsk(T0, undefined, UTC), Wd.STOLEN_STEP, Wd.STOLEN_MAC, Wd.MAC_COMES_BACK, Wd.LOST_ASK,
    Wd.cosignWords({ owner: `${AT}alice`, cur: R.defaultPolicy([A0], B0, R0), req: { opType: API.OP.RECOVERY_START, body: { ...R.defaultPolicy([R0], B0, A0), starters: 2 } } }),
    API.refusalWords({ message: "0x0999 SOMETHING_ODD detail" })]) {
    assert.doesNotMatch(s, /\bchain\b|validator|localhost address|\bblock\b|nonce|0x0/i, s);
  }
  assert.equal(API.refusalWords({ message: "0x0999 SOMETHING_ODD detail" }), "That didn't go through. Nothing was sent.");
  assert.equal(API.refusalDetail({ message: "0x0999 SOMETHING_ODD detail" }), "0x0999 SOMETHING_ODD detail", "behind Details");
});

test("no currency left unfilled in any 0x0217 sentence, and no asset holds a bare {CUR}", async () => {
  const { readFileSync, readdirSync } = await import("node:fs");
  const CS = await import("../assets/cosign.js");
  const ID = await import("../assets/identity.js");
  const x = { txId: "0x" + "12".repeat(32), sendAt: T0 + 600000, amount: (60n * R.BASE).toString(), to: `${AT}carol` };
  const idErr = (d) => ({ status: 422, data: { read: {}, error: { code: "inadmissible", message: over(d).data.error.message } } });
  const named = [API.overLimitWords(), API.feeReserveWords(), Wd.autoLeftWords("0x0217", null, []), ID.resultWords("OVER_DAILY_LIMIT"),
    ...[undefined, ...DETAILS].flatMap((d) => [API.refusalWords(over(d)), ID.refusalWords(idErr(d))])];
  for (const s of named) {
    assert.ok(s.includes(API.CUR), s);
    assert.doesNotMatch(s, /\{CUR\}|\$\{|undefined/, s);
  }
  const unnamed = [Wd.heldState(x, [{ txId: x.txId, state: "refused", answer: { body: { error: { message: "0x0217 OVER_DAILY_LIMIT" } } } }], T0 + 700000, UTC).words,
    CS.walletRuleWords({ entry0: A0, entry0KeyType: 6, rule: { kind: "wallet" } }, { code: "0x0217" })];
  for (const s of unnamed) assert.doesNotMatch(s, /\{CUR\}|\$\{|undefined/, s);
  const dir = new URL("../assets/", import.meta.url);
  for (const f of readdirSync(dir).filter((f) => f.endsWith(".js"))) assert.doesNotMatch(readFileSync(new URL(f, dir), "utf8"), /(?<!\$)\{CUR\}/, f);
});

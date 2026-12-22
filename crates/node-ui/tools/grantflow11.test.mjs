// The grant flow's async answers apply only to the flow and the request
// they answer (inventory D10): a wallet signature that comes back after
// Cancel is never submitted, a draft for a cancelled flow never reaches
// the new one, and after the wallet signed the words never say "Nothing
// was signed." (LB11, LB12). Each test failed on the page before.
//
//   node --test crates/node-ui/tools/grantflow11.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { ACCOUNT, PUB, rec, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const U = await import("../assets/setup.js");
const G = await import("../assets/grant.js");

const T = V.MAINNET_FIRST_DAY + 5;
const SIG = "0x" + "5a".repeat(65);
// A draft the page's own check accepts: this computer's key, all shares.
function validTyped(network = "mainnet") {
  return {
    primaryType: "ValidatorGrant",
    domain: { name: G.DOMAIN_NAME, version: G.DOMAIN_VERSION, salt: network === "mainnet" ? G.MAINNET_SALT : "0x" + "00".repeat(32) },
    types: {
      EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }],
      ValidatorGrant: [["purpose", "string"], ["account", "address"], ["authVersion", "uint64"], ["refBlockNumber", "uint64"], ["refBlockHash", "bytes32"], ["keys", "ValidatorKey[]"]].map(([name, type]) => ({ name, type })),
      ValidatorKey: [{ name: "pubkey", type: "bytes" }, { name: "share", type: "uint16" }],
    },
    message: { purpose: G.PURPOSE, account: ACCOUNT, authVersion: "1", refBlockNumber: "26315346", refBlockHash: "0x" + "ab".repeat(32), keys: [{ pubkey: PUB, share: "10000" }] },
  };
}
const settle = async () => { for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r)); };
const quiet = console.warn;

// What the page sent the node, and how the node answers: by default every
// command succeeds.
let sent = [];
let answer = () => ({ ok: true, status: 200, json: async () => ({ grant_hash: "0x" + "ab".repeat(32) }) });
globalThis.fetch = async (path, o = {}) => {
  sent.push([path, o.body ? JSON.parse(o.body) : null]);
  return answer(path, o.body ? JSON.parse(o.body) : null);
};
const submits = () => sent.filter(([, b]) => b && b.command === "submit_grant");

// A wallet whose signature comes back when the test says.
function wallet() {
  const w = { pending: [] };
  w.provider = { request: ({ method }) => (method === "eth_signTypedData_v4" ? new Promise((ok, no) => w.pending.push({ ok, no })) : Promise.resolve([ACCOUNT])) };
  w.info = { name: "MetaMask", uuid: "mm" };
  return w;
}

// The review step, the wallet connected and the draft checked.
function review(w, version = 2) {
  store.clear();
  sent = [];
  const S = state(status({ today: T, cycles: [rec(T, "OPEN")] }), { setup: undefined });
  S.session.mode = "node";
  S.grantPlan = null;
  const typed = { message: { keys: [{ pubkey: PUB, share: "1" }], authVersion: String(version), refBlockNumber: "26315346" } };
  S.gf = { phase: "review", wallet: w, account: ACCOUNT,
    acct: { address: ACCOUNT, wallets: [ACCOUNT], tdh: 100, tdh_source: "own", tdh_state: "COUNTED", latest_grant: null }, verdict: "ok",
    draft: { typed, text: JSON.stringify(typed), digest: "0x" + "11".repeat(32), problems: [] }, others: 0 };
  return S;
}

// Presses the button that opens the wallet.
function openWallet(S, A) {
  const b = all(U.authorize(S, A).main, "button").find((x) => /Open MetaMask to sign/.test(textOf(x)));
  assert.ok(b, "the wallet's button");
  b.click();
}

test("acceptReply: an answer applies only to the flow and the request it answers", () => {
  const g = { req: 2 };
  assert.deepEqual(G.acceptReply(g, g, 2, "x"), { apply: true, log: null });
  assert.equal(G.acceptReply({}, g, 2, "x").apply, false, "a cancelled flow");
  assert.equal(G.acceptReply(g, g, 1, "x").apply, false, "an older request");
  assert.equal(G.acceptReply(g, g, null, "x").apply, true, "no request to match");
});

test("LB11: a signature that comes back after Cancel is never submitted, and the new flow shows no error", async () => {
  console.warn = () => {};
  try {
    const w = wallet();
    const S = review(w);
    const A = actions();
    openWallet(S, A);
    await settle();
    assert.equal(S.gf.phase, "signing");
    G.resetFlow(S); // Cancel
    const fresh = S.gf;
    w.pending[0].ok(SIG);
    await settle();
    assert.equal(submits().length, 0, "nothing submitted");
    assert.equal(S.gf, fresh);
    assert.equal(S.gf.phase, "connect", "the new flow stays where it is");
    assert.equal(S.gf.msg ?? null, null);
  } finally { console.warn = quiet; }
});

test("LB11: a late signature never goes out against a new flow's draft of the same version", async () => {
  console.warn = () => {};
  try {
    const w = wallet();
    const S = review(w, 3);
    const A = actions();
    openWallet(S, A);
    await settle();
    // Cancel, then a new connect drafts again: the node picks the same
    // version, with other content.
    const w2 = wallet();
    const S2 = review(w2, 3);
    S.gf = S2.gf;
    w.pending[0].ok(SIG);
    await settle();
    assert.equal(submits().length, 0, "the first signature is dropped");
    assert.equal(S.gf.phase, "review");
  } finally { console.warn = quiet; }
});

test("LB12: a refusal after the wallet signed says the wallet signed, never 'Nothing was signed.'", async () => {
  const w = wallet();
  const S = review(w);
  const A = actions();
  answer = () => ({ ok: false, status: 409, json: async () => ({ error: "Another device prepared authorization #2." }) });
  try {
    openWallet(S, A);
    await settle();
    w.pending[0].ok(SIG);
    await settle();
    assert.equal(submits().length, 1);
    assert.equal(S.gf.phase, "error");
    const t = textOf(U.authorize(S, A).main);
    assert.match(t, /Your wallet signed, but the validator didn't take it\./);
    assert.doesNotMatch(t, /Nothing was signed/);
  } finally { answer = () => ({ ok: true, status: 200, json: async () => ({}) }); }
});

test("LB12: a validator that doesn't answer after the wallet signed points to Keys", async () => {
  const w = wallet();
  const S = review(w);
  const A = actions();
  answer = () => { throw new TypeError("Failed to fetch"); };
  try {
    openWallet(S, A);
    await settle();
    w.pending[0].ok(SIG);
    await settle();
    const t = textOf(U.authorize(S, A).main);
    assert.match(t, /Your wallet signed, but the validator didn't answer\. Keys shows whether it took the authorization\./);
    assert.doesNotMatch(t, /Nothing was signed|returned an error|didn't take it/);
  } finally { answer = () => ({ ok: true, status: 200, json: async () => ({}) }); }
});

test("a wallet that refuses before signing still says nothing was signed", async () => {
  const w = wallet();
  const S = review(w);
  const A = actions();
  openWallet(S, A);
  await settle();
  w.pending[0].no(Object.assign(new Error("User rejected the request."), { code: 4001 }));
  await settle();
  assert.equal(S.gf.phase, "rejected");
  assert.match(textOf(U.authorize(S, A).main), /Nothing was signed/);
});

test("a second press while the wallet is open opens no second request", async () => {
  const w = wallet();
  const S = review(w);
  const A = actions();
  openWallet(S, A);
  await settle();
  const before = w.pending.length;
  const again = all(U.authorize(S, A).main, "button").find((x) => /Open MetaMask to sign/.test(textOf(x)));
  if (again) again.click();
  await settle();
  assert.equal(w.pending.length, before);
});

// A node answer the test releases when it says.
function held() {
  const h = {};
  h.promise = new Promise((ok) => { h.release = ok; });
  return h;
}

test("LB11: an account look-up or a draft that comes back after Cancel never reaches the new flow", async () => {
  console.warn = () => {};
  for (const hold of ["account", "draft"]) {
    const late = held();
    const acct = { ok: true, status: 200, json: async () => ({ address: ACCOUNT, wallets: [ACCOUNT], tdh: 5000, tdh_state: "COUNTED", is_contract: false, delegate_only: false, latest_grant: null }) };
    const drafted = { ok: true, status: 200, json: async () => ({ typed_data: "{}", digest: "0x" + "22".repeat(32) }) };
    answer = (path, body) => {
      if (path.startsWith("/api/v1/account/")) return hold === "account" ? late.promise.then(() => acct) : acct;
      if (body && body.command === "draft_grant") return hold === "draft" ? late.promise.then(() => drafted) : drafted;
      return { ok: true, status: 200, json: async () => ({}) };
    };
    try {
      store.clear();
      sent = [];
      const S = state(status({ today: T, cycles: [rec(T, "OPEN")], pending: ["GRANT"] }), { setup: undefined });
      S.session.mode = "node";
      S.path = "/setup/authorize";
      S.gf = { phase: "connect", phoneForm: true, ph: { addr: ACCOUNT, err: null } };
      const A = actions();
      const inp = all(U.authorize(S, A).main, "#phoneaddr")[0];
      for (const f of inp.listeners.keydown) f({ key: "Enter", preventDefault() {} });
      await settle();
      G.resetFlow(S); // Cancel
      const fresh = S.gf;
      const drafts = sent.filter(([, b]) => b && b.command === "draft_grant").length;
      late.release();
      await settle();
      assert.equal(S.gf, fresh, hold);
      assert.equal(S.gf.phase, "connect", hold);
      assert.equal(S.gf.draft, undefined, `${hold}: no draft in the new flow`);
      assert.equal(S.gf.acct, undefined, `${hold}: no account in the new flow`);
      assert.equal(sent.filter(([, b]) => b && b.command === "draft_grant").length, drafts, `${hold}: no draft asked for after Cancel`);
    } finally {
      console.warn = quiet;
      answer = () => ({ ok: true, status: 200, json: async () => ({}) });
    }
  }
});

test("a grant the node took while the holder pressed Cancel is recorded, and a move still retires the old key", async () => {
  console.warn = () => {};
  const submit = held();
  answer = (path, body) => (body && body.command === "submit_grant"
    ? submit.promise.then(() => ({ ok: true, status: 200, json: async () => ({ grant_hash: "0x" + "6a".repeat(32) }) }))
    : { ok: true, status: 200, json: async () => ({}) });
  try {
    const w = wallet();
    const S = review(w);
    S.grantPlan = { variant: "move", account: null, keys: [["0x" + "6a".repeat(32), 10000]], pubkeys: [PUB], from: "0x" + "11".repeat(20), retire: "0x" + "99".repeat(32) };
    const A = actions();
    openWallet(S, A);
    await settle();
    w.pending[0].ok(SIG);
    await settle();
    assert.equal(submits().length, 1, "sent");
    G.resetFlow(S); // Cancel while the node answers
    S.grantPlan = null; // and the page left the plan behind
    const fresh = S.gf;
    submit.release();
    await settle();
    assert.equal(sent.filter(([, b]) => b && b.command === "retire_key").length, 1, "the moved computer's old key is retired");
    assert.ok(S.lastGrant && S.lastGrant.grant_hash, "the grant is recorded");
    assert.equal(S.gf, fresh, "the new flow stays where the holder put it");
  } finally {
    console.warn = quiet;
    answer = () => ({ ok: true, status: 200, json: async () => ({}) });
  }
});

test("acceptReply: a draft another draft replaced is stale, counted apart from the wallet's requests", () => {
  const g = { req: 1, draftReq: 2 };
  assert.equal(G.acceptReply(g, g, 1, "x", "draftReq").apply, false);
  assert.equal(G.acceptReply(g, g, 2, "x", "draftReq").apply, true);
  assert.equal(G.acceptReply(g, g, 1, "x").apply, true, "the wallet's counter is its own");
});

test("a second draft in one flow wins over the first one's late answer", async () => {
  console.warn = () => {};
  const first = held();
  let n = 0;
  const acct = { ok: true, status: 200, json: async () => ({ address: ACCOUNT, wallets: [ACCOUNT], tdh: 5000, tdh_state: "COUNTED", is_contract: false, delegate_only: false, latest_grant: null }) };
  const drafted = (digest) => ({ ok: true, status: 200, json: async () => ({ typed_data: "{}", digest }) });
  answer = (path, body) => {
    if (path.startsWith("/api/v1/account/")) return acct;
    if (body && body.command === "draft_grant") return ++n === 1 ? first.promise.then(() => drafted("0x" + "11".repeat(32))) : drafted("0x" + "33".repeat(32));
    return { ok: true, status: 200, json: async () => ({}) };
  };
  try {
    store.clear();
    sent = [];
    const S = state(status({ today: T, cycles: [rec(T, "OPEN")], pending: ["GRANT"] }), { setup: undefined });
    S.session.mode = "node";
    S.path = "/setup/authorize";
    S.gf = { phase: "connect", phoneForm: true, ph: { addr: ACCOUNT, err: null } };
    const A = actions();
    const enter = () => { const inp = all(U.authorize(S, A).main, "#phoneaddr")[0]; for (const f of inp.listeners.keydown) f({ key: "Enter", preventDefault() {} }); };
    enter();
    await settle();
    const flowObj = S.gf;
    // The holder goes back and continues again in the same flow while the
    // first draft is still out.
    S.gf.phase = "connect";
    enter();
    await settle();
    assert.equal(S.gf, flowObj, "one flow");
    assert.equal(S.gf.draft && S.gf.draft.digest, "0x" + "33".repeat(32));
    first.release();
    await settle();
    assert.equal(S.gf.draft.digest, "0x" + "33".repeat(32), "the first draft's late answer is dropped");
  } finally {
    console.warn = quiet;
    answer = () => ({ ok: true, status: 200, json: async () => ({}) });
  }
});

test("the signing tool saves nothing for a flow the holder left", async () => {
  console.warn = () => {};
  const late = held();
  answer = (path, body) => (body && body.command === "draft_grant"
    ? late.promise.then(() => ({ ok: true, status: 200, json: async () => ({ typed_data: "{}", digest: "0x" + "44".repeat(32) }) }))
    : { ok: true, status: 200, json: async () => ({}) });
  try {
    store.clear();
    sent = [];
    const S = state(status({ today: T, cycles: [rec(T, "OPEN")], pending: ["GRANT"] }), { setup: undefined });
    S.session.mode = "node";
    S.path = "/setup/authorize";
    S.gf = { phase: "connect", x: { account: ACCOUNT, sig: "", err: null, typed: null } };
    const old = S.gf;
    const A = actions();
    const save = all(U.authorize(S, A).main, "button").find((b) => /Save the message/.test(textOf(b)));
    assert.ok(save, "the signing tool's Save");
    save.click();
    await settle();
    G.resetFlow(S); // Cancel
    late.release();
    await settle();
    assert.equal(old.x.typed, null, "nothing saved");
    assert.equal(old.x.err, null);
  } finally {
    console.warn = quiet;
    answer = () => ({ ok: true, status: 200, json: async () => ({}) });
  }
});

// The app says how each save ended (lib.js whenAppSaved), possibly long
// after the press: a Mac asks once about Downloads. A first save's answer
// that comes after a second Save, or after the holder left, changes
// nothing (the late failure wiped the second save).
test("the signing tool: a late answer for an earlier save leaves the save in force alone", async () => {
  console.warn = () => {};
  const drafted = () => ({ ok: true, status: 200, json: async () => ({ typed_data: JSON.stringify(validTyped()), digest: "0x" + "44".repeat(32) }) });
  answer = (path, body) => (body && body.command === "draft_grant" ? drafted() : { ok: true, status: 200, json: async () => ({}) });
  const real = { create: URL.createObjectURL, revoke: URL.revokeObjectURL };
  let n = 0;
  URL.createObjectURL = () => `blob:http://127.0.0.1:27183/grant-${++n}`;
  URL.revokeObjectURL = () => {};
  window.validatorApp = { saves: 1 };
  try {
    store.clear();
    sent = [];
    const S = state(status({ today: T, cycles: [rec(T, "OPEN")], pending: ["GRANT"] }), { setup: undefined });
    S.session.mode = "node";
    S.session.app = true;
    S.path = "/setup/authorize";
    S.gf = { phase: "connect", x: { account: ACCOUNT, sig: "", err: null, typed: null } };
    const A = actions();
    const press = () => all(U.authorize(S, A).main, "button").find((b) => /Save the message/.test(textOf(b))).click();
    press();
    await settle();
    const x = S.gf.x;
    assert.equal(x.saved, false, "saving");
    const first = x.typed;
    // The second press's draft is still out when the first save's answer
    // comes (review, slice 2b): that answer changes nothing.
    const slow = held();
    answer = (path, body) => (body && body.command === "draft_grant" ? slow.promise.then(drafted) : { ok: true, status: 200, json: async () => ({}) });
    press();
    await settle();
    // the first save's answer, by its address: it failed
    window.appSaved(false, null, "blob:http://127.0.0.1:27183/grant-1");
    assert.equal(x.err, null, "no error for a save a later press replaced");
    slow.release();
    await settle();
    assert.notEqual(x.typed, first, "the second save is in force");
    answer = (path, body) => (body && body.command === "draft_grant" ? drafted() : { ok: true, status: 200, json: async () => ({}) });
    assert.ok(x.typed, "the second save's message stays");
    assert.equal(x.err, null);
    assert.equal(x.saved, false, "still saving the second");
    window.appSaved(true, "grant (2).json", "blob:http://127.0.0.1:27183/grant-2");
    assert.equal(x.saved, "grant (2).json");
    // a save answered after the holder left the flow changes nothing
    press();
    await settle();
    G.resetFlow(S);
    window.appSaved(false, null, "blob:http://127.0.0.1:27183/grant-3");
    assert.equal(x.err, null);
  } finally {
    console.warn = quiet;
    Object.assign(URL, { createObjectURL: real.create, revokeObjectURL: real.revoke });
    delete window.validatorApp;
    answer = () => ({ ok: true, status: 200, json: async () => ({}) });
  }
});

// A draft that fails after a later press started, and an error a later
// good draft replaces (review, slice 2c).
test("the signing tool: an earlier press's failed draft never shows over the later one", async () => {
  console.warn = () => {};
  const good = () => ({ ok: true, status: 200, json: async () => ({ typed_data: JSON.stringify(validTyped()), digest: "0x" + "55".repeat(32) }) });
  const bad = { ok: false, status: 503, json: async () => ({ error: "The validator is busy." }) };
  const real = { create: URL.createObjectURL, revoke: URL.revokeObjectURL };
  URL.createObjectURL = () => "blob:http://127.0.0.1:27183/grant-x";
  URL.revokeObjectURL = () => {};
  try {
    store.clear();
    sent = [];
    const S = state(status({ today: T, cycles: [rec(T, "OPEN")], pending: ["GRANT"] }), { setup: undefined });
    S.session.mode = "node";
    S.path = "/setup/authorize";
    S.gf = { phase: "connect", x: { account: ACCOUNT, sig: "", err: null, typed: null } };
    const A = actions();
    const press = () => all(U.authorize(S, A).main, "button").find((b) => /Save the message/.test(textOf(b))).click();
    const slow = held();
    answer = (path, body) => (body && body.command === "draft_grant" ? slow.promise.then(() => bad) : { ok: true, status: 200, json: async () => ({}) });
    press();
    await settle();
    answer = (path, body) => (body && body.command === "draft_grant" ? good() : { ok: true, status: 200, json: async () => ({}) });
    press();
    await settle();
    const x = S.gf.x;
    assert.ok(x.typed, "the second press's draft is in force");
    slow.release();
    await settle();
    assert.equal(x.err, null, "the first press's failure isn't shown");
    // a failure, then a good press: the error goes
    answer = (path, body) => (body && body.command === "draft_grant" ? bad : { ok: true, status: 200, json: async () => ({}) });
    press();
    await settle();
    assert.ok(x.err, "this press's failure is shown");
    answer = (path, body) => (body && body.command === "draft_grant" ? good() : { ok: true, status: 200, json: async () => ({}) });
    press();
    await settle();
    assert.equal(x.err, null, "a good draft clears it");
  } finally {
    console.warn = quiet;
    Object.assign(URL, { createObjectURL: real.create, revokeObjectURL: real.revoke });
    answer = () => ({ ok: true, status: 200, json: async () => ({}) });
  }
});

test("the signing tool: a later press replaces the earlier one's message and its save", async () => {
  console.warn = () => {};
  const good = (digest) => ({ ok: true, status: 200, json: async () => ({ typed_data: JSON.stringify(validTyped()), digest }) });
  const bad = { ok: false, status: 503, json: async () => ({ error: "The validator is busy." }) };
  const real = { create: URL.createObjectURL, revoke: URL.revokeObjectURL };
  URL.createObjectURL = () => "blob:http://127.0.0.1:27183/grant-y";
  URL.revokeObjectURL = () => {};
  window.validatorApp = { saves: 1 };
  try {
    store.clear();
    sent = [];
    const S = state(status({ today: T, cycles: [rec(T, "OPEN")], pending: ["GRANT"] }), { setup: undefined });
    S.session.mode = "node";
    S.session.app = true;
    S.path = "/setup/authorize";
    S.gf = { phase: "connect", x: { account: ACCOUNT, sig: "", err: null, typed: null } };
    const A = actions();
    const press = () => all(U.authorize(S, A).main, "button").find((b) => /Save the message/.test(textOf(b))).click();
    // press 1's draft comes back after press 2's: press 2's stays
    const slow = held();
    answer = (path, body) => (body && body.command === "draft_grant" ? slow.promise.then(() => good("0x" + "11".repeat(32))) : { ok: true, status: 200, json: async () => ({}) });
    press();
    await settle();
    answer = (path, body) => (body && body.command === "draft_grant" ? good("0x" + "22".repeat(32)) : { ok: true, status: 200, json: async () => ({}) });
    press();
    await settle();
    const x = S.gf.x;
    slow.release();
    await settle();
    assert.equal(x.digest, "0x" + "22".repeat(32), "the later press's draft is in force");
    // the app is saving press 2's file; press 3 fails: no "Saving…" left
    assert.equal(x.saved, false);
    answer = (path, body) => (body && body.command === "draft_grant" ? bad : { ok: true, status: 200, json: async () => ({}) });
    press();
    await settle();
    assert.ok(x.err, "press 3's failure is shown");
    assert.notEqual(x.saved, false, "no save is under way");
    assert.equal(x.typed, null, "no message is in force");
  } finally {
    console.warn = quiet;
    Object.assign(URL, { createObjectURL: real.create, revokeObjectURL: real.revoke });
    delete window.validatorApp;
    answer = () => ({ ok: true, status: 200, json: async () => ({}) });
  }
});

test("a wallet answer that comes after the step moved on is logged, not shown", async () => {
  const logged = [];
  console.warn = (m) => logged.push(m);
  try {
    const w = wallet();
    const S = review(w);
    const A = actions();
    openWallet(S, A);
    await settle();
    S.gf.phase = "review"; // the step moved on in the same flow
    w.pending[0].no(Object.assign(new Error("User rejected the request."), { code: 4001 }));
    await settle();
    assert.equal(S.gf.phase, "review", "not turned into 'You cancelled'");
    assert.ok(logged.some((m) => /after the step moved on/.test(m)), logged.join("\n"));
  } finally { console.warn = quiet; }
});

test("LB17: once drafted, the eyebrow names the number the wallet signs", () => {
  const w = wallet();
  const S = review(w, 7);
  S.status.account = { address: ACCOUNT, latest_grant: { auth_version: 2, state: "EFFECTIVE", keys: [] } };
  S.path = "/grant";
  S.grantPlan = { variant: "add", account: ACCOUNT, keys: [["0x" + "6a".repeat(32), 10000]], pubkeys: [PUB] };
  const t = textOf(G.grantPage(S, actions()).main);
  assert.match(t, /Authorization #7/, t.slice(0, 200));
  assert.doesNotMatch(t, /Authorization #3/);
});

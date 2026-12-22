// The family pack (0.31.7): where this computer signs for two or more
// identities, each identity's 6529 wallets are its own, in this browser and
// on the node. The second identity's pages don't read the first's wallets,
// passkey names or saved recipients, and the first's don't read the
// second's; the first keeps the record it had, which 0.31.5 and 0.31.6 read.
// Run: node --test crates/node-ui/tools/

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom } from "./dom.mjs";

installDom();
const API = await import("../assets/wallet-api.js");

const KEY = "6529.wallets.v1";
const PICK = "validator.account";
const FIRST = "0x" + "e1".repeat(20), SECOND = "0x" + "e2".repeat(20);
const W1 = "0x" + "a1".repeat(20), W2 = "0x" + "b2".repeat(20);
const FRIEND1 = "0x" + "c3".repeat(20), FRIEND2 = "0x" + "d4".repeat(20);
const record = (address, handle, label, friend, name) => ({
  wallets: [{
    address, handle,
    signers: [{ keyType: 6, keyAddress: "0x" + handle.length.toString(16).padStart(2, "0").repeat(20), label }],
    recipients: [{ address: friend, name, savedMs: 1 }],
  }],
});
const firstRec = record(W1, "first", "First's MacBook", FRIEND1, "Carol");
const secondRec = record(W2, "second", "Second's phone", FRIEND2, "Dave");
const page = (accounts, session) => ({ status: { accounts }, session });
const two = () => page(
  [{ address: FIRST, wallets: [FIRST] }, { address: SECOND, wallets: [SECOND, "0x" + "f5".repeat(20)] }],
  { wallets: firstRec, identity_wallets: { [SECOND]: secondRec } },
);
const words = (m) => JSON.stringify(m);
const pick = (v) => (v === null ? window.localStorage.removeItem(PICK) : window.localStorage.setItem(PICK, v));
const clear = () => { for (const k of [PICK, KEY, `${KEY}.${SECOND}`, `${KEY}.${FIRST}`]) window.localStorage.removeItem(k); };

test("each identity reads only its own wallets, passkey names and saved recipients", () => {
  clear();
  try {
    const S = two();
    // no pick, All identities, or the first: the first's record
    for (const p of [null, "all", FIRST, FIRST.toUpperCase().replace("0X", "0x")]) {
      pick(p);
      assert.equal(API.walletIdentity(S), null, String(p));
      const m = API.loadMemory(S);
      assert.deepEqual(m.wallets.map((w) => w.handle), ["first"], String(p));
      for (const theirs of ["second", "Second's phone", "Dave", W2, FRIEND2]) assert.ok(!words(m).includes(theirs), `${p}: ${theirs}`);
    }
    // the second, by its address or by one of its wallets: the second's
    for (const p of [SECOND, SECOND.toUpperCase().replace("0X", "0x"), "0x" + "f5".repeat(20)]) {
      pick(p);
      assert.equal(API.walletIdentity(S), SECOND, p);
      const m = API.loadMemory(S);
      assert.deepEqual(m.wallets.map((w) => w.handle), ["second"], p);
      assert.deepEqual(m.wallets[0].signers.map((x) => x.label), ["Second's phone"]);
      assert.deepEqual(m.wallets[0].recipients.map((x) => x.name), ["Dave"]);
      for (const theirs of ["first", "First's MacBook", "Carol", W1, FRIEND1]) assert.ok(!words(m).includes(theirs), `${p}: ${theirs}`);
    }
    // the second with no record yet: none, never the first's
    pick(SECOND);
    const bare = API.loadMemory(page(S.status.accounts, { wallets: firstRec }));
    assert.deepEqual(bare.wallets, [], "the second starts with no wallets");
    // a pick that isn't one of them shows the first's, as the switch does
    pick("0x" + "99".repeat(20));
    assert.equal(API.walletIdentity(S), null);
    // one identity here: always its record, whatever was picked before
    pick(SECOND);
    const one = page([{ address: FIRST, wallets: [FIRST] }], { wallets: firstRec });
    assert.equal(API.walletIdentity(one), null);
    assert.deepEqual(API.loadMemory(one).wallets.map((w) => w.handle), ["first"]);
  } finally { clear(); }
});

test("this browser keeps each identity's copy apart, the first's where it always was", () => {
  clear();
  try {
    const S = two();
    const mine1 = { wallets: [{ ...firstRec.wallets[0], activity: [{ id: "first-sent" }] }] };
    const mine2 = { wallets: [{ ...secondRec.wallets[0], activity: [{ id: "second-sent" }] }] };
    window.localStorage.setItem(KEY, JSON.stringify(mine1));
    window.localStorage.setItem(`${KEY}.${SECOND}`, JSON.stringify(mine2));
    pick(SECOND);
    const m2 = API.loadMemory(S);
    assert.deepEqual(m2.wallets[0].activity, [{ id: "second-sent" }]);
    assert.ok(!words(m2).includes("first-sent"));
    assert.deepEqual(API.ownMemory().wallets.map((w) => w.handle), ["second"], "this browser's own copy is the second's");
    assert.deepEqual(API.storedMemory().wallets.map((w) => w.handle), ["second"]);
    pick(FIRST);
    const m1 = API.loadMemory(S);
    assert.deepEqual(m1.wallets[0].activity, [{ id: "first-sent" }]);
    assert.ok(!words(m1).includes("second-sent"));
    assert.deepEqual(API.ownMemory().wallets.map((w) => w.handle), ["first"]);
  } finally { clear(); }
});

// The node as the page sees it answer a save: its whole memory, with the
// records owned as memory.rs owned() keeps them (the first identity's in
// `wallets`, each other's by its address).
const nodeStub = (S, posts) => async (path, init) => {
  const body = JSON.parse(init.body);
  posts.push({ path, body });
  const first = String(API.identitiesHere(S)[0].address).toLowerCase();
  const id = String(body.identity || first).toLowerCase();
  const sess = S.session;
  if (id === first) { sess.wallets = body.wallets; sess.wallets_owner = first; }
  else sess.identity_wallets = { ...(sess.identity_wallets || {}), [id]: body.wallets };
  const reply = { key_names: {}, moment_seen: null, wallets: sess.wallets, wallets_owner: sess.wallets_owner, identity_wallets: sess.identity_wallets };
  return { ok: true, status: 200, json: async () => JSON.parse(JSON.stringify(reply)) };
};

test("saving under the second identity names it to the node and leaves the first's record as it was", async () => {
  clear();
  const fetch0 = globalThis.fetch;
  const posts = [];
  try {
    const S = two();
    globalThis.fetch = nodeStub(S, posts);
    const before = JSON.stringify({ wallets: [{ ...firstRec.wallets[0], activity: [{ id: "first-sent" }] }], owner: FIRST });
    window.localStorage.setItem(KEY, before);
    pick(SECOND);
    const mem = API.loadMemory(S);
    const saved = await API.saveMemory(S, { ...mem, wallets: [{ ...mem.wallets[0], handle: "second2" }] });
    assert.deepEqual(saved.wallets.map((w) => w.handle), ["second2"]);
    assert.equal(posts.length, 1);
    assert.equal(posts[0].path, "/api/v1/ui");
    assert.equal(posts[0].body.identity, SECOND, "the node is told whose record it is");
    assert.deepEqual(posts[0].body.wallets.wallets.map((w) => w.handle), ["second2"]);
    assert.ok(!words(posts[0].body).includes("first"), "nothing of the first's goes with it");
    assert.equal(window.localStorage.getItem(KEY), before, "this browser's copy of the first's is as it was");
    const kept2 = JSON.parse(window.localStorage.getItem(`${KEY}.${SECOND}`));
    assert.deepEqual([kept2.owner, kept2.wallets.map((w) => w.handle)], [SECOND, ["second2"]], "kept with its owner");
    assert.deepEqual(S.session.wallets, firstRec, "the node's record of the first's is as it was");
    assert.deepEqual(S.session.identity_wallets[SECOND].wallets.map((w) => w.handle), ["second2"]);
    // the first's: named to the node too, kept where 0.31.5 and 0.31.6 read it
    pick(FIRST);
    const mem1 = API.loadMemory(S);
    await API.saveMemory(S, { ...mem1, wallets: [{ ...mem1.wallets[0], handle: "first2" }] });
    assert.equal(posts.length, 2);
    assert.equal(posts[1].body.identity, FIRST);
    assert.deepEqual(posts[1].body.wallets.wallets.map((w) => w.handle), ["first2"]);
    assert.deepEqual(JSON.parse(window.localStorage.getItem(KEY)).wallets.map((w) => w.handle), ["first2"]);
    assert.deepEqual(JSON.parse(window.localStorage.getItem(`${KEY}.${SECOND}`)).wallets.map((w) => w.handle), ["second2"]);
    assert.deepEqual([S.session.wallets.wallets.map((w) => w.handle), S.session.wallets_owner], [["first2"], FIRST]);
  } finally { globalThis.fetch = fetch0; clear(); }
});

// The first identity's record goes by its owner, not by its place: Remove
// the first of two, and the one left reads its own record and nothing of
// the first's; its next save stays its own; the first made first again
// (the node's remember) reads its own again. A record from before 0.31.7
// has no owner and is the first's when first read.
test("removing the first identity leaves the other its own wallets, passkey names, recipients and activity", async () => {
  clear();
  const fetch0 = globalThis.fetch;
  const posts = [];
  try {
    const S = two();
    S.status.account = S.status.accounts[0];
    globalThis.fetch = nodeStub(S, posts);
    // a copy from before 0.31.7: the first's, stamped when first read
    window.localStorage.setItem(KEY, JSON.stringify({ wallets: [{ ...firstRec.wallets[0], activity: [{ id: "first-sent" }] }] }));
    window.localStorage.setItem(`${KEY}.${SECOND}`, JSON.stringify({ wallets: [{ ...secondRec.wallets[0], activity: [{ id: "second-sent" }] }], owner: SECOND }));
    pick(null);
    assert.deepEqual(API.loadMemory(S).wallets.map((w) => w.handle), ["first"]);
    assert.equal(JSON.parse(window.localStorage.getItem(KEY)).owner, FIRST, "stamped with the first");
    S.session.wallets_owner = FIRST;
    // Remove the first: one identity left, its own account and no list;
    // the page's session still the one from before (the node not read yet)
    S.status.accounts = [];
    S.status.account = { address: SECOND, wallets: [SECOND, "0x" + "f5".repeat(20)] };
    pick(SECOND);
    assert.equal(API.walletIdentity(S), null, "one identity: no pick");
    assert.equal(API.whose(S), SECOND);
    const m = API.loadMemory(S);
    assert.deepEqual(m.wallets.map((w) => w.handle), ["second"]);
    assert.deepEqual(m.wallets[0].signers.map((x) => x.label), ["Second's phone"]);
    assert.deepEqual(m.wallets[0].recipients.map((x) => x.name), ["Dave"]);
    assert.deepEqual(m.wallets[0].activity, [{ id: "second-sent" }]);
    for (const theirs of ["first", "First's MacBook", "Carol", W1, FRIEND1, "first-sent"]) assert.ok(!words(m).includes(theirs), theirs);
    const top = JSON.parse(window.localStorage.getItem(KEY));
    assert.equal(top.owner, SECOND, "the one left's copy came up");
    assert.equal(window.localStorage.getItem(`${KEY}.${SECOND}`), null);
    const away = JSON.parse(window.localStorage.getItem(`${KEY}.${FIRST}`));
    assert.deepEqual([away.owner, away.wallets[0].activity], [FIRST, [{ id: "first-sent" }]], "the first's kept under its address");
    // the node's session as it serves it after the Remove (memory.rs owned)
    S.session = { wallets: secondRec, wallets_owner: SECOND, identity_wallets: { [FIRST]: firstRec } };
    assert.deepEqual(API.loadMemory(S).wallets.map((w) => w.handle), ["second"]);
    // its next save stays its own: nothing of the first's merged in
    S.wl = { mem: API.loadMemory(S), scope: null };
    const saved = await API.saveMemory(S, { ...S.wl.mem, wallets: [{ ...S.wl.mem.wallets[0], handle: "second2" }] });
    assert.ok(!words(saved).includes("first"), words(saved));
    assert.equal(posts.at(-1).body.identity, SECOND);
    assert.ok(!words(posts.at(-1).body).includes("first"));
    assert.ok(!window.localStorage.getItem(KEY).includes("first-sent"));
    // never another identity's copy, whatever reads it
    const merged = API.mergeStored({ owner: SECOND, wallets: [{ address: W2 }] }, { owner: FIRST, wallets: [{ address: W1 }] });
    assert.deepEqual(merged.wallets.map((w) => w.address), [W2]);
    // the node makes the first first again (remember)
    S.status.accounts = [{ address: FIRST, wallets: [FIRST] }, { address: SECOND, wallets: [SECOND] }];
    S.status.account = S.status.accounts[0];
    pick(null);
    assert.equal(API.wlIsPicked(S), false, "the pages' state was the second's: read again");
    const back = API.loadMemory(S);
    assert.deepEqual([back.wallets.map((w) => w.handle), back.wallets[0].activity], [["first"], [{ id: "first-sent" }]]);
    assert.equal(JSON.parse(window.localStorage.getItem(KEY)).owner, FIRST);
    assert.deepEqual(JSON.parse(window.localStorage.getItem(`${KEY}.${SECOND}`)).wallets.map((w) => w.handle), ["second2"]);
    pick(SECOND);
    assert.deepEqual(API.loadMemory(S).wallets.map((w) => w.handle), ["second2"]);
  } finally { globalThis.fetch = fetch0; clear(); }
});

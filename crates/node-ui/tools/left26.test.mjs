// rc.26: Keys, Grant and the notes after a wallet leaves the holder's
// account. A tester's wallet left his account; its old authorizations still
// listed this computer's keys, and the page named that wallet as the
// account, built Stop and Replace on its authorization, asked for it to
// edit, offered "Sign again" that went nowhere, and kept a note about the
// old key. Each test fails on the page before rc.26.
//
//   node --test crates/node-ui/tools/left26.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, KEY_ID, PUB, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const U = await import("../assets/setup.js");
const G = await import("../assets/grant.js");
const N = await import("../assets/network.js");
const L = await import("../assets/lib.js");

const T = V.MAINNET_FIRST_DAY + 20;
// The holder's main wallet (ACCOUNT), another wallet still in the account,
// and the wallet that left.
const MAIN = ACCOUNT;
const W3 = "0x3c3c00000000000000000000000000000000aa01";
const HOT = "0x2b9000000000000000000000000000000000041d7".slice(0, 42);
const OLD_ID = "0x" + "7b".repeat(32);
const OLD_PUB = "0x" + "c1".repeat(44) + "1a2b3c4d";
const OTHER_ID = "0x" + "5e".repeat(32);
const words = (v) => textOf([v.banner, v.main].filter(Boolean));
const buttons = (v) => [...all(v.main, "a"), ...all(v.main, "button")].map((b) => textOf(b).trim());

const g = (account, version, ref, keys, o = {}) => ({ ...grant({ version, keys, state: o.state || "EFFECTIVE", from: o.from ?? T - 10 }), account, ref_block_number: ref, grant_hash: "0x" + String(version * 1000 + ref).padStart(64, "0") });
// The main wallet's #1 lists this computer's key; the departed wallet's
// #2 lists the old key and its #3 lists none, on later blocks.
const MAIN1 = g(MAIN, 1, 850, [[KEY_ID, 10000]]);
const HOT2 = g(HOT, 2, 800, [[OLD_ID, 10000]]);
const HOT3 = g(HOT, 3, 900, [], { from: T - 2 });

function signer(o = {}) {
  store.clear();
  const st = status({ today: T, now: T * DAY + 10 * 3600, grantedFor: MAIN, lastSigned: T - 1, cycles: [rec(T, "OPEN")], alerts: o.alerts || [] });
  Object.assign(st.keys[0], { standing: "AUTHORIZED", authorized_by: MAIN, auth_version: 1, counts_from_day: T - 10, first_signed_day: T - 4, departed_wallets: o.meDeparted || [] }, o.me || {});
  if (!o.oneKey) {
    st.keys.push({ key: { key_id: OLD_ID, pubkey: OLD_PUB, account: HOT, label: "Mac mini", created_unix: 0 }, granted_for: null, share: null, weight: null, excluded_until: null, last_signed_day: T - 5, streak_days: 0,
      standing: "NOT_COUNTED", authorized_by: HOT, auth_version: 2, first_signed_day: T - 30, departed_wallets: [HOT], departed_only: true, ...(o.old || {}) });
  }
  st.account = { address: MAIN, wallets: [MAIN, W3], wallets_known: o.known ?? true, departed: o.known === false ? [] : [HOT], tdh: 5000, tdh_day: T - 1, tdh_state: "COUNTED", account_grant: MAIN1, latest_grant: MAIN1, ...(o.account || {}) };
  const S = state(st, { grants: o.grants || [HOT2, MAIN1, HOT3], alerts: st.alerts });
  S.path = o.path || "/keys";
  return S;
}

// ------------------------------------------------------------------ item 3
test("the account's authorization is its current wallets' newest by block, never a departed wallet's", () => {
  const S = signer();
  const lg = V.latestGrant(S);
  assert.equal(lg.account, MAIN, "the departed wallet's #3 has the highest number and block, and isn't the account's");
  assert.equal(lg.auth_version, 1);
  // Two current wallets: the later block wins over the higher number.
  const two = signer({ grants: [g(W3, 7, 700, [[KEY_ID, 10000]]), MAIN1] });
  assert.equal(V.latestGrant(two).account, MAIN);
  // Before the node knows the account's wallets, every grant held ranks by
  // block: none can be told apart as departed yet.
  const early = signer({ known: false });
  assert.equal(V.latestGrant(early).account, HOT);
  // Never a draft or a void one.
  const draft = signer({ grants: [g(MAIN, 2, 990, [], { state: "DRAFT" }), g(W3, 4, 980, [], { state: "VOIDED" }), MAIN1] });
  assert.equal(V.latestGrant(draft).auth_version, 1);
});

test("Keys names the account by its own wallet, and its authorization's number", () => {
  const v = P.keys(signer(), actions());
  const t = words(v);
  assert.match(t, new RegExp(`Your identity ${L.short(MAIN)}`));
  assert.doesNotMatch(t, new RegExp(L.short(HOT).replace("…", ".") + " Authorization"));
  assert.match(t, /Authorization #1, valid from/);
  assert.doesNotMatch(t, /You've stopped|no key signs for your identity/, "the departed wallet's empty #3 stops nothing");
});

test("network's own wallets leave out a wallet that left", () => {
  const S = signer();
  const own = N.ownWallets(S, null);
  assert.ok(own.has(MAIN.toLowerCase()) && own.has(W3.toLowerCase()));
  assert.ok(!own.has(HOT.toLowerCase()), [...own].join(" "));
});

// ------------------------------------------------------------------ items 6 and 10
test("an old key only a departed wallet lists has Retire, after a confirm step; the key that counts never does", async () => {
  const S = signer();
  const A = actions();
  let v = P.keys(S, A);
  const t = words(v);
  assert.match(t, new RegExp(`Its previous key .*Only an old authorization from ${L.short(HOT)}, which left your identity, lists it, so it can't sign for your identity again without a new authorization\\.`));
  const retire = all(v.main, "button").filter((b) => textOf(b).trim() === "Retire");
  assert.equal(retire.length, 1, "one Retire, on the old key's row");
  retire[0].click();
  v = P.keys(S, A);
  assert.match(words(v), /Retire key 1a2b3c4d\? This computer stops using it for good\. Its past signatures stay in the record\./);
  const yes = all(v.main, "button").find((b) => textOf(b).trim() === "Retire key 1a2b3c4d");
  assert.ok(yes && yes.className.includes("btn-danger"));
  yes.click();
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(A.calls.find((c) => c[0] === "control"), ["control", { command: "retire_key", key_id: OLD_ID }]);
  // Cancel takes the question back.
  const C = signer();
  C.retireAsk = OLD_ID;
  all(P.keys(C, actions()).main, "button").find((b) => textOf(b).trim() === "Cancel").click();
  assert.equal(C.retireAsk, null);
  // Not offered where the departed wallet doesn't list the key alone, nor
  // for a key that counts for the account.
  assert.ok(!buttons(P.keys(signer({ old: { departed_only: false } }), actions())).includes("Retire"));
  assert.equal(P.retirable(S, S.status.keys[0]), false);
  assert.equal(P.retirable(S, { ...S.status.keys[1], granted_for: MAIN }), false, "counting for the account");
  assert.equal(P.retirable(S, { ...S.status.keys[1], granted_for: HOT }), true, "counting for the wallet that left");
});

test("a departed wallet that lists the key that counts: Keys says so and offers a new key", () => {
  const v = P.keys(signer({ meDeparted: [HOT] }), actions());
  const t = words(v);
  assert.match(t, new RegExp(`A wallet that left your identity, ${L.short(HOT)}, still lists key 9f3a2c71 in an old authorization\\. Replace the key with a new one signed by a wallet in your identity, then retire the old one\\.`));
  const link = all(v.main, "a").find((a) => textOf(a).trim() === "Replace with a new key");
  assert.equal(link && link.getAttribute("href"), "/keys/replace");
  // None of it while no departed wallet lists it.
  assert.doesNotMatch(words(P.keys(signer(), actions())), /still lists key/);
});

test("Replace builds on the account's authorization, and keeps other computers' keys when the old key isn't in it", () => {
  const S = signer({ meDeparted: [HOT] });
  const fresh = { key_id: "0x" + "9d".repeat(32), pubkey: "0x" + "d9".repeat(44) + "0f0f0f0f" };
  const p = P.replacePlan(V.latestGrant(S), S.status.keys[0], fresh, V.latestGrant(S).account);
  assert.equal(p.account, MAIN, "the account's wallet, never the departed one");
  assert.deepEqual(p.keys, [[fresh.key_id, 10000]]);
  assert.equal(p.version, 1);
  // The old key only a departed wallet lists, beside another computer's.
  const acct = g(MAIN, 4, 950, [[OTHER_ID, 6000], ["0x" + "4d".repeat(32), 4000]]);
  const q = P.replacePlan(acct, S.status.keys[1], fresh, MAIN);
  assert.deepEqual(q.keys.map(([id]) => id), [OTHER_ID, "0x" + "4d".repeat(32), fresh.key_id]);
  assert.equal(q.keys.reduce((a, [, s]) => a + s, 0), 10000);
  assert.deepEqual(q.keys.map(([, s]) => s), [4000, 2667, 3333], "an average share, the others in proportion");
  // Stop names the account's wallet too.
  assert.equal(P.leaveKeys(S).g.account, MAIN);
});

test("a void authorization of a wallet that left, or one the account's authorization outranks, asks for nothing", () => {
  const voided = (account, version, ref) => g(account, version, ref, [[KEY_ID, 10000]], { state: "VOIDED" });
  assert.equal(P.voidedCard(signer({ grants: [HOT2, voided(HOT, 9, 990), MAIN1] })), null, "the departed wallet's");
  assert.equal(P.voidedCard(signer({ grants: [voided(W3, 4, 700), MAIN1] })), null, "an older block than the account's");
  assert.match(textOf(P.voidedCard(signer({ grants: [voided(W3, 4, 990), MAIN1] }))), /Authorization #4 is void\./);
  // The other part of a split, an account of its own (no wallet that
  // left): its void is not this account's.
  const HOTG = g(HOT, 4, 990, [[KEY_ID, 10000]]);
  const split = signer({ grants: [HOTG, voided(MAIN, 5, 995)], account: { address: HOT, wallets: [HOT], departed: [], account_grant: HOTG, latest_grant: HOTG } });
  assert.equal(P.voidedCard(split), null, "MAIN's void, another account's");
});

test("a key no list counts though listed (two accounts list it, or barred): Replace on Keys and Today, never Sign again", () => {
  for (const why of ["POOLED", "BARRED"]) {
    const D = signer({ oneKey: true, me: { standing: "NOT_COUNTED", granted_for: null, uncountable: why } });
    const k = words(P.keys(D, actions()));
    assert.match(k, why === "POOLED" ? /Key 9f3a2c71 counts for no identity: two identities' authorizations list it\./ : /Key 9f3a2c71 can't count for its identity\./);
    assert.ok(buttons(P.keys(D, actions())).includes("Replace with a new key"), why);
    assert.equal(V.derive(D).state, "notcounted", why);
    const v = V.today(D, actions());
    assert.ok(buttons(v).includes("Replace with a new key"), why);
    assert.ok(!buttons(v).includes("Sign again"), why);
    assert.doesNotMatch(words(v), /counts from tomorrow/);
  }
  // A wallet that left lists a key that doesn't count, beside the
  // account's own listing: Replace too.
  const B = signer({ oneKey: true, meDeparted: [HOT], me: { standing: "NOT_COUNTED", granted_for: null, departed_only: false } });
  const b = words(P.keys(B, actions()));
  assert.match(b, new RegExp(`A wallet that left your identity, ${L.short(HOT)}, lists key 9f3a2c71 in an old authorization, and the key doesn't count\\.`));
  assert.ok(buttons(P.keys(B, actions())).includes("Replace with a new key"));
});

// ------------------------------------------------------------------ item 11
test("a key that counts for an identity this computer doesn't know: a warning, with the way on", () => {
  const v = P.keys(signer({ me: { unknown_account: W3.replace("3c3c", "4e4e"), granted_for: W3.replace("3c3c", "4e4e") } }), actions());
  const t = words(v);
  assert.match(t, /Key 9f3a2c71 counts for an identity this computer doesn't know\. Today it signs for the identity of 0x4e4e…aa01, and no wallet that authorized this computer is in it\. If it isn't your identity, replace the key with a new one signed by a wallet in your identity\./);
  assert.ok(buttons(v).includes("Replace with a new key"));
});

// ------------------------------------------------------------------ item 5
test("Edit and Replace need any wallet still in the account, and the one that left is never refused", () => {
  const S = signer();
  const local = { variant: "replace", account: MAIN, keys: [[KEY_ID, 10000]], version: 1 };
  // another wallet of the account: this computer's key gets a proof for it
  assert.equal(G.walletCheck(S, { account: W3, acct: { latest_grant: null } }, local), null);
  // the wallet that left isn't refused (the page warns, leftWarning)
  assert.equal(G.walletCheck(S, { account: HOT, acct: null }, local), null);
  assert.equal(G.walletCheck(S, { account: HOT, acct: null }, { variant: "revoke", account: MAIN, keys: [] }), null);
  // another computer's key stays only from a wallet whose authorization lists it
  const edit = { variant: "edit", account: MAIN, keys: [[KEY_ID, 5000], [OTHER_ID, 5000]], version: 1 };
  assert.equal(G.walletCheck(S, { account: MAIN, acct: null }, edit), null);
  assert.equal(G.walletCheck(S, { account: W3, acct: { latest_grant: { keys: [[OTHER_ID, 1]] } } }, edit), null);
  const r = G.walletCheck(S, { account: W3, acct: { latest_grant: null } }, edit);
  assert.equal(r.phase, "error");
  assert.equal(r.msg, `Connect ${L.short(MAIN)}, the wallet that signed authorization #1. Your other computer's key can stay only in an authorization from that wallet.`);
  // the wallet that listed it left: its join code brings it back
  const left = G.walletCheck(S, { account: W3, acct: null }, { ...edit, account: HOT });
  assert.equal(left.msg, `Your other computer's key was authorized by ${L.short(HOT)}, which left your identity. Add it again with its join code in Keys › Add a computer.`);
});

test("the wallet that left, connected: a warning before the wallet signs, never a refusal", () => {
  const S = signer({ path: "/grant" });
  const warn = new RegExp(`${L.short(HOT)} left your identity\\. An authorization it signs doesn't count for your identity any more\\. To change your identity's keys, use a wallet still in it\\.`);
  assert.match(textOf(G.leftWarning(S, { left: true, account: HOT })), warn);
  assert.equal(G.leftWarning(S, { left: false, account: W3 }), null);
  // On the page beside what the wallet would sign (here: a wallet that
  // left with no TDH of its own).
  S.grantPlan = { variant: "replace", account: MAIN, keys: [[KEY_ID, 10000]], version: 1 };
  S.gf = { phase: "wrongacct", left: true, account: HOT, wallet: { info: { name: "MetaMask", uuid: "x" } }, acct: { tdh: 0, tdh_state: "ZERO", tdh_day: T - 1 } };
  const t = words(G.grantPage(S, actions()));
  assert.match(t, warn);
  // never "joined since" beside "left your identity"
  assert.match(t, new RegExp(`${L.short(HOT)} held no TDH on ${L.dayDate(T - 1)}\\.`));
  assert.doesNotMatch(t, /joined your identity since/);
});

// ------------------------------------------------------------------ item 4
test("a wallet with no TDH yet: it counts once today's TDH is in, never 'isn't consolidated'", () => {
  const S = signer({ path: "/grant" });
  S.grantPlan = { variant: "setup", keys: [[KEY_ID, 10000]] };
  S.gf = { phase: "wrongacct", account: W3, wallet: { info: { name: "MetaMask", uuid: "x" } }, acct: { tdh: 0, tdh_state: "ZERO", tdh_day: T - 1 } };
  const t = words(G.grantPage(S, actions()));
  assert.match(t, new RegExp(`${L.short(W3)} held no TDH on ${L.dayDate(T - 1)}\\. If it joined your identity since, it counts once today's TDH is in\\.`));
  assert.doesNotMatch(t, /isn't consolidated/);
  // today's TDH already in: the next day's
  assert.match(G.noTdhWords({ status: { today: T } }, { account: W3, acct: { tdh_day: T } }), new RegExp(`counts once ${L.dayDate(T + 1)}'s TDH is in\\.`));
});

// ------------------------------------------------------------------ item 1
test("Sign again with nothing to sign stays on Authorize and says why; a first setup still moves on", () => {
  const S = signer({ path: "/setup/authorize" });
  S.gf = { phase: "connect" };
  assert.equal(U.signedElsewhere(S), false, "no jump to Today");
  assert.equal(U.signedElsewhere(S), false);
  const t = words(U.authorize(S, actions()));
  assert.match(t, /Nothing to sign\. This computer's key counts for your identity, so it needs no new signature\. Key 9f3a2c71 counts today\./);
  assert.match(t, new RegExp(`Key 1a2b3c4d is listed only in an old authorization from ${L.short(HOT)}, which left your identity\\. Retire it in Keys\\.`));
  assert.match(t, /Go to Keys/);
  // Another key of this computer that the account's authorization leaves
  // out, from a wallet still in it: Sign again is for it.
  const other = signer({ path: "/setup/authorize", old: { departed_only: false, departed_wallets: [] } });
  assert.equal(U.nothingToSign(other), null);
  // A first setup, its key authorized on another device: on at once (rc.10).
  const first = signer({ path: "/setup/authorize", oneKey: true, me: { first_signed_day: null, last_signed_day: null } });
  first.status.cycles = [rec(T, "OPEN")];
  first.gf = { phase: "connect" };
  assert.equal(U.signedElsewhere(first), true);
});

// ------------------------------------------------------------------ item 2
test("History's note names the key and the wallet; Sign again only while that key still needs it", () => {
  const al = (keys, o = {}) => ({ id: `NO_TDH:${T - 1}`, code: "NO_TDH", level: "AL4", cycle_day: T - 1, message: "", raised_unix: T * DAY - 3600, acknowledged: false, needs_you: true, keys, ...o });
  // about the old key, which only the departed wallet lists: no Sign again
  const S = signer({ alerts: [al([{ key_id: OLD_ID, wallet: HOT }])] });
  let v = P.history(S, actions());
  assert.match(words(v), new RegExp(`Key 1a2b3c4d's authorization from ${L.short(HOT)} didn't count, as that wallet held no TDH\\. Only an old authorization from a wallet that left your identity lists it now\\. Keys can retire it\\.`));
  assert.ok(!buttons(v).includes("Sign again"));
  // about this computer's key while it doesn't count: named, with Sign again
  const N2 = signer({ alerts: [al([{ key_id: KEY_ID, wallet: W3 }])], me: { standing: "NOT_COUNTED", granted_for: null } });
  v = P.history(N2, actions());
  assert.match(words(v), new RegExp(`Key 9f3a2c71's authorization doesn't count\\. It came from ${L.short(W3)}, which holds no TDH\\. Another wallet in your identity can sign it\\.`));
  assert.ok(buttons(v).includes("Sign again"));
  // the same, once the key counts: said as past, no Sign again
  v = P.history(signer({ alerts: [al([{ key_id: KEY_ID, wallet: W3 }])] }), actions());
  assert.match(words(v), new RegExp(`Key 9f3a2c71's authorization from ${L.short(W3)} didn't count, as that wallet held no TDH\\. It counts now\\.`));
  assert.ok(!buttons(v).includes("Sign again"));
  // a retired key's note
  v = P.history(signer({ alerts: [al([{ key_id: "0x" + "11".repeat(32), wallet: W3 }])] }), actions());
  assert.match(words(v), /The key is retired now\./);
  // NOT_COUNTED names its key and wallet too
  const nc = { ...al([{ key_id: KEY_ID, wallet: W3 }]), id: `NOT_COUNTED:${T - 1}`, code: "NOT_COUNTED" };
  assert.match(P.alertText(nc, signer({ me: { standing: "NOT_COUNTED", granted_for: null } })), new RegExp(`^\\*\\*Key 9f3a2c71's authorization from ${L.short(W3)} doesn't count\\.\\*\\* A newer one from another wallet in your identity replaced it, or another identity lists the same key\\.$`));
});

// ------------------------------------------------------------------ item 9
test("Today follows the account's state: a note about an old key isn't this key's", () => {
  const al = { id: `NO_TDH:${T}`, code: "NO_TDH", level: "AL4", cycle_day: T, message: "", raised_unix: T * DAY, acknowledged: false, needs_you: true, keys: [{ key_id: OLD_ID, wallet: HOT }] };
  const S = signer({ alerts: [al] });
  assert.equal(V.noTdh(S), false, "about the old key, not this computer's");
  // this computer's key, listed only by the wallet that left: a new key,
  // never Sign again
  const D = signer({ oneKey: true, meDeparted: [HOT], me: { standing: "NOT_COUNTED", granted_for: null, departed_only: true } });
  assert.equal(V.derive(D).state, "notcounted");
  const v = V.today(D, actions());
  assert.match(words(v), new RegExp(`Only an old authorization from ${L.short(HOT)}, which left your identity, lists key 9f3a2c71\\. Replace it with a new key\\.`));
  assert.ok(buttons(v).includes("Replace with a new key"));
  assert.ok(!buttons(v).includes("Sign again"));
  // Keys says the same, never "sign again", with the way on
  const k = words(P.keys(D, actions()));
  assert.match(k, /Not counted · only an old authorization from a wallet that left your identity lists it/);
  assert.match(k, new RegExp(`Only an old authorization from ${L.short(HOT)}, a wallet that left your identity, lists key 9f3a2c71\\. It can't count for your identity again\\. Replace the key with a new one signed by a wallet in your identity, then retire the old one\\. Replace with a new key`));
});

test("a key replaced through another wallet of the account: Retire once it stops counting, never Sign again", () => {
  // The account's authorization (from another of its wallets) leaves the
  // old key out; no wallet that left lists it.
  const old = { departed_only: false, departed_wallets: [], unlisted: true, authorized_by: W3 };
  const S = signer({ old });
  const v = P.keys(S, actions());
  assert.match(words(v), /Its previous key 1a2b3c4d Stopped · last signed .* Your identity's authorization no longer lists it, so it can't sign for your identity again without a new authorization\. Retire/);
  // still counting today: no Retire yet
  assert.ok(!buttons(P.keys(signer({ old: { ...old, granted_for: MAIN, standing: "AUTHORIZED" } }), actions())).includes("Retire"));
  // a note about it asks for nothing, and Authorize agrees there's nothing to sign
  const al = { id: `NOT_COUNTED:${T - 1}`, code: "NOT_COUNTED", level: "AL4", cycle_day: T - 1, message: "", raised_unix: T * DAY, acknowledged: false, needs_you: true, keys: [{ key_id: OLD_ID, wallet: W3 }] };
  const N2 = signer({ old, alerts: [al] });
  assert.equal(V.noteOpen(N2, al), false);
  assert.match(P.alertText(al, N2), /Your identity's authorization no longer lists it\. Keys can retire it\./);
  assert.ok(U.nothingToSign(N2));
  // A removed or new key's note asks for nothing either, as Authorize says.
  for (const standing of ["REMOVED", "NONE"]) {
    const R = signer({ old: { departed_only: false, departed_wallets: [], standing }, alerts: [al] });
    assert.equal(V.noteOpen(R, al), false, standing);
    assert.ok(U.nothingToSign(R), standing);
  }
  // Only a key that waits for a signature asks for one, on both pages.
  const W = signer({ old: { departed_only: false, departed_wallets: [] }, alerts: [al] });
  assert.equal(V.noteOpen(W, al), true);
  assert.equal(U.nothingToSign(W), null);
});

test("a key no authorization of the account lists goes after the key that counts", () => {
  const counts = { key: { key_id: KEY_ID, created_unix: 100 }, standing: "AUTHORIZED", granted_for: MAIN };
  const newer = { key: { key_id: OLD_ID, created_unix: 200 }, standing: "NOT_COUNTED", granted_for: null };
  assert.equal(V.orderKeys([counts, newer])[0], newer, "the newest first, as before");
  assert.equal(V.orderKeys([counts, { ...newer, unlisted: true }])[0], counts);
});

// ------------------------------------------------------------------ two accounts on one computer
test("a key this computer signs with for another identity of the holder's: said as that, nothing to retire or replace", () => {
  const WB = "0x5b5b00000000000000000000000000000000bb02";
  const S = signer({ account: { departed: [] }, old: { granted_for: WB, standing: "AUTHORIZED", authorized_by: WB, auth_version: 1, departed_only: false, departed_wallets: [], last_signed_day: T - 1 } });
  const v = P.keys(S, actions());
  const t = words(v);
  assert.match(t, new RegExp(`A key for another identity 1a2b3c4d Signs for the identity of ${L.short(WB)}`));
  assert.doesNotMatch(t, /Its previous key|left your identity|doesn't know/);
  assert.ok(!buttons(v).includes("Retire") && !buttons(v).includes("Replace with a new key"));
  assert.equal(P.retirable(S, S.status.keys[1]), false);
  // Nothing to sign on Authorize: both keys count.
  assert.ok(U.nothingToSign(S));
  assert.equal(U.nothingToSign(S).left.length, 0);
});

// ------------------------------------------------------------------ item 8
test("This computer's first signature is the key's own, never an older key's", () => {
  const S = signer({ path: "/this" });
  const t = words(P.thisMachine(S, actions()));
  assert.match(t, new RegExp(`Authorized by ${L.short(MAIN)}\\. First signed ${L.dayDate(T - 4)}\\.`));
  assert.doesNotMatch(t, new RegExp(`First signed ${L.dayDate(T - 30)}`));
});

// ------------------------------------------------------------------ Leave
test("Leave offers no Stop your keys where the account's authorization leaves this computer's key out; Retire instead, after a confirm step", async () => {
  // The account's #2 lists only another computer's key: a wallet's
  // signature would stop only that one.
  const MAIN2 = g(MAIN, 2, 950, [[OTHER_ID, 10000]]);
  const out = (me) => signer({ oneKey: true, grants: [MAIN1, MAIN2], account: { account_grant: MAIN2, latest_grant: MAIN2 },
    me: { standing: "NOT_COUNTED", granted_for: null, unlisted: true, departed_only: false, departed_wallets: [], ...me } });
  const S = out();
  assert.equal(P.leaveKeys(S).listed, false);
  const A = actions();
  let v = P.leave(S, A, "");
  let t = words(v);
  assert.doesNotMatch(t, /Stop your keys/);
  assert.match(t, /Pause, retire this key or uninstall\./);
  assert.match(t, /Retire this key This computer's key is no longer in your authorization, so there's no key to stop\. Retire it and this computer never signs with it again\. No wallet signs\./);
  all(v.main, "button").find((b) => textOf(b).includes("Retire this key")).click();
  assert.equal(S.retireAsk, KEY_ID);
  v = P.leave(S, A, "");
  t = words(v);
  const code = L.keyCode(PUB);
  assert.match(t, new RegExp(`Your identity's authorization no longer lists it, so it can't sign for your identity again without a new authorization\\. Retire key ${code}\\? This computer stops using it for good\\.`));
  all(v.main, "button").find((b) => textOf(b).trim() === `Retire key ${code}`).click();
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(A.calls.find((c) => c[0] === "control"), ["control", { command: "retire_key", key_id: KEY_ID }]);
  // Listed only in an old authorization from the wallet that left: the
  // same, in Keys' words.
  const D = out({ unlisted: false, departed_only: true, departed_wallets: [HOT] });
  D.retireAsk = KEY_ID;
  assert.match(words(P.leave(D, actions(), "")), new RegExp(`Only an old authorization from ${L.short(HOT)}, which left your identity, lists it`));
  // Still counting today (the newest leaves it out from tomorrow): nothing
  // to stop or retire, so two choices.
  const C = out({ unlisted: false, standing: "AUTHORIZED", granted_for: MAIN });
  t = words(P.leave(C, actions(), ""));
  assert.match(t, /Pause or uninstall\./);
  assert.doesNotMatch(t, /Stop your keys|Retire/);
  // Where the authorization lists it, Stop your keys stays.
  t = words(P.leave(signer({ oneKey: true }), actions(), ""));
  assert.match(t, /Pause, stop your keys or uninstall\..*Stop your keys One signature from your wallet stops every key, from tomorrow\./);
  assert.doesNotMatch(t, /Retire/);
});

// ------------------------------------------------------------------ the smaller rule
test("the account shown is the one the key counts for, and Stop, Replace and Edit build on it, never the account kept before", () => {
  // The node names the account the protocol counts this computer's key
  // for: HOT's, whose newer authorization lists it. MAIN's older one
  // lists it too.
  const HOTG = g(HOT, 4, 990, [[KEY_ID, 10000]]);
  const S = signer({ oneKey: true, grants: [MAIN1, HOTG], account: { address: HOT, wallets: [HOT], departed: [], account_grant: HOTG, latest_grant: HOTG }, me: { granted_for: HOT, authorized_by: HOT, auth_version: 4 } });
  assert.equal(V.latestGrant(S).account, HOT);
  assert.equal(P.leaveKeys(S).g.account, HOT, "Stop builds on it");
  const fresh = { key_id: "0x" + "9d".repeat(32), pubkey: "0x" + "d9".repeat(44) + "0f0f0f0f" };
  assert.equal(P.replacePlan(V.latestGrant(S), S.status.keys[0], fresh, V.latestGrant(S).account).account, HOT, "Replace too");
  // Keys says nothing of a wallet that left about the key that counts.
  const t = words(P.keys(S, actions()));
  assert.doesNotMatch(t, /left your identity/);
  assert.ok(!buttons(P.keys(S, actions())).includes("Retire"));
});

test("a split where neither part is suspect: the other part is an account of its own, never 'left your identity', on Keys or Grant", () => {
  // As the node now says it: the key counts for HOT's part;
  // MAIN's part, which a grant watch still holds, is no wallet that left
  // (rc.26's earlier node said departed: [MAIN] here). MAIN's key signs
  // for MAIN's account.
  const HOTG = g(HOT, 4, 990, [[KEY_ID, 10000]]);
  const S = signer({ grants: [MAIN1, HOTG], account: { address: HOT, wallets: [HOT], departed: [], account_grant: HOTG, latest_grant: HOTG },
    me: { granted_for: HOT, authorized_by: HOT, auth_version: 4 },
    old: { granted_for: MAIN, standing: "AUTHORIZED", authorized_by: MAIN, auth_version: 1, departed_only: false, departed_wallets: [], counted_lately: true, last_signed_day: T - 1 } });
  const t = words(P.keys(S, actions()));
  assert.doesNotMatch(t, /left your identity/);
  assert.match(t, new RegExp(`A key for another identity 1a2b3c4d Signs for the identity of ${L.short(MAIN)}`));
  assert.ok(!buttons(P.keys(S, actions())).includes("Retire"));
  assert.equal(V.isDeparted(S, MAIN), false);
  // Grant with MAIN connected: no warning that it left.
  assert.equal(G.leftWarning(S, { left: V.isDeparted(S, MAIN), account: MAIN }), null);
  // A suspect part still departed: its key's caption says whose account
  // it signs for, never "stops after today".
  const D = signer({ grants: [MAIN1, HOTG], account: { address: HOT, wallets: [HOT], departed: [MAIN], account_grant: HOTG, latest_grant: HOTG },
    me: { granted_for: HOT, authorized_by: HOT, auth_version: 4 },
    old: { granted_for: MAIN, standing: "AUTHORIZED", authorized_by: MAIN, auth_version: 1, departed_only: false, departed_wallets: [MAIN], counted_lately: true, last_signed_day: T - 1 } });
  const d = words(P.keys(D, actions()));
  assert.match(d, new RegExp(`Signs for the identity of ${L.short(MAIN)}`));
  assert.doesNotMatch(d, /Signs today; stops after today/);
});

test("Retire is never offered for a key that counts from tomorrow", () => {
  const S = signer();
  const k = { ...S.status.keys[1], unlisted: true, departed_only: false, granted_for: null, counted_lately: false };
  assert.equal(P.retirable(S, k), true, "no list counts it");
  assert.equal(P.retirable(S, { ...k, standing: "AUTHORIZED_LATER" }), false);
});

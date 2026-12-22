// 0.31.7, the family pack (several accounts on one install), its groundwork:
// one definition of "this computer's key" for an account. The node says
// which account each local key serves (KeyView.account, account.rs
// key_accounts) once there are two or more; the page reads an account's key
// as the CLI and the day do (views.js keyOf, node-api display current_key):
// the first in the keys' order among that account's keys, else among the
// keys of no account yet. With one account it is the first key, as before.
// The Keys page's plans that list this computer's key use it, and the wallet
// step's warning about a key another account holds also sees an
// authorization that counts from a later day.
//
// Then the pages (family.js): one lens, the status as the account the
// switch picks sees it (its keys, its days, its grants, its weights), and
// the switch in the top bar.
//
//   node --test crates/node-ui/tools/family28.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, KEY_ID, PUB, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const G = await import("../assets/grant.js");
const F = await import("../assets/family.js");
const L = await import("../assets/lib.js");

const T = V.MAINNET_FIRST_DAY + 20;

// The words a holder sees: as textOf, but a closed fold (<details> without
// open) shows its summary only: a line inside a closed fold isn't in the
// open.
function shown(n) {
  if (!n) return "";
  if (n.tagName === undefined) return n.data !== undefined ? n.data : "";
  const kids = n.tagName === "DETAILS" && !n.hasAttribute("open") ? n.childNodes.filter((c) => c.tagName === "SUMMARY") : n.childNodes;
  return kids.map(shown).join(" ").replace(/\s+/g, " ").trim();
}
// Whether `el` sits inside a `tag` element under `root`.
function inside(root, el, tag) {
  for (let p = el.parentNode; p && p !== root.parentNode; p = p.parentNode) if (p.tagName === tag.toUpperCase()) return true;
  return false;
}
// A second account on this computer, and another computer's key of the
// first account.
const SECOND = "0x" + "5e".repeat(19) + "12";
const KEY_B = "0x" + "4c".repeat(32);
const PUB_B = "0x" + "d4".repeat(44) + "4c81e0a2";
const OTHER = "0x" + "c1".repeat(32);
const OTHER_PUB = "0x" + "c2".repeat(44) + "b10f8947";

// This computer with the first account's key (ACCOUNT) and the second's,
// the second's first in the node's list.
function twoAccounts() {
  store.clear();
  const st = status({ today: T, now: T * DAY + 15 * 3600, grantedFor: ACCOUNT, lastSigned: T });
  const a = st.keys[0];
  const b = { ...a, key: { ...a.key, key_id: KEY_B, pubkey: PUB_B, account: SECOND, created_unix: a.key.created_unix + 10 }, granted_for: SECOND, authorized_by: SECOND, account: SECOND };
  a.account = ACCOUNT;
  a.authorized_by = ACCOUNT;
  st.keys = [b, a];
  st.account = { address: ACCOUNT, wallets: [ACCOUNT], wallets_known: true, tdh: 1000, tdh_source: "own", tdh_day: T - 1, weight_ppm: 1000, is_contract: false, delegate_only: false, latest_grant: null, account_grant: null, tdh_state: "COUNTED" };
  const ga = grant({ version: 1, state: "EFFECTIVE", from: T - 10, keys: [[KEY_ID, 5000], [OTHER, 5000]] });
  ga.pubkeys = [PUB, OTHER_PUB];
  const gb = { ...grant({ version: 1, state: "EFFECTIVE", from: T - 3, keys: [[KEY_B, 10000]] }), account: SECOND, pubkeys: [PUB_B] };
  const S = state(st, { grants: [ga, gb] });
  S.path = "/keys";
  return S;
}

test("an account's key: its own among this computer's keys, else one of no account yet; with one account, the first", () => {
  const S = twoAccounts();
  assert.equal(V.keyOf(S, ACCOUNT).key.key_id, KEY_ID);
  assert.equal(V.keyOf(S, SECOND).key.key_id, KEY_B);
  assert.equal(V.keyOf(S, SECOND.toUpperCase().replace("0X", "0x")).key.key_id, KEY_B, "by address, any case");
  // An account with no key here yet: a key of no account (a fresh one), else none.
  assert.equal(V.keyOf(S, "0x" + "99".repeat(20)), null);
  const fresh = { ...S.status.keys[1], key: { ...S.status.keys[1].key, key_id: "0x" + "f0".repeat(32), account: null }, account: undefined, standing: "NONE", granted_for: null };
  S.status.keys.push(fresh);
  assert.equal(V.keyOf(S, "0x" + "99".repeat(20)).key.key_id, fresh.key.key_id);
  // One account (no key names its account): the first key, whatever the address.
  const one = twoAccounts();
  for (const k of one.status.keys) delete k.account;
  assert.equal(V.keyOf(one, ACCOUNT).key.key_id, V.orderKeys(one.status.keys)[0].key.key_id);
  assert.equal(V.keyOf(one, null).key.key_id, V.orderKeys(one.status.keys)[0].key.key_id);
});

test("Keys' Stop (only a lost computer's key) and Add list the account's own key here, never another account's", () => {
  const A = { ...actions(), rerender() {}, go(p) { this.went = p; } };
  // Stop, keeping this computer: the drop plan lists the first account's key
  const S = twoAccounts();
  S.stopChoice = "lost";
  const stop = P.keys(S, A, "stop");
  const go = all(stop.main, "button").find((b) => textOf(b) === "Continue to your wallet");
  go.click();
  assert.equal(S.grantPlan.variant, "drop");
  assert.deepEqual(S.grantPlan.keys.map(([id]) => id), [KEY_ID]);
  // Add, on a computer whose key the authorization doesn't list yet: the
  // add plan lists the first account's key
  const N = twoAccounts();
  N.keys.grants[0].keys = [[OTHER, 10000]];
  N.keys.grants[0].pubkeys = [OTHER_PUB];
  const add = P.keys(N, A, "add");
  all(add.main, "button").find((b) => textOf(b) === "Continue to your wallet").click();
  assert.equal(N.grantPlan.variant, "add");
  assert.deepEqual(N.grantPlan.keys.map(([id]) => id), [KEY_ID]);
});

test("the wallet step names a key another account authorizes from a later day, and never another wallet of the same account", () => {
  const S = twoAccounts();
  const later = S.status.keys[0];
  Object.assign(later, { granted_for: null, standing: "AUTHORIZED_LATER", authorized_by: SECOND });
  const plan = { variant: "add", keys: [[KEY_B, 1]] };
  const card = G.pooled(S, { account: ACCOUNT, acct: { wallets: [ACCOUNT] } }, plan);
  assert.ok(card, "a later authorization of another account holds it");
  assert.match(textOf(card), /^Key 4c81e0a2 is still in 0x5e5e…5e12's authorization\./);
  // Today's list counting it for the other account: as before.
  Object.assign(later, { granted_for: SECOND, standing: "AUTHORIZED" });
  assert.ok(G.pooled(S, { account: ACCOUNT, acct: { wallets: [ACCOUNT] } }, plan));
  // Another wallet of the account signing now is the same account.
  assert.equal(G.pooled(S, { account: ACCOUNT, acct: { wallets: [ACCOUNT, SECOND] } }, plan), null);
  assert.equal(G.pooled(S, { account: SECOND, acct: { wallets: [SECOND] } }, plan), null);
});

// ---------------------------------------------------------------- the pages
const FRESH = "0x" + "f0".repeat(32);
const ROOT = "0x" + "77".repeat(32);
const X = "0x" + "0a".repeat(20), Y = "0x" + "0b".repeat(20);
const record = (n) => ({ certificates: n, first_day: T - n, last_day: T - 1, network_first_day: false, signed_not_final: [] });
const dayOf = (state, signed) => ({ state, signed, stopping: null, day_one_agreed: false });
const view = (address, keys, r, d) => ({ address, wallets: [address], tdh: 1000, tdh_source: "own", tdh_day: T - 1, weight_ppm: 1000, is_contract: false, delegate_only: false,
  latest_grant: null, account_grant: null, wallets_known: true, tdh_state: "COUNTED", keys, record: r, day: d });
// twoAccounts with the node's list: the first account signed today, the
// second counts from tomorrow; a fresh key no account is named for yet.
function family() {
  const S = twoAccounts();
  const b = S.status.keys.find((k) => k.key.key_id === KEY_B);
  Object.assign(b, { granted_for: null, standing: "AUTHORIZED_LATER", counts_from_day: T + 1 });
  const a = S.status.keys.find((k) => k.key.key_id === KEY_ID);
  S.status.keys.push({ ...a, key: { ...a.key, key_id: FRESH, pubkey: "0x" + "f1".repeat(48), account: null }, granted_for: null, authorized_by: null, account: undefined });
  const out = (id) => ({ key_id: id, outcome: "SIGNED", reason: null, signed_unix: T * DAY + 900, published_unix: null, grant_hash: null, in_certificate: true });
  S.status.cycles[0].keys = [out(KEY_ID), out(KEY_B)];
  S.status.accounts = [view(ACCOUNT, [KEY_ID], record(12), dayOf("FINAL", true)), view(SECOND, [KEY_B], record(0), dayOf("AUTHORIZED", false))];
  S.session.account_names = { [SECOND]: "Sam" };
  return S;
}

test("the lens: one account is S itself; with two, the picked one's keys, days, record, day and grants, and what a page writes is S's", () => {
  const one = twoAccounts();
  assert.equal(F.viewOf(one), one, "no list: the page as before");
  assert.equal(F.picked(one), null);
  assert.equal(F.accountSwitch(one, { open: false }), null, "no switch");
  const S = family();
  const ids = (ks) => ks.map((k) => k.key.key_id);
  const A = F.lens(S, ACCOUNT);
  assert.deepEqual(ids(A.status.keys), [KEY_ID, FRESH], "its key, and on the first account the fresh one");
  assert.deepEqual(A.status.cycles[0].keys.map((o) => o.key_id), [KEY_ID], "its keys' outcomes only");
  assert.equal(A.status.account.address, ACCOUNT);
  assert.deepEqual([A.status.record.certificates, A.status.day.state], [12, "FINAL"]);
  assert.deepEqual(A.keys.grants.map((g) => g.account), [ACCOUNT], "its grants only");
  const B = F.lens(S, SECOND.toUpperCase().replace("0X", "0x"));
  assert.deepEqual(ids(B.status.keys), [KEY_B]);
  assert.deepEqual(B.keys.grants.map((g) => g.account), [SECOND]);
  assert.deepEqual([B.family.name, B.family.named, A.family.named], ["Sam", true, false], "a typed name, else the address");
  // The node's rule (node-api display scoped), the same on both sides.
  assert.deepEqual(ids(F.scopedStatus(S.status, ACCOUNT).keys), [KEY_ID, FRESH]);
  assert.equal(F.scopedStatus(S.status, X), null, "not one of them");
  // A page's writes are S's: a flow's state stays across redraws.
  A.gf = { phase: "review" };
  assert.equal(S.gf.phase, "review");
  // The pick: this browser's, while it is one of them; else the first.
  store.clear();
  assert.equal(F.picked(S), ACCOUNT);
  F.pick(SECOND);
  assert.equal(F.viewOf(S).status.account.address, SECOND);
  F.pick(X);
  assert.equal(F.picked(S), ACCOUNT, "an account no longer here: the first");
  F.pick(F.ALL);
  assert.equal(F.picked(S), F.ALL);
  // Today and its card, as the account sees it.
  F.pick(SECOND);
  const t = textOf(V.today(F.viewOf(S), actions()).main);
  assert.match(t, /Sam on this computer/);
  assert.match(t, /starts signing tomorrow/);
  store.clear();
});

test("the weights as one account sees them: the other accounts here count as any other account's", () => {
  const S = family();
  const cert = { cycle_day: T, cycle_root: ROOT, level: "STRONG", w: 140, signed_weight: 100, own_weight: 50, own_signed: 50, signer_weights: [50], unsigned_weights: [40], roster_root: ROOT };
  S.status.cycles[0].certificate = cert;
  S.network.recent = [cert];
  S.details = { [T]: { record: { ...S.status.cycles[0] }, accounts: [
    { wallet: X, weight: 50, own: false, signed: [{ root: ROOT, keys: 1, weight: 50 }] },
    { wallet: Y, weight: 40, own: false, signed: [] },
    { wallet: ACCOUNT, weight: 30, own: true, signed: [{ root: ROOT, keys: 1, weight: 30 }] },
    { wallet: SECOND, weight: 20, own: true, signed: [{ root: ROOT, keys: 1, weight: 20 }] },
  ] } };
  const of = (c) => [c.own_weight, c.own_signed, c.signer_weights, c.unsigned_weights];
  const A = F.lens(S, ACCOUNT);
  assert.deepEqual(of(A.status.cycles[0].certificate), [30, 30, [50, 20], [40]]);
  assert.deepEqual(of(A.network.recent[0]), [30, 30, [50, 20], [40]]);
  assert.deepEqual(of(A.details[T].record.certificate), [30, 30, [50, 20], [40]]);
  assert.deepEqual(A.details[T].accounts.map((a) => a.own), [false, false, true, false]);
  // The sums still hold, so the ring draws each account as an arc.
  const c = A.status.cycles[0].certificate;
  const sum = (v) => v.reduce((x, y) => x + y, 0);
  assert.equal(sum(c.signer_weights) + c.own_signed, c.signed_weight);
  assert.equal(sum(c.signer_weights) + sum(c.unsigned_weights) + c.own_weight, c.w);
  // Today for it: its days, said of it, never "your" while one is picked.
  F.pick(ACCOUNT);
  const t = textOf(V.today(F.viewOf(S), actions()).main);
  assert.match(t, /Its days/);
  assert.doesNotMatch(t, /Your days/);
  store.clear();
  assert.deepEqual(of(F.lens(S, SECOND).status.cycles[0].certificate), [20, 20, [50, 30], [40]]);
  // The node's own status is untouched.
  assert.deepEqual(of(S.status.cycles[0].certificate), [50, 50, [50], [40]]);
  // Without the day's accounts: its totals, no arc of its own, until they come.
  S.details = {};
  assert.deepEqual(of(F.lens(S, ACCOUNT).status.cycles[0].certificate), [0, 0, [], []]);
});

test("the switch: each account with its day, All accounts, Add another with how many of five; at five, greyed with why", () => {
  store.clear();
  const S = family();
  const chosen = [];
  const sw = F.accountSwitch(S, { open: true, toggle() {}, choose: (a) => chosen.push(a) });
  const t = textOf(sw);
  assert.match(t, /^0x\S+ Identities on this computer /, "the button names the account shown");
  const rows = all(sw, ".arow");
  // A typed name with its letter and its address under it; none typed, the
  // address alone with a wallet.
  assert.deepEqual(rows.map(textOf), ["0x7a3f…c91e Signed", "S Sam 0x5e5e…5e12 From tomorrow", "All identities 1 signed, Sam from tomorrow", "Add another identity 2 of 5"]);
  assert.equal(rows[0].getAttribute("aria-checked"), "true");
  rows[1].click();
  assert.deepEqual(chosen, [SECOND]);
  assert.equal(rows[3].getAttribute("href"), "/keys/add-account");
  // Five: the most for one computer.
  for (const n of [1, 2, 3]) S.status.accounts.push(view("0x" + String(n).repeat(40), [], record(0), dayOf("WAITING", false)));
  const full = F.accountSwitch(S, { open: true, toggle() {}, choose() {} });
  assert.equal(all(full, "a.arow.add").length, 0, "nothing to press");
  assert.match(textOf(full), /Add another identity 5 of 5 5 is the most for one computer\. To add one, remove another in Keys\./);
  store.clear();
});

test("Keys with two accounts: the account by its name, Remove beside Stop, and the accounts here with the same-machine line", async () => {
  store.clear();
  const S = family();
  F.pick(SECOND);
  const V2 = F.viewOf(S);
  Object.assign(V2.status.keys[0], { granted_for: SECOND, standing: "AUTHORIZED", counts_from_day: T - 3 });
  const page = P.keys(V2, actions(), "").main;
  const t = textOf(page);
  assert.match(t, /Sam 0x5e5e…5e12/, "the account card by its name");
  assert.match(t, /This identity's keys/);
  assert.match(t, /100% share of this identity|share of this identity/);
  // Remove, for the account its address names.
  const remove = all(page, "a.btn").find((a) => /Remove from this computer/.test(textOf(a)));
  assert.equal(remove.getAttribute("href"), `/keys/remove-account/${SECOND}`);
  // Remove never reads as revoking, said in the open under its button
  //: read as a holder sees it, closed folds' insides unread.
  const open = shown(page);
  assert.match(open, /Remove from this computer retires its key here and needs no wallet\. It doesn't change the identity's authorization on the chain; its wallet does that with Stop\./);
  const line = all(page, "p.removeline")[0];
  assert.ok(line && !inside(page, line, "details"), "not inside a fold");
  assert.doesNotMatch(open, /Stop needs this identity's wallet/, "the fold stays closed");
  assert.match(t, /Stop needs this identity's wallet and stops its keys on every computer\./, "in the fold");
  assert.match(t, /Up to 16 computers can share this identity;/, "the fold names the account shown, not yours");
  assert.match(t, /Identities on this computer 2 of 5 /);
  assert.match(t, /Sam · shown/);
  assert.match(t, /This computer also signs for 1 other identity\. Add another identity/);
  // Replace on the account shown makes its new key for that account, so it
  // stays under it until its wallet signs.
  const RA = actions();
  const rp = P.keys(V2, RA, "replace").main;
  all(rp, "button").find((b) => /Make the new key/.test(textOf(b))).click();
  await new Promise((res) => setTimeout(res, 0));
  assert.deepEqual(RA.calls.find(([k]) => k === "control")[1], { command: "generate_key", label: "Mac mini", account: SECOND });
  // All accounts chosen: Keys shows the first, says so, and offers no Remove.
  F.pick(F.ALL);
  const VA = F.viewOf(S);
  assert.equal(VA.family.all, true);
  assert.doesNotMatch(textOf(P.keys(VA, actions(), "").main), /Remove from this computer/);
  assert.match(textOf(F.allNote(VA)), /^This page shows 0x7a3f…c91e\. All identities is chosen; pick an identity in the switch to see another\.$/);
  assert.equal(F.allNote(V2), null, "an account picked: no note");
  // One account: none of it, and one way in to adding another.
  const one = twoAccounts();
  const onePage = P.keys(one, actions(), "").main;
  const o = textOf(onePage);
  assert.doesNotMatch(o, /Remove from this computer|Identities on this computer|This identity's keys/);
  assert.deepEqual(all(onePage, "a").filter((a) => /Add another identity/.test(textOf(a))).map((a) => a.getAttribute("href")), ["/keys/add-account"]);
  assert.equal(F.addLink(S), null, "two accounts: the accounts card has it");
  const OA = actions();
  all(P.keys(one, OA, "replace").main, "button").find((b) => /Make the new key/.test(textOf(b))).click();
  await new Promise((res) => setTimeout(res, 0));
  assert.deepEqual(OA.calls.find(([k]) => k === "control")[1], { command: "generate_key", label: "Mac mini" }, "one account: as before");
  // Remove: the account its address names, whatever is picked meanwhile.
  F.pick(ACCOUNT);
  const A = actions();
  const r = F.removePage(S, A, SECOND);
  F.pick(F.ALL);
  const rt = textOf(r.main);
  assert.match(rt, /^Keys Remove Sam from this computer\. This computer retires that identity's key\. Nobody needs to sign\./);
  assert.match(rt, /No other computer signs for it, so the identity stops counting toward each day's agreement\./);
  assert.match(rt, /The identity's authorization on the chain doesn't change\. It still lists this key until the identity's wallet changes it, with Stop in Keys\./);
  assert.match(rt, /4 of 5|1 of 5/, "the five places, afterwards");
  // On a phone the five places come first, before the card: the add
  // page's pattern, the aside's card for a desk.
  const phone = all(r.main, "div.fpphone")[0];
  assert.ok(phone && all(phone, "svg").length && all(r.main, "div.card.fpdesk").length === 1);
  assert.ok(rt.indexOf("identities here") >= 0 && rt.indexOf("identities here") < rt.indexOf("The key it retires"), "the places before the key it retires");
  all(r.main, "button").find((b) => /Remove from this computer/.test(textOf(b))).click();
  await new Promise((res) => setTimeout(res, 0));
  assert.deepEqual(A.calls.filter(([k]) => k === "control").map(([, c]) => c), [{ command: "retire_key", key_id: KEY_B }]);
  assert.deepEqual(A.calls.at(-1), ["go", "/keys"]);
  assert.equal(F.picked(S), ACCOUNT, "the first account shown again");
  assert.equal(F.removePage(twoAccounts(), A, ACCOUNT), null, "one account: nothing to remove it from");
  assert.equal(F.removePage(S, A, X), null, "an address that isn't an account here");
  // Two keys here, the second not retired: said on the page, and the page
  // stays.
  const S3 = family();
  const KEY_C = "0x" + "3c".repeat(32);
  const third = { ...S3.status.keys[0], key: { ...S3.status.keys[0].key, key_id: KEY_C, pubkey: "0x" + "3d".repeat(48) } };
  S3.status.keys.push(third);
  S3.status.accounts.find((a) => a.address === SECOND).keys.push(KEY_C);
  let n = 0;
  const half = { ...actions(), rerender() {}, control: async () => (++n === 1 ? {} : null) };
  const r3 = F.removePage(S3, half, SECOND);
  all(r3.main, "button").find((b) => /Remove from this computer/.test(textOf(b))).click();
  await new Promise((res) => setTimeout(res, 0));
  assert.equal(n, 2, "both asked for");
  assert.match(textOf(F.removePage(S3, half, SECOND).main), /1 of 2 keys retired\. The other one is still on this computer: press Remove from this computer again\./);
  assert.doesNotMatch(textOf(F.removePage(S3, half, ACCOUNT) ? F.removePage(S3, half, ACCOUNT).main : { childNodes: [] }), /keys retired/, "only on its own account's page");
  store.clear();
});

test("Account and Identity say which account they show where the switch picks another; Keys' one Add link waits for the first account", () => {
  store.clear();
  const S = family();
  F.pick(SECOND);
  const note = F.chainNote(S, ACCOUNT);
  assert.match(textOf(note), /^This page shows 0x7a3f…c91e on the 6529 chain\. The switch picks the identity for Today, Keys and History, and for the 6529 wallets on every page\.$/);
  F.pick(F.ALL);
  assert.ok(F.chainNote(S, ACCOUNT), "All accounts chosen: said too");
  F.pick(ACCOUNT);
  assert.equal(F.chainNote(S, ACCOUNT), null, "the account picked: nothing to say");
  assert.equal(F.chainNote(S, null), null, "not read yet");
  const one = twoAccounts();
  one.status.accounts = [];
  assert.equal(F.chainNote(one, ACCOUNT), null, "one account");
  // Keys' Add another identity link: an authorized one-account install
  // only, not one whose first account isn't authorized yet.
  const unauth = state(status({ today: T, now: T * DAY + 15 * 3600 }), { grants: [] });
  assert.equal(F.addLink(unauth), null);
  const auth = state(status({ today: T, now: T * DAY + 15 * 3600, grantedFor: ACCOUNT }), { grants: [] });
  assert.ok(F.addLink(auth));
  store.clear();
});

test("past the most (six, set up by hand before 0.31.7): a place each, '6 here, 1 over the most', and two to remove before adding", () => {
  store.clear();
  const S = family();
  for (const n of [1, 2, 3, 4]) S.status.accounts.push(view("0x" + String(n).repeat(40), [], record(0), dayOf("WAITING", false)));
  assert.equal(S.status.accounts.length, 6);
  const ring = F.fivePlaces(S);
  assert.equal(ring.getAttribute("aria-label"), "6 identities on this computer, 1 over the most");
  assert.equal(all(ring, "path").filter((p) => p.getAttribute("class") !== "fp-free").length, 6, "a place each, none empty");
  assert.match(textOf(ring), /6 here 1 over the most/);
  const card = textOf(F.accountsCard(S, actions()));
  assert.doesNotMatch(card.split("This computer also")[0], /over the most|6 of 5/, "the count once, in the words under the list");
  assert.match(card, /6 here, 1 over the most for one computer\. To add one, remove 2 others\. An identity whose wallet hasn't signed yet holds its place too\.$/);
  const sw = textOf(F.accountSwitch(S, { open: true, toggle() {}, choose() {} }));
  assert.match(sw, /Add another identity 6 here, 1 over the most for one computer\. To add one, remove 2 others in Keys\./);
  // At five: one.
  S.status.accounts.pop();
  assert.match(textOf(F.accountsCard(S, actions())), /5 is the most for one computer\. To add one, remove another\./);
  store.clear();
});

test("an account by any of its wallets: its name kept by the wallet that signed, the pick by another of its wallets", () => {
  store.clear();
  const S = family();
  const W2 = "0x" + "2c".repeat(20);
  S.status.accounts[1].wallets = [SECOND, W2];
  S.session.account_names = { [W2]: "Sam" };
  assert.deepEqual(F.nameOf(S, SECOND), { name: "Sam", named: true });
  F.pick(W2);
  assert.equal(F.picked(S), SECOND);
  assert.equal(F.viewOf(S).status.account.address, SECOND);
  assert.equal(F.lens(S, W2.toUpperCase().replace("0X", "0x")).family.address, SECOND);
  store.clear();
});

test("adding another account: a wallet of an account already here is refused in plain words; at five, no room; a key made before is used again", () => {
  store.clear();
  const S = family();
  const plan = { variant: "another", keys: [], keep_current: true, name: "Alex" };
  const W = (account, wallets = [account]) => ({ account, acct: { wallets } });
  assert.deepEqual(G.walletCheck(S, W(SECOND), plan), { phase: "error", msg: "This identity already signs on this computer. To add a key for it on another computer, use Keys › Add a computer." });
  assert.equal(G.walletCheck(S, W(X), plan), null, "a new account");
  assert.ok(G.walletCheck(S, W(X, [X, ACCOUNT]), plan), "another wallet of an account here is that account");
  // An earlier try made a key for X that no wallet authorized: X counts as new.
  S.status.accounts.push(view(X, ["0x" + "e1".repeat(32)], record(0), dayOf("NOT_AUTHORIZED", false)));
  S.status.keys.push({ ...S.status.keys[0], key: { ...S.status.keys[0].key, key_id: "0x" + "e1".repeat(32), account: X }, account: X, granted_for: null, authorized_by: null });
  assert.equal(G.walletCheck(S, W(X), plan), null);
  // Five here: no sixth.
  for (const n of [1, 2]) S.status.accounts.push(view("0x" + String(n).repeat(40), [], record(0), dayOf("WAITING", false)));
  assert.match(G.walletCheck(S, W(Y), plan).msg, /^This computer signs for 5 identities, the most for one computer\./);
  store.clear();
});

test("adding another account, done: the alert line only where its other computers' key stays in the authorization, naming the new key", () => {
  store.clear();
  const NEW_PUB = "0x" + "a7".repeat(44) + "4c81e0a2";
  const done = (keys) => {
    const S = family();
    S.path = "/keys/add-account";
    S.grantPlan = { variant: "another", keys: [["0x" + "a7".repeat(32), 1]], pubkeys: [NEW_PUB], keep_current: true, name: "Alex" };
    S.gf = { phase: "done", account: X, acct: { address: X, wallets: [X], tdh: 284190 }, reply: { effective_from_day: T + 1 },
      draft: { typed: { message: { authVersion: 1, keys: keys.map((p) => ({ pubkey: p, share: 1 })) } } } };
    return textOf(G.grantPage(S, actions()).main);
  };
  // The new key only, as a node drafts for an account with no other computer.
  const alone = done([NEW_PUB]);
  assert.match(alone, /This computer signs for Alex from /);
  assert.match(alone, /It lists this computer's new key\. It cost no gas\./);
  assert.doesNotMatch(alone, /That was me/);
  // Its other computer's key kept: that computer's alert names the new key.
  const kept = done([OTHER_PUB, NEW_PUB]);
  assert.match(kept, /If your other computer's alert names key 4c81e0a2, press That was me there\./);
  store.clear();
});

test("Today for All accounts: their day in one headline, the five places, a line per account; pressing one shows it", () => {
  store.clear();
  const S = family();
  const A = { ...actions(), rerender() { this.redrawn = true; } };
  const v = F.allToday(S, A);
  const t = textOf(v.main);
  assert.match(t, /^Today \S+ \d+ \S+ is (agreed|being signed)\. 1 identity signed\. Sam starts tomorrow\. Its signature counts toward the day's agreement\. Nothing to do\./);
  assert.match(t, /1 signed 1 from tomorrow/, "the ring's centre");
  assert.match(t, /Identities on this computer 2 of 5 Identity TDH Key Today Last 7 days/);
  assert.match(t, /Sam 0x5e5e…5e12 1,000 .*From tomorrow/);
  const rows = all(v.main, "button.arow3");
  assert.equal(rows.length, 2);
  rows[1].click();
  assert.equal(F.picked(S), SECOND);
  assert.ok(A.redrawn);
  store.clear();
});

test("the add page: sharing this computer and the name, kept once its wallet signed; the five places with the new one", async () => {
  store.clear();
  const S = family();
  const plan = { variant: "another", keys: [], name: "" };
  const [share, field] = F.addHead(S, plan);
  assert.match(textOf(share), /^Sharing this computer Anyone using this computer sees each identity's address, TDH, signing record and history\./);
  const inp = field.querySelector("input");
  inp.value = "Alex";
  for (const f of inp.listeners.input || []) f({});
  assert.equal(plan.name, "Alex");
  const ring = F.fivePlaces(S, { adding: true, addName: "Alex" });
  assert.equal(ring.getAttribute("aria-label"), "3 of 5 identities on this computer, with the new one");
  assert.match(textOf(ring), /Alex Its own key/);
  assert.match(textOf(ring), /2 empty/);
  const posts = [];
  await F.keepName(S, plan, X, async (path, body) => { posts.push([path, body]); return { account_names: { [X]: "Alex" } }; });
  assert.deepEqual(posts, [["/api/v1/ui", { account_name: { address: X, name: "Alex" } }]]);
  assert.equal(S.session.account_names[X], "Alex");
  assert.equal(store.getItem("validator.account"), X, "the page shows it next");
  // What a co-user can do, said: a key copied elsewhere gets its account excluded.
  assert.match(textOf(share), /a key they copy to another computer gets its identity excluded\./);
  // 0.31.7: what this computer's passkey can do is said, and nothing claims
  // that no one here can move anything
  assert.match(textOf(share), /Validator keys can't move anything or authorize keys\./);
  assert.match(textOf(share), /A 6529 wallet that signs with this computer's passkey can spend up to its daily limit from here, or all of it while its rules aren't set up\./);
  assert.match(textOf(share), /anyone using this computer can pick any identity\./);
  assert.doesNotMatch(textOf(share), /No one can move/);
  // On a phone the five places come first in the page, before sharing this
  // computer, above the fold; a desk shows the aside's card.
  store.clear();
  const Q = family();
  Q.path = "/keys/add-account";
  Q.grantPlan = { variant: "another", keys: [], name: "" };
  const page = G.grantPage(Q, actions()).main;
  const phone = all(page, "div.fpphone")[0];
  assert.ok(phone && all(phone, "svg").length, "the places in the page's own column");
  const t = textOf(page);
  assert.ok(t.indexOf("identities here") >= 0 && t.indexOf("identities here") < t.indexOf("Sharing this computer"), t.slice(0, 400));
  const css = readFileSync(new URL("../assets/app.css", import.meta.url), "utf8");
  assert.match(css, /\.fpphone \{ display: none; \}\n@media \(max-width: 760px\) \{\n  \.fpphone \{ display: block; \}/);
  store.clear();
});

test("a stopped key of another account here: History names the key and its account, and its link opens that account's Keys", async () => {
  store.clear();
  const S = family();
  const OTHER_B = "0x" + "e1".repeat(32);
  const OTHER_B_PUB = "0x" + "e2".repeat(44) + "5ab01c7d";
  const key = (key_id, pubkey, account) => ({ key_id, pubkey, account, standing: "AUTHORIZED", counts_from_day: T - 20, listed_since_day: T - 20, listed_since_settled: true, days_from: T - 30, signed_days: [T - 3, T - 2], place: null });
  S.keys.account_keys = [key(OTHER, OTHER_PUB, ACCOUNT), key(OTHER_B, OTHER_B_PUB, SECOND)];
  // The node's alert: Sam's key on another computer stopped after T - 2.
  const al = {
    id: `OTHER_KEY_STOPPED:${T - 2}`, code: "OTHER_KEY_STOPPED", level: "AL2", cycle_day: T - 2, raised_unix: T * DAY, acknowledged: false, needs_you: true,
    message: `Your validator 5ab01c7d for ${L.short(SECOND)} on another computer hasn't signed since ${L.dayDate(T - 2)}.`,
    keys: [{ key_id: OTHER_B, wallet: SECOND }],
  };
  S.status.alerts = [al];
  // Mine is shown: History still names Sam's key, and says whose it is.
  F.pick(ACCOUNT);
  const V0 = F.viewOf(S);
  const want = `Your validator 5ab01c7d for Sam on another computer has no newer signature here than ${L.dayDate(T - 2)}.`;
  assert.equal(P.alertText(al, V0), `**${want}**`);
  const v = P.history(V0, actions());
  assert.ok(textOf(v.main).includes(want), textOf(v.main).slice(0, 600));
  // See your keys picks Sam, then opens Keys.
  const link = all(v.main, "a").find((a) => textOf(a) === "See your keys");
  assert.equal(link.getAttribute("href"), "/keys");
  link.click();
  assert.equal(F.picked(S), SECOND, "the account whose key stopped");
  // Without a name typed: its short address.
  delete S.session.account_names;
  assert.equal(P.alertText(al, F.viewOf(S)), `**Your validator 5ab01c7d for ${L.short(SECOND)} on another computer has no newer signature here than ${L.dayDate(T - 2)}.**`);
  // One account: rc.27's words, byte for byte (otherkey27.test.mjs).
  const one = twoAccounts();
  one.keys.account_keys = [key(OTHER_B, OTHER_B_PUB, undefined)];
  assert.equal(P.alertText(al, one), `**Your validator 5ab01c7d on another computer has no newer signature here than ${L.dayDate(T - 2)}.**`);
  store.clear();
});

test("the release's chain pages say which identity they show where the switch picks another, /transactions/send among them", async () => {
  const C = await import("../assets/chainpaths.js");
  const id = "0x" + "55".repeat(32);
  for (const p of ["/account", "/awards", "/identity", "/transactions", "/transactions/send", "/transactions/history",
    "/transactions/waiting", "/transactions/cancel", "/providers", "/models", `/waves/${id}/settle`, "/market", "/keys/chain"]) {
    assert.ok(C.onChainIdentity(p), `${p} says which identity it shows`);
  }
  // Pages about this computer or every identity, and the wallet pages,
  // which follow the switch: no note.
  for (const p of ["/", "/keys", "/history", "/network", "/settings", "/wallet"]) assert.ok(!C.onChainIdentity(p), p);
  store.clear();
  const S = family();
  F.pick(SECOND);
  assert.match(textOf(F.chainNote(S, ACCOUNT)), /^This page shows 0x7a3f…c91e on the 6529 chain\. The switch picks the identity for Today, Keys and History, and for the 6529 wallets on every page\.$/);
  // and app.js draws the note on each such page, and the All identities
  // note on the wallet pages
  const app = readFileSync(new URL("../assets/app.js", import.meta.url), "utf8");
  assert.match(app, /onChainIdentity\(S\.path\) \? chainNote\(S, myWallet\(S\)\)/);
  assert.match(app, /ACCOUNT_PAGE\.test\(S\.path\) \|\| isWalletPath\(S\.path\) \? allNote\(viewOf\(S\)\)/);
  store.clear();
});

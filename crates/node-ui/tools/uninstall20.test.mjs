// rc.20, testers 15 Nov: Leave › Uninstall on an old computer signed an
// authorization with no keys, which stopped every key of the account,
// the new computer's too. Uninstall now stops only this computer's key,
// and only when the authorization lists it; every key is a second choice,
// said as such; and no other way from that computer stops another
// computer's key without saying so.
//
//   node --test crates/node-ui/tools/uninstall20.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { ACCOUNT, PUB, KEY_ID, grant, status, state, actions } from "./fixtures.mjs";

installDom();
const V = await import("../assets/views.js");
const L = await import("../assets/lib.js");
const P = await import("../assets/pages.js");
const G = await import("../assets/grant.js");

const T = V.MAINNET_FIRST_DAY + 5;
const PUB2 = "0x" + "c4".repeat(44) + "4c1b77e0";
const KEY2 = "0x" + "7b".repeat(32);
const PUB3 = "0x" + "d5".repeat(44) + "e5d35c73";
const KEY3 = "0x" + "8c".repeat(32);
const words = (v) => textOf([v.banner, v.main].filter(Boolean));
const buttons = (v) => all(v.main, "button").concat(all(v.main, "a.btn"));
const press = (v, label) => {
  const b = buttons(v).find((x) => textOf(x).includes(label));
  assert.ok(b, `a button "${label}"`);
  b.click();
};

// The old computer after the move: #1 listed its key, #2 (from the new
// computer's "Keep only this computer's key") lists only the new one.
function oldComputer(o = {}) {
  const S = state(status({ today: T, grantedFor: null }), { grants: [
    grant({ version: 1, state: "EFFECTIVE", from: T - 20, keys: [[KEY_ID, 10000]] }),
    grant({ version: 2, state: "EFFECTIVE", from: T - 3, keys: o.keys || [[KEY2, 10000]] }),
  ] });
  S.keys.grants[1].pubkeys = o.pubkeys || [PUB2];
  return S;
}
// This computer and another sign, both in the newest authorization.
function bothSign(keys = [[KEY_ID, 6000], [KEY2, 4000]], pubkeys = [PUB, PUB2]) {
  const S = state(status({ today: T, grantedFor: ACCOUNT }), { grants: [grant({ version: 2, state: "EFFECTIVE", from: T - 3, keys })] });
  S.keys.grants[0].pubkeys = pubkeys;
  return S;
}

test("on a computer whose key the authorization no longer lists, Uninstall asks for no signature", () => {
  const S = oldComputer();
  const A = actions();
  const v = P.leave(S, A, "uninstall");
  // whatever is pressed, no authorization is planned: before rc.20, step
  // 1's button planned one with no keys, which stops the new computer too
  for (const b of buttons(v)) b.click();
  assert.equal(S.grantPlan, undefined, "no authorization, least of all one with no keys");
  assert.ok(!A.calls.some(([k, p]) => k === "go" && p === "/grant"));
  const t = words(v);
  assert.match(t, /Uninstall in one step\./);
  assert.match(t, /This computer's key is no longer in your authorization, so your wallet has nothing to sign\. Your other computer's key stays authorized\./);
  assert.match(t, /Remove 6529 Validator from this computer/);
  assert.doesNotMatch(t, /Sign with your wallet|signs once|stop your keys|Received by|Move to a new computer/i);
  // the removal steps open, as the one thing to do, and the terminal's way
  // inside the step, not alone under the card
  assert.ok(all(v.main, "details.ways").some((d) => d.getAttribute("data-key") === "removesteps" && d.hasAttribute("open")), "a Mac's steps, open");
  assert.equal(all(v.main, ".otherways").length, 0);
  assert.match(textOf(all(v.main, "ol.checks")[0]), /Do it from a terminal/);
});

test("a key never authorized says so, and one other computer or several", () => {
  const S = oldComputer({ keys: [[KEY2, 5000], [KEY3, 5000]], pubkeys: [PUB2, PUB3] });
  S.keys.grants.shift();
  assert.match(words(P.leave(S, actions(), "uninstall")), /This computer's key isn't in your authorization, so your wallet has nothing to sign\. Your 2 other computers' keys stay authorized\./);
  const none = state(status({ today: T }));
  assert.match(words(P.leave(none, actions(), "uninstall")), /This computer's key isn't in your authorization, so your wallet has nothing to sign\. (?!Your)/);
});

test("Leave says what Uninstall and Stop your keys stop, and the lost computer's way isn't offered on the old computer", () => {
  const S = oldComputer();
  const t = words(P.leave(S, actions(), ""));
  assert.match(t, /Uninstall Remove the app and its data from this computer\. Your other computer's key stays authorized\./);
  // rc.26: nothing of this computer's for a wallet to stop, so no Stop
  // your keys (it stopped only the other computer's key; left26.test.mjs).
  assert.doesNotMatch(t, /Stop your keys/);
  assert.doesNotMatch(t, /Stop a lost computer's key/);
  const both = words(P.leave(bothSign(), actions(), ""));
  assert.match(both, /Uninstall Stop this computer's key, then remove the app and its data\. Your other computer's key stays authorized\./);
  assert.match(both, /One signature from your wallet stops every key, from tomorrow\./);
  assert.match(both, /For one lost computer, Keys › Stop a lost computer's key stops only its key\./);
  const alone = words(P.leave(state(status({ today: T, grantedFor: ACCOUNT }), { grants: [grant({ version: 1, state: "EFFECTIVE", from: T - 3, keys: [[KEY_ID, 10000]] })] }), actions(), ""));
  assert.match(alone, /Uninstall Stop your keys, then remove the app and its data from this computer\./);
});

test("Keys on the old computer offers no Stop or Replace on this computer's row, which would drop the new computer's key", () => {
  const v = P.keys(oldComputer(), actions(), "");
  const row = all(v.main, ".keyitem").find((r) => /No longer in your authorization/.test(textOf(r)));
  assert.ok(row, "this computer's row");
  const acts = (r) => all(all(r, ".kact")[0], ".btn").map(textOf);
  assert.deepEqual(acts(row), ["Rename"]);
  // where it is listed, both stay
  const mine = all(P.keys(bothSign(), actions(), "").main, ".keyitem")[0];
  assert.deepEqual(acts(mine), ["Rename", "Replace", "Stop"]);
});

test("Keys › Stop on the old computer names whose key it stops, with no choice that would put this key back", () => {
  const S = oldComputer();
  const A = actions();
  const v = P.keys(S, A, "stop");
  const t = words(v);
  assert.doesNotMatch(t, /Only a lost computer's key/);
  assert.match(t, /The keys it stops This computer's key is no longer in your authorization\. This stops your other computer's key, so no computer signs for your identity\./);
  press(v, "Stop your other computer's key");
  assert.deepEqual(S.grantPlan, { variant: "revoke", account: ACCOUNT, keys: [], after: 2 }, "held to the authorization the page showed");
  // where it is listed, the choice stays, and the button is the usual one
  const both = P.keys(bothSign(), actions(), "stop");
  assert.match(words(both), /Only a lost computer's key/);
  assert.ok(buttons(both).some((b) => textOf(b) === "Continue to your wallet"));
});

test("with other computers, Uninstall first stops only this computer's key; every key is the second choice", () => {
  const S = bothSign();
  const A = actions();
  let v = P.leave(S, A, "uninstall");
  let t = words(v);
  assert.match(t, /Uninstall in two steps\./);
  assert.match(t, /1\. Your wallet signs once to stop this computer's key/);
  const radios = all(v.main, "button.radio");
  assert.deepEqual(radios.map((r) => [textOf(r.querySelector("b")), r.getAttribute("aria-checked")]), [["Only this computer's key", "true"], ["Every key", "false"]]);
  assert.match(t, /Only this computer's key Your other computer's key stays authorized\. Every key Your other computer's key too\. Your identity stops counting until you authorize a new key\./);
  press(v, "Sign with your wallet");
  assert.deepEqual(S.grantPlan, { variant: "edit", leaving: true, uninstall: true, account: ACCOUNT, version: 2, after: 2, keys: [[KEY2, 10000]], pubkeys: [PUB2] });
  assert.deepEqual(A.calls.at(-1), ["go", "/grant"]);
  // every key, chosen
  radios[1].click();
  v = P.leave(S, A, "uninstall");
  t = words(v);
  assert.match(t, /1\. Your wallet signs once to stop every key/);
  press(v, "Sign with your wallet");
  assert.deepEqual(S.grantPlan, { variant: "revoke", uninstall: true, account: ACCOUNT, after: 2, keys: [] });
});

test("the other keys keep their proportions out of 10,000", () => {
  const S = bothSign([[KEY_ID, 6000], [KEY2, 3000], [KEY3, 1000]], [PUB, PUB2, PUB3]);
  const plan = P.leavePlan(P.leaveKeys(S));
  assert.deepEqual(plan.keys, [[KEY2, 7500], [KEY3, 2500]]);
  assert.deepEqual(plan.pubkeys, [PUB2, PUB3]);
  const t = words(P.leave(S, actions(), "uninstall"));
  assert.match(t, /Only this computer's key Your 2 other computers' keys stay authorized\./);
  assert.match(t, /Every key Your 2 other computers' keys too\./);
});

test("a computer whose second key is the listed one counts as listed", () => {
  const S = bothSign([[KEY2, 5000], [KEY3, 5000]], [PUB2, PUB3]);
  // this computer holds KEY3 too, as its second key
  S.status.keys.push({ ...S.status.keys[0], key: { key_id: KEY3, pubkey: PUB3, account: ACCOUNT, label: "Mac mini", created_unix: 0 }, granted_for: ACCOUNT });
  const K = P.leaveKeys(S);
  assert.equal(K.listed, true);
  assert.deepEqual(K.others.map((r) => r.id), [KEY2]);
  assert.deepEqual(P.leavePlan(K).keys, [[KEY2, 10000]]);
  assert.match(words(P.keys(S, actions(), "stop")), /Only a lost computer's key/);
});

test("once the wallet has left this key out from tomorrow, step 1 is done and step 2 waits for that day", () => {
  const S = bothSign();
  S.keys.grants.push(Object.assign(grant({ version: 3, state: "SUBMITTED", from: T + 1, keys: [[KEY2, 10000]] }), { pubkeys: [PUB2] }));
  const t = words(P.leave(S, actions(), "uninstall"));
  assert.match(t, new RegExp(`Your wallet stopped this computer's key Done\\. It signs nothing from ${L.dayDate(T + 1)}\\. Your other computer's key stays authorized\\.`));
  assert.match(t, new RegExp(`2\\. Remove 6529 Validator from this computer Do this from ${L.dayDate(T + 1)}\\.`));
  assert.doesNotMatch(t, /Sign with your wallet/);
});

test("a draft on top of an authorization the page hadn't seen is never signed", () => {
  const S = bothSign();
  const plan = P.leavePlan(P.leaveKeys(S));
  const typed = (v) => ({ message: { authVersion: String(v) } });
  assert.equal(G.staleDraft(plan, typed(3)), false, "#3 follows #2, which the page showed");
  assert.equal(G.staleDraft(plan, typed(4)), true, "another computer signed #3 since");
  assert.equal(G.staleDraft(plan, null), true);
  const revoke = { variant: "revoke", uninstall: true, account: ACCOUNT, after: 1, keys: [] };
  assert.equal(G.staleDraft(revoke, typed(3)), true, "the old computer's page held only #1");
  // a plan made without that picture isn't held to it
  assert.equal(G.staleDraft({ variant: "revoke", account: ACCOUNT, keys: [] }, typed(9)), false);
  assert.match(G.STALE_DRAFT, /^Your authorization changed after this page showed it\.$/);
});

test("a void newest number counts, as the node drafts after it, so Uninstall isn't refused forever", () => {
  const S = bothSign();
  // two different #3s: both void, and the node's next draft is #4
  S.keys.grants.push(grant({ version: 3, state: "VOIDED", from: T + 1, keys: [[KEY2, 10000]] }));
  const K = P.leaveKeys(S);
  assert.equal(K.g.auth_version, 2, "the authorization in force is still #2");
  assert.equal(K.top, 3);
  const plan = P.leavePlan(K);
  assert.equal(plan.version, 2);
  assert.equal(G.staleDraft(plan, { message: { authVersion: "4" } }), false);
});

test("the signing tool's way saves no message on top of an authorization the page hadn't seen", async () => {
  const S = bothSign();
  S.grantPlan = P.leavePlan(P.leaveKeys(S));
  const sent = [];
  // the node drafts #4: another computer signed #3 since this page read #2
  globalThis.fetch = async (path, o) => {
    sent.push([path, JSON.parse(o.body)]);
    return { status: 200, ok: true, json: async () => ({ typed_data: JSON.stringify({ domain: {}, message: { authVersion: "4", account: ACCOUNT, keys: [] } }), digest: "0x" + "00".repeat(32) }) };
  };
  globalThis.URL.createObjectURL = () => { throw new Error("nothing is saved"); };
  const A = { ...actions(), rerender() {} };
  const G0 = G.flow(S);
  G0.x = { account: ACCOUNT, sig: "", err: null, typed: null };
  const v = G.grantPage(S, A);
  const save = buttons(v).find((b) => textOf(b) === "Save the message");
  assert.ok(save, "the signing tool's Save");
  save.click();
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(sent.length, 1);
  assert.equal(sent[0][1].command, "draft_grant");
  assert.equal(G0.x.err, G.STALE_DRAFT);
  assert.equal(G0.x.typed, null, "no message to sign");
  // the line has its way back, as the wallet's card has
  let refreshed = 0;
  const B = { ...actions(), refresh: () => { refreshed++; } };
  press(G.grantPage(S, B), "Back to Uninstall");
  assert.deepEqual(B.calls.at(-1), ["go", "/leave/uninstall"]);
  assert.equal(S.grantPlan, null);
  assert.equal(refreshed, 1);
});

test("the wallet's way ends on the refusal, with the way back to where it was chosen", () => {
  const S = bothSign();
  S.grantPlan = P.leavePlan(P.leaveKeys(S));
  Object.assign(G.flow(S), { phase: "error", msg: G.STALE_DRAFT });
  const A = actions();
  let refreshed = 0;
  A.refresh = () => { refreshed++; };
  const v = G.grantPage(S, A);
  assert.match(textOf(v.main), /That didn't work\. Nothing was signed\. Your authorization changed after this page showed it\./);
  assert.ok(!buttons(v).some((b) => textOf(b) === "Try again"), "never the same plan again");
  press(v, "Back to Uninstall");
  assert.equal(S.grantPlan, null);
  assert.deepEqual(A.calls.at(-1), ["go", "/leave/uninstall"]);
  assert.equal(refreshed, 1, "read again");
  // from Keys › Stop on the old computer, back there
  const O = oldComputer();
  O.grantPlan = { variant: "revoke", account: ACCOUNT, keys: [], after: 2 };
  Object.assign(G.flow(O), { phase: "error", msg: G.STALE_DRAFT });
  const B = actions();
  B.refresh = () => {};
  press(G.grantPage(O, B), "Back to Keys");
  assert.deepEqual(B.calls.at(-1), ["go", "/keys/stop"]);
});

test("the wallet step for it names what it signs, and leads back to Uninstall", () => {
  const S = bothSign();
  S.grantPlan = P.leavePlan(P.leaveKeys(S));
  const v = G.grantPage(S, actions());
  const t = textOf(v.main);
  assert.match(t, /Stop this computer's key\./);
  assert.match(t, /It lists only your other computer's key\./);
  assert.equal(G.entryPath("edit", S.grantPlan), "/leave/uninstall");
  assert.equal(G.entryPath("revoke", { variant: "revoke", uninstall: true }), "/leave/uninstall");
  assert.equal(G.entryPath("revoke"), "/keys/stop");
  assert.equal(G.entryPath("edit"), "/keys");
  // the one key left is another computer's, so it raises the alert there
  assert.equal(G.flagWords(S, "edit", 1, S.status.keys[0], true), "Your other computer will show an alert: press That was me there.");
  assert.equal(G.flagWords(S, "edit", 1, S.status.keys[0]), null);
});

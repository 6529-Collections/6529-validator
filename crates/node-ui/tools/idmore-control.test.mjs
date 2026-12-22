// The identity page's Control and safety (idcontrol.js). Who can act for
// the identity (delegations it gave and the ones that name its wallets,
// managers, proxy TDH), its devices and recovery, are yours alone: on
// anyone else's identity none of it is read or shown, only merges.
// Recovery contacts are a count, never who. On your own identity the old
// Identity page's parts come back whole: the signing rules with Remove a
// wallet, Start a recovery and Cancel on a waiting change; the managers
// with Cancel; proxy TDH with each proxy's terms; the delegations as one
// table with Revoke on every row. Every key and figure is made up
// (idfix-more.mjs).
//
//   node --test crates/node-ui/tools/idmore-control.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";

installDom();
const K = await import("../assets/idcontrol.js");
const R = await import("../assets/rules.js");
const X = await import("./idfix-more.mjs");

const ctx = (o = {}) => ({ principalId: X.P, identity: X.IDENTITY, mine: true, session: {}, app: false, now: X.NOW, go() {}, rerender() {}, ...o });
const draw = (c, data) => K.render(c, data === undefined ? X.dataRounds(K, c) : data);
const hrefs = (el) => all(el, "a").map((a) => a.getAttribute("href"));
const block = (el, cls) => all(el, `div.${cls}`)[0] || null;
const ID = "/api/v1/chain/id";

// The page's state as the old Identity parts read it (identity.js,
// rules.js, idextras.js, ptdh.js reads): the chain runs signing rules,
// the identity extras and proxy TDH; the identity's rules, as `rules`.
function withState(rules, o = {}) {
  const went = [];
  const deleg = X.routes[`${ID}/delegations/by-holder/${X.P}?at=head`].data;
  const S = {
    path: "/identity", session: { admin: true, mode: "node" }, now: () => X.NOW / 1000,
    chain: { state: "live", rule_version: 12, currency: { symbol: "$fake6529" } },
    idv: { tx: {}, ops: { ops: [{ name: "POLICY_SET" }, { name: "HANDLE_RELEASE" }, { name: "PTDH_GRANT" }] }, mine: X.IDENTITY, deleg, wdeleg: {}, xd: {},
      ptdh: { for: X.P, lent: X.routes[`${ID}/ptdh/grants/by-grantor/${X.P}?at=head&limit=500`].data, held: {} } },
    rv: { id: rules, idFor: X.P },
  };
  const A = { go: (p) => went.push(p), rerender() {}, flash() {} };
  return { c: ctx({ S, A, idv: S.idv, can: true, ...o }), went, S };
}
const RULES = {
  account: X.P, kind: "person",
  policy: { version: 1, members: [X.W1, X.W3].map((address, index) => ({ index, address, bound: true })), recovery: true,
    rules: ["money", "policy"].map((c) => ({ class: c, tree: R.thresholdTree(2, 2), direct: true, fewest: 2, most: 2, alone: [] })) },
  pending: null,
};

test("on anyone else's identity nothing that is only yours is read or shown", () => {
  const c = ctx({ mine: false });
  // its proxy TDH, granted and held, and the groups it is in, as 6529.io
  // shows anyone's; then the names of the identities in it
  assert.deepEqual(K.reads(c).map((r) => r.key), ["lent", `held:${X.P}`, ...c.identity.wallets.map((w) => `held:${w.toLowerCase()}`), "groups0"].map(String));
  assert.ok(K.reads(c).every((r) => /\/ptdh\/grants\/by-(grantor|grantee)\//.test(r.url) || (r.key === "groups0" && r.url === `/api/v1/chain/id/identities/${X.P}/groups?at=head`)));
  // even with every answer at hand, it draws none of the rest
  const el = K.render(c, X.dataRounds(K, ctx()));
  const t = textOf(el);
  for (const w of ["Who can act", "Delegations", "Delegation managers", "Grant proxy TDH", "Proxy TDH you", "Devices and recovery", "Signing rules", "recovery contact", "Recovery code", "Auto-approve", "Merge two identities"]) assert.ok(!t.includes(w), w);
  assert.match(t, /^Proxy TDH northlight granted 50,000 TDH to saltmarsh, until [A-Z][a-z]{2} \d{1,2} [A-Z][a-z]{2}( \d{4})? Proxy TDH northlight holds None\. All proxy TDH has an end date/);
  assert.match(t, /Merged identities No merge under way\. Identities merged into this one Coming Groups Reading…$/);
  assert.doesNotMatch(t, /\b(gave|given|lent|lends|giver)\b/i);
  assert.deepEqual(hrefs(el), []);
  // the names round: the identity it granted to
  assert.ok(K.reads(c, X.dataRounds(K, ctx())).some((r) => r.key.startsWith("who:") && /\/identities\/0x[0-9a-f]{64}\?at=head$/.test(r.url)));
  // a node that serves no proxy TDH: no Proxy part
  const none = K.render(c, {});
  assert.doesNotMatch(textOf(none), /Proxy TDH/);
  // grants it made, and none held on the chain (404s): None, never
  // "Reading" for good
  const lentOnly = { lent: X.routes[`${ID}/ptdh/grants/by-grantor/${X.P}?at=head&limit=500`] };
  for (const a of [X.P, ...c.identity.wallets]) lentOnly[`held:${a.toLowerCase()}`] = null;
  const t2 = textOf(K.render(c, lentOnly));
  assert.match(t2, /^Proxy TDH northlight granted 50,000 TDH to .+ Proxy TDH northlight holds None\./);
  assert.doesNotMatch(t2.split(" Merged identities")[0], /Reading/);
  // one wallet answers none while another's read failed or is still read:
  // never "holds None."
  const mixed = (v) => { const d = { ...lentOnly, [`held:${X.P}`]: { data: [] } }; d[`held:${c.identity.wallets[0].toLowerCase()}`] = v; return textOf(K.render(c, d)); };
  const failedRead = mixed({ error: { code: "unavailable", message: "try again" }, status: 503 });
  assert.doesNotMatch(failedRead, /holds None/);
  assert.match(failedRead, /Proxy TDH northlight holds This validator didn't answer for proxy TDH/);
  const stillRead = mixed(undefined);
  assert.doesNotMatch(stillRead, /holds None/);
  assert.match(stillRead, /Proxy TDH northlight holds Reading proxy TDH…/);
});

test("your own identity reads its delegations, rules, keys and proxy TDH, then the names of the people in them", () => {
  const first = K.reads(ctx()).map((r) => r.url);
  for (const u of first) assert.match(u, /^\/api\/v1\/chain\/id\//);
  for (const u of [`delegations/by-holder/${X.P}`, `policy/${X.P}`, `identities/${X.P}/keys`]) assert.ok(first.includes(`${ID}/${u}?at=head`), u);
  for (const w of X.WALLETS) for (const u of [`delegations/by-holder/${w}?at=head`, `delegations/by-delegate/${w}?at=head&limit=500`, `wallets/${w}?at=head`, `ptdh/grants/by-grantee/${w}?at=head&limit=500`]) assert.ok(first.includes(`${ID}/${u}`), u);
  // the second round: each delegate wallet's identity, and the identity given proxy TDH
  const second = K.reads(ctx(), X.dataFor(K.reads(ctx()))).map((r) => r.url).filter((u) => !first.includes(u));
  assert.deepEqual(second.filter((u) => /identities\/by-wallet\//.test(u)).length, 2);
  assert.ok(second.some((u) => /\/identities\/0x[0-9a-f]{64}\?at=head$/.test(u)));
});

test("delegations: one table, Use, Collection, Delegate, Until, Covers, every row with Revoke, a token, Imported, ended apart", () => {
  const got = [];
  const el = draw(ctx({ revokeDelegation: (r) => got.push(r) }));
  const table = all(el, "table.iddeleg")[0];
  assert.ok(table, "the table");
  assert.deepEqual(all(all(table, "thead")[0], "th").map(textOf), ["Use", "Collection", "Delegate", "Until", "Covers", "Revoke"]);
  const rows = all(all(table, "tbody")[0], "tr").map(textOf);
  assert.deepEqual(rows, [
    "All uses The Memes lanternfish No end Only 0x5eed…a1b2 Revoke",
    "Voting / Governance The Memes lanternfish Tue 1 Jun 2027 Every wallet Revoke",
    "Minting / Allowlist Any collection 0x61b8…4d86 Mon 1 Mar 2027 Every wallet Revoke",
    "Avatar Display Imported from the old Ethereum delegation list The Memes, token 1204 lanternfish No end Every wallet Revoke",
  ]);
  assert.match(textOf(all(table, "tbody.idendedgroup")[0]), /^Ended Airdrops The Memes 0x61b8…4d86 Ended Mon 30 Nov/);
  // Revoke on every delegation in force, none on the ended one, each handing its row over
  const b = all(table, "button.idrevoke");
  assert.equal(b.length, 4);
  b[3].click();
  // the row as the chain lists it: the token as its 32-byte word, shown as 1204
  assert.equal(got[0].tokenId, "0x" + (1204).toString(16).padStart(64, "0"));
  // on a phone the same rows, stacked
  assert.equal(all(all(el, "div.iddlist")[0], "li.iddi").length, 5);
  assert.ok(hrefs(el).includes("/identity/delegations/add"));
});

test("managers, the delegations naming you and proxy TDH in short, by name where the node has one; in proxy words only", () => {
  const el = draw(ctx());
  const t = textOf(block(el, "idm-act-for"));
  // no Cancel to offer here, so no "Cancel ends it at once."
  assert.match(t, /Delegation managers lanternfish · Any collection · Until Tue 1 Jun 2027 · Every wallet A manager can set delegations such as minting and airdrops\. It can never give all rights, choose your primary wallet or name another manager\. Appoint a manager/);
  assert.doesNotMatch(t, /Cancel ends it at once|primary address/);
  // its own block, under Delegations and before the managers
  assert.match(t, /Add a delegation Delegations that name you Avatar Display · The Memes · from 0xc5e2…2c71 · to your wallet 0x5eed…a1b2 Refuse one Delegation managers/);
  assert.match(t, /Proxy TDH Proxy TDH you granted: 50,000 TDH to saltmarsh, until Mon 1 Mar 2027 Proxy TDH you hold: none All proxy TDH has an end date, at most a year ahead, and either side can end it at any time\. Grant proxy TDH/);
  assert.doesNotMatch(textOf(el), /\b(lent|lend|lending|loans?)\b/i);
});

test("every manager row has Cancel where the page can open it, and then the note says Cancel ends it", () => {
  const got = [];
  const el = draw(ctx({ revokeDelegation: (r) => got.push(r) }));
  const rows = all(el, "li.idm-mrow");
  assert.equal(rows.length, 1);
  const b = all(rows[0], "button.idm-act");
  assert.equal(textOf(b[0]), "Cancel manager");
  b[0].click();
  assert.equal(got[0].useCase, 998);
  assert.match(textOf(el), /name another manager\. Cancel manager ends it at once\./);
});

test("with the page's merged fixtures the chain runs signing rules, so they draw above Each wallet", () => {
  // GET ops as the page's render serves it: the shell's list with this file's additions
  const ops = X.routes[`${ID}/ops`].data;
  assert.ok(ops.ops.some((o) => o.name === "POLICY_SET"));
  const { c, S } = withState(null);
  S.idv.ops = ops;
  const el = K.render(c, X.dataRounds(K, c));
  const t = textOf(block(el, "idm-devices"));
  // the fixtures' chain runs the identity control rule (rule version 11 on)
  assert.match(t, /^Devices and recovery Signing rules Set signing rules None\. Each wallet signs on its own, but adding or removing another wallet needs your long-standing wallets\./);
  assert.ok(t.indexOf("Signing rules") < t.indexOf("Each wallet"));
  // the shell's list alone (no POLICY_SET) drew no rules: what the renders showed
  S.idv.ops = { ...ops, ops: ops.ops.filter((o) => !/^(POLICY_SET|POLICY_CANCEL|RECOVERY_START)$/.test(o.name)) };
  assert.doesNotMatch(textOf(K.render(c, X.dataRounds(K, c))), /Signing rules/);
});

test("signing rules on your own identity are Identity's own: the rules, who is outside them, Remove a wallet and Start a recovery", () => {
  const { c } = withState(RULES);
  const el = K.render(c, X.dataRounds(K, c));
  const t = textOf(block(el, "idm-devices"));
  assert.match(t, /Signing rules/);
  assert.match(t, /Not in these rules: 0xa1c4…9f02\. It signs only changes no rule covers, such as the profile or a rating\./);
  for (const p of ["/identity/rules/remove", "/identity/rules/add", "/identity/recovery", "/identity/rules"]) assert.ok(hrefs(el).includes(p), p);
  // under rules in force neither the any-one-wallet line nor the stolen-wallet
  // one holds: step 9 checks the rules (chain-tx envelope.rs:1178-1198)
  assert.ok(!t.includes(R.RULES_NONE), "Any one wallet… signs each change");
  assert.doesNotMatch(t, /Any one wallet|one stolen wallet/);
});

// From rule version 12 an identity under signing rules names the wallet
// whose validator stands for it, a POLICY change (chain-exec
// validator_seat.rs:6-14; consensus roster.rs cid_verdict :775-830,
// default_eligible :751-762): the rules cover the validator. Before 12, and
// with no rules, any wallet's validator can take the place.
test("under signing rules from rule version 12 the rules choose the validator; before 12 the old line stays", async () => {
  const seat = "Your signing rules choose which wallet's validator stands for your identity. Until you choose, the validator of an identity with one wallet counts, and with two or more wallets none counts.";
  assert.equal(R.RULES_SEAT, seat);
  for (const rv of [12, 16]) {
    const { c, S } = withState(RULES);
    S.chain = { ...S.chain, rule_version: rv };
    const t = textOf(block(K.render(c, X.dataRounds(K, c)), "idm-devices"));
    assert.ok(t.includes(seat), `rule version ${rv}`);
    assert.ok(!t.includes(R.RULES_COVER) && !/Signing rules don't cover your validator/.test(t), `rule version ${rv}`);
  }
  const { c, S } = withState(RULES);
  S.chain = { ...S.chain, rule_version: 11 };
  const t = textOf(block(K.render(c, X.dataRounds(K, c)), "idm-devices"));
  assert.ok(seen(t).includes(R.RULES_COVER) && !t.includes(seat), "rule version 11");
  // with no rules: from rule version 12 both cases, as the validator's
  // page says them (chain.js VALIDATOR_COVER); before 12 the auditor's;
  // with no rule version read, only what holds either way. All four end
  // with the one stolen-wallet ending (chain.js STOLEN_COVER), whose last
  // words are the way to How keys work's answer.
  const C = await import("../assets/chain.js");
  const stolen = "With signing rules, remove a stolen wallet on Identity: Remove a wallet. It stops counting for your identity from the next TDH day. Without them, see what to do if someone gets a wallet in your identity.";
  assert.equal(C.STOLEN_COVER, stolen);
  assert.equal(R.RULES_COVER_SEAT, C.VALIDATOR_COVER);
  assert.equal(R.RULES_COVER, C.COVER_BEFORE_SEAT);
  assert.equal(R.RULES_COVER_UNSURE, `Without signing rules, any wallet in your identity can start a validator and take your validator's place and awards from the next day. ${stolen}`);
  for (const [name, t] of Object.entries({ VALIDATOR_COVER: C.VALIDATOR_COVER, COVER_BEFORE_SEAT: C.COVER_BEFORE_SEAT, RULES_COVER: R.RULES_COVER, RULES_COVER_UNSURE: R.RULES_COVER_UNSURE })) {
    assert.ok(t.endsWith(` ${stolen}`) && t.split("remove a stolen wallet").length === 2, name);
  }
  for (const [rv, words] of [[16, R.RULES_COVER_SEAT], [12, R.RULES_COVER_SEAT], [11, R.RULES_COVER], [undefined, R.RULES_COVER_UNSURE]]) {
    const none = withState(null);
    none.S.chain = { ...none.S.chain, rule_version: rv };
    const n = seen(block(K.render(none.c, X.dataRounds(K, none.c)), "idm-devices"));
    const sec = seen(R.rulesSection(none.S, none.S.A || { go() {}, rerender() {} }, X.IDENTITY));
    for (const [t, where] of [[n, "Identity's extras"], [sec, "Identity's signing rules"]]) {
      assert.ok(t.includes(words) && !t.includes(seat), `no rules, rule version ${rv}: ${where}`);
      if (rv === undefined || rv >= 12) assert.doesNotMatch(t, /Signing rules don't cover your validator/, `no rules, rule version ${rv}: ${where}`);
    }
  }
});

test("a waiting recovery or looser rules show with Cancel the recovery or Cancel the change", () => {
  const rec = withState({ ...RULES, pending: { kind: "recovery", appliesAtMs: Date.UTC(2026, 11, 12, 9), policy: RULES.policy } });
  const a = K.render(rec.c, X.dataRounds(K, rec.c));
  assert.match(textOf(a), /Cancel the recovery/);
  assert.ok(hrefs(a).includes("/identity/rules/cancel"));
  const loose = withState({ ...RULES, pending: { kind: "weakening", appliesAtMs: Date.UTC(2026, 11, 7, 20), policy: RULES.policy } });
  assert.match(textOf(K.render(loose.c, X.dataRounds(K, loose.c))), /Cancel the change/);
});

// The identity control rule (chain-exec control.rs:5-27) from rule
// version 11: with no rules, a join, another wallet's removal and the
// first rules need the long-standing wallets. Before it, any one wallet.
const lit = (x) => new RegExp(x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
// the test DOM puts a space between a link and the stop after it
function seen(n) { return (typeof n === "string" ? n : textOf(n)).replace(/ ([,.;])/g, "$1"); }
test("with no signing rules, Identity's words on why to set them, and the guide for a stolen wallet", () => {
  const at = (rv) => { const w = withState(null); w.S.chain = { ...w.S.chain, rule_version: rv }; return w.c; };
  // true: the rule runs; false: the chain is before it; null: GET /chain not read
  const cases = [[withState(null).c, true], [at(11), true], [ctx({ chain: { state: "live", rule_version: 16 } }), true], [at(10), false], [ctx(), null]];
  for (const [c, control] of cases) {
    const el = K.render(c, X.dataRounds(K, c));
    const t = seen(block(el, "idm-devices"));
    if (control) {
      assert.match(t, /None\. Each wallet signs on its own, but adding or removing another wallet needs your long-standing wallets\. With signing rules, one stolen wallet can add or remove other wallets only if your rules let it sign those changes alone\. How signing rules work/);
      assert.match(t, lit(R.RULES_FIRST_CONTROL));
      assert.equal(R.RULES_FIRST_CONTROL, "A wallet can take itself out on its own, and money at its own address stays its to spend. Your long-standing wallets set the first rules: signed by more than half of them, the rules apply at once; signed by fewer, they wait, and any long-standing wallet can cancel them.");
      assert.doesNotMatch(t, /Any one wallet of this identity|remove only itself|always take itself out|Every wallet signs the first rules/);
    } else if (control === null) {
      assert.match(t, /Signing rules (Set signing rules )?None\. With signing rules, one stolen wallet can add or remove other wallets only if your rules let it sign those changes alone\. How signing rules work/);
      assert.match(t, lit(R.RULES_FIRST_UNSURE));
      assert.doesNotMatch(t, /Any one wallet of this identity|remove only itself|Every wallet signs the first rules|long-standing/);
    } else {
      assert.match(t, /None\. Any one wallet of this identity signs each change\. With signing rules, one stolen wallet can add or remove other wallets only if your rules let it sign those changes alone\. How signing rules work/);
      assert.match(t, /Every wallet signs the first rules, so set them while you hold every wallet\./);
      assert.doesNotMatch(t, /long-standing/);
    }
    // the one ending, once, its last words the one way to How keys work
    assert.ok(t.includes("With signing rules, remove a stolen wallet on Identity: Remove a wallet. It stops counting for your identity from the next TDH day. Without them, see what to do if someone gets a wallet in your identity."), "the one ending");
    assert.equal(t.split("remove a stolen wallet").length, 2);
    assert.doesNotMatch(t, /No signing rules yet\?|stops counting for your identity from the next day|Without signing rules, follow/);
    const ways = all(block(el, "idm-devices"), "a").filter((a) => a.getAttribute("href") === "/keys/how");
    assert.deepEqual(ways.map((a) => textOf(a)), ["see what to do if someone gets a wallet in your identity"]);
    assert.equal(all(block(el, "idm-devices"), "details.how").length, 1);
    assert.ok(hrefs(el).includes("/keys/how"));
  }
});

test("managers and proxy TDH on your own identity are Identity's own parts: each manager with Cancel, each proxy with its terms", () => {
  const { c, went } = withState(null);
  const el = K.render(c, X.dataRounds(K, c));
  const t = textOf(block(el, "idm-act-for"));
  assert.match(t, /A manager can set delegations such as minting and airdrops\. It can never give all rights, choose your primary wallet or name another manager\. Cancel manager ends it at once\./);
  const cancel = all(el, "button.idwact").find((b) => textOf(b) === "Cancel manager");
  assert.ok(cancel, "Cancel on the manager's row");
  cancel.click();
  assert.deepEqual(went, ["/identity/delegations/revoke"]);
  assert.equal(c.S.idf.target.useCase, 998);
  // each proxy: who, how much, and its terms
  const loans = all(el, "ul.ptloans").flatMap((u) => all(u, "li.iddi")).map(textOf);
  assert.ok(loans.some((x) => /50,000 TDH/.test(x) && /For /.test(x) && /Until /.test(x)), loans.join(" | "));
});

test("devices and recovery: each wallet's devices, its recovery code or key, and its recovery contacts as a count, never who", () => {
  const el = draw(ctx());
  const rows = all(el, "li.idm-wrow").map(textOf);
  assert.deepEqual(rows, [
    "0x5eed…a1b2 No recovery set. If its key is lost, it can't be replaced.",
    "0xa1c4…9f02 No recovery set. If its key is lost, it can't be replaced.",
    "0x3c9e…71d4 Signs with 1 device Recovery set 1 recovery contact",
  ]);
  const contact = X.routes[`${ID}/wallets/${X.W3}?at=head`].data.policy.members.find((m) => m.kind === 3).address;
  const whole = textOf(el);
  assert.ok(!whole.includes(contact.slice(2, 6)) && !whole.includes(contact.slice(-4)), "no part of the contact's address");
  assert.ok(hrefs(el).includes("/wallet/devices"));
});

test("Auto-approve says only what it is sure of: on for how many, never payments", () => {
  const t = textOf(block(draw(ctx()), "idm-devices"));
  assert.match(t, /Auto-approve 1 browser or app can sign some changes without asking each time\. Payments always ask\./);
  assert.doesNotMatch(t, /picture|votes|ratings/);
});

test("merges: merged into another identity, or a merge into it under way, for anyone; finishing or starting one only for you", () => {
  const into = { ...X.IDENTITY, status: "merged", mergedInto: "0x" + "c3".repeat(32) };
  const el = draw(ctx({ mine: false, identity: into }));
  assert.match(textOf(el), /Merged identities This identity was merged into another one\. Its page on Chain/);
  assert.ok(hrefs(el).includes(`/chain/account/0x${"c3".repeat(32)}`));
  const running = { ...X.IDENTITY, merge: { from: "0x" + "d4".repeat(32), unitsLeft: 3 } };
  assert.match(textOf(draw(ctx({ mine: false, identity: running }))), /A merge into this identity has started\. Some of its steps are still to run\. Identities merged into this one Coming Groups/);
  assert.ok(!hrefs(draw(ctx({ mine: false, identity: running }))).includes("/identity/merge/finish"));
  assert.ok(hrefs(draw(ctx({ identity: running }))).includes("/identity/merge/finish"));
  const mine = draw(ctx());
  assert.match(textOf(block(mine, "idm-merges")), /Bring another identity of yours into this one, or this one into it\. Every wallet in both identities has to sign\. A merge can't be undone\. Merge two identities/);
  assert.ok(hrefs(mine).includes("/identity/merge"));
});

test("groups: each group the identity is in, by its short 6529.io id, with how it is in it; for anyone", () => {
  const g = (n, legacyId, how) => ({ groupId: "0x" + n.repeat(32), legacyId, version: 1, controller: "0x" + "9e".repeat(32), member: true, how });
  const page = (groups, next = null) => ({ read: { at: "head" }, data: { principalId: X.P, active: true, groups }, next });
  const NEXT = (n) => "0x" + n.repeat(32);
  const url = (after) => `/api/v1/chain/id/identities/${X.P}/groups?at=head${after ? `&after=${after}` : ""}`;
  const rows = [g("1b", "7c41e2a9-3b5d-4f60-9e18-2d4c6a8b0f13", "criteria"), g("2d", "b2e8d4f1-6a93-4c07-8d5e-1f3b7a9c2e64", "include"), g("6a", null, "include")];
  for (const mine of [false, true]) {
    const c = ctx({ mine });
    const words = (data) => textOf(block(K.render(c, data), "idm-groupsb"));
    // "meets its rules" for criteria, "on its list" for include; a group made
    // on the chain by its own id
    assert.equal(words({ groups0: page(rows) }), "Groups 3 groups Group 7c41e2a9 · meets its rules Group b2e8d4f1 · on its list Group 0x6a6a…6a6a · on its list");
    assert.ok(K.reads(c, {}).some((r) => r.key === "groups0" && r.url === url(null)));
    // a page can hold none while more remain: the next page, from its `next`
    const two = { groups0: page([], NEXT("01")), groups1: page(rows.slice(0, 1)) };
    assert.ok(K.reads(c, two).some((r) => r.key === "groups1" && r.url === url(NEXT("01"))));
    assert.equal(words(two), "Groups 1 group Group 7c41e2a9 · meets its rules");
    // past the pages read: what they found, its count of the first 2,000 only
    const four = Object.fromEntries([0, 1, 2, 3].map((i) => [`groups${i}`, page(i === 2 ? rows.slice(1, 2) : [], NEXT(`0${i + 1}`))]));
    assert.equal(K.reads(c, four).filter((r) => r.key.startsWith("groups")).length, K.GROUP_PAGES);
    assert.equal(words(four), "Groups 1 group among the first 2,000 on the chain Group b2e8d4f1 · on its list");
    // in none
    assert.equal(words({ groups0: page([]) }), `Groups ${mine ? "Your identity is" : "This identity is"} in no group.`);
    // more than eight: the rest fold away
    const many = Array.from({ length: 11 }, (_, i) => g((10 + i).toString(16).padStart(2, "0"), null, "criteria"));
    const el = block(K.render(c, { groups0: page(many) }), "idm-groupsb");
    assert.equal(all(el, "ul.idm-groups")[0].children.length, K.GROUPS_SHOWN);
    assert.equal(textOf(all(el, "summary")[0]), "The other 3");
    // a node without the route: still coming; a read that failed: one plain line
    const gone = block(K.render(c, { groups0: { error: "Not on this validator.", status: 404, code: "not_found" } }), "idm-groupsb");
    assert.equal(textOf(all(gone, "div.idp-coming")[0]), "The groups it is in Coming");
    assert.equal(words({ groups0: { error: "x", status: 503 } }), "Groups This validator didn't answer for its groups. Try again in a minute.");
    assert.equal(words({}), "Groups Reading…");
  }
  // the Coming row they replace is gone; merged identities stay coming
  const t = textOf(draw(ctx({ mine: false })));
  assert.doesNotMatch(t, /groups and memberships/);
  assert.match(t, /Identities merged into this one Coming/);
});

test("a read that fails says so in one plain line, and the rest still shows", () => {
  const data = X.dataRounds(K, ctx());
  data[`given:${X.P}`] = { error: { status: 500 } };
  for (const w of X.WALLETS) data[`given:${w}`] = { error: "timeout" };
  data[`rules:${X.W3}`] = { error: { status: 502 } };
  data.policy = { error: { status: 503 } };
  const t = textOf(draw(ctx(), data));
  assert.match(t, /Delegations This validator didn't answer for your delegations\. Try again in a minute\./);
  // the identity's own signing rules unread: the line every screen says
  // for it (rules.js ID_RULES_UNREAD), as 6529.io's identity page does
  assert.match(t, /Signing rules This page couldn't read your signing rules\. It asks again in a moment\./);
  assert.match(t, /0x3c9e…71d4 Not read\. Try again in a minute\./);
  assert.match(t, /Delegations that name you Avatar Display/);
});

test("proxy TDH on your own identity names the identity it went to and what it covers, and sits flat in the section's card", () => {
  const { c } = withState(null);
  c.S.idv.ptdh.lent = X.routes[`${ID}/ptdh/grants/by-grantor/${X.P}?at=head&limit=500`].data;
  const el = K.render(c, X.dataRounds(K, c));
  const row = all(el, "ul.ptloans").flatMap((u) => all(u, "li.iddi")).map(textOf).find((x) => /50,000 TDH/.test(x));
  assert.ok(row, "the row");
  assert.doesNotMatch(row, /^identity /);
  assert.doesNotMatch(row, /For ·/);
  assert.match(row, /Until Mon 1 Mar 2027/);
  // the old parts are drawn inside a flat wrapper the page's CSS flattens
  assert.ok(all(el, "div.idm-old").length >= 2);
});

test("on your own identity, the delegations that name you stand apart from Identity's managers part, each with Refuse", () => {
  const { c, went } = withState(null);
  c.S.idv.xd = { [X.W1]: X.routes[`${ID}/delegations/by-delegate/${X.W1}?at=head&limit=500`].data };
  const el = K.render(c, X.dataRounds(K, c));
  const naming = all(el, "div.idm-naming")[0];
  assert.ok(naming, "its own block");
  const b = all(naming, "button.idm-act").find((x) => textOf(x) === "Refuse");
  b.click();
  assert.deepEqual(went, ["/identity/delegations/refuse"]);
  assert.equal(c.S.idf.target.refuse.useCase, 5);
  // Identity's managers part draws no second list of them
  assert.equal(all(el, "div.idm-old").map(textOf).join(" ").includes("Delegations that name you"), false);
});

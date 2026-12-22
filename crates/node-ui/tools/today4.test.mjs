// Language round 4: Today in every state, the certificate,
// the card, the moment and the meter, as the round's five readers and the
// grader asked (tools/fixtures.mjs, tools/dom.mjs).
//
//   node --test crates/node-ui/tools/today4.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, PUB, cert, outcome, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const Pic = await import("../assets/picture.js");

const D1 = V.MAINNET_FIRST_DAY;
const R0 = D1 - 1;
const T = D1 + 5;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
const signedIn = (day, o = {}) => rec(day, o.state || "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: day * DAY + 900 })], cert: cert(day, { final: true, acc: o.acc ?? 5, signed: o.acc ?? 5, sw: o.sw }) });
const authorized = { grants: [grant({ from: D1, state: "EFFECTIVE" })] };

// Words the round 4 readers found false, baffling or frightening, on any
// Today state.
// Language round 5 asked for "Nobody can tell yet which result is right"
// on a split day, after "was my Mac wrong?" is answered first.
const BANNED = [/A day is agreed, which is called Strong/, /Final · Strong/, /Your signature is public/, /not a fault of/, /The window is open/,
  /Connect without Tor/, /which is the plain kind/, /A peer is another validator's address/, /checkpoint/, /leads back/, /so a bug in one shows up/,
  /file for the day/, /excluded until/, /someone else has a copy/, /stays on the daily list, the accounts/, /From that day this release/, /Update says/, /or earlier/];

test("no state of Today says the words round 4 found false or baffling", () => {
  store.clear();
  const tb = status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 3 * 3600, cycles: [rec(T, "OPEN")] });
  tb.tor.state = "BLOCKED";
  const ex = status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 3 * 3600, cycles: [rec(T, "OPEN")] });
  ex.keys[0].excluded_until = T + 30;
  const split = rec(T, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: T * DAY + 900 })], cert: cert(T, { root: "0x" + "ab".repeat(32), final: true, acc: 2, sw: 3, flags: ["SPLIT"] }) });
  split.cycle_root = "0x" + "ab".repeat(32);
  split.other_roots = [cert(T, { final: true, acc: 27, sw: 74, ours: false, flags: ["SPLIT"] })];
  const states = [
    state(status({ today: R0, history: "NONE", peers: 0, now: R0 * DAY + 20 * 3600, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })], nextKeys: 5 }),
    state(status({ today: D1, history: "NONE", peers: 2, now: D1 * DAY + 20 * 3600, cycles: [rec(D1, "OPEN")] }), { grants: [grant({ from: D1 + 1 })] }),
    state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 1, now: V.FORK_HORIZON - 9 * DAY, cycles: [signedIn(T), signedIn(T - 1)] }), authorized),
    state(status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 3 * 3600, cycles: [rec(T, "NOT_SIGNED", { computed: true, keys: [outcome({ outcome: "NOT_SIGNED", reason: "DUAL_RUN_MISMATCH" })], cert: cert(T, { acc: 4, sw: 70 }) })] }), authorized),
    state(status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 20 * 3600, cycles: [rec(T, "CERTIFIED", { computed: true, not_signed: "OFFLINE", keys: [outcome({ outcome: "NOT_SIGNED", reason: "OFFLINE" })], cert: cert(T, { final: true }) })] }), authorized),
    state(status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 20 * 3600, cycles: [split] }), authorized),
    state(tb, authorized),
    state(ex, authorized),
  ];
  for (const S of states) {
    const t = words(V.today(S, actions()));
    for (const b of BANNED) assert.doesNotMatch(t, b, `${V.derive(S).state}: ${b}`);
  }
});

test("the key code's bars are drawn from its own 8 characters, two per bar", () => {
  const hues = (pub) => all(Pic.stripes(pub), "rect").map((r) => r.getAttribute("fill"));
  // the same last 8 characters, a different rest: the same bars
  assert.deepEqual(hues(PUB), hues("0x" + "11".repeat(44) + "9f3a2c71"));
  // the bars follow the characters in order: 9f, 3a, 2c, 71
  const want = ["9f", "3a", "2c", "71"].map((x) => `oklch(66% 0.08 ${((parseInt(x, 16) / 256) * 360).toFixed(1)})`);
  assert.deepEqual(hues(PUB), want);
  // another code, other bars
  assert.notDeepEqual(hues(PUB), hues("0x" + "b8".repeat(44) + "00ff00ff"));
});

test("Today says agreed once, with the fixed phrase in the lede only, and day one by its own rule", () => {
  store.clear();
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 20 * 3600, cycles: [signedIn(T, { acc: 29, sw: 76 })] }), authorized);
  S.network.accounts = 34;
  const v = V.today(S, actions());
  // 1 Dec: one count, of how many could sign; the share is the ring's
  assert.equal(textOf(all(v.main, "p.lede")[0]), "Of the 34 identities your validator sees, 29 signed it.");
  // and no "counted TDH" on the page, open or folded (1 Dec)
  assert.equal((words(v).match(/counted TDH/g) || []).length, 0, words(v));
  // a day that wasn't agreed says so; how far short is the ring's centre
  // against its 2/3 mark
  const weak = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 20 * 3600, cycles: [signedIn(T, { acc: 3, sw: 45 })] }), authorized);
  const wv = V.today(weak, actions());
  assert.equal(textOf(all(wv.main, "h1")[0]), `${L.dayDate(T)} wasn't agreed.`);
  assert.match(textOf(all(wv.main, "svg.meter")[0]), /Not agreed 45 of 100 TDH your validator sees/);
  // day one: the same one count; what day one's rule means is the ring's How?
  const one = state(status({ today: D1, grantedFor: ACCOUNT, lastSigned: D1, now: D1 * DAY + 20 * 3600, cycles: [signedIn(D1, { acc: 5, sw: 100 })] }), authorized);
  one.network.accounts = 5;
  const ov = V.today(one, actions());
  assert.equal(textOf(all(ov.main, "p.lede")[0]), "Of the 5 identities your validator sees, 5 signed it.");
  assert.ok(textOf(all(all(ov.main, "figcaption")[0], "details")[0]).includes("On day one only the identities that sign take part."));
  // one account alone: what few accounts mean behind the ring's How?
  // (FEW_DECIDE, language round 5)
  const solo = state(status({ today: D1, grantedFor: ACCOUNT, lastSigned: D1, now: D1 * DAY + 20 * 3600, cycles: [signedIn(D1, { acc: 1, sw: 100 })] }), authorized);
  solo.network.accounts = 1;
  const sv = V.today(solo, actions());
  assert.equal(textOf(all(sv.main, "p.lede")[0]), "The only identity your validator sees signed it.");
  assert.ok(textOf(all(all(sv.main, "figcaption")[0], "details")[0]).includes(V.FEW_DECIDE));
});

test("the excluded day: what it means, the usual cause first, and that step 1 replaces every key", () => {
  store.clear();
  const ex = status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 3 * 3600, cycles: [rec(T, "OPEN")], alerts: [{ id: "KEY_EXCLUDED", level: "AL1", code: "KEY_EXCLUDED", cycle_day: T - 1, message: "", raised_unix: (T - 1) * DAY + 20 * 3600, acknowledged: false }] });
  ex.keys[0].excluded_until = T + 30;
  const v = V.today(state(ex, authorized), actions());
  // language round 6: the state in 8 words, what happened and what is safe, the fix, the causes behind How?
  assert.equal(textOf(all(v.main, "h1")[0]), `Your identity isn't counted until ${L.dayDate(T + 30)}.`);
  assert.equal(textOf(all(v.main, "p.lede")[0]), "One of its keys signed two results for one day. Your NFTs and funds are safe.");
  // language round 5: "you can't tell which" added fear with nothing to
  // do; one step, since a new authorization with new keys ends the old
  // the day once, in the headline (14 Nov)
  assert.match(words(v), new RegExp(`until ${L.dayDate(T + 30)}`));
  assert.match(words(v), /A new key counts from then\. Make a new key/);
  assert.match(words(v), /Its old keys can't sign for it again\./);
  assert.match(words(v), /Why it happened Most often a copy of this computer's validator folder ran on another computer, such as a restored backup or a new Mac set up with Migration Assistant\. Less often someone copied the key\./);
  assert.match(words(v), /If your identity runs on other computers too, make a new key on each and add them in Keys\./);
  assert.doesNotMatch(words(v), /Stop every key|you can't tell which/);
});

test("a missed day, a pause and the update strip say what happens, in plain words", () => {
  store.clear();
  const missed = rec(T, "CERTIFIED", { computed: true, not_signed: "OFFLINE", keys: [outcome({ outcome: "NOT_SIGNED", reason: "OFFLINE" })], cert: cert(T, { final: true }) });
  const t = words(V.today(state(status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 20 * 3600, cycles: [missed] }), authorized), actions()));
  // language rounds 5 and 6: what a week without a signature does, behind
  // How?, and that the validator never changes TDH on 6529.io
  assert.match(t, /Being offline is never a fault\. Nothing to do\. Missed days If no key of yours signs for 7 days in a row, your identity stops counting toward agreement\. It counts again from the day it next signs\. The validator never changes your TDH\./);
  const p = status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 3 * 3600, cycles: [rec(T, "OPEN")] });
  p.signing_paused = true;
  assert.match(words(V.today(state(p, authorized), actions())), /A paused day is never a fault\. Resume Paused days If no key of yours signs for 7 days in a row, your identity stops counting toward agreement\./);
  // the clock: where the setting is, per system
  const ck = status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 3 * 3600, cycles: [rec(T, "OPEN")] });
  ck.clock = { health: "OFF", offset_secs: 600, scale: 1 };
  assert.match(words(V.today(state(ck, authorized), actions())), /Turn on automatic time in System Settings › General › Date & Time\./);
});

test("Ready to sign: the steps left that need nothing say so; no Ethereum server is nothing to fix", () => {
  store.clear();
  const S = state(status({ today: R0, history: "NONE", peers: 3, now: R0 * DAY + 20 * 3600, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })] });
  const R = V.readiness(S);
  assert.equal(R.alone, "These steps happen by themselves. If this computer is off, it carries on when it's on again.");
  // a step only the holder can take: no such promise
  const none = state(status({ today: R0, history: "NONE", peers: 3, now: R0 * DAY + 20 * 3600, cycles: [rec(R0, "OPEN")], pending: ["GRANT"] }));
  assert.equal(V.readiness(none).alone, null);
  // Ethereum servers not answering: nothing to add unless you run a node
  const st = status({ today: R0, history: "NONE", peers: 3, now: R0 * DAY + 20 * 3600, cycles: [rec(R0, "OPEN")] });
  st.data.servers = [{ name: "a", role: "execution", healthy: false, via_tor: true, last_error: "x" }];
  const E = state(st, { grants: [grant({ from: D1 })] });
  assert.equal(textOf(V.closeLine(E, V.readiness(E))), "No Ethereum server answers. This computer keeps trying others, and you don't need to do anything. If you run your own Ethereum node, you can add it in Settings › Ethereum .");
});

test("a key counting from a later day is a Watcher until then, and says when it first signs", () => {
  store.clear();
  const st = status({ today: R0, history: "NONE", now: R0 * DAY + 20 * 3600, cycles: [rec(R0, "OPEN")] });
  st.role = "WATCHER";
  st.keys[0].standing = "AUTHORIZED_LATER";
  st.keys[0].counts_from_day = D1;
  const r = V.roleOf(state(st, { grants: [grant({ from: D1 })] }));
  // language round 6: while the key waits for the history, the one line every computer shows
  assert.equal(r.words, "Getting ready to sign");
  // B92: the day and the time, never "or later" as a guess
  assert.equal(r.sub, `It signs ${L.dayDate(D1 + 1)} at about 00:15 UTC.`);
  assert.equal(r.role, "Watcher");
  st.data.history = "NETWORK_AGREED";
  // "Watcher until <day>" once the history is in (B76)
  const r2 = V.roleOf(state(st, { grants: [grant({ from: D1 })] }));
  assert.equal(r2.words, `Watcher until ${L.dayDate(D1)}`);
  // B92: why that day, and when, in one line
  assert.equal(r2.sub, `Your authorization came after the latest snapshot, so it signs tomorrow, ${L.dayDate(D1)}, at about 00:15 UTC.`);
});

test("the certificate on a split day says whose result is whose", () => {
  store.clear();
  const mine = cert(T, { root: "0x" + "ab".repeat(32), final: true, acc: 2, sw: 3, flags: ["SPLIT"] });
  const most = { ...cert(T, { final: true, acc: 27, sw: 74, ours: false, flags: ["SPLIT"] }), roster_accounts: 30 };
  const r = rec(T, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: T * DAY + 900 })], cert: mine });
  r.cycle_root = mine.cycle_root;
  r.other_roots = [most];
  const S = state(status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 20 * 3600, cycles: [r] }), authorized);
  S.details[T] = { record: r, votes_by_root: [], reports: [] };
  const v = V.certificate(S, actions(), T);
  // 1 Dec: the page heads as Today does, the day's verdict, then the
  // one count, then this computer's part and "no fault" in one line
  assert.equal(textOf(all(v.main, "h1")[0]), `${L.dayDate(T)} is agreed.`);
  assert.match(textOf(all(v.main, "p.lede")[0]), /^Of the 30 identities your validator sees, 27 signed it\. What a certificate proves/);
  assert.equal(textOf(all(v.main, "p.yourpart")[0]), "This computer signed a different result. That isn't a fault.");
  const receipt = textOf(all(v.main, "details.receipt2").at(-1));
  assert.match(receipt, /The agreed result/);
  assert.match(receipt, /This computer's result/);
  // a past day by its date, never "today's"
  const past = state(status({ today: T + 2, grantedFor: ACCOUNT, now: (T + 2) * DAY + 3600, cycles: [rec(T + 2, "OPEN"), signedIn(T)] }), authorized);
  // by the day's date (1 Dec: the verdict, the count, then the
  // holder's part)
  const pv = V.certificate(past, actions(), T, 1).main;
  assert.equal(textOf(all(pv, "h1")[0]), `${L.dayDate(T)} is agreed.`);
  assert.ok(textOf(all(pv, "p.lede")[0]).startsWith("5 identities signed it. What a certificate proves"), textOf(all(pv, "p.lede")[0]));
  assert.equal(textOf(all(pv, "p.yourpart")[0]), "This computer signed it for your identity.");
});

test("the card stays on this computer, names keys beside accounts, and saves without saying where", () => {
  store.clear();
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 20 * 3600, cycles: [signedIn(T, { acc: 29 })] }), authorized);
  const v = V.card(S, actions(), T);
  const t = textOf(v.main);
  // language round 5: the reader is already looking at the card
  assert.match(t, /The card stays on this computer until you post it\./);
  assert.doesNotMatch(t, /It appears once the day is final/);
  assert.doesNotMatch(t, /a post can't show|posts nothing/);
  assert.match(t, /Signed by my key, one of 29 keys/);
  assert.equal(V.cardFoot(38, 29), "Signed by my key, one of 38 keys from 29 identities");
  assert.equal(V.cardFoot(1, 1), "Signed by my key, the only key that signed");
  assert.ok(all(v.main, "button").some((b) => textOf(b) === "Copy the words"));
});

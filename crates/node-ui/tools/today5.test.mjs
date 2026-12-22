// Language round 5: Today, the certificate, the card and the
// meter as the round's five readers and the review asked
// (tools/fixtures.mjs, tools/dom.mjs).
//
//   node --test crates/node-ui/tools/today5.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, cert, outcome, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const M = await import("../assets/shield.js");

const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 5;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
const signedIn = (day, o = {}) => rec(day, o.state || "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: day * DAY + 900 })], cert: cert(day, { final: true, acc: o.acc ?? 5, signed: o.acc ?? 5, sw: o.sw }) });
const authorized = { grants: [grant({ from: D1, state: "EFFECTIVE" })] };
// The release check as the node gives it: nothing newer, or 0.1.1 listed.
const update = (newer) => ({ state: newer ? "AVAILABLE" : "CURRENT", check: true, current: "0.1.0-rc.5", listed: true, latest: newer ? "0.1.1" : "0.1.0-rc.5", newer, download_url: "https://6529.io/validator", files: [], deadline_unix: null, unsafe_reason: null });

// Words the round 5 readers and the grader found false, baffling or
// frightening, on any Today state.
const BANNED = [/no person does/, /decided the day alone/, /one account can decide/, /you can't tell which/, /Stop every key/, /nickname made from/, /one of the programs has a bug/,
  /split like this/, /doesn't show when this computer is on/, /the day's TDH ·/, /never holds up/, /Ethereum's own validators/, /against Ethereum itself/, /Day one ended at/,
  /at least once a week/, /whole window/, /Final · agreed/, /set the bridge type/, /Held back · nothing to do/, /so they hold 100%/, /development build/, /Nobody can remove/];

test("no state of Today says the words round 5 found false or baffling", () => {
  store.clear();
  const tb = status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 3 * 3600, cycles: [rec(T, "OPEN")] });
  tb.tor.state = "BLOCKED";
  const ex = status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 3 * 3600, cycles: [rec(T, "OPEN")] });
  ex.keys[0].excluded_until = T + 30;
  const split = rec(T, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: T * DAY + 900 })], cert: cert(T, { root: "0x" + "ab".repeat(32), final: true, acc: 2, sw: 3, flags: ["SPLIT"] }) });
  split.cycle_root = "0x" + "ab".repeat(32);
  split.other_roots = [cert(T, { final: true, acc: 27, sw: 74, ours: false, flags: ["SPLIT"] })];
  const states = [
    state(status({ today: D1, grantedFor: ACCOUNT, lastSigned: D1, now: D1 * DAY + 20 * 3600, cycles: [signedIn(D1, { acc: 1, sw: 100 })] }), authorized),
    state(status({ today: D1, grantedFor: ACCOUNT, lastSigned: D1, now: D1 * DAY + 20 * 3600, cycles: [signedIn(D1, { acc: 5, sw: 100 })] }), authorized),
    state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 1, now: T * DAY + 20 * 3600, cycles: [signedIn(T), signedIn(T - 1)] }), authorized),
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

test("the certificate: agreed first, the level by name on a scale, and D149's words for the two accounts", () => {
  store.clear();
  const c = { ...cert(T, { final: true, acc: 29, sw: 76 }), raw_signed_tdh: 160, raw_registered_tdh: 210, network_tdh: 1000, roster_accounts: 34 };
  const r = rec(T, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: T * DAY + 900 })], cert: c });
  const S = state(status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 20 * 3600, cycles: [r] }), authorized);
  S.details[T] = { record: r, votes_by_root: [], reports: [] };
  const v = V.certificate(S, actions(), T);
  const verdict = all(v.main, ".verdict")[0];
  // language round 6: agreed and B51's level by name, the scale behind its How?
  assert.equal(textOf(all(verdict, "b")[0]), "Agreed · Strong");
  // 1 Dec: the scale in plain words, never "counted TDH"
  assert.match(textOf(verdict), /What Strong means Strong means identities holding more than 2\/3 of the TDH signed one result, Majority more than 1\/2\. An identity's TDH from the day before counts if it signed that day or the week before\./);
  const t = textOf(v.main);
  assert.match(t, /Their TDH of the TDH your validator sees 76 of 100 76\.0% To be agreed, a day needs more than 2\/3 of what your validator sees 67 66\.7%/);
  assert.doesNotMatch(t, /which means agreed|A Strong day needs|no person does/);
  assert.match(t, /No limit for 6529Research and the 6529 Network Museum\. They hold the 6529 Network's own collection\./);
  assert.doesNotMatch(t, /For now 6529 holds the keys that sign for them/);
  // language round 6: how they read Ethereum is Network's
  assert.doesNotMatch(t, /read public servers|your own node/);
  // the file by its date, never the cycle number
  const save = all(v.main, "a").find((a) => /\.ce$/.test(a.getAttribute("download") || ""));
  assert.equal(save.getAttribute("download"), `certificate-${new Date(T * DAY * 1000).toISOString().slice(0, 10)}.ce`);
  // a day not agreed says so, and names its level
  const m = { ...cert(T, { final: true, acc: 4, sw: 60 }), level: "MAJORITY" };
  const r2 = rec(T, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: T * DAY + 900 })], cert: m });
  const S2 = state(status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 20 * 3600, cycles: [r2] }), authorized);
  S2.details[T] = { record: r2, votes_by_root: [], reports: [] };
  const v2 = all(V.certificate(S2, actions(), T).main, ".verdict")[0];
  assert.equal(textOf(all(v2, "b")[0]), "Not agreed · Majority");
  assert.match(textOf(v2), /What Majority means Strong means identities holding more than 2\/3 of the TDH signed one result, Majority more than 1\/2\./);
  // lists of days say agreed or not
  assert.equal(V.levelWord(c), "Agreed");
  assert.equal(V.levelWord(m), "Not agreed");
});

test("a split day's certificate tags this computer's result and says signing it is never a fault", () => {
  store.clear();
  const mine = cert(T, { root: "0x" + "ab".repeat(32), final: true, acc: 2, sw: 3, flags: ["SPLIT"] });
  const most = cert(T, { final: true, acc: 27, sw: 74, ours: false, flags: ["SPLIT"] });
  const r = rec(T, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: T * DAY + 900 })], cert: mine });
  r.cycle_root = mine.cycle_root;
  r.other_roots = [most];
  const S = state(status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 20 * 3600, cycles: [r] }), authorized);
  S.details[T] = { record: r, votes_by_root: [], reports: [] };
  const v = V.certificate(S, actions(), T);
  // 1 Dec: the second result under Details, never beside the record
  const details = all(v.main, "details.receipt2").at(-1);
  assert.match(textOf(all(details, "summary")[0]), /^Details/);
  const other = all(details, ".record").find((x) => /^Another result/.test(textOf(x)));
  assert.ok(other, "the other result's block inside Details");
  assert.match(textOf(other), /Another result your result/);
  assert.match(textOf(other), /2 identities signed it, 3\.0% of TDH, this computer among them\. Signing a result the others didn't sign is never a fault, and you don't need to do anything\./);
});

test("the card speaks to a holder's followers, and the moment shows the day's picture", () => {
  store.clear();
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 20 * 3600, cycles: [signedIn(T, { acc: 29, sw: 76 })] }), authorized);
  const t = textOf(V.card(S, actions(), T).main);
  assert.match(t, /The computers of 29 holders worked out everyone's TDH from Ethereum and agreed on one result\./);
  // language round 6: whose result the name is
  assert.match(t, new RegExp(`${L.dayDate(T)}'s result, nicknamed`));
  assert.doesNotMatch(t, /voted the day before|It appears once/);
  const one = state(status({ today: D1, grantedFor: ACCOUNT, lastSigned: D1, now: D1 * DAY + 20 * 3600, cycles: [signedIn(D1, { acc: 5, sw: 100 })] }), authorized);
  assert.match(textOf(V.card(one, actions(), D1).main), /On day one, the computers of 5 holders worked out everyone's TDH from Ethereum and agreed on one result\./);
  const moment = V.firstCertificate(S, actions(), T);
  assert.equal(all(all(moment.main, "p.figcap")[0], "svg").length, 1, "the day's picture beside its name");
});

test("the meter: day one by its own rule, the mark named, and a split's agreed result in green", () => {
  const empty = { day: D1, mode: "connecting", w: 0, dayOne: true };
  // language round 6: one sentence; day one's rule is What agreed means
  assert.equal(M.meterCaption(empty), "This circle fills as validators sign.");
  const live = { day: T, mode: "total", lead: 70, second: 5, w: 100, level: "STRONG", final: true };
  const svg = M.meter(live);
  // rc.6: "2/3" alone on the ring, clear of its edge; what it means is the caption's line (B91)
  assert.match(textOf(svg), /2\/3/);
  assert.doesNotMatch(textOf(svg), /mark/);
  assert.match(M.meterCaption(live), /Past the 2\/3 mark, the day is agreed\./);
  assert.doesNotMatch(textOf(svg), /⅔/);
  assert.ok(all(svg, ".m-lead").every((p) => p.getAttribute("fill") === "var(--holds)"));
  assert.equal(M.meterWords(live).tone, "holds");
  // 1 Dec: "striped arcs" was jargon; the arc's card says whose it is
  assert.equal(M.meterCaption(live), "Each arc is an identity, sized by its TDH. Past the 2/3 mark, the day is agreed.");
});

test("the update strip: red only once a newer release is listed, quiet over a day that needs a look, and Pause in the unsafe strip", () => {
  store.clear();
  const near = V.FORK_HORIZON - 2 * DAY;
  const day = Math.floor(near / DAY);
  // The release list's deadline for this version, two days away.
  const mk = (newer, cycles, deadline_unix = V.FORK_HORIZON) => {
    const st = status({ today: day, grantedFor: ACCOUNT, lastSigned: day, now: near, cycles });
    st.update = { ...update(newer), deadline_unix };
    return state(st, authorized);
  };
  // rc.25: the release's own horizon two days away, nothing newer,
  // no list deadline: no strip.
  assert.equal(V.today(mk(false, [signedIn(day)], null), actions()).banner, null);
  // two days before the list's deadline, nothing newer: shown, never "Needs you"
  const none = mk(false, [signedIn(day)]);
  assert.equal(V.deadline(none).rose, false);
  const v = V.today(none, actions());
  assert.ok(v.banner && /you/.test(v.banner.className) && !/need/.test(v.banner.className));
  assert.notEqual(v.top.status, "need");
  // with 0.1.1 out, red and counted
  assert.equal(V.deadline(mk(true, [signedIn(day)])).rose, true);
  // a held-back day shows that alone while nothing newer is out
  const held = mk(false, [rec(day, "NOT_SIGNED", { computed: true, keys: [outcome({ outcome: "NOT_SIGNED", reason: "DUAL_RUN_MISMATCH" })], cert: cert(day, { acc: 4, sw: 70 }) })]);
  assert.equal(V.today(held, actions()).banner, null);
  // the unsafe strip: its own Pause button, primary
  const st = status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 3600 });
  st.update = { ...update(true), state: "URGENT", unsafe_reason: "After a restart it can sign one day twice." };
  const b = V.updateBanner(state(st, authorized));
  const pause = all(b, "button.btn")[0];
  assert.equal(textOf(pause), "Pause signing");
  assert.ok(pause.classList.contains("btn-primary"));
  // language round 6: the step after the version, the risk on Update
  assert.match(textOf(b), /0\.1\.0-rc\.5 is listed as unsafe\. Press Pause signing now, then install 0\.1\.1\./);
  // Today's action slot gives the same step and buttons, never "Nothing to do." (round 6 blocker)
  const tv = V.today(state(st, authorized), actions());
  assert.doesNotMatch(words(tv), /Nothing to do/);
  assert.match(textOf(all(tv.main, ".updateact")[0]), /^Press Pause signing now, then install 0\.1\.1\. Pause signing Update/);
  st.signing_paused = true;
  const p = V.updateBanner(state(st, authorized));
  assert.equal(all(p, "button.btn").length, 0);
  assert.match(textOf(p), /Signing is paused\. Next, install 0\.1\.1\./);
});

test("the glance card: the record links to History, and says when the next signature is", () => {
  store.clear();
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 20 * 3600, cycles: [signedIn(T), signedIn(T - 1)] }), authorized);
  const card = all(all(V.today(S, actions()).main, "section.glance")[0], "div.card")[0];
  const link = all(all(card, "div.big")[0], "a")[0];
  assert.equal(link.getAttribute("href"), "/history");
  assert.match(textOf(card), new RegExp(`Next signature: ${L.dayDate(T + 1)}, about 00:15 UTC`));
});

test("held back: a link to the report page, from the node's download address", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 3 * 3600, cycles: [rec(T, "NOT_SIGNED", { computed: true, keys: [outcome({ outcome: "NOT_SIGNED", reason: "DUAL_RUN_MISMATCH" })], cert: cert(T, { acc: 4, sw: 70 }) })] });
  st.update = update(false);
  const v = V.today(state(st, authorized), actions());
  // language round 6: no report request on the held-back day; the node's
  // alert asks when it happens again
  assert.equal(all(v.main, "a").find((x) => textOf(x) === "report it"), undefined);
  assert.equal(v.top.pillWord, "Held back today");
});

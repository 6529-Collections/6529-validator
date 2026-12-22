// Polish round 3: every finding fixed in the page, as a
// test of what the holder reads (tools/fixtures.mjs, tools/dom.mjs).
//
//   node --test crates/node-ui/tools/round3.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, PUB, KEY_ID, root, cert, outcome, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const E = await import("../assets/explain.js");
const U = await import("../assets/setup.js");
const G = await import("../assets/grant.js");

const ASSETS = join(dirname(fileURLToPath(import.meta.url)), "..", "assets");
const D1 = V.MAINNET_FIRST_DAY; // Sun 1 Nov, the network's day one
const R0 = D1 - 1; // release night
const T = D1 + 5;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
const signedIn = (day, o = {}) => rec(day, o.state || "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: day * DAY + 900 })], cert: cert(day, { final: true, acc: o.acc ?? 5, signed: o.acc ?? 5 }) });
const alert = (code, day) => ({ id: 1, code, severity: "INFO", cycle_day: null, message: "", raised_unix: day * DAY, acknowledged: false });
// A second key on this machine, made after the first (a replacement).
const PUB2 = "0x" + "c4".repeat(44) + "5e6f7a8b";
const KEY2 = "0x" + "7b".repeat(32);
const key2 = (o = {}) => ({ key: { key_id: KEY2, pubkey: PUB2, account: ACCOUNT, label: "Mac mini", created_unix: 200 }, granted_for: o.grantedFor ?? null, share: null, weight: null, excluded_until: null, last_signed_day: null, streak_days: 0, locked: false, standing: o.standing || "AUTHORIZED_LATER", counts_from_day: o.from ?? null, first_signed_day: null });

// -------------------------------------------------------------- truth on every page
test("the footer makes no claim the node can't check (D149)", () => {
  const app = readFileSync(join(ASSETS, "app.js"), "utf8");
  assert.doesNotMatch(app, /Nothing run by 6529 was needed today/);
});

test("Settings reads the same days as History, so its record count agrees", () => {
  const app = readFileSync(join(ASSETS, "app.js"), "utf8");
  assert.match(app, /p\.startsWith\("\/card"\) \|\| p === "\/settings"/, "Settings fetches the cycles too");
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 1, cycles: [rec(T, "OPEN"), signedIn(T - 1), signedIn(T - 2)] });
  st.keys[0].first_signed_day = T - 2;
  const S = state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  const t = words(P.settings(S, actions(), ""));
  // "since" the first signature, never the day the authorization counts from
  // language round 6: no certificate count on a page of settings
  assert.match(t, new RegExp(`Signing for 0x7a3f…c91e since ${L.dayDate(T - 2)}`));
  assert.doesNotMatch(t, /· 2 certificates/);
});

// -------------------------------------------------------------- right after "You're a validator."
test("right after the peak Today shows the seat from tomorrow, never 'isn't in your authorization' or Replace", () => {
  store.clear();
  const st = status({ today: T, peers: 4, cycles: [rec(T, "CLOSED", { computed: true, keys: [outcome({ outcome: "NOT_SIGNED", reason: "NOT_GRANTED" })] }), signedIn(T - 1)] });
  Object.assign(st.keys[0], { standing: "AUTHORIZED_LATER", counts_from_day: T + 1 });
  // the node hasn't listed the grant yet; this page just signed it
  const S = state(st, { grants: [], lastGrant: { effective_from_day: T + 1, version: 1, at: T * DAY + 3600 } });
  assert.equal(V.derive(S).state, "authorized");
  const v = V.today(S, actions());
  const t = words(v);
  assert.match(t, /Authorized\. It starts signing tomorrow, [A-Z][a-z]{2} \d+ Nov\./);
  // round 5: one authorization date; "Ready" once the history is here (round 6: the date in the lede)
  assert.match(t, /Authorized/);
  assert.doesNotMatch(t, /isn't in your authorization|no longer in your authorization/);
  assert.doesNotMatch(t, /Replace this key|Add this key back/);
  // B133: the pill says Authorized, as the headline does, until the first signature
  assert.equal(v.top.status, "authorized");
  assert.equal(v.top.pillWord, null);
});

// -------------------------------------------------------------- counts only as the node can stand behind them
test("before weights the count is of keys sent here, never 'authorized' (Welcome, peak, Network)", () => {
  store.clear();
  const S = state(status({ today: R0, history: "NONE", peers: 4, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })], nextKeys: 7 });
  // Welcome before this machine is authorized
  const fresh = state(status({ today: R0, noKey: true, history: "NONE", peers: 4, cycles: [rec(R0, "OPEN")] }), { nextKeys: 7 });
  const w = words(U.welcome(fresh, actions()));
  // round 5: "on the list so far" in the label row; the ring is the
  // network's day as the meter draws it everywhere (one language)
  // language round 2: "computers, validators or keys?": a wallet signed
  // for each, so "authorized"
  // language round 4: "authorized for what?" Before weights the node counts
  // every key sent to it. Language round 5: computers set up, never "an
  // authorization" before the holder knows what one is
  assert.match(w, /The network starts Sun 1 Nov · 7 computers set up so far Use/);
  assert.doesNotMatch(w, /computers authorized so far|sent an authorization/);
  // no empty ring before the day starts (language round 5)
  assert.doesNotMatch(w, /The network on Sun 1 Nov/);
  assert.doesNotMatch(w, /7 keys are authorized|7 keys authorized/);
  assert.match(words(U.peak(S, actions())), /So far 7 computers, yours among them, are set up for the network's first day\./);
  assert.doesNotMatch(words(U.peak(S, actions())), /day one's list/);
  // round 5: "on its list so far", one phrase with Today and the peak
  // language round 5: one list, of keys; no "authorized" before weights
  // B96: folded under the page, with who takes part once a day is checked
  const net = words(P.network(S, actions()));
  assert.match(net, /So far this validator has received authorizations for 7 keys for day one\./);
  assert.match(net, /This computer lists each identity and validator once it has checked a day\./);
  assert.doesNotMatch(net, /7 keys are authorized/);
  // with weights (a computed day) the node resolves wallets, and says "authorized"
  const S2 = state(status({ today: R0, noKey: true, history: "FULL", peers: 4, cycles: [rec(R0, "CLOSED", { computed: true })] }), { nextKeys: 5 });
  assert.equal(V.hasWeights(S2), true);
  assert.doesNotMatch(words(U.welcome(S2, actions())), /on the list so far/);
});

test("the peak draws the network's meter, and yours appears at the top as it lands", () => {
  store.clear();
  const S = state(status({ today: R0, history: "NONE", peers: 4, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })], nextKeys: 3 });
  U.peak(S, actions());
  // the same meter as every other screen, the network's first day
  const mid = U.peakFigure(S, 0.5), end = U.peakFigure(S, 1);
  assert.equal(end.getAttribute("class"), "shield meter");
  assert.match(end.getAttribute("aria-label"), /^Sun 1 Nov: Not started/);
  assert.doesNotMatch(textOf(mid), /Mac mini/, "yours appears as it lands");
  assert.match(textOf(end), /Mac mini/);
});

test("a founder without the history is authorized for day one and signs after it, said once", () => {
  store.clear();
  const S = state(status({ today: R0, history: "NONE", peers: 4, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })], nextKeys: 5 });
  const t = words(U.peak(S, actions()));
  // language round 4: "authorized", never "on day one's list", which holds
  // the accounts that sign; language round 5: no date on the circle, the
  // lede's one date
  assert.match(t, /Mac mini · authorized Day one, Sun 1 Nov\./);
  assert.doesNotMatch(t, /authorized from day one|first signs|counts from|Counts from/);
  // round 5: two sentences
  // 2026-11-01: no guessed date before it is ready; the steps say
  // what it waits for
  // language round 2: whether this computer signs day one, said plainly
  // language round 3: why it can't; language round 4: the date first, and
  // why without the circle
  // language round 5: the reason once, "final" said as the result's, and
  // why the day ends at 19:30
  // language round 6: "it can't sign day one, because it first needs the
  // history up to day one" was circular; what it starts from, as a fact,
  // and when that comes is the ready card's line
  // B92: the day and the time as a fact, never "or later" as a guess
  assert.match(t, /This computer signs Mon 2 Nov at about 00:15 UTC\. Go to Today/);
  assert.doesNotMatch(t, /or later/);
  assert.doesNotMatch(t, /It can't sign day one/);
  // language round 5: the step it waits on, no count; language round 6: as
  // a sentence, with its time
  assert.match(t, /\d of 8 steps done The network's history comes once day one's result is final, tomorrow at 19:30 UTC\./);
  // rc.6: the steps counted beside the card's label, never "Next:"
  assert.doesNotMatch(t, /Next: /);
  // language round 6: nothing to do, in the action slot, and it carries on
  // (rc.8: "never a fault" once it is ready; the steps card says the rest)
  assert.match(t, /Go to Today Nothing to do\. If this computer is off, it carries on when it's on again\./);
  // day one has no day before (language round 5); lean: one caption, what
  // agreed means behind its How?
  assert.match(t, /Day one, Sun 1 Nov\. This circle fills as validators sign\. What agreed means On day one only the identities that sign take part\. The day is agreed once more than 2\/3 of their TDH has signed one result\./);
  assert.doesNotMatch(t, /voted the day before/);
  // language round 6: every step is on Today, where Go to Today leads
  assert.match(t, /Go to Today/);
  assert.doesNotMatch(t, /leads back, one agreed day at a time|checkpoint that comes with this release/);
  assert.doesNotMatch(t, /Votes and decisions|weigh TDH|helps check it/);
  // one with the history signs day one itself
  const own = state(status({ today: R0, history: "FULL", peers: 4, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })], nextKeys: 5 });
  assert.match(words(U.peak(own, actions())), /From day one, this computer's key signs your identity's daily TDH result\./);
});

test("the peak shows the one instant the node received the grant, on every visit", () => {
  store.clear();
  const X = R0 * DAY + 23 * 3600;
  const g = { ...grant({ from: D1 }), received_unix: X };
  const S = state(status({ today: R0, history: "NONE", peers: 4, now: X + 600, cycles: [rec(R0, "OPEN")] }), { grants: [g], lastGrant: { effective_from_day: D1, version: 1, at: X + 240, grant_hash: g.grant_hash } });
  const t = words(U.peak(S, actions()));
  // B91: by its relation to today
  assert.ok(t.includes(`Today, ${L.here(X)}`), "the node's instant");
  assert.ok(!t.includes(L.here(X + 240)), "never the browser's own");
});

test("the peak's next steps say nothing of sleep on a server, and nothing to catch up with the history held", () => {
  store.clear();
  const rack = { detected_mode: "rack", reason: "", os: "linux", device: "rack-1", headless: true, cores: 48, ram_gb: 378, disk_free_gb: 13, tier: "RACK", continent_guess: null, own_node_found: false, key_password: false, forget_password: false, configurable: [], settings: null };
  const S = state(status({ today: T, mode: "rack", cycles: [rec(T, "OPEN"), signedIn(T - 1)] }), { grants: [grant({ from: T + 1 })], setup: rack, lastGrant: { effective_from_day: T + 1, version: 1, at: T * DAY } });
  const P0 = U.peakPlan(S);
  assert.equal(P0.later, true);
  const next = U.peakNext(S, P0, V.machine(S));
  const t = next.flat().join(" ");
  assert.doesNotMatch(t, /Asleep then\?/);
  assert.doesNotMatch(t, /catches up|About 20 minutes/);
  assert.match(t, /You don't need to do anything/);
});

test("with no peer the peak's bold line stays the moment's; waiting to send is a quiet line", () => {
  store.clear();
  const S = state(status({ today: R0, history: "NONE", peers: 0, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })], nextKeys: 1 });
  const v = U.peak(S, actions());
  // no bold line it can't stand behind, and no second date (language round
  // 5: "authorized for the network's first day" beside "first signature
  // Mon 2 Nov")
  assert.equal(all(v.main, "p.founding").length, 0);
  assert.doesNotMatch(words(v), /Sending|authorized for the network's first day/);
  assert.match(textOf(all(v.main, "p.quietline")[0]), /goes out by itself once this computer connects, usually within minutes/);
  // language round 6: the ring says it, so no caption repeats it
  assert.match(words(v), /Connecting to the network Looking for other validators/);
  assert.doesNotMatch(words(v), /This computer shows the day's signatures once it reaches other validators\./);
});

// -------------------------------------------------------------- release night, in order and in local dates
test("release night's eyebrow names no UTC date, and day one's evening never says 'being signed'", () => {
  store.clear();
  const before = state(status({ today: R0, history: "NONE", peers: 4, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })] });
  const t0 = words(V.today(before, actions()));
  // language round 6 (lean): the headline names the day, so the eyebrow carries no label
  assert.match(t0, /Waiting for the network's first day\./);
  assert.doesNotMatch(t0, new RegExp(`Before the first day · ${L.dayDate(R0)}`));
  assert.doesNotMatch(t0, /About 15 minutes/);
  // the first signature's day once, in the lede (the Ready row doesn't repeat it)
  // B92: the day and the time, never "or later" as a guess
  assert.match(t0, new RegExp(`This computer signs ${L.dayDate(D1 + 1)} at about 00:15 UTC\\.`));
  assert.equal((t0.match(/or later/g) || []).length, 0);
  const at = (h) => state(status({ today: D1, history: "NONE", peers: 4, now: D1 * DAY + h * 3600, cycles: [rec(D1, "OPEN")] }), { grants: [grant({ from: D1 })] });
  assert.match(words(V.today(at(15), actions())), /Day one is being signed\./);
  assert.match(words(V.today(at(19.2), actions())), /Day one is signed\./);
  const fin = words(V.today(at(20), actions()));
  // language round 4: final only where this computer holds or hears day one's
  // result; until then, that the day ended and what it does next
  // lean (docs/ui-words.md): this computer's state, and what it does next, in
  // one sentence; the match gates the first signature (language round 5)
  assert.match(fin, /Getting ready to sign\. This computer is asking validators for the network's history\. Its first signature comes once its result matches the network's\./);
  assert.doesNotMatch(fin, /being signed|Day one is final/);
});

test("release night's card says ready for the day it can sign, never 'day one' for a later signer", () => {
  store.clear();
  const none = state(status({ today: R0, history: "NONE", peers: 4, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })] });
  const t = words(V.today(none, actions()));
  // no guessed day before it is ready (2026-11-01): the steps, and the earliest day
  assert.match(t, /\d of 8 steps done/);
  assert.match(t, new RegExp(`This computer signs ${L.dayDate(D1 + 1)} at about 00:15 UTC\\.`));
  assert.doesNotMatch(t, /Ready for day one|Signs from|or later/);
  const own = state(status({ today: R0, history: "FULL", peers: 4, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })] });
  // language round 6 (lean): the founder with the history says it in its lede
  assert.match(words(V.today(own, actions())), /This computer signs day one at about /);
});

test("release night's meter draws the weight heard so far, and never says seat", () => {
  store.clear();
  const partial = cert(D1, { acc: 3, signed: 3, keys: 5, sw: 60 });
  const S = state(status({ today: D1, history: "NONE", peers: 4, now: D1 * DAY + 15 * 3600, cycles: [rec(D1, "OPEN")] }), { grants: [grant({ from: D1 })], recent: [partial] });
  assert.equal(V.derive(S).state, "launch");
  const v = V.today(S, actions());
  // day one had no day before (language round 5)
  assert.match(all(v.main, "svg.shield")[0].getAttribute("aria-label"), /^Sun 1 Nov: 60.0% of the TDH that took part signed/);
  // alone: the meter says it is connecting, and no screen says "seat" (B40)
  const lone = state(status({ today: R0, history: "NONE", peers: 0, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })], nextKeys: 1 });
  const t = words(V.today(lone, actions()));
  assert.match(t, /Connecting to the network/);
  assert.doesNotMatch(t, /\bseat\b/i);
});

test("at no peer the checklist row itself links Add a peer, on the first screen", () => {
  store.clear();
  const S = state(status({ today: R0, history: "NONE", peers: 0, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })] });
  const v = V.today(S, actions());
  const row = all(v.main, "li").find((li) => /Connect to the network/.test(textOf(li)));
  assert.ok(row && all(row, "a").some((a) => a.getAttribute("href") === "/settings#add-peer"));
  assert.equal(all(v.main, ".peerhint").length, 0, "one link in the row and one in the line under it, no card");
});

test("a joiner signs once its history checks out, and keeps the others on its ring", () => {
  store.clear();
  const day = D1 + 3;
  const seen = cert(day, { acc: 4, signed: 4, keys: 5, sw: 70 });
  const S = state(status({ today: day, history: "NONE", peers: 2, now: day * DAY + 10 * 3600, cycles: [rec(day, "OPEN")] }), { grants: [grant({ from: day + 1 })], recent: [seen] });
  assert.equal(V.derive(S).state, "joining");
  const v = V.today(S, actions());
  // B92: the time as a fact
  assert.match(words(v), /Ready (How\? Once the other steps are done, it signs each day's result by itself\. When does it sign\? )?It signs tomorrow, \w{3} \d{1,2} \w{3}, at about 00:15 UTC\./);
  assert.doesNotMatch(words(v), /or later/);
  assert.doesNotMatch(words(v), /The day after the history checks out/);
  // 1 Dec: never "counted TDH"
  assert.match(all(v.main, "svg.shield")[0].getAttribute("aria-label"), /70.0% of the TDH signed, more than 2\/3, so agreed/);
});

test("fetching the history after day one is final says so, never 'waiting to agree on a day'", () => {
  store.clear();
  store.setItem("validator.netfirst", "1");
  const note = "waiting for the network's history: no recent STRONG cycle that two peers agree on yet";
  const f = cert(D1, { acc: 5, signed: 5 });
  const S = state(status({ today: D1, history: "NONE", peers: 3, note, now: D1 * DAY + 21 * 3600, cycles: [rec(D1, "OPEN")] }), { grants: [grant({ from: D1 })], recent: [f] });
  S.netfirstSession = false;
  assert.equal(V.derive(S).state, "syncing");
  const t = words(V.today(S, actions()));
  // round 5: plain words, people rather than "operators"
  // round 6: the step finds the agreed day
  assert.match(t, /Find the agreed day How\? .* Asking other validators for the agreed day that 6529 signed\./);
  assert.doesNotMatch(t, /Waiting for other validators to agree on a day/);
  assert.doesNotMatch(t, /about 01:15/);
});

// -------------------------------------------------------------- a replaced key
function replaced() {
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T, cycles: [] });
  Object.assign(st.keys[0], { standing: "REMOVED", key: { ...st.keys[0].key, created_unix: 100 } });
  st.keys.push(key2({ from: T + 1 }));
  const day = rec(T, "SIGNED", { computed: true, keys: [
    { ...outcome({ outcome: "SIGNED", inCert: true, published: T * DAY + 900 }), key_id: KEY_ID },
    { ...outcome({ outcome: "NOT_SIGNED", reason: "NOT_GRANTED" }), key_id: KEY2 },
  ], cert: cert(T, { acc: 4, signed: 4 }) });
  st.cycles = [day, signedIn(T - 1)];
  st.keys = V.orderKeys(st.keys); // as app.js does with each answer
  return state(st, { grants: [grant({ version: 2, keys: [[KEY2, 1]], from: T + 1 })] });
}

test("after a replacement the new key is this machine's, and Today keeps the old key's signature", () => {
  store.clear();
  const S = replaced();
  assert.equal(S.status.keys[0].key.key_id, KEY2, "the newest listed key first");
  assert.equal(V.ownKey(S.status.cycles[0]).key_id, KEY_ID, "the day's best outcome: the old key's, in the certificate");
  assert.equal(V.derive(S).state, "window");
  const t = words(V.today(S, actions()));
  assert.match(t, new RegExp(`${L.dayDate(T)} is agreed\\.`));
  assert.doesNotMatch(t, /You're set\. First signature tomorrow/);
  assert.match(t, new RegExp(`9f3a2c71 signs today, and 5e6f7a8b takes over from ${L.dayDate(T + 1)}\\.`));
});

test("Keys shows the old key until it stops, and History keeps its days", () => {
  store.clear();
  const S = replaced();
  const k = words(P.keys(S, actions(), ""));
  assert.match(k, /Its previous key 9f3a2c71 Signs today; stops after today/);
  assert.match(k, /5e6f7a8b/);
  const h = words(P.history(S, actions()));
  assert.doesNotMatch(h, /none signed yet/);
  assert.equal(V.record(S).signed, 2);
});

// -------------------------------------------------------------- stopping
test("after an authorization with no keys, Today says what Leave says", () => {
  store.clear();
  const st = status({ today: T, cycles: [rec(T, "OPEN"), signedIn(T - 2)] });
  st.keys[0].standing = "REMOVED";
  const S = state(st, { grants: [grant({ version: 2, keys: [], from: T - 1, state: "EFFECTIVE" })] });
  assert.equal(V.derive(S).state, "ended");
  const v = V.today(S, actions());
  const t = words(v);
  assert.match(t, /You've stopped validating\. Thank you\./);
  assert.match(t, /The one day it signed stays in the network's public record\./);
  assert.doesNotMatch(t, /Add this key back|no longer in your authorization/);
  assert.equal(v.top.status, "stopped");
  assert.match(words(P.leave(S, actions(), "")), /Thank you for validating\./);
  // before its day, today still counts, and Today says when it ends
  const st2 = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN"), signedIn(T - 1)] });
  const S2 = state(st2, { grants: [grant({ version: 2, keys: [], from: T + 1, state: "SUBMITTED" })] });
  assert.notEqual(V.derive(S2).state, "ended");
  assert.match(words(V.today(S2, actions())), new RegExp(`Your keys stop from ${L.dayDate(T + 1)}\\.`));
});

// -------------------------------------------------------------- the card's image
test("the saved card measures its words first, so no line lands on another", () => {
  const measure = (t, font) => t.length * Number(/(\d+)px/.exec(font)[1]) * 0.56;
  const o = { name: "Woven Ridge", iheld: "I helped check a practice day on the test network “collector-practice-network-with-a-long-name”.", dayOne: "Day one of the network · one of 5 identities",
    sentence: "Strong: 5 identities signed one result, 100% of the network's weight. Computed from a recorded test history, twice, on machines their holders run.", root: root(D1), day: D1, keys: 5, chain: "6529-validator-devnet-collector", release: "0.1.0" };
  const Lo = V.cardLayout(measure, o);
  assert.ok(Lo.lines.length >= 7);
  for (let i = 1; i < Lo.lines.length; i++) {
    const a = Lo.lines[i - 1], b = Lo.lines[i];
    assert.ok(b.y - a.y >= Number(/(\d+)px/.exec(b.font)[1]), `"${b.text}" sits clear of "${a.text}"`);
  }
  // language round 4: no code on the card; the footer sits clear of the sentence
  assert.equal(Lo.lines.filter((x) => x.kind === "hash").length, 0);
  const foot = Lo.lines.find((x) => x.kind === "foot"), lastSentence = Lo.lines.filter((x) => x.kind === "sentence").pop();
  assert.ok(foot.y - lastSentence.y >= 50, "the footer never rides up into the sentence");
  assert.ok(Lo.bottom <= 1350, "the footer keeps its margin");
  assert.ok(Lo.top + Lo.size + 40 <= Lo.lines[0].y - 50, "the shield ends above the name");
  assert.ok(Lo.lines.every((x) => measure(x.text, x.font) <= 900 || !x.text.includes(" ")), "every line within the measure");
  // a short mainnet card keeps a near full-size shield; the long one gives up room, never overlap
  const short = V.cardLayout(measure, { ...o, iheld: "I helped check 6529's TDH on this day.", dayOne: null, chain: "6529-validator-1" });
  assert.ok(short.size >= 720 && short.size > Lo.size);
});

// -------------------------------------------------------------- Network and the certificate say why, only as far as they know
test("Network while a later day is signed draws it, and never says 'once it is connected' beside connected", () => {
  store.clear();
  const day = D1 + 4;
  const partial = cert(day, { acc: 3, signed: 3, keys: 5, sw: 60 });
  const S = state(status({ today: day, history: "NONE", peers: 3, now: day * DAY + 9 * 3600, cycles: [rec(day, "OPEN")] }), { recent: [partial] });
  const v = P.network(S, actions());
  const t = words(v);
  // no colon fragment (language round 3)
  // (rc.18: the figures in the health tiles under it, "so far")
  assert.match(t, new RegExp(`${L.dayDate(day)} is being signed\\. Identities 3 so far `));
  assert.match(t, /TDH signed 60\.0% so far /);
  // B96: the day's figures and its 2/3 line, never the ring
  assert.equal(all(v.main, "svg.shield").length, 0);
  // its W with its own counts (rc.26: one source): the certificate's keys,
  // which name no accounts here
  assert.match(t, /Validating TDH your validator sees 100 TDH 5 validators\. The network may have more\. Signed so far 60 TDH 60\.0% 2\/3 of what your validator sees 67 TDH Not yet/);
  const S2 = state(status({ today: day, history: "NONE", peers: 3, cycles: [rec(day, "OPEN")] }), { recent: [] });
  const t2 = words(P.network(S2, actions()));
  // B46: connected, nothing heard of the day yet, said as such
  assert.match(t2, /Nothing reported yet\./);
  assert.match(t2, /connected to 3 other validators\. No certificate of/);
  assert.doesNotMatch(t2, /Connecting to the network/);
});

test("a day signed before this node had the history is 'not held here', with that reason", () => {
  store.clear();
  const day = D1 + 2;
  const early = rec(day - 1, "NOT_SIGNED", { keys: [outcome({ outcome: "NOT_SIGNED", reason: "BEFORE_HISTORY" })] });
  const S = state(status({ today: day, grantedFor: ACCOUNT, cycles: [signedIn(day), early] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })], recent: [signedIn(day).certificate] });
  const t = words(P.network(S, actions()));
  // language round 4: said as joining after it
  assert.match(t, /This computer joined after this day, so it has no copy of the day's certificate yet\./);
  assert.doesNotMatch(t, /wasn't connected that day/);
  const c = words(V.certificate(S, actions(), day - 1, 1));
  assert.match(c, /It was signed before this validator had the network's history, so it never received that day's certificate\./);
  assert.doesNotMatch(c, /wasn't running or connected/);
});

test("the certificate names its day and shows the seal in words", () => {
  store.clear();
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, cycles: [signedIn(T)] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  const v = V.certificate(S, actions(), T, 1);
  assert.equal(all(v.main, ".dayname").length, 1);
  // round 6: in words, no hash
  assert.ok(words(v).includes("Same result on this computer, from two separately written programs."));
  assert.equal(all(all(v.main, ".seal")[0], "svg.stripes").length, 0, "the seal is words, not stripes");
});

// -------------------------------------------------------------- Today, an ordinary day
test("one tag after the date on day one, and the day-one and first-signature lines", () => {
  store.clear();
  const day1 = rec(D1, "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: D1 * DAY + 900 })], cert: cert(D1, { acc: 4, signed: 4 }) });
  const S = state(status({ today: D1, grantedFor: ACCOUNT, lastSigned: D1, now: D1 * DAY + 10 * 3600, cycles: [day1] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  const v = V.today(S, actions());
  assert.equal(all(all(v.main, ".eyebrow")[0], ".tag").length, 1, "one tag");
  // language round 4: an agreed day says so in its tag, with its time
  // state (1 Dec: one time state, signing until the close)
  assert.match(textOf(all(v.main, ".eyebrow")[0]), /The network's first day · Signing until 19:00 UTC/);
  // sent on day one says it
  const sent = rec(D1, "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED", published: D1 * DAY + 900 })], cert: cert(D1, { acc: 4, signed: 4 }) });
  const S2 = state(status({ today: D1, grantedFor: ACCOUNT, lastSigned: D1, now: D1 * DAY + 3 * 3600, cycles: [sent] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  assert.equal(V.derive(S2).state, "sent");
  // B58: one plain sentence, no slogan, the times on the timeline
  const t2 = words(V.today(S2, actions()));
  assert.match(t2, /This computer's signature is sent\. It counts in the next certificate update, within 15 minutes\./);
  assert.doesNotMatch(t2, /one of the first validators/);
  // language round 6 (lean): no timeline on Today
  assert.equal(all(V.today(S2, actions()).main, "ol.timeline").length, 0);
});

test("past its final time a day still counting says so, never 'becomes final at' a time gone", () => {
  store.clear();
  const r = rec(T, "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: T * DAY + 900 })], cert: cert(T, { acc: 4, signed: 4, flags: ["LATE"] }) });
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 21 * 3600, cycles: [r] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  const t = words(V.today(S, actions()));
  // lean (docs/ui-words.md): the tag and the action slot say the count is still due
  assert.match(t, /Final count due/);
  assert.match(t, /Nothing to do\. This validator is still waiting for the final count\./);
  assert.doesNotMatch(t, /becomes final at/);
});

test("the record is days signed in total, never a ratio that reads as a streak", () => {
  // the days it could sign, as a count of them (language round 3: "12 days
  // signed" from Mon 2 Nov read as 13 days)
  assert.equal(V.recordWords({ signed: 2, total: 2 }), "2 of 2 days signed");
  assert.equal(V.recordWords({ signed: 12, total: 13 }), "12 of 13 days signed");
  assert.equal(V.recordWords({ signed: 1, total: 1 }), "Signed its first day");
});

test("Today's result is a seal in words, and the record card keeps seven slots", () => {
  store.clear();
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 20 * 3600, cycles: [signedIn(T)] }), { grants: [grant({ from: T, state: "EFFECTIVE" })] });
  const v = V.today(S, actions());
  // round 6: three checks in words, no hashes on Today
  const seal = all(v.main, ".seal3")[0];
  // language round 6: "did I install two?": the second check, on this machine
  assert.match(textOf(seal), /Second check on this computer same result/);
  assert.doesNotMatch(textOf(seal), /0x/);
  assert.equal(all(seal, "svg.stripes").length, 0);
  const q = all(v.main, ".quilt")[0];
  // round 5: from the network's day one on, never a slot before it
  assert.equal(q.children.length, Math.min(7, T - D1 + 1), "a slot per day since day one");
});

test("the first certificate stays a card on Today until it is dismissed", () => {
  store.clear();
  const today = rec(T, "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED", published: T * DAY + 900 })], cert: cert(T, { acc: 4, signed: 4 }) });
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 3 * 3600, cycles: [today, signedIn(T - 1)] }), { grants: [grant({ from: T - 1, state: "EFFECTIVE" })] });
  assert.equal(V.momentDay(S), null, "the full screen yielded to today's signature");
  const v = V.today(S, actions());
  assert.equal(all(v.main, ".momentcard").length, 1);
  assert.match(textOf(all(v.main, ".momentcard")[0]), /Your first certificate, for [A-Z][a-z]{2} \d+ [A-Z][a-z]{2}, is final\./);
  store.setItem("validator.moment", String(T - 1));
  assert.equal(all(V.today(S, actions()).main, ".momentcard").length, 0, "dismissed: gone");
});

test("the founding moment says its count once, label first", () => {
  store.clear();
  const r = signedIn(D1);
  const S = state(status({ today: D1, grantedFor: ACCOUNT, lastSigned: D1, now: D1 * DAY + 20 * 3600, cycles: [r] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })], recent: [r.certificate] });
  const v = V.firstCertificate(S, actions(), D1);
  assert.equal((words(v).match(/5 identities/g) || []).length, 1);
  const eb = all(v.main, ".eyebrow")[0];
  assert.ok(eb.children[0].classList.contains("label"), "the label leads the eyebrow");
});

// -------------------------------------------------------------- the wallet step
function review(o = {}) {
  store.clear();
  const st = status({ today: T, cycles: [rec(T, "OPEN")] });
  const S = state(st, { setup: undefined });
  S.session.mode = "node";
  S.grantPlan = o.plan || null;
  const typed = { message: { keys: [{ pubkey: PUB, share: "1" }], authVersion: String(o.version || 2), refBlockNumber: "26315346" } };
  S.gf = { phase: o.phase || "review", wallet: { info: { name: "MetaMask", uuid: "mm" }, provider: { request: async () => [] } }, account: ACCOUNT,
    acct: { address: ACCOUNT, wallets: [ACCOUNT], tdh: 100, tdh_source: "own", tdh_state: "COUNTED", latest_grant: o.latest || null }, verdict: "ok",
    draft: { typed, text: "{}", digest: "0x" + "11".repeat(32), problems: [] }, others: o.others || 0, keep: o.keep, reply: o.reply || null };
  return S;
}

test("the one check comes before the button that opens the wallet", () => {
  const S = review();
  const t = words(U.authorize(S, actions()));
  assert.ok(t.indexOf("One thing to check in MetaMask") < t.indexOf("Open MetaMask to sign"), "the check first");
  assert.equal((t.match(/checked once the history arrives/gi) || []).length, 0, "not under the button");
});

test("setting up a second computer keeps the account's other keys unless the holder replaces them", () => {
  const other = [["0x" + "9c".repeat(32), 1]];
  assert.equal(G.otherKeys(review(), { latest_grant: { ...grant({ keys: other, state: "EFFECTIVE" }) } }), 1);
  assert.equal(G.otherKeys(review(), { latest_grant: { ...grant({ keys: [[KEY_ID, 1]], state: "EFFECTIVE" }) } }), 0, "its own key isn't another computer's");
  const S = review({ others: 1, keep: true, latest: grant({ keys: other, state: "EFFECTIVE" }) });
  const t = words(U.authorize(S, actions()));
  assert.match(t, /This identity already authorizes 1 key on another computer, in authorization #1\. Signing here makes a new authorization that takes its place from the next day\./);
  // language round 5: keeping them goes to the shares; the other choice in
  // the words the key step and the split step use
  assert.match(t, /Keep it, and add this computer Each computer signs its own share of your identity\. You choose the shares next\./);
  assert.match(t, /Keep only this computer's key/);
  assert.match(t, /That computer stops signing for this identity from the day this one counts\./);
  assert.doesNotMatch(t, /the other signs/, "a second key doesn't cover for the first (B21)");
});

test("a cancelled signature leads with what happened and Try again", () => {
  const S = review({ phase: "rejected" });
  const t = words(U.authorize(S, actions()));
  assert.ok(t.indexOf("You cancelled in MetaMask") < t.indexOf(G.PURPOSE.slice(0, 20)), "the card before the quote");
  assert.ok(t.indexOf("Try again") < t.indexOf(G.PURPOSE.slice(0, 20)));
});

test("the done page's eyebrow and receipt name one authorization, and its headline says what happened", () => {
  const S = review({ phase: "done", plan: { variant: "replace", keys: [[KEY2, 1]], pubkeys: [PUB2] }, reply: { effective_from_day: T + 1 } });
  S.lastGrant = { version: 2, effective_from_day: T + 1 };
  S.status.account = { address: ACCOUNT, wallets: [ACCOUNT], tdh: 100, tdh_source: "own", latest_grant: grant({ version: 2, keys: [[KEY2, 1]] }) };
  const t = words(G.grantPage(S, actions()));
  assert.match(t, /Authorization #2/);
  assert.doesNotMatch(t, /Authorization #3/);
  // No "Done." in front (slop audit, row 182).
  assert.match(t, new RegExp(`The new key signs from ${L.dayDate(T + 1)}\\.`));
  assert.doesNotMatch(t, /Done\. The new key/);
});

test("no wallet here: the one-time link and the device form on the step itself, the form folded", () => {
  // rc.6 ("show all options at the same time"): no page of their own
  const S = review({ phase: "connect" });
  const v = U.authorize(S, actions());
  assert.ok(all(v.main, "button").some((b) => textOf(b) === "Link for this computer"));
  const det = all(v.main, "details").map(textOf);
  // language rounds 4 and 5: named for what it is, opened by who it is for
  assert.ok(det.some((x) => /^Sign somewhere else and paste the signature Skip this unless you already use a signing tool\./.test(x)));
});

// -------------------------------------------------------------- setup
test("Welcome after setup says so, and the machine row states the disk it needs", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")] });
  const S = state(st, { grants: [grant({ from: T - 1, state: "EFFECTIVE" })] });
  const t = words(U.welcome(S, actions()));
  // language round 6: no colon fragment
  assert.match(t, /Your wallet authorized this key\./);
  assert.match(t, /Go to Today/);
  assert.doesNotMatch(t, /Set it up · about 3 minutes/);
  // round 6: the free disk beside the figures
  assert.match(t, /8 cores · 16 GB memory · 412 GB free\./);
  const tight = state(status({ today: T, noKey: true, cycles: [rec(T, "OPEN")] }));
  tight.setup.disk_free_gb = 3;
  const t2 = words(U.welcome(tight, actions()));
  assert.match(t2, /3 GB free\. It needs about 2 GB over six years, which is tight\./);
});

test("Welcome draws no made-up seats, and Tor blocked warns above the actions", () => {
  store.clear();
  const S = state(status({ today: R0, noKey: true, history: "NONE", peers: 0, cycles: [rec(R0, "OPEN")] }), { nextKeys: null });
  const v = U.welcome(S, actions());
  // nothing to draw yet, so no ring at all, never a ring of placeholders
  // (language round 5: the empty dotted ring read as a placeholder)
  assert.equal(all(v.main, ".seatcard").length, 0);
  assert.doesNotMatch(words(v), /keys? (so far|authorized)/);
  // while Tor starts, no empty ring beside the row that says so
  // (language round 3)
  const starting = status({ today: R0, noKey: true, history: "NONE", peers: 0, cycles: [rec(R0, "OPEN")] });
  starting.tor.enabled = true; starting.tor.state = "STARTING"; starting.tor.progress = "Bootstrapped 70%";
  const vs = U.welcome(state(starting, { nextKeys: null }), actions());
  assert.equal(all(vs.main, ".seatcard").length, 0);
  // language round 6: Tor named in the row's How? only
  assert.match(words(vs), /Private connection Connecting, 70%/);
  const st = status({ today: R0, noKey: true, cycles: [rec(R0, "OPEN")] });
  st.tor.state = "BLOCKED";
  const t = words(U.welcome(state(st), actions()));
  // calm, and before the button (language round 5)
  assert.ok(t.indexOf("Tor can't get through on this network yet.") < t.indexOf("Set it up"), "the warning before the button");
  assert.match(t, /You can set up now\./);
  // the founding line keeps its date whole
  // round 5: the invitation is a label row; its date still never breaks
  const f = all(all(U.welcome(state(status({ today: R0, noKey: true, cycles: [rec(R0, "OPEN")] })), actions()).main, ".eyebrow1")[0], ".tag")[0];
  assert.ok(f.textContent.includes("Sun 1 Nov"), "no-break spaces in the date");
});

// -------------------------------------------------------------- the other pages
test("Keys: no choice that doesn't exist, and the lost computer's page by one name", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")] });
  const S = state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  const t = words(P.keys(S, actions(), ""));
  assert.doesNotMatch(t, /Add to my account/);
  assert.match(t, /Stop a lost computer's key/);
  const add = words(P.keys(S, actions(), "add"));
  assert.doesNotMatch(add, /Add to my account/);
  assert.match(add, /Join code/);
  const rep = words(P.keys(S, actions(), "replace"));
  assert.match(rep, /Make a new key here and sign once with your wallet\. From tomorrow it signs instead of the old key/);
  S.freshKey = { key_id: KEY2, pubkey: PUB2 };
  assert.match(words(P.keys(S, actions(), "replace")), /Continue to your wallet/);
});

test("History: a signed day is an event before it is final, the first signature by name, a month calendar", () => {
  store.clear();
  const today = rec(T, "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED", published: T * DAY + 900 })], cert: cert(T, { acc: 4, signed: 4 }) });
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T, cycles: [today] });
  st.keys[0].first_signed_day = T;
  const v = P.history(state(st, { grants: [grant({ from: T, state: "EFFECTIVE" })] }), actions());
  const t = words(v);
  // rc.18: the row in short; the network's column says when it's final
  assert.match(t, new RegExp(`${L.dayDate(T)} Signed Your first signature\\. Network: Final at `));
  assert.match(t, new RegExp(`First signature ${L.dayDate(T)}`));
  assert.equal(all(v.main, ".monthgrid").length, 1);
  assert.match(textOf(all(v.main, ".monthgrid")[0]), /^Mon Tue Wed Thu Fri Sat Sun/);
});

test("Settings: no servers on a test network, a short About value, Access as this system says it", () => {
  store.clear();
  const dev = state(status({ today: T, devnet: true, cycles: [rec(T, "OPEN")] }));
  const t = words(P.settings(dev, actions(), ""));
  assert.match(t, /Not used on a test network/);
  assert.doesNotMatch(t, /Automatic: .* public servers/);
  const t2 = words(P.settings(state(status({ today: T })), actions(), ""));
  assert.match(t2, /Updates Only when you install them/);
  // B67: the servers are mixed per request (D154), and the page says so.
  // language round 4: one sentence a holder can read
  // language round 6: one row sentence, the rest behind its How?
  // 14 Nov: one line, no How?; a request for blocks, since every
  // finality server is asked for each finality update
  // rc.18: one line under the status
  assert.match(t2, /Servers Each request for blocks goes to one at random, and every answer is checked\./);
  assert.doesNotMatch(t2, /in random order/);
  const own = state(status({ today: T }));
  own.setup.settings = { ...(own.setup.settings || {}), own_node: "http://192.0.2.7:8545" };
  assert.match(words(P.settings(own, actions(), "")), /Your own node answers first, then these, and every answer is checked\./);
  // a saved change waiting for a restart shows on the switch
  const S = state(status({ today: T }));
  S.lanPending = true;
  assert.match(words(P.settings(S, actions(), "access")), /On from the next start/);
});

test("Help: in the bar, why it matters, the lost computer's page; Update has its crumb", () => {
  store.clear();
  const S = state(status({ today: T }));
  const v = P.help(S, actions());
  assert.equal(v.top.on, "help");
  assert.equal(v.top.crumb, "Help");
  const t = words(v);
  assert.match(t, /Your validator does two jobs\. Each day it computes everyone's TDH from Ethereum and signs it, and all day it makes and votes on blocks of the 6529 chain, earning \$fake6529\./);
  assert.doesNotMatch(t, /Votes and decisions|weigh TDH|rehearsal|rewards? (to come|later)/);
  assert.match(t, /I lost a computer\. What now\?/);
  assert.match(words(E.topic(S, actions(), "keys")), /Stop its key on Keys: choose Stop on its row and sign once with your wallet\./);
  assert.doesNotMatch(t, /decentrali/i);
  // round 6: no crumb; the eyebrow names the page
  assert.equal(P.update(S).top.crumb, undefined);
});

test("Uninstall on a test network says how such a validator ends, never an app's steps", () => {
  store.clear();
  const t = words(P.leave(state(status({ today: T, devnet: true })), actions(), "uninstall"));
  assert.match(t, /Stop the validator in its terminal, then delete the data folder it ran with\./);
  assert.doesNotMatch(t, /Settings › Apps/);
});

test("a refused change names this system's way back, never a terminal for an app", () => {
  const w = L.controlError({ status: 401 }, "open 6529 Validator from Applications.");
  assert.match(w, /^This page can only show things\. To change settings, open 6529 Validator from Applications\./);
  assert.doesNotMatch(w, /terminal|can only look/);
});

test("the test network shows real states with its strip, and no Practice tag in any eyebrow", () => {
  store.clear();
  const st = status({ today: T, devnet: true, history: "REPLAY", grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 20 * 3600, cycles: [signedIn(T)] });
  const S = state(st, { grants: [grant({ from: T - 1, state: "EFFECTIVE" })], recent: [signedIn(T).certificate] });
  for (const v of [V.today(S, actions()), V.certificate(S, actions(), T, 1), P.network(S, actions()), P.history(S, actions())]) {
    assert.equal(all(v.main, ".tag.test").length, 0);
    assert.doesNotMatch(words(v), /2,113,960,865|10,282 identities/);
  }
  // the steps never claim what didn't happen
  const open = state(status({ today: T, devnet: true, cycles: [rec(T, "OPEN")] }), { grants: [grant({ from: T - 1, state: "EFFECTIVE" })] });
  assert.equal(all(V.today(open, actions()).main, ".step.done").length, 0);
});

test("Keys leads with the authorization, TDH a row; Leave shows the record being left", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN"), signedIn(T - 1)], account: { address: ACCOUNT, wallets: [ACCOUNT], tdh: 12273, tdh_source: "own", tdh_day: T - 1, weight_ppm: 100000, is_contract: false, delegate_only: false, latest_grant: null, tdh_state: "COUNTED" } });
  const S = state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  const v = P.keys(S, actions(), "");
  const big = all(v.main, ".num-m").map(textOf);
  // the account by its address, the authorization a row (language round 3)
  assert.deepEqual(big, ["0x7a3f…c91e"], "no TDH as the largest number");
  // language round 5: "valid from" in the authorization's own detail
  assert.match(words(v), /Authorization #1, valid from /);
  assert.match(words(v), /TDH 12,273/);
  const st2 = status({ today: T, cycles: [rec(T, "OPEN"), signedIn(T - 2)] });
  st2.keys[0].first_signed_day = T - 2;
  const S2 = state(st2, { grants: [grant({ version: 2, keys: [], from: T - 1, state: "EFFECTIVE" })] });
  const l = P.leave(S2, actions(), "");
  assert.match(words(l), /Thank you for validating\./);
  assert.equal(all(l.main, ".recordleft").length, 1);
  assert.match(words(l), new RegExp(`First signature ${L.dayDate(T - 2)}`));
});

test("Welcome after day one names the day the network is on, and who signed it", () => {
  store.clear();
  const a = signedIn(D1 + 1), b = signedIn(D1 + 2);
  const S = state(status({ today: D1 + 3, noKey: true, cycles: [rec(D1 + 3, "OPEN"), b, a] }), { recent: [b.certificate, a.certificate] });
  // round 5: one label row above the headline
  assert.match(words(U.welcome(S, actions())), new RegExp(`Day 3 of the network · 5 identities signed ${L.dayDate(D1 + 2)}`));
});

test("a saved setting shows on its switch until the restart, and the first day's next step is marked", () => {
  store.clear();
  const S = state(status({ today: T }));
  S.cfgPending = { publish_country: true };
  const v = P.settings(S, actions(), "");
  const row = all(v.main, ".setrow").find((r) => /Show my country/.test(textOf(r)));
  assert.match(textOf(row), /On from the next start/);
  assert.equal(all(row, "button")[0].getAttribute("aria-checked"), "true", "the switch shows what was saved");
  const night = state(status({ today: R0, history: "NONE", peers: 4, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })] });
  // B46: before day one the Network page says when it starts
  // language round 6: the headline in 8 words, the time in the lede
  assert.match(words(P.network(night, actions())), /Day one starts (today|tomorrow)\. It starts at /);
});

test("after a replacement the certificate names the key that signed that day", () => {
  store.clear();
  const S = replaced();
  const t = words(V.certificate(S, actions(), T, 1));
  // the holder's line says this computer signed it (1 Dec); the receipt names which key
  assert.match(t, /This computer signed it for your identity\./);
  assert.match(t, /Your keys 9f3a2c71 · Mac mini · in it/);
});

test("the grant page names its test network from the session, and ends without a dead button", () => {
  store.clear();
  const S = review({ phase: "done", reply: { effective_from_day: T + 1 } });
  S.session.mode = "sign_page";
  S.status = null;
  S.session.network = "devnet";
  S.session.chain_id = "6529-validator-devnet-closet";
  assert.equal(V.testName(S), "closet");
  S.lastGrant = { version: 1 };
  const t = words(G.grantPage(S, actions()));
  assert.match(t, /To open your validator's page, run validator open in a terminal\./);
  assert.doesNotMatch(t, /Back to Keys/);
});

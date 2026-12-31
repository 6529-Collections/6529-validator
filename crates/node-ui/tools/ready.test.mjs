// Ready to sign (2026-11-01): how close this machine is to signing,
// step by step, as the node measures it, with no guessed date; and the
// copy reports of that day (B35, B36, B38, B43, B45).
//
//   node --test crates/node-ui/tools/ready.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, cert, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const { dayOf } = await import("./nodeview.mjs");
const LIB = await import("../assets/lib.js");
const P = await import("../assets/pages.js");
const U = await import("../assets/setup.js");
const E = await import("../assets/explain.js");

const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 12;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
const step = (R, id) => R.steps.find((x) => x.id === id);

// A holder joining a running network at 15:00 UTC, authorized from tomorrow.
function joiner(o = {}) {
  const st = status({ today: T, history: o.history || "NONE", peers: o.peers ?? 0, progress: o.progress ?? null, note: o.note ?? null, now: o.now ?? T * DAY + 15 * 3600, cycles: [rec(T, "OPEN", { waiting: "WAITING_HISTORY" })], alerts: o.alerts });
  st.keys[0].standing = "AUTHORIZED_LATER";
  st.keys[0].counts_from_day = o.from ?? T + 1;
  if (o.stage !== undefined) st.data.history_stage = o.stage;
  if (o.tor) st.tor.state = o.tor;
  if (o.anchor === null) { st.data.anchor_number = null; st.data.anchor_age_secs = null; }
  if (o.age != null) st.data.anchor_age_secs = o.age;
  if (o.cls) st.data.class = o.cls;
  if (o.servers) st.data.servers = o.servers;
  return state(st, { grants: [grant({ from: o.from ?? T + 1 })], recent: o.recent || [] });
}

// -------------------------------------------------------------- the first signing day, never guessed (B37)
test("a grant that counts tomorrow, no history, the network unknown: tomorrow, with what it waits for", () => {
  store.clear();
  // Sun 1 Nov, as one holder had it: the grant counts from Mon 2 Nov; the node
  // knows no certificate. Never Tue 3 Nov.
  const st = status({ today: D1, history: "NONE", peers: 0, now: D1 * DAY + 15 * 3600, cycles: [rec(D1, "OPEN")] });
  // held here at 15:00 UTC, long after the day's snapshot block
  const S = state(st, { grants: [grant({ from: D1 + 1, received: D1 * DAY + 15 * 3600 })] });
  assert.equal(V.firstSignDay(S), D1 + 1);
  const R = V.readiness(S);
  assert.equal(R.ready, false);
  assert.equal(R.signDay, null, "no signing day before every step is done");
  assert.match(step(R, "found").detail, /It comes once (day one's|the newest day's) result is final, today at /);
  // language round 4: the day, worked out, never "or earlier" for every grant
  assert.equal(step(R, "auth").detail, "Authorized. It counts from Mon 2 Nov.");
  // signed in the first minutes of a day, it can count that day: both days by name
  const early = state(st, { grants: [grant({ from: D1 + 1, received: D1 * DAY + 600 })] });
  assert.equal(step(V.readiness(early), "auth").detail, "Authorized. It counts from Sun 1 Nov or Mon 2 Nov. This computer works out which once it has the history.");
  // the node's own word wins where it gives one
  early.keys = { grants: [{ ...grant({ from: D1 + 1, received: D1 * DAY + 600 }), effective_from_settled: true }] };
  assert.equal(step(V.readiness(early), "auth").detail, "Authorized. It counts from Mon 2 Nov.");
  // Ticked once the wallet signed, the day in its words (language round 3:
  // the counter counted it while the row showed a ring).
  assert.equal(step(R, "auth").state, "done");
  assert.equal(step(R, "auth").right, "done");
  const t = words(U.peak(S, actions()));
  // language round 3: what the authorization allows, once; the steps
  // say when it is ready. Language round 5: one date, the first
  // signature's, the earliest, never "counts from" beside it.
  // language round 6: 20 words at most
  // language round 6: 20 words at most, the reason behind its How?
  // language round 6: 20 words at most; why "or later" is the ready
  // card's line, the step it waits on
  // B92: when and why that day in one line; "or later" only once the time passed without the history
  assert.match(t, /This computer signs tomorrow, Mon 2 Nov, at about 00:15 UTC\. Why that day An authorization counts from the first day whose snapshot, at 00:00 UTC, comes after the Ethereum block it names\. The block is about 15 minutes old, so one signed at 00:05 UTC counts that day\. What does my wallet sign\? Go to Today Nothing to do\./);
  assert.doesNotMatch(t, /or later/);
  assert.match(t, /Nothing to do\. If this computer is off, it carries on when it's on again\. 2 of 7 steps done This computer is looking for other validators\./);
  // no second date: the rule's How? says "counts from the first day whose
  // snapshot", B100's words, with no date in it
  assert.doesNotMatch(t, /[Cc]ounts from (Sun|Mon|Tue|Wed|Thu|Fri|Sat|tomorrow|today)/);
  assert.doesNotMatch(t, /once this computer is ready/);
  assert.doesNotMatch(t, /Tue 3 Nov/);
});

test("the network's first final certificate known, today's window open: today", () => {
  store.clear();
  const f = cert(T - 1, { final: true, acc: 5, signed: 5 });
  const S = joiner({ from: T - 3, recent: [f], now: T * DAY + 10 * 3600 });
  assert.equal(V.firstSignDay(S), T);
});

test("the network's first final certificate known, today's window closed: tomorrow", () => {
  store.clear();
  const f = cert(T - 1, { final: true, acc: 5, signed: 5 });
  const S = joiner({ from: T - 3, recent: [f], now: T * DAY + 19 * 3600 + 60 });
  assert.equal(V.firstSignDay(S), T + 1);
});

test("a founder without the history can't sign day one: the day after it, a fact rather than a guess", () => {
  store.clear();
  const R0 = D1 - 1;
  const S = state(status({ today: R0, history: "NONE", peers: 4, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })] });
  assert.equal(V.firstSignDay(S), D1 + 1);
});

// -------------------------------------------------------------- each stage of Ready to sign
test("fresh: Tor connecting, no validator, no Ethereum block yet", () => {
  store.clear();
  const S = joiner({ stage: "PEERS", tor: "BOOTSTRAPPING", anchor: null });
  const R = V.readiness(S);
  assert.deepEqual(R.steps.map((x) => x.id), ["peers", "eth", "found", "download", "rebuild", "auth", "ready"]);
  assert.equal(step(R, "peers").state, "now");
  assert.match(step(R, "peers").detail, /Connecting privately through Tor/);
  assert.equal(step(R, "peers").link, null, "no peer to add while Tor warms up");
  assert.equal(step(R, "eth").state, "now");
  assert.match(step(R, "eth").detail, /finding the newest final block/);
  // Ticked once the wallet signed it, as the counter counts it (language
  // round 3: a ring and "tomorrow" under "3 of 7 steps done").
  assert.equal(step(R, "auth").state, "done");
  // The seven steps, counted by one rule: the authorization
  // is done once the wallet signed it (language round 2).
  assert.equal(R.done, 1);
  assert.equal(R.total, 7);
  const v = V.readyCard(S);
  assert.match(textOf(v), /Getting ready to sign 1 of 7 steps done/);
  assert.equal(all(v, "svg.working").length, 2, "a moving bar for the steps at work with no measure");
  assert.doesNotMatch(textOf(v), /\d+%/, "no percentage the node doesn't measure");
});

test("connecting: one validator is enough with the release's checkpoint, and only the holder can add one (D156)", () => {
  store.clear();
  const note = "waiting for a peer to serve the history of a STRONG cycle (0 connected). If this lasts, add the address of another validator, in Settings › Peers or with validator peers add";
  const S = joiner({ stage: "PEERS", peers: 0, note });
  const R = V.readiness(S);
  const p = step(R, "peers");
  assert.equal(p.state, "now");
  assert.equal(p.right, "", "no bare 0 of 1 (language round 2)");
  assert.equal(p.detail, "Looking for other validators. It needs one to download the history, and it looks by itself.");
  assert.deepEqual(p.link, ["Add a validator's address", "/settings#add-peer"]);
  assert.equal(R.blocker, "nopeers");
  assert.equal(step(R, "found").state, "wait");
  // language round 4: it looks by itself, Tor first, a holder you know, and
  // an address can't change what it signs
  // language round 6 (blocker): only a validator with Help new validators find the network on has an address to send
  assert.equal(textOf(V.closeLine(S, R)), "This computer looks for other validators by itself, usually within a few minutes. If it finds none in an hour, check that Tor shows Connected in Settings › Privacy . A holder you know whose validator has Help new validators find the network on can send you its address. Add it in Settings › Peers. An address can't change what this computer signs.");
  // the page after authorizing sends the holder to Today for it
  assert.equal(textOf(V.closeLine(S, R, { noAddress: true })), "This computer looks for other validators by itself, usually within a few minutes. If it finds none in an hour, check that Tor shows Connected in Settings › Privacy .");
  // lean (Today): one sentence, the rest behind How?
  const lean = textOf(V.closeLine(S, R, { lean: true }));
  // rc.7: the How? at the end of the sentence, never a summary on its own line
  assert.match(lean, /^It finds other validators by itself\. How\? If none connect within an hour, check Tor in Settings › Privacy\. A holder you know whose validator has Help new validators find the network on can send you its address\. Add it in Settings › Peers\./);
  // a How? holds 35 words before its Help link (docs/ui-words.md)
  assert.ok(lean.replace(/^.*How\? /, "").replace(/Why does a new validator take a while\?.*$/, "").trim().split(/\s+/).filter((w) => /[\p{L}\p{N}]/u.test(w)).length <= 35);
  assert.doesNotMatch(textOf(V.closeLine(S, R)), /A peer is|copy theirs/);
  // Without a checkpoint the node's note says two: one connected isn't done.
  const two = joiner({ stage: "PEERS", peers: 1, note: "waiting for two peers to serve the history of a STRONG cycle (1 connected)" });
  const p2 = step(V.readiness(two), "peers");
  assert.equal(p2.right, "1 of 2");
  assert.equal(p2.detail, "Connected to 1 validator. It needs two to download the history.");
  // Who runs them is never counted or said.
  for (const x of [S, two]) assert.doesNotMatch(textOf(V.readyCard(x)), /someone else|different people|run by one person/);
});

test("the history waits for the network's next final certificate, and says when", () => {
  store.clear();
  const S = joiner({ stage: "BEING_SIGNED", peers: 6, note: `waiting for the certificate of cycle ${T} to be final at 19:30 UTC: the history is taken from the network's newest final STRONG cycle, and this one is still being signed` });
  const R = V.readiness(S);
  assert.equal(step(R, "peers").state, "done");
  assert.equal(step(R, "found").state, "wait");
  assert.match(step(R, "found").detail, /It comes once the newest day's result is final, today at .*19:30 UTC/);
  assert.equal(R.blocker, null);
  assert.match(textOf(V.closeLine(S, R)), /^You don't need to keep this page open\. The validator keeps working in the background\./);
});

test("asking: a moving bar, no number", () => {
  store.clear();
  const R = V.readiness(joiner({ stage: "ASKING", peers: 6 }));
  assert.equal(step(R, "found").state, "now");
  assert.equal(step(R, "found").working, true);
  assert.equal(step(R, "found").pct, undefined);
});

test("downloading at 40%: the node's own count", () => {
  store.clear();
  const S = joiner({ stage: "DOWNLOADING", peers: 8, progress: 380, note: "taking the agreed history from peers: 17500 of 43750 leaves" });
  const R = V.readiness(S);
  assert.equal(step(R, "found").state, "done");
  const d = step(R, "download");
  assert.equal(d.state, "now");
  assert.equal(d.right, "40%");
  assert.equal(d.pct, 40);
  assert.equal(step(R, "rebuild").state, "wait");
  assert.equal(R.done, 4);
  // language round 5: a step not done yet named as a task
  assert.match(textOf(V.readyCard(S)), /Download the history This computer downloads the history from other validators, through Tor\. (How\? It downloads [^%]* )?40%/);
});

test("the lean card: a How? only on the step under way, failing or needing the holder (14 Nov)", () => {
  store.clear();
  const S = joiner({ stage: "DOWNLOADING", peers: 8, progress: 380, note: "taking the agreed history from peers: 17500 of 43750 leaves" });
  const R = V.readiness(S);
  const card = V.readyCard(S, { lean: true });
  const rows = all(all(card, "ul.checks")[0], "li");
  assert.equal(rows.length, R.steps.length);
  R.steps.forEach((x, i) => {
    const hows = all(rows[i], "details.how").length;
    assert.equal(hows, x.how && (x.state === "now" || x.failing || x.blocker) ? 1 : 0, `${x.id} ${x.state}`);
  });
  assert.equal(all(all(card, "ul.checks")[0], "details.how").length, 1, "the download step's alone");
});

test("rebuilding: the agreed day here, with the node's per mille", () => {
  store.clear();
  const R = V.readiness(joiner({ stage: "REBUILDING", history: "NETWORK_AGREED", peers: 8, progress: 900, note: "history from the network's agreement of cycle 20769; reproducing its root" }));
  assert.equal(step(R, "download").state, "done");
  const r = step(R, "rebuild");
  assert.equal(r.state, "now");
  assert.equal(r.right, "90%");
  assert.equal(r.detail, "This computer is rebuilding the day the network agreed on. Progress can stay at 90% during this step.");
});

test("a history that didn't rebuild to the network's result is said in its step", () => {
  store.clear();
  const R = V.readiness(joiner({ stage: "ASKING", peers: 8, alerts: [{ id: 1, code: "HISTORY_MISMATCH", severity: "AL1", cycle_day: T - 1, message: "", raised_unix: T * DAY, acknowledged: false }] }));
  assert.equal(step(R, "rebuild").state, "now");
  assert.match(step(R, "rebuild").detail, /didn't give the agreed result here, so this computer didn't use it\. It's asking other validators\. You don't need to do anything\./);
});

test("the first day needs both local programs and checked history, regardless of an old comparison", () => {
  const firstDay = (change = () => {}) => {
    const today = rec(T, "CERTIFIED", { computed: true, history_kind: "NETWORK_AGREED", cert: cert(T) });
    const st = status({ today: T, history: "NETWORK_AGREED", peers: 8, cycles: [today] });
    change(today, st);
    st.keys[0].standing = "AUTHORIZED_LATER";
    return dayOf(state(st, { grants: [grant({ from: T + 1 })] })).state;
  };
  assert.equal(firstDay(), "READY");
  const later = { outcome: "NOT_SIGNED", reason: "BEFORE_GRANT" };
  const mixed = (other) => firstDay((r) => { r.keys = [later, other]; });
  assert.equal(firstDay((r) => { r.keys = [later]; }), "READY");
  assert.notEqual(mixed({ outcome: "PENDING" }), "READY");
  assert.equal(mixed({ outcome: "SIGNED", in_certificate: true }), "FINAL");
  assert.notEqual(mixed({ outcome: "NOT_SIGNED", reason: "SIGNER_STATE" }), "READY");
  assert.notEqual(firstDay((_, s) => { s.keys[0].first_signed_day = T - 100; }), "READY");
  assert.notEqual(firstDay((_, s) => { s.cycles.push(rec(T - 1, "SIGNED", { keys: [{ outcome: "SIGNED" }] })); }), "READY");
  assert.equal(firstDay((r) => { r.dual_run.implementations = 7; }), "READY");
  for (const bits of [0, 1, 2, 5, 6, "3", 3.25, -1, 259, null]) {
    assert.notEqual(firstDay((r) => { r.dual_run.implementations = bits; }), "READY");
  }
  for (const root of ["", 1, true, null]) {
    assert.notEqual(firstDay((r) => { r.cycle_root = root; }), "READY");
  }
  assert.notEqual(firstDay((r) => { r.compare = { status: "COMPARED" }; r.dual_run = null; }), "READY");
  assert.notEqual(firstDay((r) => { r.dual_run.outcome = "MISMATCH"; }), "READY");
  assert.notEqual(firstDay((r) => { r.history_kind = "UNCHECKED"; }), "READY");
  assert.notEqual(firstDay((r) => { r.day = T - 1; }), "READY");
  assert.notEqual(firstDay((r) => { r.cycle_root = null; }), "READY");
});

test("ready: every step done; tomorrow's window, or today's result", () => {
  store.clear();
  const S = joiner({ history: "NETWORK_AGREED", peers: 8 });
  const R = V.readiness(S);
  assert.equal(R.ready, true);
  assert.equal(R.signDay, T + 1);
  assert.match(step(R, "ready").detail, /^It signs tomorrow at about /);
  assert.equal(step(R, "io"), undefined);
  assert.doesNotMatch(textOf(V.readyCard(S)), /Check against 6529\.io/);
  // authorized from today with the window open: today's result
  const today = V.readiness(joiner({ history: "NETWORK_AGREED", peers: 8, from: T, now: T * DAY + 10 * 3600 }));
  assert.equal(today.ready, true);
  assert.equal(step(today, "ready").detail, "It signs today's result.");
  assert.match(textOf(V.readyCard(S)), /Ready to sign Ready/);
});

test("the view shows on Today, after authorizing and on Keys until the first signature", () => {
  store.clear();
  const S = joiner({ stage: "DOWNLOADING", peers: 8, progress: 380, note: "taking the agreed history from peers: 17500 of 43750 leaves" });
  assert.match(words(V.today(S, actions())), /Getting ready to sign\. .* 4 of 7 steps done/);
  // the peak: the one step it is on, no count (language round 5: "3 of 7"
  // over one step shown)
  // over one step shown); language round 6: as a sentence, never "Now:"
  // rc.6: the steps counted in words, one bar, the step's own
  assert.match(words(U.peak(S, actions())), /again\. 4 of 7 steps done This computer has downloaded 40% of the history\./);
  assert.doesNotMatch(words(U.peak(S, actions())), /Now: |Next: /);
  assert.equal(all(U.peak(S, actions()).main, "svg.readybar").length, 0, "no bar for the whole");
  // rc.6: Keys shows the step and its own bar, the steps counted in words
  assert.match(words(P.keys(S, actions(), "")), /Getting ready to sign \d of 7 steps done/);
  // after the first signature, Keys has no such view
  const st = status({ today: T, lastSigned: T - 1, grantedFor: "0x7a3f00000000000000000000000000000000c91e" });
  st.keys[0].first_signed_day = T - 1;
  assert.doesNotMatch(words(P.keys(state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions(), "")), /Ready to sign/);
});

// -------------------------------------------------------------- Ethereum in a holder's words (B43)
test("Ethereum: where it reads from, how fresh, behind, no server; the jargon behind How?", () => {
  store.clear();
  const ok = V.ethState(joiner({ age: 780 }));
  assert.equal(ok.title, "Ethereum, checked on this computer");
  // language round 4: what the check gives the holder; the signatures behind How?
  // language round 5: if the servers are Ethereum, what is "Ethereum
  // itself"? And "validators" means this network's own
  // language round 6: no block number ("a number that means nothing"), no stakers
  assert.equal(ok.detail, "It reads Ethereum from 1 public server and checks every answer, so no server can give it a false one. Its newest checked block is about 13 minutes old.");
  assert.match(ok.how, /^This computer checks the signatures on every Ethereum block, so no server can fake one\.$/);
  assert.match(V.ethState(joiner({ cls: "OWN_NODE" })).detail, /^It reads Ethereum from your own Ethereum node/);
  const behind = V.ethState(joiner({ age: 3 * 3600 }));
  assert.equal(behind.state, "now");
  assert.match(behind.detail, /It is about 3 hours behind, at block 26,315,380, and catching up\./);
  const none = V.ethState(joiner({ servers: [{ name: "a", role: "execution", healthy: false, via_tor: true, last_error: "x" }] }));
  assert.match(none.detail, /No Ethereum server answers right now\. It keeps trying others, and you don't need to do anything\./);
  assert.equal(none.blocker, "ethereum");
  // nothing to add for a holder with no server of their own (language round 4)
  assert.equal(none.link, undefined);
  for (const e of [ok, behind, none]) assert.doesNotMatch(`${e.title} ${e.detail}`, /light client|finalized/);
  // Settings › Ethereum: the state and how fresh on the title's line, never
  // the block number (language round 6); the signatures in its one line
  // (14 Nov: "Ethereum on this computer · ✓ Up to date · checked
  // 18 min ago"), and no How?
  assert.match(words(P.settings(joiner({ age: 780 }), actions(), "")), /Ethereum on this computer This computer checks the signatures on every Ethereum block, so no server can fake one\. Up to date · newest block 13 min old Servers/);
  // Behind: the state's own line in the signatures' place.
  assert.match(words(P.settings(joiner({ age: 3 * 3600 }), actions(), "")), /Ethereum on this computer About 3 hours behind, and catching up\. Behind Servers/);
});

// -------------------------------------------------------------- the copy reports
test("no hint of rewards, a token or offline penalties, and nothing on what TDH weighs (B35, B36)", () => {
  store.clear();
  const S = joiner({ history: "NETWORK_AGREED", peers: 8 });
  const welcome = state(status({ today: D1 - 1, history: "NONE", noKey: true }), { grants: [] });
  for (const t of [words(U.peak(S, actions())), words(U.welcome(welcome, actions())), words(P.help(S, actions()))]) {
    assert.doesNotMatch(t, /penalt|slash|rehearsal|network to come|a token|Votes and decisions|weigh TDH|Not in 0\.1/i);
  }
  const peak = words(U.peak(S, actions()));
  // language round 5: offline is never a fault; the one fault lives on the
  // key step, never on this page. Language round 6: in the action slot,
  // where the card stood alone, and it carries on (never "catches up"
  // beside "doesn't sign that day")
  assert.match(peak, /Go to Today Nothing to do\. If this computer is off, it carries on when it's on again\. Being offline is never a fault\./);
  assert.doesNotMatch(peak, /When it's off|catches up/);
  assert.doesNotMatch(peak, /The only fault|at least 30 days/);
  // B133: from when is the headline's
  assert.match(peak, /You're a validator from tomorrow\. This computer's key signs your identity's daily TDH result\./);
});

test("the peak has no You give and You keep cards (B38)", () => {
  store.clear();
  const v = U.peak(joiner({ history: "NETWORK_AGREED", peers: 8 }), actions());
  assert.equal(all(v.main, ".give3").length, 0);
  assert.doesNotMatch(words(v), /You give|You keep|50 GB/);
});

test("no 'nothing else to do' while the holder must act; Tor blocked names bridges (B45)", () => {
  store.clear();
  const S = joiner({ stage: "PEERS", tor: "BLOCKED", peers: 0 });
  const R = V.readiness(S);
  assert.equal(R.blocker, "tor");
  assert.equal(textOf(V.closeLine(S, R)), "Tor is blocked on this network. Add bridges in Settings › Privacy .");
  for (const t of [words(V.today(joiner({ stage: "PEERS", peers: 0, note: "waiting for a peer to serve the history of a STRONG cycle (0 connected)" }), actions()))]) {
    assert.doesNotMatch(t, /Nothing (else )?to do|you can close/i);
  }
});

// -------------------------------------------------------------- How the validator works (B51)
test("Help: a plain title, the agreement levels, the day as P53 times it, no rewards", () => {
  store.clear();
  const S = joiner({ history: "NETWORK_AGREED", peers: 8 });
  const t = words(P.help(S, actions()));
  assert.equal(P.help(S, actions()).title, "Help");
  assert.doesNotMatch(t, /What happens each day, the words this app uses|Ethereum closes the day|rehearsal|no rewards|decentrali/i);
  // the groups, in the order a holder needs them
  const cards = all(P.help(S, actions()).main, "section").filter((x) => x.classList.contains("hp-group")).map((x) => textOf(all(x, "h2")[0]).replace(/ /g, " "));
  assert.deepEqual(cards, ["Getting started", "Daily TDH", "The 6529 chain", "Awards and sending", "Keys and wallets", "Privacy and network", "Problems and alerts", "Glossary"]);
  // the agreement levels and the words, in the glossary
  const g = words(E.topic(S, actions(), "glossary"));
  assert.match(g, /Strong ?More than 2\/3 of the counted TDH signed one result\. The day is agreed\./);
  assert.match(g, /Majority ?More than 1\/2 of the counted TDH signed one result, short of the 2\/3 that makes a day agreed\./);
  assert.match(g, /Weight ?Your identity's TDH from the day before/);
  assert.match(g, /Share ?Each key's part of your identity's weight\./);
  // the day, as P53 times it
  const d = words(E.topic(S, actions(), "day"));
  assert.match(d, /Each day's TDH is taken at 00:00 UTC\. About 15 minutes later, once Ethereum has made that moment final, your validator computes every holder's TDH and signs the TDH result\./);
  assert.match(d, /It computes the day twice, with two programs written separately, and signs only if they agree\./);
  assert.match(d, /Signing closes at 19:00 UTC, and at 19:30 UTC each validator publishes the day's final certificate\./);
  assert.doesNotMatch(d, /often within the first hours|Nothing more can be added|in about a second|same core, so this is a consistency check|Ethereum closes the day/);
});

// -------------------------------------------------------------- where it lives, and its commands (B52)
const onOs = (os) => {
  const S = joiner({ history: "NETWORK_AGREED", peers: 8 });
  const places = { windows: { program: String.raw`C:\Program Files\6529 Validator\validator.exe`, data_dir: String.raw`C:\ProgramData\6529-validator` }, macos: { program: "/Applications/6529 Validator.app/Contents/MacOS/validator", data_dir: "/Library/Application Support/6529-validator" }, linux: { program: "/usr/bin/validator", data_dir: "/var/lib/6529-validator" } }[os];
  S.setup = { ...S.setup, os, device: os === "windows" ? "Desktop PC" : S.setup.device, places };
  return S;
};

// Settings › Advanced: using a terminal, for a system.
const advanced = (S) => textOf(P.advancedCard(S, V.machine(S), "6529"));

test("Settings › Advanced speaks this system's shell; Help says when to use it", () => {
  store.clear();
  // Word for word, on Help and at the top of the commands.
  const line = "The app does everything a holder needs. The terminal is for servers without a screen, in a data center or the cloud, and for people who prefer it.";
  const help = words(E.topic(onOs("windows"), actions(), "start"));
  assert.ok(help.includes(line));
  assert.doesNotMatch(help, /validator status|PowerShell/, "no command on Help's first page");
  const win = advanced(onOs("windows"));
  assert.ok(win.includes(line));
  assert.match(win, /Open PowerShell as Administrator: Start menu, type PowerShell, right-click, Run as administrator\./);
  // The .msi's folder is on the PATH, and these commands find the
  // service's folder by themselves: plain `validator`, no flag.
  assert.ok(win.includes("validator status"), win);
  assert.doesNotMatch(win, /Program Files\\6529 Validator\\validator\.exe|status --data-dir|pause --data-dir/);
  assert.ok(win.includes("validator service stop") && win.includes("validator service start"));
  assert.doesNotMatch(win, /service stop --data-dir/, "service finds its folder by itself");
  // `grant` reads only the folder it is given: it names the service's.
  // PowerShell as Administrator starts in C:\Windows\System32: the file is named in Downloads.
  assert.ok(win.includes(String.raw`validator grant draft --account 0xYOUR_WALLET --key 9f3a2c71 --out "$HOME\Downloads\grant.json" --data-dir C:\ProgramData\6529-validator`), win);
  // A folder the CLI would not find is named; a program off the PATH runs by its path.
  const odd = onOs("windows");
  odd.status.cli_data_dir = String.raw`D:\validator data`;
  odd.setup.places = { ...odd.setup.places, program: String.raw`D:\tools\validator.exe` };
  const w2 = advanced(odd);
  assert.ok(w2.includes(String.raw`& "D:\tools\validator.exe" status --data-dir "D:\validator data"`), w2);
  const mac = advanced(onOs("macos"));
  assert.match(mac, /Open Terminal: Applications › Utilities › Terminal\./);
  assert.ok(mac.includes('validator status --data-dir "/Library/Application Support/6529-validator"'));
  assert.doesNotMatch(mac, /service stop/, "the Mac app's menu stops its own validator");
  const linux = advanced(onOs("linux"));
  assert.ok(linux.includes("sudo -u validator6529 validator status --data-dir /var/lib/6529-validator"));
  assert.ok(linux.includes("sudo validator service stop"));
});

// B57: the .deb's folder is validator6529's alone. A plain `validator grant
// draft` as the holder finds no validator; as the service's account, it may
// not write grant.json into the holder's folder or read sig.txt there. The
// holder's shell saves and reads them (crates/validator/tests/grant_shell.rs,
// packaging/scripts/grant_smoke.sh run these lines).
test("on Linux the grant commands run as the service's account, the files through the holder's shell", () => {
  store.clear();
  const linux = advanced(onOs("linux"));
  const ds = "sudo -u validator6529 validator grant draft --account 0xYOUR_WALLET --key 9f3a2c71 --data-dir /var/lib/6529-validator --out - > grant.json";
  const im = "sudo -u validator6529 validator grant import --account 0xYOUR_WALLET --data-dir /var/lib/6529-validator --signature-file - < sig.txt";
  for (const c of [ds, im]) assert.ok(linux.includes(c), `${c}\n${linux}`);
  assert.match(linux, /sudo -u validator6529 validator grant draft --account 0x[0-9a-fA-F]{40} --revoke --data-dir \/var\/lib\/6529-validator --out - > grant\.json/);
  assert.doesNotMatch(linux, /(^|[^-])validator grant (draft|import)[^\n]*--(out grant\.json|signature-file sig\.txt)/, "no form that fails on a .deb");
  assert.match(linux, /grant\.json and sig\.txt stay in your own folder\. Your shell writes and reads them, because the validator's account can't\./);
  // The AppImage keeps the holder's own folder and runs as the holder: no sudo.
  const own = onOs("linux");
  own.setup.places = { program: "/home/ada/Applications/6529-Validator-0.1.0-x86_64.AppImage", data_dir: "/home/ada/.local/share/6529-validator" };
  const app = advanced(own);
  assert.ok(app.includes("validator grant draft --account 0xYOUR_WALLET --key 9f3a2c71 --out grant.json"), app);
  assert.ok(app.includes("validator status --data-dir /home/ada/.local/share/6529-validator"), app);
  assert.doesNotMatch(app, /sudo -u validator6529/);
  // macOS keeps its own folder, where Terminal starts.
  assert.ok(advanced(onOs("macos")).includes("validator grant import --account 0xYOUR_WALLET --signature-file sig.txt"));
});

// The certificate's check, the same way (rc.5): on the .deb the
// export runs as validator6529 and its files reach the holder's folder as a
// tar archive on standard output; the check against this validator's own
// data reads the certificate on standard input; the plain check runs as the
// holder, with no data folder.
test("on Linux the certificate's files go through the holder's shell too", () => {
  store.clear();
  const S = onOs("linux");
  const day = 20760;
  S.certDay = day;
  const linux = advanced(S);
  for (const c of [
    `sudo -u validator6529 validator cert export ${LIB.isoDate(day)} --data-dir /var/lib/6529-validator --out - | tar -xf -`,
    `validator verify cert certificate-${LIB.isoDate(day)}.ce --roster roster-${LIB.isoDate(day)}.ce --grants grants-${LIB.isoDate(day)}.ce`,
    `sudo -u validator6529 validator verify cert - --full --data-dir /var/lib/6529-validator < certificate-${LIB.isoDate(day)}.ce`,
  ]) assert.ok(linux.includes(c), `${c}\n${linux}`);
  assert.equal(linux.split("cert export").length - 1, 1, "one export, the one above: none into a folder validator6529 may not write");
  assert.match(linux, /tar unpacks the files in your own folder, and your shell hands the certificate back with <\./);
});

// PowerShell as Administrator starts in C:\Windows\System32
// (rc.5): every file the commands write or read is named in Downloads.
test("on Windows the commands write and read their files in Downloads", () => {
  store.clear();
  const S = onOs("windows");
  const day = 20760;
  S.certDay = day;
  const win = advanced(S);
  const dl = (f) => '"$HOME\\Downloads\\' + f + '"';
  for (const c of [
    String.raw`validator grant draft --account 0xYOUR_WALLET --key 9f3a2c71 --out ` + dl("grant.json") + String.raw` --data-dir C:\ProgramData\6529-validator`,
    String.raw`validator grant import --account 0xYOUR_WALLET --signature-file ` + dl("sig.txt") + String.raw` --data-dir C:\ProgramData\6529-validator`,
    `validator cert export ${LIB.isoDate(day)} --out-dir "$HOME\\Downloads"`,
    `validator verify cert ${dl(`certificate-${LIB.isoDate(day)}.ce`)} --roster ${dl(`roster-${LIB.isoDate(day)}.ce`)} --grants ${dl(`grants-${LIB.isoDate(day)}.ce`)}`,
    `validator verify cert ${dl(`certificate-${LIB.isoDate(day)}.ce`)} --full`,
  ]) assert.ok(win.includes(c), `${c}\n${win}`);
  assert.match(win, /--revoke --out "\$HOME\\Downloads\\grant\.json"/);
  assert.doesNotMatch(win, /--out grant\.json|--signature-file sig\.txt|cert export [\d-]+ (?!--out-dir)/);
  // language round 5: no colon join ("in Downloads or in System32?")
  // language round 6: where, without the why
  assert.match(win, /These commands save their files in your Downloads folder\./);
  assert.doesNotMatch(win, /System32/);
  assert.match(win, /The files go in your Downloads folder\./);
});

test("Settings says where the validator lives, and who can open this page", () => {
  store.clear();
  const v = P.settings(onOs("windows"), actions(), "");
  const card = textOf(all(v.main, "#where-it-lives")[0]);
  // a path breaks only after a separator (language round 3)
  assert.match(card.replace(/\\ /g, "\\"), /Program C:\\Program Files\\6529 Validator\\validator\.exe/);
  assert.match(card.replace(/\\ /g, "\\"), /Data folder C:\\ProgramData\\6529-validator It holds the validator key, its signing record and its settings file \(config\.toml\)\. Only the validator's service and administrators can read it\./);
  assert.match(card, /Runs as 6529 Validator service, in the Services app/);
  // stopping and removing on rows of their own, the three kinds of stopping said once (language round 3)
  // language round 4: each kind of stopping with when to choose it, one name for stopping the keys
  // language round 5: Windows starts the service again with the PC
  // (service.rs delayed-auto), so its Stop is until the next restart; the
  // ways to stop said as a choice
  // language round 6: "which one for a holiday?": each way led by when to
  // choose it, and no "for good"
  // rc.18: one short sentence for each way, the Settings path whole
  // (the test DOM's text puts a space where the kept-whole path ends)
  assert.match(card.replace(/ \./g, "."), /Stop and start For a break, press Pause signing in Settings › This computer\. To turn it off, choose Stop the validator service in the 6529 Validator menu by the clock\. It stays off, even after a restart, until you choose Start the validator service\. Uninstall/);
  const stopRow = all(all(v.main, "#where-it-lives")[0], ".setrow").find((r) => textOf(all(r, "b")[0]) === "Stop and start");
  assert.deepEqual(all(stopRow, "span").filter((x) => x.classList.contains("nowrap")).map(textOf), ["Settings › This computer"]);
  // rc.18: Settings' rows, two lines at most, no bold value; ending
  // the keys is Uninstall's and Leave's
  assert.doesNotMatch(card, /To end your keys/);
  for (const r of all(all(v.main, "#where-it-lives")[0], ".setrow")) assert.ok(all(r, "div")[0].children.filter((c) => c.tagName === "SPAN").length <= 2 && all(r, "dd").length === 0, textOf(r));
  assert.doesNotMatch(card, /for good|three ways/);
  assert.doesNotMatch(card, /off completely|Start turns it on again/);
  assert.match(card.replace(/ \./g, "."), /Uninstall Use Settings › Leave › Uninstall\. It stops your keys first, then shows how to remove the app and its folder\./);
  // rc.26: no "never answers on the internet" (access26.test.mjs)
  assert.match(card.replace(/ \./g, "."), /This page It comes from the validator on this computer\. Only this computer can open it, unless you turn on Settings › Access\./);
  assert.doesNotMatch(card, /internet/);
  // On a Mac the app runs as you, in your user folder (crates/app).
  const app = onOs("macos");
  app.setup.places = { ...app.setup.places, data_dir: "/Users/you/Library/Application Support/6529-validator" };
  assert.match(textOf(all(P.settings(app, actions(), "").main, "#where-it-lives")[0]), /It's in your user folder, and Time Machine leaves it out\./);
  // macOS lists the app's background items under its Developer ID's name,
  // so the row names that switch.
  assert.match(textOf(all(P.settings(app, actions(), "").main, "#where-it-lives")[0]), /System Settings › General › Login Items\s*\(Login Items & Extensions on newer macOS\) lists it under Allow in the Background, as 6529 Collection LLC \(the maker of 6529 Validator\)\./);
  // set up in Terminal as a system service: its own account's folder
  assert.match(textOf(all(P.settings(onOs("macos"), actions(), "").main, "#where-it-lives")[0]), /Only the validator's service account and administrators can read it\. Runs as A system service, set up in Terminal/);
  assert.match(textOf(all(P.settings(onOs("linux"), actions(), "").main, "#where-it-lives")[0]), /6529-validator \(systemd\)/);
});

test("History has no line about milestones and streaks (B56)", () => {
  store.clear();
  const t = words(P.history(joiner({ history: "NETWORK_AGREED", peers: 8 }), actions()));
  assert.doesNotMatch(t, /Milestones count days|No streaks to keep|a day off costs nothing/);
});

test("on UTC, a time says UTC once (B42)", async () => {
  const L = await import("../assets/lib.js");
  assert.equal(L.here(D1 * DAY + 19 * 3600 + 1800), "19:30 UTC");
  assert.equal(L.spanHere(D1 * DAY, D1 * DAY + 19 * 3600), "00:00 to 19:00 UTC");
  assert.equal(L.whenHere(D1 * DAY + 900), "Sun 1 Nov, 00:15 UTC");
});

// -------------------------------------------------------------- the machine chip opens This computer (B59)
test("This computer: status, controls and where it lives", () => {
  store.clear();
  const S = joiner({ stage: "ASKING", peers: 2, note: "asking 2 peers for the history of the newest STRONG cycle" });
  const A = actions();
  const v = P.thisMachine(S, A);
  const t = words(v);
  assert.equal(v.title, "This computer");
  // merge, language round 6: Today's headline is the page's, so it shows
  // once (Today's row only where it says something else)
  assert.match(t, /^This computer Mac mini Getting ready to sign\. /);
  assert.doesNotMatch(t, /Today Getting ready to sign|Fetching the network's history/);
  // the roles of 2026-11-01: authorized, so a Signer
  // language round 3: a Signer without the history signs nothing yet
  // language round 6: one state for a key that waits for the history,
  // whatever the node calls it, and its date
  assert.match(t, /Role Getting ready to sign First signature (\w{3} \d+ \w{3}), about /);
  assert.match(t, /Signing Not yet /);
  assert.doesNotMatch(t, /counts from|Signer, getting ready/);
  const fresh = P.thisMachine(state(status({ today: T }), { grants: [] }), A);
  // what the rows mean, in the card's one fold (14 Nov)
  assert.match(words(fresh), /Role Watcher \(not signing yet\)/);
  assert.match(words(fresh), /What these mean Role\. It follows and checks the network but doesn't sign the day's result\./);
  assert.match(words(E.topic(S, actions(), "glossary")), /Bootstrap ?A validator that new validators reach first to find the network\..*Sentry ?A validator with no key that stands in front of a signing validator in a data center.*Signer ?A computer whose key's authorization counts\..*Watcher ?A computer whose key isn't in an authorization that counts yet\./);
  // one version, said once (language round 3)
  assert.match(t, /Version 0\.1\.0, a test release on the main network Where it runs/);
  assert.match(t, /Where it runs Home, through Tor Tor connected\./);
  assert.match(t, /Network Connected to 2 validators/);
  assert.doesNotMatch(t, /different people|run by/);
  // a state, the block in the line under it (language round 3)
  // language round 6: how fresh, never the block number
  assert.match(t, /Ethereum Up to date Checked up to less than a minute ago\./);
  assert.match(t, /Ethereum\. This computer checks the signatures on every Ethereum block, so no server can fake one\./);
  assert.doesNotMatch(t, /26,315,380/);
  assert.match(t, /Key [0-9a-f]{8}/);
  assert.match(t, /Pause signing/);
  assert.ok(all(v.main, "a").some((a) => a.getAttribute("href") === "/leave"));
  assert.equal(all(v.main, "#where-it-lives").length, 1);
  assert.doesNotMatch(t, /Who served your history/, "a node that lists no sources shows no list");
});

// -------------------------------------------------------------- D156: the four roles and who served the history
test("This computer names the role the node gives, and who served its history", async () => {
  store.clear();
  const L = await import("../assets/lib.js");
  const A = actions();
  const role = (r, keys = (k) => k) => {
    const st = status({ today: T });
    st.role = r;
    keys(st.keys[0]);
    return words(P.thisMachine(state(st), A));
  };
  // language round 6: a title and a state, what it means behind its How?
  assert.match(role("SIGNER"), /Role Signer /);
  assert.match(role("SIGNER"), /Role\. A Signer has a key your wallet authorized\. It computes TDH and signs each day\./);
  assert.match(role("SENTRY"), /Role\. It has no key\. It relays for the validator behind it\./);
  assert.match(role("BOOTSTRAP"), /Role\. It has no key\. New validators start from it and take the network's history from it\./);
  assert.match(role("WATCHER"), /Role Watcher \(not signing yet\) /);
  assert.match(role("WATCHER"), /Role\. It follows and checks the network but doesn't sign the day's result\./);
  // Authorized, counting from a later day, the history in: a Watcher
  // until then (B76).
  const later = role("WATCHER", (k) => { k.standing = "AUTHORIZED_LATER"; k.counts_from_day = T + 1; });
  assert.match(later, new RegExp(`Role Watcher until ${L.dayDate(T + 1)} `));
  assert.match(later, /Role\. It follows/);
  assert.doesNotMatch(later, /Role Signer/);

  const st = status({ today: T });
  st.role = "SIGNER";
  st.data.history_sources = [
    { peer_id: "12D3KooWExampleServingPeerNumberOne", location: "Tor, location unknown", role: "SIGNER", accounts: ["0x5eed0000000000000000000000000000000000ab"] },
    { peer_id: "12D3KooWExampleServingPeerNumberTwo", location: "192.0.0.0/16", role: "RELAY", accounts: [] },
  ];
  st.data.history_sources_note = "History from 2 machines (Tor, 192.0.0.0/16): account 0x5eed…00ab runs 1 of them, and 1 named no account.";
  const t = words(P.thisMachine(state(st), A));
  // checked against the checkpoint, never "matched" a newer history (D156); where each is, without fear
  // language round 4: validators, a record 6529 signed, an unnamed account allowed, your own the same way
  // language round 5: no account named only without a key (node
  // inbound.rs), never "allowed"; what any connected validator sees
  // language round 6: why each shows its account ("why am I shown a
  // stranger's account?"); what connected validators see of this one is
  // the status card's How?, and whose address, said
  // rc.8: "this is a bit odd language"
  assert.match(t, /Who sent this computer the history 2 computers sent it\. This computer checked it against the agreed day 6529 signed, so neither could change it\./);
  assert.match(t, /A validator · through Tor · 0x5eed…00ab A computer · at a public address This computer reached the one at a public address through Tor, so it didn't see where this computer is\./);
  assert.doesNotMatch(t, /names no account|authorized key/, "no closing line on accounts (rc.8)");
  assert.match(t, /Where it runs Home, through Tor Tor connected\./);
  assert.match(t, /Where it runs\. Validators this computer connects to can tell which identity it signs for and when it's on\. Through Tor, none can see where it is\./);
  assert.equal(all(P.thisMachine(state(st), A).main, "details.servedcard").length, 1, "a closed fold under the status");
  assert.doesNotMatch(t, /which is allowed|Machine \d/);

  assert.doesNotMatch(t, /x\.x|checkpoint that comes with this release/);
  assert.doesNotMatch(t, /for the reason above|built into this release/);
  assert.doesNotMatch(t, /12D3KooW|192\.0\.0\.0\/16/, "IDs and prefixes stay out of the words");
});

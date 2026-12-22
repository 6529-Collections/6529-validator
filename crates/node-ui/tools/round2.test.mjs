// Polish round 2: every finding fixed in the page, as a
// test of what the holder reads (tools/fixtures.mjs, tools/dom.mjs).
//
//   node --test crates/node-ui/tools/

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, PUB, KEY_ID, root, cert, outcome, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const E = await import("../assets/explain.js");
const U = await import("../assets/setup.js");
const G = await import("../assets/grant.js");

const D1 = V.MAINNET_FIRST_DAY; // Sun 1 Nov, the network's day one
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
const signedIn = (day, o = {}) => rec(day, o.state || "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: day * DAY + 900 })], cert: cert(day, { final: true, acc: o.acc ?? 5, signed: o.acc ?? 5 }) });
const devnet = (S, first) => { S.network.first_day = first; return S; };
// every element matching sel in a node or a list of nodes
const allIn = (x, sel) => [x].flat(Infinity).filter(Boolean).flatMap((n) => [...(n.matches && n.matches(sel) ? [n] : []), ...all(n, sel)]);

// -------------------------------------------------------------- the network's day one is the release's, never a node's own first
test("a late joiner's first certificate is its own, never 'the network's first'", () => {
  store.clear();
  const day = D1 + 3;
  const r = signedIn(day);
  const S = state(status({ today: day, grantedFor: ACCOUNT, lastSigned: day, now: day * DAY + 20 * 3600, cycles: [r] }), { grants: [grant({ from: day, state: "EFFECTIVE" })], recent: [r.certificate] });
  assert.equal(V.momentDay(S), day);
  const t = words(V.firstCertificate(S, actions(), day));
  assert.match(t, /Your first certificate/);
  assert.doesNotMatch(t, /The network's first certificate/);
  assert.doesNotMatch(t, /Day one of the network/);
  // History and Network call it the same
  assert.doesNotMatch(words(P.history(S, actions())), /network's first certificate/);
  const n = words(P.network(S, actions()));
  assert.doesNotMatch(n, /Day one: 5 identities/);
  assert.doesNotMatch(n, new RegExp(`(Day one|The network's first day)(,| ·) ${L.dayDate(day)}`));
});

test("day one's certificate is the network's first, everywhere it is shown", () => {
  store.clear();
  const r = signedIn(D1);
  const S = state(status({ today: D1, grantedFor: ACCOUNT, lastSigned: D1, now: D1 * DAY + 20 * 3600, cycles: [r] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })], recent: [r.certificate] });
  assert.match(words(V.firstCertificate(S, actions(), D1)), /On day one of the network, 5 identities signed the same result, and yours is one of them\./);
  const c = words(V.certificate(S, actions(), D1, 1));
  assert.match(c, /The network's first certificate · Sun 1 Nov 2026/);
  // round 6: the founding line is part of the statement
  assert.match(words(V.card(S, actions(), D1)), /I helped check everyone's TDH on 6529 on the network's first day, one of 5 identities\./);
  assert.match(words(P.history(S, actions())), /The network's first certificate, and yours/);
  // (rc.18: its figures in the health tiles under the headline)
  assert.match(words(P.network(S, actions())), /Day one is agreed\. .*Identities 5 First day/);
});

test("on a test network day one is its genesis's first day", () => {
  store.clear();
  const g1 = 20745, day = g1 + 2;
  const r = signedIn(day);
  const st = status({ today: day, devnet: true, grantedFor: ACCOUNT, lastSigned: day, now: day * DAY + 20 * 3600, cycles: [r] });
  const S = devnet(state(st, { grants: [grant({ from: day, state: "EFFECTIVE" })], recent: [r.certificate] }), g1);
  assert.equal(V.networkFirstDay(S), g1);
  assert.doesNotMatch(words(V.firstCertificate(S, actions(), day)), /The network's first certificate/);
  const S2 = devnet(state(st, {}), null);
  assert.equal(V.networkFirstDay(S2), null, "unknown: nothing is called day one");
});

// NetworkView.first_day_exact: on mainnet the node's own
// first day only when it is sure; a joiner's earliest certificate is not.
test("on mainnet day one is the node's own answer only when it is exact", () => {
  store.clear();
  const S = state(status({ today: D1 + 3 }), {});
  S.network.first_day = D1 + 1;
  S.network.first_day_exact = true;
  assert.equal(V.networkFirstDay(S), D1 + 1);
  S.network.first_day_exact = false;
  assert.equal(V.networkFirstDay(S), D1, "a joiner's first certificate is not day one: the release's day is");
  delete S.network.first_day;
  assert.equal(V.networkFirstDay(S), D1);
});

// -------------------------------------------------------------- a node that has heard nothing while the network runs
test("a node at one peer days after day one says it waits for a second validator", () => {
  store.clear();
  const day = D1 + 3;
  const st = status({ today: day, history: "NONE", peers: 1, note: "waiting for two peers to serve the history of a STRONG cycle (1 connected)", progress: null, cycles: [rec(day, "CLOSED", { waiting: "WAITING_HISTORY" })] });
  const S = state(st, { grants: [grant({ from: day + 1 })] });
  assert.equal(V.derive(S).state, "joining");
  const v = V.today(S, actions());
  const t = words(v);
  assert.match(t, /Waiting for a second validator\./);
  // language round 5: "did I install a development build?"
  // language round 6 (lean): the 20-word lede
  assert.match(t, /This test build needs two validators to send the same history\. This computer has one so far\./);
  assert.match(t, /Add a validator's address/);
  assert.doesNotMatch(t, /being signed/);
  assert.doesNotMatch(t, /Ready to go/);
  assert.doesNotMatch(t, new RegExp(`${L.dayDate(D1)} · today`));
  // round 5: a node getting ready says so, never a calm "Waiting" (round 5)
  assert.equal(v.top.status, "busy");
});

// D156: sources aren't counted. A node with the release's checkpoint needs
// one validator; who runs it is never said (B76).
test("a node alone with the release's checkpoint needs one validator, and nobody is counted by who runs it", () => {
  store.clear();
  const day = D1 + 3;
  const note = "waiting for a peer to serve the history of a STRONG cycle (0 connected). If this lasts, add the address of another validator, in Settings › Peers or with validator peers add";
  const st = status({ today: day, history: "NONE", peers: 0, note, progress: null, cycles: [rec(day, "CLOSED", { waiting: "WAITING_HISTORY" })] });
  const S = state(st, { grants: [grant({ from: day + 1 })] });
  assert.equal(V.joinBlocker(S), "nopeers");
  assert.equal(V.derive(S).state, "joining");
  const v = V.today(S, actions());
  const t = words(v);
  assert.match(t, /Looking for other validators\./);
  assert.match(t, /This computer needs one other validator to download the network's history\./);
  assert.doesNotMatch(t, /someone else runs|different people|run by one person|operator/);
  assert.doesNotMatch(t, /Nothing else to do|you can close/i);
  assert.doesNotMatch(t, /P53|bootstrap/);
  // asking the validators it has: nothing for the holder to do
  const st2 = status({ today: day, history: "NONE", peers: 3, note: "asking 3 peers for the history of the newest STRONG cycle", progress: null, cycles: [rec(day, "CLOSED", { waiting: "WAITING_HISTORY" })] });
  const t2 = words(V.today(state(st2, { grants: [grant({ from: day + 1 })] }), actions()));
  // language round 6 (lean): this computer's state, and nothing to do
  assert.match(t2, /Getting ready to sign\./);
  assert.doesNotMatch(t2, /Add a peer in Settings/);
  assert.match(t2, /Nothing to do\. If it's off, it carries on when it's on again\./);
});

test("a node with no peer days after day one says so, and links to Settings › Peers", () => {
  store.clear();
  const day = D1 + 3;
  // ten minutes alone: the node raises NO_PEERS, and the card says what to do
  const alerts = [{ id: 1, code: "NO_PEERS", severity: "INFO", cycle_day: null, message: "", raised_unix: day * DAY, acknowledged: false }];
  const S = state(status({ today: day, history: "NONE", peers: 0, alerts, cycles: [rec(day, "OPEN")] }), { grants: [grant({ from: day + 1 })] });
  assert.equal(V.derive(S).state, "joining");
  const v = V.today(S, actions());
  assert.match(words(v), /Looking for other validators\./);
  // round 3: the checklist row links the add-peer form itself
  assert.ok(all(v.main, "a").some((a) => a.getAttribute("href") === "/settings#add-peer"), "Add a peer opens the form on Settings › Peers");
  assert.match(words(v), /Settings › Peers/);
  assert.doesNotMatch(words(v), /validator id/);
});

test("before day one's window, release night waits; it never says 'being signed'", () => {
  store.clear();
  const R0 = D1 - 1;
  const S = state(status({ today: R0, history: "NONE", now: R0 * DAY + 23 * 3600, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })] });
  const t = words(V.today(S, actions()));
  assert.match(t, /Waiting for the network's first day\./);
  assert.doesNotMatch(t, /being signed/);
  // the same on a test network whose genesis day is tomorrow
  const S2 = devnet(state(status({ today: R0, devnet: true, history: "NONE", cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })] }), D1);
  assert.match(words(V.today(S2, actions())), /Waiting for the network's first day\./);
});

test("release night on a test network: practice words, no own-node card, no 6529.io run", () => {
  store.clear();
  const R0 = D1 - 1;
  const S = devnet(state(status({ today: R0, devnet: true, history: "NONE", cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })] }), D1);
  const t = words(V.today(S, actions()));
  assert.match(t, /Practice history/);
  assert.doesNotMatch(t, /Have your own Ethereum node/);
  // round 5: plain words, no "practice run against program B"
  // language round 4: never "a bug in one shows up"
  // language round 6 (lean): a step ahead says itself in its How?
  // 14 Nov: a How? only on the step under way; the waiting ones are
  // their name and state
  assert.match(t, /Download the history Rebuild and match Authorization Done/);
  assert.doesNotMatch(t, /against 6529\.io|and 6529\.io/);
  assert.doesNotMatch(t, /Ethereum, checked here/);
  assert.doesNotMatch(t, /2,113,960,865/);
});

// -------------------------------------------------------------- counts only where the node can know them
test("with no peer the page claims no count; before weights it counts keys, not accounts", () => {
  store.clear();
  const R0 = D1 - 1;
  const lone = state(status({ today: R0, history: "NONE", peers: 0, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })], nextKeys: 1, nextAccounts: 1, lastGrant: { effective_from_day: D1, version: 1, at: R0 * DAY + 3600 } });
  const today = words(V.today(lone, actions()));
  // B40: with no peer the meter says it is connecting, and why
  assert.match(today, /Connecting to the network Looking for other validators/);
  assert.doesNotMatch(today, /: 1, from 1 identity/);
  const peak = words(U.peak(lone, actions()));
  // round 3: said quietly under the next steps, never as the bold line
  // language round 6: shorter, the moment's line stays the bold one
  assert.match(peak, /Your authorization goes out by itself once this computer connects, usually within minutes\./);
  assert.doesNotMatch(peak, /Signed\. Sending it as soon as/);
  assert.doesNotMatch(peak, /One of the first 1 identity/);
  assert.doesNotMatch(peak, /1 keys/);
  const heard = state(status({ today: R0, history: "NONE", peers: 4, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })], nextKeys: 7, nextAccounts: 9 });
  const t2 = words(V.today(heard, actions()));
  // round 3: before weights the node counts every key sent to it, so the
  // page says "sent", never "authorized"
  // B40: before day one the meter says when it starts, and counts nothing
  assert.match(t2, /Not started/);
  assert.doesNotMatch(t2, /authorized for day one/);
  assert.doesNotMatch(t2, /from 9 identities/);
});

test("the wallet step counts accounts only from a node with weights", () => {
  store.clear();
  const R0 = D1 - 1;
  const S = state(status({ today: R0, history: "NONE", cycles: [rec(R0, "OPEN")], pending: ["GRANT"] }), { nextAccounts: 3 });
  S.path = "/setup/authorize";
  assert.doesNotMatch(words({ main: U.authorize(S, actions()).main }), /joins the 3 identities/);
});

// -------------------------------------------------------------- the peak
test("the peak's next steps run in time order, and its stamp is one instant", () => {
  store.clear();
  const R0 = D1 - 1;
  // a founder holding the history: it signs day one, then the certificate is final
  const S = state(status({ today: R0, history: "FULL_CHECK", peers: 4, now: R0 * DAY + 21 * 3600, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })], lastGrant: { effective_from_day: D1, version: 1, at: R0 * DAY + 21 * 3600 } });
  const t = words(U.peak(S, actions()));
  const sig = t.indexOf("Its first signature"), fin = t.indexOf("First certificate");
  assert.ok(sig > 0 && fin > 0 && sig < fin, "the signature comes before the certificate it is in");
  assert.match(t, /It is the network's first certificate, and your signature is in it\./);
  // B91: by its relation to today, so the screen's dates read together
  assert.match(t, new RegExp(`Authorized Today, ${L.here(R0 * DAY + 21 * 3600).replace(/[()]/g, "\\$&")}`));
  // reloaded without the browser's note of the time: the mark alone, no
  // second date beside the first signature's (language round 5)
  store.clear();
  const S2 = state(status({ today: R0, history: "NONE", peers: 4, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })] });
  assert.match(words(U.peak(S2, actions())), /Authorized You're a validator\./);
  assert.doesNotMatch(words(U.peak(S2, actions())), /counts from/i);
});

test("a later peak is the later one, and says when in this machine's words", () => {
  store.clear();
  const day = D1 + 5;
  const S = state(status({ today: day, history: "NETWORK_AGREED", peers: 4, now: day * DAY + 15 * 3600, cycles: [rec(day, "OPEN"), signedIn(day - 1)] }), { grants: [grant({ from: day + 1 })] });
  const P0 = U.peakPlan(S);
  assert.equal(P0.later, true);
  const t = words(U.peak(S, actions()));
  // B133: from when is the headline's
  assert.match(t, /You're a validator from tomorrow\. (\d+ identities known here signed in the past week\.( So far [^ ]+ of their TDH has signed today\.| Yours is one of \d+ identities known here for [^.]+\.)? )?This computer's key signs your identity's daily TDH result\./);
  // language round 6: "You don't need to do anything" is the action slot's
  // (nothingToDo), so the timeline starts at the first signature
  assert.match(t, /Nothing to do\./);
  assert.equal(U.peakNext(S, P0, V.machine(S))[0][0], "Now", "15:00 here is not 'Tonight'");
  assert.doesNotMatch(t, /Tonight/);
  assert.doesNotMatch(t, /network's first day/);
});

// -------------------------------------------------------------- right after the peak
test("authorized for tomorrow: the seat, the time of the first signature, nothing to replace", () => {
  store.clear();
  const day = D1 + 5;
  const st = status({ today: day, cycles: [rec(day, "NOT_SIGNED", { computed: true, keys: [outcome({ outcome: "NOT_SIGNED", reason: "BEFORE_GRANT" })], cert: cert(day, { acc: 3 }) }), signedIn(day - 1)] });
  st.keys[0].standing = "AUTHORIZED_LATER";
  st.keys[0].counts_from_day = day + 1;
  const S = state(st, { grants: [grant({ from: day + 1 })] });
  assert.equal(V.derive(S).state, "authorized");
  const t = words(V.today(S, actions()));
  assert.match(t, /Authorized\. It starts signing tomorrow, [A-Z][a-z]{2} \d+ Nov\./, "B133: one statement after authorizing");
  // round 5: one date for the authorization on the screen; round 6: the day in the lede, not a third in the eyebrow
  assert.match(t, /Authorized/);
  // B92: why that day, and when; B133: the day in the headline, the time in the lede
  assert.match(t, new RegExp(`It starts signing tomorrow, ${L.dayDate(day + 1)}\\. Its first signature is at about ${L.here((day + 1) * DAY + 900).replace(/[()]/g, "\\$&")}\\.`));
  assert.doesNotMatch(t, /isn't in your authorization/);
  assert.doesNotMatch(t, /Replace this key/);
});

// -------------------------------------------------------------- an ordinary day
test("paused after today's signature: today's real state, a Paused pill, never 'No vote today'", () => {
  store.clear();
  const day = D1 + 5;
  const st = status({ today: day, grantedFor: ACCOUNT, lastSigned: day, now: day * DAY + 20 * 3600, cycles: [signedIn(day)] });
  st.signing_paused = true;
  const S = state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  const d = V.derive(S);
  assert.equal(d.state, "final");
  const v = V.today(S, actions());
  assert.equal(v.top.status, "paused");
  assert.match(words(v), /Signing is paused from tomorrow\./);
  assert.doesNotMatch(words(v), /No vote today/);
  // paused before signing: the paused state, with its own pill
  const st2 = status({ today: day, cycles: [rec(day, "CLOSED", {})] });
  st2.signing_paused = true;
  const v2 = V.today(state(st2, { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions());
  assert.equal(v2.top.status, "paused");
});

test("the morning after a day off never calls the day before it 'yesterday'", () => {
  store.clear();
  const day = D1 + 6;
  // day - 1 was off (no record of it here), day - 2 is the last final
  const S = state(status({ today: day, grantedFor: ACCOUNT, now: day * DAY + 240, cycles: [rec(day, "OPEN"), signedIn(day - 2)] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  const t = words(V.today(S, actions()));
  assert.doesNotMatch(t, /yesterday's certificate/i);
  assert.match(t, /See the last certificate/);
  // when it was yesterday, it says so
  const S2 = state(status({ today: day, grantedFor: ACCOUNT, now: day * DAY + 240, cycles: [rec(day, "OPEN"), signedIn(day - 1)] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  assert.match(words(V.today(S2, actions())), /See yesterday's certificate/);
});

test("sent is a short headline; the open window says 'so far' once", () => {
  store.clear();
  const day = D1 + 5;
  const sent = rec(day, "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED", published: day * DAY + 1800 })], cert: cert(day, { acc: 3, sw: 50 }) });
  const v = V.today(state(status({ today: day, grantedFor: ACCOUNT, lastSigned: day, cycles: [sent] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions());
  assert.equal(textOf(all(v.main, "h1")[0]), "This computer's signature is sent.");
  const win = rec(day, "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: day * DAY + 1800 })], cert: cert(day, { acc: 4, sw: 80 }) });
  const t = words(V.today(state(status({ today: day, grantedFor: ACCOUNT, lastSigned: day, cycles: [win] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions()));
  assert.equal((t.match(/so far/g) || []).length, 1, "once, in the lede");
  assert.doesNotMatch(t, /So far today, as this validator sees it · more than two-thirds, so far/);
});

test("the machine's lines follow the network and Tor's real reach", () => {
  store.clear();
  const day = D1 + 5;
  // a test network reads a recording, whatever its history mode says
  const t1 = V.machineLines(state(status({ today: day, devnet: true, history: "NETWORK_AGREED", cycles: [signedIn(day)] }))).map((x) => x[2]).join(" ");
  assert.match(t1, /Reads a recorded test history instead of Ethereum/);
  // Tor for peers only: Ethereum servers see the address
  const st = status({ today: day, cycles: [signedIn(day)] });
  st.tor.ethereum = false;
  const t2 = V.machineLines(state(st)).map((x) => x[2]).join(" ");
  assert.match(t2, /Ethereum servers see this computer's address/);
  assert.doesNotMatch(t2, /servers don't see where it is/);
});

test("a data center reads 'Direct, and checking'; a home with Tor off never reads 'All good'", () => {
  store.clear();
  const day = D1 + 5;
  const rack = state(status({ today: day, mode: "rack", grantedFor: ACCOUNT, lastSigned: day, now: day * DAY + 20 * 3600, cycles: [signedIn(day)] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  const v = V.today(rack, actions());
  // lean (docs/ui-words.md): Today shows the day; the top bar's pill and machine chip
  // show the machine, so a data center's connection is This computer's to say
  assert.equal(v.top.status, "ok");
  assert.doesNotMatch(words(v), /Not private/);
  const st = status({ today: day, grantedFor: ACCOUNT, lastSigned: day, now: day * DAY + 20 * 3600, cycles: [signedIn(day)] });
  st.tor.enabled = false; st.tor.state = "OFF";
  const v2 = V.today(state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions());
  assert.equal(v2.top.status, "toroff");
  // lean (docs/ui-words.md): the rose Tor banner (app.js) says it on every screen
  assert.match(V.machineLines(state(st)).map((x) => x[2]).join(" "), /Tor|private/i);
});

test("the update strip is one sentence with an Update button", () => {
  store.clear();
  const day = V.FORK_DAY - 10;
  const today = (u) => {
    const st = status({ today: day, grantedFor: ACCOUNT, lastSigned: day, now: day * DAY + 20 * 3600, cycles: [signedIn(day)] });
    if (u) st.update = u;
    return V.today(state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions());
  };
  // rc.25: the release's own horizon, ten days away, is no strip.
  const none = today(null);
  assert.equal(none.banner ? textOf(none.banner) : "", "");
  // The release list's deadline for this version, nothing newer out yet.
  const by = L.dayDate(day + 6);
  const v = today({ state: "CURRENT", check: true, current: "0.1.0-rc.5", listed: true, latest: "0.1.0-rc.5", newer: false, download_url: "https://6529.io/validator", files: [], deadline_unix: (day + 6) * DAY, deadline_reason: "0.1.0-rc.5 signs late on the new boundary", unsafe_reason: null });
  const b = textOf(v.banner);
  // round 3: the deadline first, in bold, one sentence
  // language round 3: no next release is out yet, so nothing to install
  assert.match(b, new RegExp(`Install the next release before ${by} ?\\. 0\\.1\\.0-rc\\.5 signs late on the new boundary\\.`));
  assert.doesNotMatch(b, /Ethereum (may )?changes? how it writes/);
  // round 5: a short form for a phone, the deadline bold in both
  assert.equal(all(v.banner, "b").map(textOf).join(), `Install the next release before ${by}.,Install the next release before ${by}.`);
  // nothing to install yet: Details, to Update (language round 1)
  assert.equal(all(v.banner, "a").find((a) => textOf(a) === "Details").getAttribute("href"), "/update");
  assert.doesNotMatch(b, /What to do/);
});

test("excluded shows one rose element: no nav dot beside its banner", () => {
  store.clear();
  const day = D1 + 5;
  const st = status({ today: day, grantedFor: ACCOUNT, cycles: [rec(day, "OPEN")] });
  st.keys[0].excluded_until = day + 30;
  assert.equal(V.today(state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions()).top.noDot, true);
});

test("rc.5 never locks a key: no Locked state and no password form (B76)", () => {
  store.clear();
  // the node API has no keys_locked any more (B76, node-api status.rs)
  const st = status({ today: D1 + 5, cycles: [rec(D1 + 5, "OPEN")] });
  assert.equal("keys_locked" in st, false);
  const v = V.today(state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions());
  assert.notEqual(v.derived.state, "locked");
  assert.equal(all(v.main, "input").length, 0);
  assert.doesNotMatch(words(v), /password|locked/i);
});

// -------------------------------------------------------------- the moment
test("the moment yields to the next day's signature, and the node's 'seen' hides it everywhere", () => {
  store.clear();
  const r = signedIn(D1);
  const next = signedIn(D1 + 1, { state: "SIGNED" });
  const S = state(status({ today: D1 + 1, grantedFor: ACCOUNT, lastSigned: D1 + 1, cycles: [next, r] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })], recent: [r.certificate] });
  assert.equal(V.momentDay(S), null, "signed today: Today shows today");
  const S2 = state(status({ today: D1, grantedFor: ACCOUNT, lastSigned: D1, now: D1 * DAY + 20 * 3600, cycles: [r] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })], recent: [r.certificate] });
  assert.equal(V.momentDay(S2), D1);
  S2.session.moment_seen = D1;
  assert.equal(V.momentDay(S2), null, "seen on another browser");
  // "Go to Today" tells the node
  const seen = [];
  const A = { ...actions(), momentSeen: (d) => seen.push(d) };
  S2.session.moment_seen = null;
  const v = V.firstCertificate(S2, A, D1);
  const go = all(v.main, "button").find((b) => /Go to Today/.test(textOf(b)));
  go.click();
  assert.deepEqual(seen, [D1]);
});

// -------------------------------------------------------------- the certificate and the card
test("Check it yourself names the file it saves and a command that runs as printed", () => {
  store.clear();
  const day = D1 + 5;
  const r = signedIn(day);
  const main = V.certificate(state(status({ today: day, grantedFor: ACCOUNT, cycles: [r] })), actions(), day, 1).main;
  // language round 4: both files folded inside Check it yourself
  const save = all(all(main, "details.checkself")[0], "a").find((a) => /The certificate file/.test(textOf(a)));
  // named by its date (language round 5: "why 20771 on day 14?")
  assert.equal(save.getAttribute("download"), `certificate-${L.isoDate(day)}.ce`);
  // The command, with Copy beside it, is in Settings › Advanced for this day.
  const S2 = state(status({ today: day, grantedFor: ACCOUNT, cycles: [r] }));
  S2.certDay = day;
  const advanced = P.advancedCard(S2, V.machine(S2), "6529");
  assert.match(textOf(advanced), new RegExp(`validator verify cert certificate-${L.isoDate(day)}\\.ce --full`));
  assert.ok(all(advanced, "button").some((b) => /Copy/.test(textOf(b))), "Copy beside the command");
  // 1 Dec: never "counted TDH" on the certificate
  assert.match(textOf(main), /Their TDH of the TDH your validator sees \d/);
  assert.doesNotMatch(textOf(main), /counted TDH/);
  // 1 Dec: the holder's part in one line under the count; the
  // receipt and the second result under "Details"
  assert.match(textOf(main), /This computer signed it for your identity\./);
  assert.match(textOf(main), /Details/);
  assert.doesNotMatch(textOf(main), /The full receipt/);
  // a test network: the data folder, never a genesis.json
  const Sd = state(status({ today: day, devnet: true, grantedFor: ACCOUNT, cycles: [r] }));
  Sd.certDay = day;
  const dv = P.advancedCard(Sd, V.machine(Sd), "6529");
  assert.match(textOf(dv), /--full --data-dir DIR/);
  assert.doesNotMatch(textOf(dv), /genesis\.json/);
});

test("a past day this node holds no certificate for says why", () => {
  store.clear();
  const day = D1 + 5;
  const S = state(status({ today: day, cycles: [rec(day, "OPEN"), signedIn(day - 1)] }));
  const t = textOf(V.certificate(S, actions(), day - 3, 1).main);
  assert.match(t, /holds no certificate for this day/);
  assert.doesNotMatch(t, /01:15 here|20:30/, "no hard-coded times");
});

test("the card keeps the network's name whole, beside the root on one line, and sits at the top", () => {
  store.clear();
  const day = D1 + 5;
  const v = V.card(state(status({ today: day, grantedFor: ACCOUNT, cycles: [signedIn(day)] })), actions(), day);
  // round 3: one mono line, each part unbroken
  // language round 4: no code on a card meant for sharing; the name, with
  // its picture, stands for it
  assert.equal(all(v.main, "p.hash").length, 0);
  assert.doesNotMatch(words(v), /0x[0-9a-f]/);
  assert.equal(all(all(v.main, ".cardpic")[0], "svg").length, 1);
  // the saved image keeps room for the picture over the name
  const m = (t, font) => t.length * Number(/(\d+)px/.exec(font)[1]) * 0.56;
  const base = { name: "Late Quilt", iheld: "I helped check everyone's TDH on 6529.", sentence: "s", root: "0x" + "ab".repeat(32), keys: 5 };
  const withPic = V.cardLayout(m, { ...base, pic: true }), without = V.cardLayout(m, base);
  assert.ok(withPic.lines[0].y - (withPic.top + withPic.size + 40) >= 60 + V.CARD_PIC + 20, "the picture sits between the circle and the name");
  assert.ok(withPic.bottom <= 1350 && without.bottom <= 1350);
  assert.match(words(v), /Signed by my key, one of \d+/);
  assert.doesNotMatch(words(v), /version \d/, "no version code on a picture people post (language round 3)");
  assert.doesNotMatch(words(v), /6529-validator-1|As seen by one validator/, "no network ID on a shareable card");
  assert.equal(all(v.main, ".sheetwrap.top").length, 1);
  assert.equal(all(v.main, ".pair2").length, 1, "two equal buttons");
});

// -------------------------------------------------------------- the network page
test("the Network page reads one day, keeps the days it never held, and follows finality", () => {
  store.clear();
  const day = D1 + 5;
  const recs = [rec(day, "OPEN"), signedIn(day - 1), signedIn(day - 3)];
  const S = state(status({ today: day, grantedFor: ACCOUNT, cycles: recs }), { recent: [recs[1].certificate, recs[2].certificate] });
  const v = P.network(S, actions());
  const t = words(v);
  assert.doesNotMatch(t, /accounts on today's roster/);
  // round 3: one unit in the row; keys stay on the certificate
  assert.doesNotMatch(t, /keys on that day's roster/);
  assert.match(t, /\d identities Agreed/);
  assert.match(t, /doesn't have (day one's|this day's) certificate/);
  assert.match(t, /The network's first day, Sun 1 Nov/);
  assert.equal(v.top.status, undefined, "the pill follows the node, not the page");
  // round 5: the cap only where it differs, as a tag on that day
  assert.doesNotMatch(t, /19\.99%/);
  assert.doesNotMatch(t, /cap off/);
  // a certificate past its final time is final, whatever the flag says yet
  const late = cert(day - 1, { acc: 5 });
  const S2 = state(status({ today: day - 1, now: (day - 1) * DAY + 19 * 3600 + 1800 + 240, cycles: [rec(day - 1, "SIGNED", { computed: true, cert: late })] }), { recent: [] });
  assert.match(words(P.network(S2, actions())), new RegExp(`${L.dayDate(day - 1)} is agreed\\.`));
});

test("a late joiner's Network page never calls today 'the first day'", () => {
  store.clear();
  const day = D1 + 3;
  const S = state(status({ today: day, history: "NONE", cycles: [rec(day, "CLOSED", { waiting: "WAITING_HISTORY", cert: cert(day, { acc: 3 }) })] }), { recent: [] });
  const t = words(P.network(S, actions()));
  assert.doesNotMatch(t, /The first day/);
  assert.match(t, new RegExp(`${L.dayDate(day)} is agreed\\.`));
});

test("the last days list no day ahead", () => {
  store.clear();
  // B46: one row per day, from day one; none for a day still ahead
  const main = (() => { const S = state(status({ today: D1, grantedFor: ACCOUNT, cycles: [signedIn(D1)] }), { recent: [signedIn(D1).certificate] }); return P.network(S, actions()).main; })();
  const rows = all(all(main, "table.daystable")[0], "tr").slice(1);
  assert.equal(rows.length, 1, "day one only");
  // the accounts first, so growth reads as growth (language round 3)
  // language round 5: agreed or not, the level on the certificate
  assert.match(textOf(rows[0]), /The network's first day, Sun 1 Nov 5 identities Agreed 80.0%/);
});

// -------------------------------------------------------------- the wallet step
test("an account this node can't check yet is said neutrally, in the card, never in rose above the button", () => {
  store.clear();
  const R0 = D1 - 1;
  const S = state(status({ today: R0, history: "NONE", cycles: [rec(R0, "OPEN")], pending: ["GRANT"] }));
  S.gf = { phase: "review", account: ACCOUNT, acct: null, verdict: "unknown", wallet: { info: { name: "MetaMask", uuid: "w0" } }, draft: { typed: { message: { keys: [{ pubkey: PUB, share: "1" }], authVersion: "1", refBlockNumber: "1" } }, text: "{}", digest: "0x00", problems: [] } };
  const t = words({ main: G.grantBody(S, actions(), { variant: "setup" }).main }) + " " + textOf(G.grantBody(S, actions(), { variant: "setup" }).side);
  assert.doesNotMatch(t, /can't check the account yet/);
  assert.match(t, /Can't check this wallet yet/);
  // language round 5: no word of networks, which the wallet never asks
  // about (the domain has no chainId)
  assert.doesNotMatch(t, /switch networks/);
});

test("once signed, the receipt replaces the request", () => {
  store.clear();
  const S = state(status({ today: D1 + 5, cycles: [rec(D1 + 5, "OPEN")] }));
  S.gf = { phase: "done", account: ACCOUNT, reply: { effective_from_day: D1 + 6 }, draft: { typed: { message: { authVersion: "2", keys: [{ pubkey: PUB, share: "1" }] } } } };
  S.lastGrant = { version: 2 };
  const side = textOf(G.grantBody(S, actions(), {}).side);
  assert.doesNotMatch(side, /Signature request/);
  assert.match(side, /Authorization #2/);
  assert.match(side, /9f3a2c71/);
  assert.match(side, new RegExp(L.dayDate(D1 + 6)));
});

test("no wallet here: the message saves from this page, and the link comes from a button", () => {
  store.clear();
  const S = state(status({ today: D1 + 5, cycles: [rec(D1 + 5, "OPEN")] }));
  // rc.6: the other ways are on the step itself, no page of their own
  S.gf = { phase: "connect" };
  const b = G.grantBody(S, actions(), { variant: "setup" });
  // beside the wallets, in the side column
  const ways = b.side.find((x) => x && x.classList && x.classList.contains("wayscard"));
  const t = textOf(ways);
  assert.match(t, /Save the message/);
  // with no wallet here the link is the page's own card (UI-04), as the
  // step's sign-in link with its Copy (B131)
  assert.match(textOf(b.main), /Open this step where your wallet is, with a one-time link\. Link for this computer Link for another device Each link is private and works once, within 5 minutes\./);
  assert.ok(allIn(ways, "input").length >= 2, "the address and the signature are typed here");
});

test("before a wallet is chosen, the preview's header shows no wallet's brand", () => {
  store.clear();
  const S = state(status({ today: D1 + 5, cycles: [rec(D1 + 5, "OPEN")] }));
  S.gf = { phase: "connect" };
  // the preview is the promise card's third fold now (14 Nov)
  const body = G.grantBody(S, actions(), { variant: "setup" }).main;
  assert.equal(allIn(body, ".wl.mm").length, 0);
  assert.equal(allIn(body, ".wl.none").length, 1);
});

// -------------------------------------------------------------- Keys, History, Settings, Update, Leave, Help
test("Keys: Stop beside Replace, and both the counting day and the first signature", () => {
  store.clear();
  const day = D1 + 6;
  const st = status({ today: day, grantedFor: ACCOUNT, lastSigned: day - 1, cycles: [rec(day, "OPEN"), signedIn(day - 1), signedIn(day - 2)] });
  st.keys[0].standing = "AUTHORIZED";
  st.keys[0].counts_from_day = D1 + 1;
  const t = words(P.keys(state(st, { grants: [grant({ from: D1 + 1, state: "EFFECTIVE" })] }), actions(), ""));
  assert.match(t, /Replace/);
  assert.match(t, /\bStop\b/);
  // round 5: two facts, the first signature and the days signed
  // within a week the seven markers say the days; the row says since when
  assert.match(t, new RegExp(`Signing since ${L.dayDate(day - 2)} Rename`));
  assert.match(t, /2 of the last 2 days signed/);
});

test("History: the card is a link, held back isn't a missed day, alerts say no terminal", () => {
  store.clear();
  const day = D1 + 6;
  const held = rec(day - 1, "NOT_SIGNED", { computed: true, keys: [outcome({ outcome: "NOT_SIGNED", reason: "DUAL_RUN_MISMATCH" })], cert: cert(day - 1, { final: true }) });
  const S = state(status({ today: day, grantedFor: ACCOUNT, lastSigned: day - 2, cycles: [rec(day, "OPEN"), held, signedIn(day - 2)] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  const v = P.history(S, actions());
  const t = words(v);
  // round 5: the whole row is the link, never a pill
  assert.ok(all(v.main, "a.drow").some((a) => a.getAttribute("href") === `/card/${day - 2}`), "the first certificate's row opens the card");
  assert.ok(!all(v.main, "a.btn").some((a) => /card/.test(a.getAttribute("href") || "")), "not a pill");
  assert.match(t, /Days held back 1/);
  assert.doesNotMatch(t, /Days not signed/, "missed days stay on the calendar (language round 2)");
  // language round 6: "Its two programs disagreed, so it didn't sign"
  assert.match(t, /Held back Its two TDH programs disagreed\./);
  assert.doesNotMatch(t, /in a terminal with validator status/);
});

test("Settings: an Appearance section, plain words for Python and Tor, no config file", () => {
  store.clear();
  const st = status({ today: D1 + 5, cycles: [rec(D1 + 5, "OPEN")] });
  const S = state(st, { setup: { detected_mode: "home", reason: "", os: "windows", device: null, headless: false, cores: 8, ram_gb: null, disk_free_gb: null, tier: null, continent_guess: "EUROPE", own_node_found: false, key_password: false, forget_password: false, configurable: ["tor_enabled"], settings: { tor_enabled: false, tor_ethereum: true, bridges: 0, servers: [] } } });
  const v = P.settings(S, actions(), "");
  const t = words(v);
  assert.ok(all(v.main, "#appearance").length === 1);
  assert.match(textOf(all(v.main, "#appearance")[0]), /Motion/);
  assert.doesNotMatch(textOf(all(v.main, "#power-and-password")[0]), /Motion|Light theme/);
  // config.toml only where the card says what the data folder holds
  // (B52)
  assert.doesNotMatch(textOf(all(v.main, ".setmain")[0]).replace(textOf(all(v.main, "#where-it-lives")[0]), ""), /config\.toml/);
  assert.doesNotMatch(t, /\[dual_run\]/);
  assert.match(t, /Off from the next start/);
  // round 5: the Python reference only where this validator can set it up
  assert.ok(!all(v.main, "button[role=switch]").some((b) => b.getAttribute("aria-label") === "A third check in Python"));
});

test("Update and Leave light no nav item, speak whole sentences, and count each certificate once", () => {
  store.clear();
  const day = D1 + 6;
  const S = state(status({ today: day, grantedFor: ACCOUNT, cycles: [rec(day, "OPEN"), signedIn(day - 1), signedIn(day - 2)] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  // the same records in both lists, as the page holds them
  S.cycles = [signedIn(day - 1), signedIn(day - 2)];
  const u = P.update(S, actions());
  assert.equal(u.top.on, "");
  assert.doesNotMatch(words(u), /When it's out: open/);
  assert.match(words(u), /Open the download/);
  const l = P.leave(S, actions(), "");
  assert.equal(l.top.on, "");
  // language round 6: the record on Uninstall only, public, no six years
  assert.doesNotMatch(words(l), /six years|stay in the network's/);
  assert.match(words(P.leave(S, actions(), "uninstall")), /The 2 days this computer signed stay in the network's public record\./);

  // a server is told a server's way
  const rack = state(status({ today: day, mode: "rack", cycles: [rec(day, "OPEN")] }));
  assert.doesNotMatch(words(P.update(rack, actions())), /press Install/);
});

test("Help says how to come back after a restart, in the system's words", () => {
  store.clear();
  const S = state(status({ today: D1 + 5, cycles: [rec(D1 + 5, "OPEN")] }), { setup: { detected_mode: "home", reason: "", os: "windows", headless: false, configurable: [] } });
  assert.match(words(E.topic(S, actions(), "problems")), /open 6529 Validator from the Start menu/);
  assert.match(P.reopenWords({ os: "mac" }), /Applications/);
  assert.match(P.reopenWords({ os: "pi", rack: false }), /validator open --print/);
});

// -------------------------------------------------------------- setup
test("Welcome: no thin tier row, no 'Rack tier', Tor off named as the private connection, 'Set' for a chosen mode", () => {
  store.clear();
  const R0 = D1 - 1;
  const st = status({ today: R0, mode: "rack", noKey: true, cycles: [rec(R0, "OPEN")], pending: ["KEY", "GRANT"] });
  const S = state(st, { setup: { detected_mode: "rack", reason: "Chosen when this validator was set up: a server connection.", os: "windows", device: null, headless: false, cores: 48, ram_gb: null, disk_free_gb: null, tier: "RACK", continent_guess: "EUROPE", own_node_found: false, key_password: false, forget_password: false, configurable: [], settings: null } });
  const v = U.welcome(S, actions());
  const t = words(v);
  assert.doesNotMatch(t, /48 cores/);
  assert.doesNotMatch(t, /Rack tier/);
  // round 3: the reason in the description, never an orphaned "(data center)"
  // language round 6: Tor named in its How? only, and the state's one line
  // 14 Nov: the row's meaning in the card's one fold
  assert.match(t, /Private connection Off Usual in a data center\./);
  assert.match(t, /Private connection\. Other validators and Ethereum servers see this server's address, as they see any server's\./);
  // a data center makes and votes on the chain's blocks
  assert.match(t, /It also makes and votes on blocks of the 6529 chain, earning \$fake6529\./);
  assert.doesNotMatch(t, /\(data center\)/);
  assert.doesNotMatch(t, /Tor: off/);
  assert.match(t, /Set/);
  assert.doesNotMatch(t, /Detected/);
  assert.equal(v.foot.welcome, true, "no lost-computer link on the first screen");
  // with memory known, the row is whole
  S.setup.ram_gb = 64;
  assert.match(words(U.welcome(S, actions())), /48 cores · 64 GB/);
});

test("Welcome at home with Tor off never promises privacy", () => {
  store.clear();
  const R0 = D1 - 1;
  const st = status({ today: R0, noKey: true, cycles: [rec(R0, "OPEN")], pending: ["KEY", "GRANT"] });
  st.tor.enabled = false; st.tor.state = "OFF";
  const t = words(U.welcome(state(st), actions()));
  assert.doesNotMatch(t, /Home internet, so this computer keeps where it is private/);
});

test("the key made: no backup claim off a Mac, no Back, no password card after a random one", () => {
  store.clear();
  const st = status({ today: D1 - 1, cycles: [rec(D1 - 1, "OPEN")], pending: ["GRANT"] });
  const win = state(st, { setup: { detected_mode: "home", reason: "", os: "windows", headless: false, configurable: [] } });
  win.keyMadeWith = "random";
  const v = U.lockKey(win, actions());
  const t = words(v);
  assert.doesNotMatch(t, /Left out of File History/);
  // The traps, said as what is safe and what never to do (B25;
  // language round 5: "your usual backups are fine" beside "never restore
  // it from a backup" read as opposite orders).
  // language round 6: no "clone", and no "start from a disk"
  assert.match(t, /File History and OneDrive leave the validator's folder out\. Restoring from them is safe once the validator on the old computer is off and stays off\. If you copy your whole disk to another drive, don't start the validator from that copy\./);
  assert.ok(!all(v.main, "a").some((a) => textOf(a) === "Back"), "no Back once the key is made");
  assert.doesNotMatch(t, /Forgot the password later/);
  assert.equal(v.title, "Your key");
  const mac = state(st);
  assert.match(words(U.lockKey(mac, actions())), /Time Machine leaves the validator's folder out\. Restoring from Time Machine is safe once the validator on the old computer is off and stays off\. If you copy your whole disk to another drive, don't start the validator from that copy\./);
});

// -------------------------------------------------------------- small parts
test("every command has a Copy button", () => {
  store.clear();
  const el = L.cmdline("Status:", "validator status");
  assert.equal(all(el, "button").length, 1);
  assert.equal(textOf(all(el, "code")[0]), "validator status");
});

test("the fake node counts an authorized-later key from tomorrow", async () => {
  // shots.mjs's peak-later reads this (round 2: it counted from day one)
  const { readFileSync } = await import("node:fs");
  const src = readFileSync(new URL("../src/fake.rs", import.meta.url), "utf8");
  assert.match(src, /counts_from_day: listed\.then_some\(if self\.later\(\) \{ today \+ 1 \}/);
});

test("before day one, Welcome and the key step invite the holder to the first day", () => {
  store.clear();
  const R0 = D1 - 1;
  const st = status({ today: R0, noKey: true, peers: 3, cycles: [rec(R0, "OPEN")], pending: ["KEY", "GRANT"] });
  const w = words(U.welcome(state(st, { nextKeys: 6 }), actions()));
  // round 3: before weights, keys that reached this machine, never "authorized"
  // round 5: the invitation is one label row above the headline
  // round 6: the date in words, with the count (the meter draws weight)
  // language round 5: computers set up, never "an authorization" before
  // the holder knows what one is
  assert.match(w, /The network starts Sun 1 Nov · 6 computers set up so far Use this computer to help run the 6529 network/);
  // the key step: the first signature's day, the one date (language round 5)
  const made = status({ today: R0, cycles: [rec(R0, "OPEN")], pending: ["GRANT"] });
  assert.match(words(U.lockKey(state(made), actions())), /Once your wallet authorizes it, this computer signs each day by itself, from Sun 1 Nov\./);
  const fresh = status({ today: R0, history: "NONE", cycles: [rec(R0, "OPEN")], pending: ["GRANT"] });
  // language round 6: the date alone ("follows" read as on Twitter)
  assert.match(words(U.lockKey(state(fresh), actions())), /Its first signature is Mon 2 Nov or later\./);
  assert.doesNotMatch(words(U.lockKey(state(fresh), actions())), /only follows the network/);
  // after day one, neither
  const later = status({ today: D1 + 4, noKey: true, cycles: [rec(D1 + 4, "OPEN")], pending: ["KEY", "GRANT"] });
  assert.doesNotMatch(words(U.welcome(state(later), actions())), /Day one · |The network's first day/);
});

test("a node holding its own history after day one waits for validators, never 'fetching the history'", () => {
  store.clear();
  const day = D1 + 3;
  const S = state(status({ today: day, history: "FULL_CHECK", peers: 2, cycles: [rec(day, "OPEN")] }), { grants: [grant({ from: D1 })] });
  assert.equal(V.derive(S).state, "joining");
  const t = words(V.today(S, actions()));
  assert.match(t, /Catching up with the network\./);
  assert.match(t, /holds the history itself/);
  assert.doesNotMatch(t, /Fetching the network's history/);
});

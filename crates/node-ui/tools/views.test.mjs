// The page's own logic against made-up node answers (tools/fixtures.mjs),
// in a small DOM (tools/dom.mjs): every fix of polish round 1 that lives in
// the UI, each as a test of what the holder reads.
//
//   node --test crates/node-ui/tools/

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, PUB, KEY_ID, PEER_ID, root, cert, outcome, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const L = await import("../assets/lib.js");
const { hhmm } = L;
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const U = await import("../assets/setup.js");
const G = await import("../assets/grant.js");

const T = 20760; // an example "today"
const words = (view) => textOf([view.banner, view.main].filter(Boolean));

// -------------------------------------------------------------- right after "You're a validator."
test("authorized, counting from tomorrow: set, never 'isn't in your authorization' or Replace", () => {
  store.clear();
  const today = rec(T, "NOT_SIGNED", { computed: true, keys: [outcome({ outcome: "NOT_SIGNED", reason: "NOT_GRANTED" })], cert: cert(T, { acc: 3, sw: 70 }) });
  const st = status({ today: T, cycles: [today, rec(T - 1, "CERTIFIED", { computed: true, cert: cert(T - 1, { final: true }) })], devnet: true });
  const S = state(st, { grants: [grant({ from: T + 1 })] });
  const d = V.derive(S);
  assert.equal(d.state, "authorized");
  const v = V.today(S, actions());
  const t = words(v);
  assert.match(t, /Authorized\. It starts signing tomorrow, [A-Z][a-z]{2} \d+ Nov\. Its first signature is at about 00:15 UTC\./);
  assert.doesNotMatch(t, /isn't in your authorization/);
  assert.doesNotMatch(t, /Replace this key/);
  // B133: the pill says what the headline says, Authorized
  assert.equal(v.top.status, "authorized");
  assert.equal(v.top.pillWord, null);
  assert.ok(all(v.main, "svg").length > 0, "the shield is drawn");
});

test("the node's alert for the day before the grant counts offers nothing to do", () => {
  store.clear();
  const st = status({ today: T, cycles: [rec(T, "NOT_SIGNED", { computed: true, keys: [outcome({ outcome: "NOT_SIGNED", reason: "NOT_GRANTED" })], cert: cert(T) })],
    alerts: [{ id: "NOT_GRANTED:" + T, level: "AL4", code: "NOT_GRANTED", cycle_day: T, message: "key 6A5E.1C0B has no grant for cycle " + T, raised_unix: T * DAY, acknowledged: false }] });
  const S = state(st, { grants: [grant({ from: T + 1 })] });
  const t = words(P.history(S, actions()));
  assert.doesNotMatch(t, /isn't in your authorization/);
  assert.doesNotMatch(t, /\bAuthorize\b(?! )/);
  assert.doesNotMatch(t, /cycle \d/, "no engine text");
  // rc.18: on the day it counts from, in its row
  assert.match(t, new RegExp(`${L.dayDate(T + 1)} Your wallet authorized key \\w+ It signs for your identity from this day\\.`));
});

test("only a newest authorization that drops the key says so", () => {
  store.clear();
  const st = status({ today: T, cycles: [rec(T, "NOT_SIGNED", { computed: true, keys: [outcome({ outcome: "NOT_SIGNED", reason: "NOT_GRANTED" })], cert: cert(T) })] });
  // #1 listed this key; #2 leaves it out
  const S = state(st, { grants: [grant({ version: 1, state: "EFFECTIVE", from: T - 6 }), grant({ version: 2, keys: [["0x" + "11".repeat(32), 1]], state: "EFFECTIVE", from: T - 2 })] });
  assert.equal(V.derive(S).state, "notgranted");
  const t = words(V.today(S, actions()));
  assert.match(t, /no longer in your authorization/);
  assert.doesNotMatch(t, /Replace this key/);
});

// -------------------------------------------------------------- a test network is a modifier
test("on a test network the real state shows under the strip, never 'This is a test network.'", () => {
  store.clear();
  const c = cert(T, { final: true, acc: 5, signed: 5 });
  const st = status({ today: T, devnet: true, history: "REPLAY", lastSigned: T, grantedFor: ACCOUNT, now: T * DAY + 20 * 3600,
    cycles: [rec(T, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: T * DAY + 900 })], cert: c })] });
  const S = state(st, { grants: [grant({ from: T - 3, state: "EFFECTIVE" })], recent: [c] });
  assert.equal(V.derive(S).state, "final");
  const v = V.today(S, actions());
  const t = words(v);
  // language round 4: Today says agreed only; Strong stays on the certificate
  // language round 5: "Final · agreed" was two words for done; lean: the
  // headline says agreed; 1 Dec: one time state in the tag
  assert.match(textOf(all(v.main, ".eyebrow")[0]), /^Today Final$/);
  assert.doesNotMatch(t, /Final · agreed/);
  assert.match(t, new RegExp(`${L.dayDate(T)} is agreed\\.`));
  assert.doesNotMatch(t, /This is a test network\./);
  // round 3: the striped strip says it on every screen; no Practice tag
  assert.equal(all(v.main, ".tag.test").length, 0);
  assert.equal(V.isTest(S), true);
  assert.equal(v.top.status, "ok", "the pill carries the real status");
  assert.equal(all(v.main, ".glance").length, 1, "the glance cards are there");
});

test("the lifecycle never ticks a step that didn't happen", () => {
  store.clear();
  // computing on a test network: closed yes, computed not yet, signed no
  const st = status({ today: T, devnet: true, history: "REPLAY", grantedFor: ACCOUNT, lastSigned: T - 1,
    cycles: [rec(T, "COMPUTING", {}), rec(T - 1, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true })], cert: cert(T - 1, { final: true }) })] });
  const S = state(st, { grants: [grant({ from: T - 3, state: "EFFECTIVE" })] });
  const v = V.today(S, actions());
  // language round 6 (lean): no timeline on Today; the day hour by hour is Help's
  assert.equal(all(v.main, "ol.timeline").length, 0);
  assert.equal(textOf(all(v.main, "h1")[0]), `Computing ${L.dayDate(T)}'s TDH.`);
  // a final day this key didn't sign: Signed and Counted are not ticked
  const st2 = status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 1, now: T * DAY + 20 * 3600,
    cycles: [rec(T, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "PENDING" })], cert: cert(T, { final: true }) })] });
  const v2 = V.today(state(st2, { grants: [grant({ from: T - 3, state: "EFFECTIVE" })] }), actions());
  // lean (docs/ui-words.md): no timeline on a final day; the action slot says this computer's
  // signature isn't in it, and the ring's line never says signed
  assert.match(textOf(all(v2.main, ".nothing")[0]), /This computer's signature isn't in this certificate\./);
  assert.doesNotMatch(all(v2.main, ".youline").map(textOf).join(" "), /· signed$/);
});

test("every screen of a test network carries no mainnet totals", () => {
  store.clear();
  const st = status({ today: T, devnet: true, noKey: true, pending: ["KEY", "GRANT"], history: "NONE", cycles: [rec(T, "CLOSED", { waiting: "WAITING_HISTORY" })] });
  const S = state(st);
  const t = words(U.welcome(S, actions()));
  assert.doesNotMatch(t, /2,113,960,865/);
  assert.match(t, /practice TDH/i);
  // and release night on a test network
  const st2 = status({ today: T, devnet: true, history: "NONE", cycles: [rec(T, "CLOSED", { waiting: "WAITING_HISTORY" })] });
  const t2 = words(V.today(state(st2, { grants: [grant({ from: T + 1 })] }), actions()));
  assert.doesNotMatch(t2, /2,113,960,865/);
});

test("the shareable card is stamped Practice inside its own frame on a test network", () => {
  store.clear();
  const c = cert(T, { final: true });
  const st = status({ today: T + 1, devnet: true, cycles: [rec(T, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true })], cert: c })] });
  const v = V.card(state(st), actions(), T);
  const sheet = v.main.querySelector("div.sharecard") || all(v.main, ".sharecard")[0];
  const t = textOf(sheet);
  assert.match(t, /Practice · test network “local”/);
  assert.match(t, /I helped check a practice day/);
  assert.doesNotMatch(t, /I helped check 6529's TDH/);
  assert.equal(v.top.on, "cert", "the nav doesn't call the card Today");
});

// -------------------------------------------------------------- release night, from the network's certificates
test("the network's first day comes from its certificates, never today + 1", () => {
  store.clear();
  // no history here, a partial certificate for day one exists, Strong
  // already: agreed, never "being signed" (B41)
  const D1 = V.MAINNET_FIRST_DAY;
  const c = cert(D1, { acc: 3 });
  const st = status({ today: D1, history: "NONE", cycles: [rec(D1, "CLOSED", { waiting: "WAITING_HISTORY", cert: c })] });
  const S = state(st, { grants: [grant({ from: D1 })] });
  assert.equal(V.derive(S).state, "launch");
  const t = words(V.today(S, actions()));
  assert.match(t, /Day one is agreed\./);
  assert.doesNotMatch(t, /being signed/);
  assert.doesNotMatch(t, /is tomorrow/);
  // Network, with that partial only
  const n = words(P.network(S, actions()));
  assert.doesNotMatch(n, /No certificate yet/);
  assert.match(n, /Day one is agreed\./);
  // finals held in the records but not in the network's list
  const f = cert(T - 1, { final: true });
  const S2 = state(status({ today: T, cycles: [rec(T, "OPEN"), rec(T - 1, "CERTIFIED", { computed: true, cert: f })] }), { recent: [] });
  // round 5: "yesterday" in this machine's calendar
  // the date, as Today's headline has it (language round 3)
  assert.match(words(P.network(S2, actions())), new RegExp(`${L.dayDate(T - 1)} is agreed\\.`));
});

test("a founding validator's first screen before day one says waiting, never 'off or asleep'", () => {
  store.clear();
  // the weights-only day: history held here, no certificate anywhere, the
  // window closed without a vote
  const R0 = V.MAINNET_FIRST_DAY - 1;
  const st = status({ today: R0, history: "FULL_CHECK", grantedFor: ACCOUNT, now: R0 * DAY + 20 * 3600,
    cycles: [rec(R0, "NOT_SIGNED", { computed: true, not_signed: "WINDOW_CLOSED", keys: [outcome({ outcome: "NOT_SIGNED", reason: "WINDOW_CLOSED" })] })] });
  const S = state(st, { grants: [grant({ from: R0 + 1 })] });
  assert.equal(V.derive(S).state, "launch");
  const t = words(V.today(S, actions()));
  assert.doesNotMatch(t, /off or asleep/);
  assert.doesNotMatch(t, /Signed 0 of the last 1 days/);
  const R = V.record(S);
  assert.equal(R.total, 0, "a day before the network is no 'no vote'");
});

test("a missed day says why in words, and 'off or asleep' only when it was", () => {
  store.clear();
  const c = cert(T, { final: true });
  const mk = (reason) => state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 1, now: T * DAY + 20 * 3600,
    cycles: [rec(T, "CERTIFIED", { computed: true, not_signed: reason, keys: [outcome({ outcome: "NOT_SIGNED", reason })], cert: c }), rec(T - 1, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true })], cert: cert(T - 1, { final: true }) })] }),
    { grants: [grant({ from: T - 3, state: "EFFECTIVE" })], recent: [c] });
  const off = words(V.today(mk("OFFLINE"), actions()));
  // language round 5: "what window?"; round 6: B35's "never a fault" beside it
  assert.match(off, /off or asleep .* Being offline is never a fault\./);
  // This process can start after signing ends, even if another ran earlier.
  const closed = words(V.today(mk("WINDOW_CLOSED"), actions()));
  assert.match(closed, /It missed the signing time, .* Being offline is never a fault\./);
  assert.doesNotMatch(closed, /off or asleep/);
  const s = mk("WINDOW_CLOSED");
  s.status.cycles[0].certificate = null;
  assert.match(V.notHeldWhy(s, T), /^This validator did not sign in time\./);
  const behind = words(V.today(mk("BEHIND"), actions()));
  assert.doesNotMatch(behind, /off or asleep/);
  assert.match(behind, /It was still catching up when signing closed\. This computer signs again tomorrow\./);
});

// -------------------------------------------------------------- stage C merge: the node's own answers
test("a day that was never the key's is no missed day: before it ran, before its history, before its grant", () => {
  store.clear();
  const c = cert(T, { final: true });
  for (const reason of ["BEFORE_START", "BEFORE_HISTORY", "BEFORE_GRANT"]) {
    // the cycle says WINDOW_CLOSED or its own code; the key's reason wins
    const cycleCode = reason === "BEFORE_GRANT" ? "WINDOW_CLOSED" : reason;
    const st = status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 20 * 3600,
      cycles: [rec(T, "NOT_SIGNED", { computed: true, not_signed: cycleCode, keys: [outcome({ outcome: "NOT_SIGNED", reason })], cert: c })] });
    const S = state(st, { grants: [grant({ from: T, state: "EFFECTIVE" })], recent: [c] });
    assert.equal(V.derive(S).state, "authorized", reason);
    const t = words(V.today(S, actions()));
    assert.doesNotMatch(t, /off or asleep|No vote today/, reason);
    assert.equal(V.record(S).total, 0, `${reason} is no 'no vote'`);
    assert.doesNotMatch(words(P.history(S, actions())), /off or asleep|No vote:/, reason);
  }
});

test("the network's history held but not rebuilt (under 1000 per mille) is 'Checking the history'", () => {
  store.clear();
  const f = cert(T - 1, { final: true });
  for (const p of [850, 900]) {
    const st = status({ today: T, history: "NETWORK_AGREED", progress: p, grantedFor: ACCOUNT, cycles: [rec(T, "CLOSED", {}), rec(T - 1, "CERTIFIED", { cert: f })] });
    const S = state(st, { recent: [f] });
    assert.equal(V.derive(S).state, "syncing", `${p}`);
    assert.match(words(V.today(S, actions())), /Getting ready to sign\. This computer is checking the network's history\./);
  }
  const held = status({ today: T, history: "NETWORK_AGREED", progress: 1000, grantedFor: ACCOUNT, lastSigned: T, cycles: [rec(T, "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED", published: T * DAY + 3600 })] })] });
  assert.notEqual(V.derive(state(held, { recent: [f] })).state, "syncing");
});

test("the day a key counts from is the node's own (KeyView.counts_from_day)", () => {
  store.clear();
  const f = cert(T - 1, { final: true });
  const st = status({ today: T, cycles: [rec(T, "OPEN"), rec(T - 1, "CERTIFIED", { computed: true, cert: f })] });
  st.keys[0].standing = "AUTHORIZED_LATER";
  st.keys[0].counts_from_day = T + 2;
  // a grant view that says otherwise loses to the node's one answer
  const S = state(st, { grants: [grant({ from: T + 1 })], recent: [f] });
  assert.equal(V.countsFrom(S), T + 2);
  assert.ok(V.authorized(S));
  assert.equal(V.derive(S).state, "authorized");
  st.keys[0].standing = "NONE";
  st.keys[0].counts_from_day = null;
  assert.equal(V.countsFrom(state(st, { grants: [] })), null);
});

test("release night ends on the node's first day or any certificate it held (NetworkView)", () => {
  store.clear();
  const st = status({ today: T, history: "NONE", cycles: [rec(T, "CLOSED", {})] });
  const before = V.netFacts(state(st));
  assert.equal(before.any, false);
  const S = state(st, { network: { cycle_day: T, accounts: 4, keys: 5, w: 100, parties: 4, cap_inactive: true, recent: [], continents: [], first_day: T - 3, latest_certified_day: T - 1 } });
  const after = V.netFacts(S);
  assert.equal(after.any, true);
  assert.equal(after.first, T - 3);
});

test("the account check reads the node's tdh_state when it gives one", () => {
  store.clear();
  const withWeights = state(status({ today: T, cycles: [rec(T, "SIGNED", { computed: true })] }));
  const a = { address: "0x" + "55".repeat(20), wallets: ["0x" + "55".repeat(20)], tdh: null, tdh_source: "none", tdh_day: null, weight_ppm: null, is_contract: false, delegate_only: false, latest_grant: null };
  // the node says it can't check yet, whatever this page infers
  assert.equal(G.accountVerdict(withWeights, { ...a, tdh_state: "UNKNOWN" }), "unknown");
  assert.equal(G.accountVerdict(withWeights, { ...a, tdh: 0, tdh_state: "ZERO" }), "wrong");
  assert.equal(G.accountVerdict(withWeights, { ...a, tdh: 12, tdh_state: "COUNTED" }), "ok");
  assert.equal(G.accountVerdict(withWeights, { ...a, tdh: 12, tdh_state: "COUNTED", delegate_only: true }), "wrong");
});

test("the peak's variant follows the network's certificates, even when its list is empty", () => {
  store.clear();
  const f = cert(T - 1, { final: true });
  const st = status({ today: T, history: "NONE", cycles: [rec(T, "OPEN"), rec(T - 1, "CERTIFIED", { cert: f })] });
  const S = state(st, { recent: [], grants: [grant({ from: T + 1 })], lastGrant: { effective_from_day: T + 1, version: 1, at: T * DAY + 3600 } });
  const P0 = U.peakPlan(S);
  assert.equal(P0.later, true);
  const t = words(U.peak(S, actions()));
  assert.doesNotMatch(t, /The network's first day is tomorrow/);
  assert.doesNotMatch(t, /for the network's first day/);
  // release night: no certificate anywhere, the key counts from day one
  const R0 = V.MAINNET_FIRST_DAY - 1;
  const S2 = state(status({ today: R0, history: "NONE", cycles: [rec(R0, "CLOSED", { waiting: "WAITING_HISTORY" })] }), { grants: [grant({ from: R0 + 1 })] });
  assert.equal(U.peakPlan(S2).founding, true);
  // keys, not accounts, before this node has weights (round 2)
  // round 3: before weights the count is of keys sent here, never "the first 5 authorized"
  // round 5: "on day one's list so far"
  // language round 4: computers that sent an authorization, never "day
  // one's list", the accounts that sign
  assert.match(words(U.peak(S2, actions())), /So far 5 computers, yours among them, are set up for the network's first day\./);
  assert.doesNotMatch(words(U.peak(S2, actions())), /one of the first 5 keys/);
  assert.doesNotMatch(words(U.peak(S2, actions())), /accounts to authorize/);
});

test("a history held but not yet rebuilt is 'Checking the history', never 'All good'", () => {
  store.clear();
  const f = cert(T - 1, { final: true });
  const st = status({ today: T, history: "NETWORK_AGREED", note: "history of cycle 20745 agreed by 4 of 4 peers; check it by eye; reproducing it now",
    cycles: [rec(T, "CLOSED", { waiting: "WAITING_HISTORY" }), rec(T - 1, "CERTIFIED", { cert: f })] });
  const S = state(st, { grants: [grant({ from: T - 1 })], recent: [f] });
  assert.equal(V.derive(S).state, "syncing");
  const t = words(V.today(S, actions()));
  // language round 6 (lean): this computer's state, and what it is doing
  assert.match(t, /Getting ready to sign\. This computer is checking the network's history\./);
  assert.doesNotMatch(t, /All good/);
  assert.doesNotMatch(t, /check it by eye|cycle 20745/);
});

// -------------------------------------------------------------- the wallet step
test("the account check: no account once this node has weights is the wrong wallet", () => {
  store.clear();
  const withWeights = state(status({ today: T, cycles: [rec(T, "SIGNED", { computed: true })] }));
  const none = state(status({ today: T, history: "NONE", cycles: [rec(T, "CLOSED", {})] }));
  const unknownAcct = { address: "0x" + "55".repeat(20), wallets: ["0x" + "55".repeat(20)], tdh: null, tdh_source: "none", tdh_day: null, weight_ppm: null, is_contract: false, delegate_only: false, latest_grant: null };
  assert.equal(G.accountVerdict(withWeights, null), "wrong", "a 404 with weights");
  assert.equal(G.accountVerdict(withWeights, unknownAcct), "wrong", "tdh null, source none, with weights");
  assert.equal(G.accountVerdict(none, null), "unknown", "release night: say it can't be checked");
  assert.equal(G.accountVerdict(none, { ...unknownAcct, tdh: 0, tdh_source: "upload" }), "wrong");
  assert.equal(G.accountVerdict(none, { ...unknownAcct, tdh: 12, tdh_source: "upload" }), "ok");
  assert.equal(G.accountVerdict(none, { ...unknownAcct, is_contract: true }), "contract");
});

test("terminal commands carry the whole address and the key, never an ellipsis", () => {
  store.clear();
  const S = state(status({ today: T }));
  const c = G.grantCommands(S, { account: ACCOUNT, codes: ["9f3a2c71"] });
  assert.equal(c.draft, `validator grant draft --account ${ACCOUNT} --key 9f3a2c71 --out grant.json`);
  assert.equal(c.import, `validator grant import --account ${ACCOUNT} --signature-file sig.txt`);
  assert.doesNotMatch(c.draft + c.import, /…/);
});

test("Settings › Advanced prints the authorize command in full; Help points there", async () => {
  store.clear();
  const S = state(status({ today: T }));
  const t = textOf(P.advancedCard(S, V.machine(S), "6529"));
  assert.match(t, /validator grant draft --account 0xYOUR_WALLET --key 9f3a2c71 --out grant.json/);
  const help = words(P.help(S, actions()));
  assert.doesNotMatch(help, /validator grant draft/);
  const start = words((await import("../assets/explain.js")).topic(S, actions(), "start"));
  assert.match(start, /Do I need a terminal\?.*Settings › Advanced/);
});

test("Make your key without a password promises no password", () => {
  store.clear();
  const st = status({ today: T, noKey: true, pending: ["KEY", "GRANT"] });
  const t = words(U.lockKey(state(st), actions()));
  assert.doesNotMatch(t, /A password locks it/);
  assert.doesNotMatch(t, /Forgot the password/);
  assert.match(t, /Make this computer's key\./);
});

// -------------------------------------------------------------- the certificate
test("the certificate's verdict reads the same threshold as its Level", () => {
  store.clear();
  const c = { ...cert(T, { sw: 100, acc: 5, signed: 5 }), roster_accounts: 5 };
  const st = status({ today: T, cycles: [rec(T, "SIGNED", { computed: true, cert: c })] });
  const cv = V.certificate(state(st), actions(), T, 1);
  const t = words(cv);
  // language round 4: the grade word, then what it means in sentences
  // language round 5: agreed or not, one word for the state
  // language round 6: the times in the open, what "so far" means behind How?
  // 1 Dec: one time state, the record's tag, never also in the verdict
  assert.match(t, /The record Signing until 19:00 UTC/);
  const record = textOf(all(cv.main, ".record")[0]);
  assert.match(record, /^The record Signing until 19:00 UTC/);
  assert.doesNotMatch(record, /So far · final at|Signing closes at/);
  assert.match(t, /Agreed How\? More than 2\/3 of the TDH has signed, so the day is agreed\./);
  assert.doesNotMatch(t, /Majority so far/);
  // the verdict as Today says it, then the one count
  assert.match(t, new RegExp(`${L.dayDate(T)} is agreed\\. Of the 5 identities your validator sees, 5 have signed it\\.`));
  // round 5: export on the validator first, then the CLI's own command,
  // now in Settings › Advanced for this day (the page shows no command)
  assert.doesNotMatch(t, /validator cert export/);
  const S = state(st);
  S.certDay = T;
  const a = textOf(P.advancedCard(S, V.machine(S), "6529"));
  assert.match(a, /On this computer, write it to files with the day's list of identities and their authorizations/);
  assert.match(a, /validator cert export 2026-11-03/);
  assert.match(a, /validator verify cert certificate-2026-11-03\.ce --roster roster-2026-11-03\.ce --grants grants-2026-11-03\.ce/);
  assert.match(a, /validator verify cert certificate-2026-11-03\.ce --full/);
  assert.doesNotMatch(a, /genesis\.json/);
  assert.doesNotMatch(t, /On any computer/);
});

test("the cap's exception is said only where it applies, and never on a test network", () => {
  store.clear();
  const c = cert(T, { final: true, flags: ["CAP_INACTIVE"] });
  const st = status({ today: T, devnet: true, cycles: [rec(T, "CERTIFIED", { computed: true, cert: c })] });
  const t = words(V.certificate(state(st), actions(), T, 1));
  assert.doesNotMatch(t, /network-held|network itself holds/);
  assert.match(t, /No limit applies below six identities/);
});

// -------------------------------------------------------------- counts and words
test("counts read in the singular at one", () => {
  store.clear();
  const c = cert(T, { acc: 1, signed: 1, sw: 22 });
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T, peers: 1, cycles: [rec(T, "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: T * DAY + 900 })], cert: c })] });
  const t = words(V.today(state(st, { grants: [grant({ from: T - 1, state: "EFFECTIVE" })] }), actions()));
  // 1 Dec: the one count, "1 of 4", in the singular
  assert.match(t, /\bOf the 4 identities your validator sees, 1 has signed it\./);
  assert.doesNotMatch(t, /\b1 identities\b|\b1 validators\b|\b1 days\b|1 of 4 identities have/);
});

test("days before the key counts are not in its record or its quilt", () => {
  store.clear();
  const recs = [
    rec(T, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true })], cert: cert(T, { final: true }) }),
    rec(T - 1, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "NOT_SIGNED", reason: "NOT_GRANTED" })], cert: cert(T - 1, { final: true }) }),
    rec(T - 2, "NOT_SIGNED", { computed: true, not_signed: "OFFLINE", keys: [outcome({ outcome: "NOT_SIGNED", reason: "OFFLINE" })], cert: cert(T - 2, { final: true }) }),
  ];
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 20 * 3600, cycles: recs });
  const S = state(st, { grants: [grant({ from: T, state: "EFFECTIVE" })] });
  const R = V.record(S);
  assert.deepEqual([R.signed, R.total], [1, 1]);
  const q = V.keyDays(S, T - 6, T);
  assert.deepEqual(q.map((x) => x.st), ["signed"]);
  const t = words(P.history(S, actions()));
  assert.doesNotMatch(t, /\d not signed/, "no day before the key counts is a miss");
  assert.doesNotMatch(t, /off or asleep/);
});

test("History's quilt line tells signed from final", () => {
  store.clear();
  const recs = [
    rec(T, "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true })], cert: cert(T, {}) }),
    rec(T - 1, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true })], cert: cert(T - 1, { final: true }) }),
  ];
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, cycles: recs }), { grants: [grant({ from: T - 1, state: "EFFECTIVE" })] });
  assert.match(words(P.history(S, actions())), /2 signed · 1 final/);
});

// NO_PEERS on a computer of `os`, with status.net.alone `alone` and
// status.tor.onion_trouble `trouble` (T12).
const NO_PEERS_ALERT = { id: "NO_PEERS", code: "NO_PEERS", level: "AL3", cycle_day: null, message: "no other validator is connected", raised_unix: T * DAY + 600, acknowledged: false, needs_you: false };
function noPeersAt(alone, trouble = null, os = "windows", places = null) {
  const st = status({ today: T, peers: 0, grantedFor: ACCOUNT, lastSigned: T - 1, alerts: [NO_PEERS_ALERT] });
  st.net.alone = alone;
  if (trouble) st.tor.onion_trouble = trouble;
  return state(st, { setup: { detected_mode: "home", os, device: "This computer", headless: false, ...(places ? { places } : {}) } });
}

test("NO_PEERS says Tor works while no validator this computer knows answers, then this spell's own restarts, then how to restart the service", () => {
  // the page shows UTC here: the last time named says so, once
  const t0 = T * DAY + 15 * 3600, t1 = t0 + 900;
  const alone = { since_unix: T * DAY, cause: "ONIONS_ONLY" };
  const base = "**No other validators connected.** Tor is working, but none of the validators this computer knows can be reached through it.";
  assert.equal(P.alertText(NO_PEERS_ALERT, noPeersAt(alone, { since_unix: T * DAY, restarts: 0, restarts_tor: true })), `${base} It restarts its Tor connection in a few minutes and keeps trying.`);
  // after the first: when, and the earliest next, never "at"
  const one = { since_unix: T * DAY, restarts: 1, restarts_tor: true, last_restart_unix: t0, next_offer_unix: t1 };
  assert.equal(P.alertText(NO_PEERS_ALERT, noPeersAt(alone, one)), `${base} It restarted its Tor connection at ${hhmm(t0)} and won't restart it again before ${hhmm(t1)} UTC.`);
  // a restart's new client not ready yet: Tor isn't connected, and the card says so
  assert.equal(P.alertText(NO_PEERS_ALERT, noPeersAt({ since_unix: T * DAY, cause: "TOR_NOT_READY" }, one)), "**No other validators connected.** Tor isn't connected yet, so no validator can be reached. Without one, this computer can't send its signature or hear the others'. It keeps trying.");
  // after the second: how to stop and start the service, where this runs
  const two = { ...one, restarts: 2, last_restart_unix: t1 - 600, next_offer_unix: t1 + 1800 };
  const said = `${base} It restarted its Tor connection at ${hhmm(t1 - 600)} and won't restart it again before ${hhmm(t1 + 1800)} UTC.`;
  const menu = "If this lasts, stop and start the validator service: open the 6529 Validator icon's menu, choose Stop the validator service, then Start the validator service.";
  const term = "If this lasts, restart the validator service with this command in a terminal:";
  assert.equal(P.alertText(NO_PEERS_ALERT, noPeersAt(alone, two, "windows")), `${said} ${menu} Windows asks for permission first. Closing the app window doesn't restart it.`);
  assert.equal(P.alertText(NO_PEERS_ALERT, noPeersAt(alone, two, "macos")), `${said} ${menu} Closing the app window doesn't restart it.`);
  assert.equal(P.alertText(NO_PEERS_ALERT, noPeersAt(alone, two, "macos", { data_dir: "/Library/Application Support/6529" })), `${said} ${term}`);
  assert.equal(P.alertText(NO_PEERS_ALERT, noPeersAt(alone, two, "linux")), `${said} ${term}`);
  // past an hour it keeps this card, not the held words
  assert.equal(P.alertText({ ...NO_PEERS_ALERT, needs_you: true, level: "AL2" }, noPeersAt(alone, two, "linux")), `${said} ${term}`);
  // the command in its own box, with a copy button; none where the app's menu does it
  const linux = P.history(noPeersAt(alone, two, "linux"), actions());
  const box = all(linux.main, ".cmdline").filter((b) => /sudo validator service restart/.test(textOf(b)));
  assert.equal(box.length, 1, "the command's box");
  assert.equal(P.noPeersCommand(noPeersAt(alone, two, "linux")), "sudo validator service restart");
  assert.equal(P.noPeersCommand(noPeersAt(alone, two, "windows")), null);
  assert.equal(P.noPeersCommand(noPeersAt(alone, one, "linux")), null, "not before the second restart");
  // the card: no "Add a validator's address" here; an added address wouldn't help
  const card = words(P.history(noPeersAt(alone, two, "windows"), actions()));
  assert.match(card, /none of the validators this computer knows can be reached through it/);
  assert.doesNotMatch(card, /Add a validator's address/);
});

test("NO_PEERS never promises a Tor restart where the node doesn't restart Tor itself", () => {
  const alone = { since_unix: T * DAY, cause: "ONIONS_ONLY" };
  const said = "**No other validators connected.** Tor is working, but none of the validators this computer knows can be reached through it. It keeps trying.";
  // an onion service's watcher owns Tor restarts here (a Bootstrap)
  const S = noPeersAt(alone, { since_unix: T * DAY, restarts: 0, restarts_tor: false }, "linux");
  assert.equal(P.alertText(NO_PEERS_ALERT, S), said);
  assert.equal(P.alertText({ ...NO_PEERS_ALERT, needs_you: true, level: "AL2" }, S), said);
  // the cause without the record: say nothing of restarts either
  assert.equal(P.alertText(NO_PEERS_ALERT, noPeersAt(alone)), said);
  const card = words(P.history(S, actions()));
  assert.doesNotMatch(card, /restarts? its Tor connection|Stop the validator service|validator service restart|Add a validator's address/);
});

test("NO_PEERS never says Tor is working while Tor isn't ready or has stopped carrying traffic", () => {
  const alone = { since_unix: T * DAY, cause: "ONIONS_ONLY" };
  const one = { since_unix: T * DAY, restarts: 1, restarts_tor: true, last_restart_unix: T * DAY + 15 * 3600, next_offer_unix: T * DAY + 15 * 3600 + 900 };
  // the cause kept after a restart (onion_offered), with Tor lost, or not ready again yet
  for (const tor of [{ state: "BOOTSTRAPPING", lost_since_unix: T * DAY + 15 * 3600 + 60 }, { state: "BLOCKED", lost_since_unix: T * DAY + 15 * 3600 + 60 }, { state: "BOOTSTRAPPING" }, { state: "READY", lost_since_unix: T * DAY + 15 * 3600 + 60 }]) {
    for (const trouble of [one, null]) {
      const S = noPeersAt(alone, trouble);
      Object.assign(S.status.tor, tor);
      const said = P.alertText(NO_PEERS_ALERT, S);
      assert.doesNotMatch(said, /Tor is working|restarts? its Tor connection|validator service/, JSON.stringify(tor));
      assert.match(said, /^\*\*No other validators connected\.\*\*/);
      assert.match(words(P.history(S, actions())), /Add a validator's address/, JSON.stringify(tor));
    }
  }
  // READY again and carrying: the onions-only card is back
  assert.match(P.alertText(NO_PEERS_ALERT, noPeersAt(alone, one)), /Tor is working/);
});

test("the Network page and Today say what History says when no validator this computer knows answers through a working Tor", () => {
  const alone = { since_unix: T * DAY, cause: "ONIONS_ONLY" };
  const one = { since_unix: T * DAY, restarts: 1, restarts_tor: true, last_restart_unix: T * DAY + 15 * 3600 - 300, next_offer_unix: T * DAY + 15 * 3600 + 600 };
  const S = noPeersAt(alone, one);
  const O = V.machine(S);
  for (const view of [V.peersHint(S, O), V.peersHint(S, O, { card: true })]) {
    const t = textOf(view);
    assert.match(t, /Tor is working, but none of the validators this computer knows can be reached through it\. It restarted its Tor connection at \d\d:\d\d and won't restart it again before \d\d:\d\d UTC\./);
    assert.doesNotMatch(t, /Check that Tor shows Connected|Settings › Peers|Add a validator's address/);
  }
  // the same words History says
  assert.ok(P.alertText(NO_PEERS_ALERT, S).includes(V.onionWords(S)));
  // every other cause keeps the card as it was
  const other = textOf(V.peersHint(noPeersAt({ since_unix: T * DAY, cause: "TIMEOUT" }), O));
  assert.match(other, /Add it in Settings › Peers/);
  assert.doesNotMatch(other, /Tor is working/);
});

test("NO_PEERS says to stop and run the validator again where it runs outside a service", () => {
  const alone = { since_unix: T * DAY, cause: "ONIONS_ONLY" };
  const two = { since_unix: T * DAY, restarts: 2, restarts_tor: true, last_restart_unix: T * DAY + 15 * 3600 - 300, next_offer_unix: T * DAY + 15 * 3600 + 600 };
  // as app.js holds it on a joined node: no S.progress (read only while
  // starting), the once-a-minute read's S.build
  const built = (os, under) => { const S = noPeersAt(alone, two, os); S.progress = null; S.build = { kind: "release", development: null, release: null, ...(under === undefined ? {} : { under_service: under }) }; return S; };
  for (const os of ["linux", "windows"]) {
    const S = built(os, false);
    assert.match(P.alertText(NO_PEERS_ALERT, S), / If this lasts, stop the validator and run it again\.$/, os);
    assert.equal(P.noPeersCommand(S), null, os);
    assert.doesNotMatch(words(P.history(S, actions())), /validator service restart|restart the validator service|Stop the validator service/, os);
  }
  // under a service, an older node's record without the field, or none: the service's way
  assert.equal(P.noPeersCommand(built("linux", true)), "sudo validator service restart");
  assert.equal(P.noPeersCommand(built("linux", null)), "sudo validator service restart");
  assert.equal(P.noPeersCommand(built("linux")), "sudo validator service restart");
  assert.equal(P.noPeersCommand(noPeersAt(alone, two, "linux")), "sudo validator service restart");
});

test("NO_PEERS names every other cause in the page's words and keeps Add a validator's address", () => {
  const tail = "Without one, this computer can't send its signature or hear the others'. It keeps trying.";
  const cases = {
    TOR_NOT_READY: "Tor isn't connected yet, so no validator can be reached.",
    ASLEEP: "This computer was asleep and is connecting again.",
    NOT_FOUND: "The validators it knows don't answer at their onion addresses right now.",
    REFUSED: "The validators it reached closed each connection as it opened: they may be full.",
    OTHER_NETWORK: "The validators it reaches are on another network: this release may be out of date.",
    TIMEOUT: "Connections to the validators it knows time out.",
  };
  for (const [cause, w] of Object.entries(cases)) {
    const S = noPeersAt({ since_unix: T * DAY, cause, ...(cause === "ASLEEP" ? { asleep_minutes: 42 } : {}) });
    assert.equal(P.alertText(NO_PEERS_ALERT, S), `**No other validators connected.** ${w} ${tail}`, cause);
    assert.doesNotMatch(P.alertText(NO_PEERS_ALERT, S), /Stop the validator service|restarts its Tor connection/, cause);
    assert.match(words(P.history(S, actions())), /Add a validator's address/, cause);
  }
  // a mix, or nothing yet: the card as before
  assert.match(P.alertText(NO_PEERS_ALERT, noPeersAt({ since_unix: T * DAY, cause: "UNKNOWN" })), /^\*\*No other validators connected\.\*\* Without one, this computer can't send its signature or hear the others'\. It keeps trying\. At home, Tor's first connection can take a few minutes\./);
});

test("engine text never reaches History", () => {
  assert.equal(P.alertText({ code: "WAITING_HISTORY", message: "cycle 20744 waits: cycle 20744 is before the agreed cycle 20745" }), "This computer is checking the history. It signs nothing until its rebuild matches the network's result.");
  assert.doesNotMatch(P.alertText({ code: "SOMETHING_NEW", message: "cycle 20744 waits: x" }), /cycle \d/);
  // The node's NO_PEERS (AL3) in page words from its own record of what the
  // dials met (status.net.alone, T12), never its terminal advice.
  const np = P.alertText({ code: "NO_PEERS", message: "no other validator is connected: this validator cannot send its vote or hear the others. Check the internet connection (and Tor, at home), or add a validator's address with validator peers add" }, noPeersAt({ since_unix: T * DAY, cause: "NOT_FOUND" }));
  assert.match(np, /^\*\*No other validators connected\.\*\* The validators it knows don't answer at their onion addresses right now\./);
  assert.doesNotMatch(np, /validator peers add|Settings > Peers/);
});

// -------------------------------------------------------------- peers and settings
test("at 0 peers Today says what to do and links to Settings", () => {
  store.clear();
  const st = status({ today: T, peers: 0, grantedFor: ACCOUNT, lastSigned: T - 1, cycles: [rec(T, "CLOSED", {}), rec(T - 1, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true })], cert: cert(T - 1, { final: true }) })] });
  const v = V.today(state(st, { grants: [grant({ from: T - 3, state: "EFFECTIVE" })] }), actions());
  // round 3: before ten minutes alone, one line with the link, no card
  assert.match(words(v), /No other validators connected yet/);
  assert.equal(all(v.main, ".peerhint").length, 0);
  assert.ok(all(v.main, "a").some((a) => a.getAttribute("href") === "/settings#add-peer"), "a link to add a peer");
  // the node's NO_PEERS alert (ten minutes alone): the card
  const st2 = { ...st, alerts: [{ id: 1, code: "NO_PEERS", severity: "INFO", cycle_day: null, message: "", raised_unix: T * DAY, acknowledged: false }] };
  const v2 = V.today(state(st2, { grants: [grant({ from: T - 3, state: "EFFECTIVE" })] }), actions());
  assert.match(words(v2), /No other validators found yet\./);
  assert.ok(all(v2.main, "a").some((a) => a.getAttribute("href") === "/settings#add-peer"));
});

test("Settings shows the peer ID as libp2p writes it, and this node's bootstrap address", () => {
  store.clear();
  const st = status({ today: T, announced: ["/ip4/192.0.2.10/tcp/4001"] });
  const v = P.settings(state(st), actions(), "");
  const t = words(v);
  // Round 2: shown cut in the middle (it wrapped mid-token over three
  // lines), whole and case kept in its title and in Copy. Round 3:
  // each value on its own row, with its Copy on the same line.
  // language round 5: no Peer ID row; the one Copy gives the address with
  // the ID in it, and validator id prints it
  assert.ok(!t.includes(`ID ${PEER_ID.slice(0, 12)}`), "no peer ID row");
  const labels = all(v.main, "button").map((e) => e.getAttribute("aria-label")).filter((l) => /^Copy this validator/.test(l || ""));
  assert.deepEqual(labels, ["Copy this validator's address"]);
  assert.doesNotMatch(t, /0x12d3/i);
  assert.deepEqual(P.bootstrapLines(st), [`/ip4/192.0.2.10/tcp/4001/p2p/${PEER_ID}`]);
});

test("Settings › Access gives the login command and this node's port", () => {
  store.clear();
  // round 3: SSH and sudo only on a system that has them; a Mac gets its own words
  const linux = { detected_mode: "rack", reason: "", os: "linux", device: "rack-1", headless: true, cores: 8, ram_gb: 16, disk_free_gb: 400, tier: "RACK", continent_guess: null, own_node_found: false, key_password: false, forget_password: false, configurable: [], settings: null };
  const S = state(status({ today: T, mode: "rack" }), { bind: "127.0.0.1:47641", setup: linux });
  const t = words(P.settings(S, actions(), "access"));
  // rc.26: said once, in the SSH card (access26.test.mjs)
  assert.match(t, /The commands are in Settings, under Advanced ?\./);
  // The commands themselves are in Settings › Advanced, with this node's port.
  const a = textOf(P.advancedCard(S, V.machine(S), "47641"));
  assert.match(a, /validator open --print/);
  assert.match(a, /ssh -L 47641:127\.0\.0\.1:47641/);
  const mac = words(P.settings(state(status({ today: T }), { bind: "127.0.0.1:47641" }), actions(), "access"));
  assert.doesNotMatch(mac, /ssh -L|sudo -u/);
  // round 5: the one-time link is made here, never "on the wallet step";
  // language round 4: only once the page answers at home
  assert.doesNotMatch(mac, /Link for another device/);
  const on = state(status({ today: T }), { bind: "127.0.0.1:47641" });
  on.session.lan = true;
  assert.match(words(P.settings(on, actions(), "access")), /Link for another device/);
  assert.doesNotMatch(mac, /wallet step/);
});

test("Update with nothing to install leads with that", () => {
  store.clear();
  const t = words(P.update(state(status({ today: T }))));
  assert.match(t, /No update yet\./);
});

// -------------------------------------------------------------- keys
test("Stop with one key states it, without a one-option radio", () => {
  store.clear();
  const S = state(status({ today: T, grantedFor: ACCOUNT }), { grants: [grant({ from: T - 1, state: "EFFECTIVE" })] });
  const v = P.keys(S, actions(), "stop");
  assert.equal(all(v.main, "[role=radiogroup]").length, 0);
  assert.match(words(v), /your identity's only key\. You can start again later with a new key\./);
  // when it stops: What happens' line, once (rc.10)
  assert.doesNotMatch(words(v), /No computer signs for your identity after that/);
  assert.doesNotMatch(words(v), /Stop a key/, "no link to the page you're on");
});

test("Add on a computer whose key is already authorized says so", () => {
  store.clear();
  const S = state(status({ today: T, grantedFor: ACCOUNT }), { grants: [grant({ from: T - 1, state: "EFFECTIVE" })] });
  const t = words(P.keys(S, actions(), "add"));
  // B50: what to do on the other computer, then the controls here.
  assert.match(t, /On the other computer Install the validator/);
  assert.match(t, /Here /);
  assert.doesNotMatch(t, /Sign authorization #2 with both keys/);
});

test("Keys counts from the authorization's day, never before the network's first", () => {
  store.clear();
  const c = cert(T - 1, { final: true });
  // T - 2: the weights-only day, held here with no certificate
  const S = state(status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN"), rec(T - 1, "CERTIFIED", { cert: c }), rec(T - 2, "NOT_SIGNED", { computed: true })] }), { grants: [grant({ from: T - 2, state: "EFFECTIVE" })], recent: [c] });
  assert.equal(V.countsFrom(S), T - 1);
  // a grant older than the records held keeps its own day
  const old = state(status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN"), rec(T - 1, "CERTIFIED", { cert: c })] }), { grants: [grant({ from: T - 30, state: "EFFECTIVE" })], recent: [c] });
  assert.equal(V.countsFrom(old), T - 30);
  assert.match(words(P.keys(S, actions(), "")), new RegExp(`([Ss]ince|[Ss]igning from|valid from) ${L.dayDate(T - 1)}`));

});

// -------------------------------------------------------------- the moment
test("'You're in the record.' waits for the holder, whatever the day it opens the page", () => {
  store.clear();
  const D1 = V.MAINNET_FIRST_DAY, T1 = D1 + 1;
  const c = cert(D1, { final: true });
  const recs = [rec(T1, "CLOSED", {}), rec(D1, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true })], cert: c })];
  const S = state(status({ today: T1, grantedFor: ACCOUNT, lastSigned: D1, now: T1 * DAY + 8 * 3600, cycles: recs }), { grants: [grant({ from: D1, state: "EFFECTIVE" })], recent: [c] });
  assert.equal(V.momentDay(S), D1);
  const t = words(V.firstCertificate(S, actions(), D1));
  assert.match(t, /Sun 1 Nov is final, with your signature\./);
  assert.match(t, /The network's first certificate/, "the founding validators' first is the network's first");
  // language round 6: the count and the holder's part in the lede's 20 words; the share is the ring's
  assert.match(t, /On day one of the network, \d+ identities? signed the same result, and yours is one of them\./);
  store.setItem("validator.moment", String(D1));
  assert.equal(V.momentDay(S), null, "shown once");
});

// -------------------------------------------------------------- the clock and the styles
test("the top bar uses the UTC date unless local time is selected", (ctx) => {
  ctx.after(() => L.setLocalTime(false));
  const t = 20760 * DAY + 23 * 3600 + 30 * 60;
  assert.equal(L.localDate(t), "Tue 3 Nov");
  L.setLocalTime(true);
  const d = new Date(t * 1000);
  const want = `${["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][d.getDay()]} ${d.getDate()} ${["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][d.getMonth()]}`;
  assert.equal(L.localDate(t), want);
});

test("body text in a blue card is ink, not link blue", () => {
  const css = readFileSync(new URL("../assets/app.css", import.meta.url), "utf8");
  assert.match(css, /\.card\.you \{[^}]*color: var\(--ink-2\)/);
});

test("a refused command reads as words, with the way to log in", () => {
  assert.match(L.controlError({ status: 401, message: "log in first: open the link that validator run printed" }), /validator open --print/);
  assert.equal(L.controlError({ status: 400, message: "the account must be a 0x address" }), "The account must be a 0x address");
});

test("This machine's card lists the release without a daily countdown", () => {
  store.clear();
  const S = state(status({ today: T }));
  const lines = V.machineLines(S).map((x) => x[2]);
  assert.ok(lines.includes("Validator 0.1.0"));
  assert.ok(!lines.some((x) => /Tue 1 Dec/.test(x)));
});

// -------------------------------------------------------------- every screen draws
test("every screen draws from a running node's answers without an error", () => {
  store.clear();
  const c = cert(T, { final: true });
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T, cycles: [rec(T, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true })], cert: c })] });
  const S = state(st, { grants: [grant({ from: T - 3, state: "EFFECTIVE" })], recent: [c] });
  const A = actions();
  const views = [V.today(S, A), V.certificate(S, A, T, 1), V.card(S, A, T), P.network(S, A), P.keys(S, A, ""), P.keys(S, A, "replace"), P.keys(S, A, "stop"), P.keys(S, A, "add"),
    P.history(S, A), P.settings(S, A, ""), P.settings(S, A, "access"), P.update(S), P.leave(S, A, ""), P.leave(S, A, "uninstall"), P.help(S, A), G.grantPage(S, A), U.welcome(S, A), U.lockKey(S, A), U.authorize(S, A), U.peak(S, A)];
  for (const v of views) assert.ok(textOf(v.main).length > 40, v.title);
  // the grant page on a machine whose key is listed: nothing to sign
  assert.match(words(G.grantPage(S, A)), /already authorized/);
  // the uninstall page names only this system's way
  const un = words(P.leave(S, A, "uninstall"));
  // language round 4: a Mac's removal as numbered steps, the path to copy
  // language round 6: what the folder holds ("afraid to delete a folder in Library")
  assert.match(un, /Quit the app: in the menu of the 6529 Validator logo in the menu bar, choose Quit app\. In Terminal, paste these three lines\./);
  assert.match(un, /Drag the app from Applications to the Trash\. In Finder, choose Go › Go to Folder, paste this path and delete that folder\. It holds the validator's signing key, its record of the days it signed and its settings\./);
  assert.match(un, /Then delete the app's own folder the same way\. It holds the app's settings, its log and the release before, kept for Go back\. No key\./);
  assert.doesNotMatch(un, /apt purge|Windows\./);
});

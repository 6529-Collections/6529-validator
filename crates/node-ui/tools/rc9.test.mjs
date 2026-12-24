// rc.9's smaller page fixes: Ethereum's words when no server was asked,
// progress that never goes back within a run, "Signed today at HH:MM" at
// the top of Today, and the history sources without a line that answers
// nothing.
//
//   node --test crates/node-ui/tools/rc9.test.mjs

process.env.TZ = "America/New_York";

const { test } = await import("node:test");
const assert = (await import("node:assert/strict")).default;
const { installDom, textOf, all } = await import("./dom.mjs");
const { DAY, ACCOUNT, rec, grant, status, state, actions, cert, outcome } = await import("./fixtures.mjs");

const { store } = installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");

const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 13;

// ---------------------------------------------------------------- Ethereum, before the light client starts
// rc.8: This computer said "No Ethereum server answered" with
// every server "not asked yet": the round ended before it asked one.
function connecting(tried, states, why) {
  const st = status({ today: T, history: "NONE", peers: 2, cycles: [rec(T, "OPEN")] });
  Object.assign(st.tor, { state: "READY" });
  st.data.anchor_number = null;
  st.data.connecting = { since_unix: st.now_unix - 400, tried, of: states.length, rounds: 1, next_try_unix: st.now_unix + 60, ...(why ? { why } : {}) };
  st.data.servers = states.map((state, i) => ({ name: `beacon ${i}`, role: "beacon", healthy: state === "OK", via_tor: true, last_error: null, state }));
  return state(st);
}

test("Ethereum: a round that asked no server never says no server answered", () => {
  store.clear();
  const via = (S) => (S.status.tor.enabled ? " through Tor" : "");
  const none = connecting(0, ["NOT_ASKED", "NOT_ASKED", "NOT_ASKED"], "NOT_ASKED");
  assert.equal(V.ethState(none).detail, "It couldn't start asking Ethereum servers. Trying again in 1 min.");
  const silent = connecting(3, ["FAILING", "SLOW", "TOR_REFUSED"], "NO_ANSWER");
  assert.equal(V.ethState(silent).detail, `No Ethereum server answered${via(silent)}. Trying again in 1 min.`);
  const answered = connecting(3, ["OK", "FAILING", "NOT_ASKED"], "REFUSED");
  assert.equal(V.ethState(answered).detail, `Ethereum servers answered${via(answered)}, but it couldn't start from their answers yet. Trying again in 1 min.`);
  // while a round runs, the count as before
  answered.status.data.connecting.next_try_unix = null;
  assert.match(V.ethState(answered).detail, /^Asking Ethereum servers( through Tor)?: 3 of 3 tried, /);
  // The node's word, never the servers' states read back: servers
  // that replied with an error answered, so it isn't "No ... answered".
  const errors = connecting(3, ["FAILING", "FAILING", "FAILING"], "REFUSED");
  assert.match(V.ethState(errors).detail, /^Ethereum servers answered/);
  const expired = connecting(3, ["OK", "OK", "OK"], "CHECKPOINT");
  assert.equal(V.ethState(expired).detail, "The starting point this release has for Ethereum no longer works. Update the validator.");
});

test("Ethereum: servers nobody asked yet are never 'no server answers'", () => {
  store.clear();
  const S = connecting(0, ["NOT_ASKED", "NOT_ASKED"]);
  S.status.data.connecting = null;
  const e = V.ethState(S);
  assert.doesNotMatch(e.detail, /server answer/);
  assert.equal(e.blocker, undefined);
  // asked, and none answers: said, as before
  const asked = connecting(2, ["FAILING", "SLOW"]);
  asked.status.data.connecting = null;
  assert.match(V.ethState(asked).detail, /^No Ethereum server answers right now\./);
});

// ---------------------------------------------------------------- progress that never goes back
// rc.8 testers: about 92% fell to 90%, and 85% to 0%, when the phase
// calculation switched (the scan's own 0-99% beside the node's per mille).
function joining(o) {
  const st = status({ today: T, history: o.history || "NETWORK_AGREED", peers: 4, progress: o.p, note: o.note || "", cycles: [rec(T, "OPEN")] });
  st.data.history_stage = o.stage;
  if (o.blocks) st.data.blocks = o.blocks;
  return st;
}
const stepPct = (S, id) => V.readiness(S).steps.find((x) => x.id === id).pct;

test("progress: the rebuild step is one scale through its phases, and never goes back", () => {
  store.clear();
  // one page, the node's answers one after another, as app.js keeps S
  const S = state(joining({ stage: "REBUILDING", p: 850, note: "history from the network's agreement of cycle 20769; reproducing its root" }));
  const seen = [];
  const next = (o) => { S.status = joining(o); seen.push(stepPct(S, "rebuild")); };
  next({ stage: "REBUILDING", p: 850 });                                                          // imported, blocks not started
  next({ stage: "BLOCKS", p: 850, blocks: { read: 0, total: 96000, headers: 0 } });               // the headers' count comes
  next({ stage: "BLOCKS", p: 862, blocks: { read: 0, total: 96000, headers: 48000 } });
  next({ stage: "BLOCKS", p: 875, blocks: { read: 0, total: 96000 } });
  next({ stage: "BLOCKS", p: 896, blocks: { read: 88000, total: 96000 } });                       // about 92% of the scan
  next({ stage: "BLOCKS", p: 896 });                                                              // the count gone for a poll
  next({ stage: "REBUILDING", p: 900 });                                                          // rebuilding the day
  assert.deepEqual(seen, [null, 0, 22, 45, 86, 86, 90]);
  for (let i = 1; i < seen.length; i++) assert.ok((seen[i] ?? 0) >= (seen[i - 1] ?? 0), `never back: ${seen}`);
});

test("progress: the download step ends at 100% on either measure, and a new attempt counts afresh", () => {
  store.clear();
  const S = state(joining({ stage: "DOWNLOADING", p: 380, history: "NONE", note: "taking the agreed history from peers: 17500 of 43750 leaves" }));
  assert.equal(stepPct(S, "download"), 40, "the leaves");
  // the join's own note over the leaves: the per mille, on the same scale
  S.status = joining({ stage: "DOWNLOADING", p: 793, history: "NONE", note: "taking the history of cycle 20769 from 2 peers" });
  assert.equal(stepPct(S, "download"), 99);
  S.status = joining({ stage: "DOWNLOADING", p: 380, history: "NONE", note: "taking the history of cycle 20769 from 2 peers" });
  assert.equal(stepPct(S, "download"), 40, "a lower per mille is a new attempt: afresh, never kept at 99%");
  // the same per mille with a rounding below what was shown: kept
  S.status = joining({ stage: "DOWNLOADING", p: 380, history: "NONE", note: "taking the agreed history from peers: 17400 of 43750 leaves" });
  assert.equal(stepPct(S, "download"), 40);
});

// ---------------------------------------------------------------- Signed today, at the top
// rc.8 tester: ticks and "Nothing to do." left them unsure the PC had
// signed. Once it has, Today says so plainly over the headline.
function signedDay(o = {}) {
  const own = { ...outcome({ outcome: o.outcome || "SIGNED", inCert: o.inCert ?? true, published: o.published === undefined ? T * DAY + 960 : o.published }), signed_unix: o.at === undefined ? T * DAY + 17 * 60 : o.at };
  const r = rec(T, o.state || "SIGNED", { computed: true, keys: [own], cert: cert(T, { acc: 5, signed: 5, final: !!o.final }) });
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + (o.hour ?? 15) * 3600, cycles: [r] });
  return state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
}
const top = (S) => all(V.today(S, actions()).main, "p.signedline").map(textOf)[0] || null;

test("Today: 'Signed today at 00:17 UTC' over the headline once this computer signed", () => {
  store.clear();
  L.setLocalTime(false);
  // signed, not in a certificate yet (rc.10: once it is, it says counted)
  const S = signedDay({ inCert: false });
  const v = V.today(S, actions());
  assert.equal(top(S), "Signed today at 00:17 UTC");
  // over the headline, under the day's label
  const htext = all(v.main, "div.htext")[0];
  const kids = htext.children.map((k) => k.getAttribute("class") || "");
  assert.ok(kids.findIndex((c) => /signedline/.test(c)) < kids.findIndex((c) => /display/.test(c)), kids.join(" | "));
  // in the certificate: the holder's part under the headline's count, the
  // identity and this computer said apart (1 Dec), never also over it
  const fin = V.today(signedDay({ state: "CERTIFIED", final: true, hour: 20 }), actions());
  assert.deepEqual(all(fin.main, "p.signedline").map(textOf), ["This computer signed it for your identity."]);
  const fkids = all(fin.main, "div.htext")[0].children.map((k) => k.getAttribute("class") || "");
  assert.ok(fkids.findIndex((c) => /yourpart/.test(c)) > fkids.findIndex((c) => /display/.test(c)), fkids.join(" | "));
  // with this computer's time chosen: both, as every time on the page
  L.setLocalTime(true);
  assert.equal(top(S), "Signed today at 19:17 your time (Sat 00:17 UTC)");
  L.setLocalTime(false);
  // a page not signed in gets no time (the API blanks it)
  assert.equal(top(signedDay({ at: null, inCert: false })), "Signed today");
});

test("Today: no signed line before this computer signs, or when it didn't", () => {
  store.clear();
  assert.equal(top(signedDay({ outcome: "PENDING", inCert: false, published: null, at: null })), null);
  assert.equal(top(signedDay({ outcome: "NOT_SIGNED", inCert: false, published: null, at: null, state: "CERTIFIED", final: true, hour: 20 })), null);
});

test("Today on a phone: the signed line stays between the day's label and the headline", async () => {
  const { readFileSync } = await import("node:fs");
  const css = readFileSync(new URL("../assets/app.css", import.meta.url), "utf8");
  // the phone orders the hero's parts: the eyebrow 1, the headline 2
  assert.match(css, /\.hero \.eyebrow \{ order: 1;/);
  assert.match(css, /@media \(max-width: 760px\) \{ \.hero \.signedline \{ order: 1;/, "not first by default order 0 (rc.9 render at 390)");
});

// ---------------------------------------------------------------- rc.10: counted for your identity
// "Signed today, counted for your identity." once this
// computer's signature is in the day's certificate; History says it of a
// past day; the Keys row's outline for today means "not yet".
test("rc.10: counted for your identity, on Today, History's rows and calendar, and the Keys hint", () => {
  store.clear();
  L.setLocalTime(false);
  // Today: in the certificate, said under the headline and its count
  // (1 Dec: the news is the day; one line on the holder's part)
  const S = signedDay({ state: "CERTIFIED", final: true, hour: 20 });
  S.network.accounts = 5;
  assert.equal(top(S), "This computer signed it for your identity.");
  assert.match(textOf(V.today(S, actions()).main), new RegExp(`^Today Final ${L.dayDate(T)} is agreed\\. Of the 5 identities your validator sees, 5 signed it\\. This computer signed it for your identity\\. `));
  // History: a past day's row (after the first certificate's own row) and
  // its calendar circle
  const two = (() => {
    const mk = (day) => rec(day, "CERTIFIED", { computed: true, keys: [{ ...outcome({ outcome: "SIGNED", inCert: true, published: day * DAY + 960 }), signed_unix: day * DAY + 1020 }], cert: cert(day, { acc: 5, signed: 5, final: true }) });
    const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 20 * 3600, cycles: [mk(T - 1), mk(T)] });
    return state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  })();
  const h = P.history(two, actions());
  // rc.18: the row in short, "counted" said once per row, the network's
  // words under their label
  assert.match(textOf(h.main), new RegExp(`${L.dayDate(T)} Signed and counted Network: Agreed, 5 identities`));
  assert.match(textOf(h.main), new RegExp(`${L.dayDate(T - 1)} Signed and counted Your first certificate\\.`), "the first keeps its own line");
  const circle = all(h.main, "span.d").find((x) => (x.getAttribute("title") || "").startsWith(L.dayDate(T)));
  assert.equal(circle.getAttribute("title"), `${L.dayDate(T)}: signed, counted for your identity`);
  // a day signed, its signature not in the certificate yet: no "counted"
  const open = signedDay({ inCert: false });
  assert.doesNotMatch(textOf(P.history(open, actions()).main), /counted for your identity|Signed and counted/);
  // a day a key of the account signed twice (P53 §13.1): never "counted",
  // on Today, History's row or its picture
  const twice = signedDay({ state: "CERTIFIED", final: true, hour: 20 });
  twice.alerts = [{ id: 9, code: "KEY_EXCLUDED", severity: "AL1", cycle_day: T, message: "excluded", raised_unix: T * DAY, acknowledged: false }];
  assert.notEqual(top(twice), "This computer signed it for your identity.");
  assert.doesNotMatch(textOf(V.today(twice, actions()).main), /counted for your identity/);
  const ht = P.history(twice, actions()).main;
  assert.doesNotMatch(textOf(ht), /counted for your identity|Signed and counted/);
  assert.ok(all(ht, "span.d").every((x) => !/counted/.test(x.getAttribute("title") || "")), "no picture says counted");
  // the Keys row's hint: today's outline is "not yet"
  assert.equal(V.DAYS_CAPTION, "The last 7 days, oldest first. Today's is outlined, empty until it signs.");
});

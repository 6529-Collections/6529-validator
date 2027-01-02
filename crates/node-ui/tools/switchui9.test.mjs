// rc.9, the network D168: Today's line before the day signed TDH starts
// again (mainnet Sun 8 Nov 2026, cycle 20765), so no holder is surprised
// that day. Quiet (an info line with a How?), the date from the network's
// own field, and gone from that day on, when Today is back within its
// budgets (the line is docs/ui-words.md's one named exception).
//
//   node --test crates/node-ui/tools/switchui9.test.mjs

process.env.TZ = "America/New_York";

const { test } = await import("node:test");
const assert = (await import("node:assert/strict")).default;
const { installDom, textOf, all } = await import("./dom.mjs");
const { DAY, ACCOUNT, rec, grant, status, state, actions, cert, outcome } = await import("./fixtures.mjs");

const { store } = installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");

const FROM = 20765;

// A calm day: signed, being agreed.
function day(today, from) {
  const own = { ...outcome({ outcome: "SIGNED", inCert: true, published: today * DAY + 960 }), signed_unix: today * DAY + 17 * 60 };
  const r = rec(today, "SIGNED", { computed: true, keys: [own], cert: cert(today, { acc: 5, signed: 5 }) });
  const st = status({ today, grantedFor: ACCOUNT, lastSigned: today, now: today * DAY + 15 * 3600, cycles: [r] });
  if (from !== undefined) st.network.signed_tdh_from = from;
  return state(st, { grants: [grant({ from: today - 5, state: "EFFECTIVE" })] });
}
const notes = (S) => all(V.today(S, actions()).main, "p.switchnote");

test("before the day signed TDH starts: one quiet line at the top of Today, the rest behind its How?", () => {
  store.clear();
  L.setLocalTime(false);
  for (const today of [FROM - 2, FROM - 1]) {
    const S = day(today, FROM);
    const n = notes(S);
    assert.equal(n.length, 1, `shown on ${today}`);
    assert.match(textOf(n[0]), /^Signed TDH restarts Sun 8 Nov, 00:00 UTC\. How\? It starts again with the correct totals\. This validator switches by itself, so there is nothing to do\.$/);
    // an info line, never an alert or a step to take
    assert.equal(all(n[0], "details.how").length, 1);
    assert.doesNotMatch(n[0].getAttribute("class"), /alert|warn|bad/);
    // the budget's named exception, with its own days (budgets.mjs EXEMPT)
    assert.equal(n[0].getAttribute("data-words-exempt"), "switch-notice");
    assert.equal(Number(n[0].getAttribute("data-today")), today);
    assert.equal(Number(n[0].getAttribute("data-until")), FROM);
    // it sits in the action slot's place, with "Nothing to do." still there
    assert.match(textOf(V.today(S, actions()).main), /Nothing to do\./);
  }
});

test("from the day signed TDH starts, the line is gone, so Today is back within its budgets", () => {
  store.clear();
  for (const today of [FROM, FROM + 1, FROM + 30]) assert.equal(notes(day(today, FROM)).length, 0, `gone on ${today}`);
  assert.equal(V.switchNotice(day(FROM, FROM)), null);
  // a network with one chain never shows it
  assert.equal(notes(day(FROM - 1)).length, 0);
});

test("the date is the network's own: a test network's day, and this computer's time when chosen", () => {
  store.clear();
  // a devnet whose chain 2 starts on Tue 3 Nov
  const S = day(20759, 20760);
  assert.match(textOf(notes(S)[0]), /^Signed TDH restarts Tue 3 Nov, 00:00 UTC\./);
  L.setLocalTime(true);
  assert.equal(V.switchNotice(day(FROM - 1, FROM)).line, "Signed TDH restarts Sat 7 Nov, 19:00 your time (Sun 00:00 UTC).");
  L.setLocalTime(false);
});

// ---------------------------------------------------------------- Help: one TDH
// D168: leaving the two burn addresses out of the total was
// wrong, never "by design". Help shows no total, and never says one leaves
// them out.
const E = await import("../assets/explain.js");
const helpAll = (S) => ["day", "glossary"].map((g) => textOf(E.topic(S, actions(), g).main)).join(" ") + textOf(E.help(S, actions()).main);

test("Help: no day's total, and no word of one that leaves the burn addresses out", () => {
  store.clear();
  for (const S of [day(FROM - 1, FROM), day(FROM, FROM), day(FROM + 10, FROM)]) {
    const t = helpAll(S);
    assert.doesNotMatch(t, /leaves out the two burn|by design|Total TDH|without (the )?sinks/i);
  }
});

test("the day receipt: a day from before signed TDH started shows no total", () => {
  store.clear();
  const S = day(FROM + 3, FROM);
  const at = (d, total) => {
    const r = rec(d, "SIGNED", { computed: true, cert: cert(d, { acc: 5, signed: 5 }) });
    r.header.total_tdh = total;
    S.status.cycles.push(r);
    return textOf(V.certificate(S, actions(), d).main);
  };
  const pre = at(FROM - 2, 2_120_000_000);
  assert.match(pre, /What they computed \w{3} \d{1,2} \w{3}'s TDH, across 10 identities\./);
  assert.doesNotMatch(pre, /2,120,000,000|burn addresses/);
  assert.match(at(FROM, 2_121_200_000), /What they computed \w{3} \d{1,2} \w{3}'s TDH, 2,121,200,000, across 10 identities\./);
});

// ---------------------------------------------------------------- chain 2's first day
test("on chain 2 the network's first day is chain 2's, also before the network view loads", () => {
  store.clear();
  const S = day(FROM + 6, FROM);
  S.status.network.chain_id = "6529-validator-2";
  S.network = null;
  assert.equal(V.chainNumber(S), 2);
  assert.equal(V.networkFirstDay(S), FROM, "never chain 1's Sun 1 Nov");
  // the node's own exact answer stays first
  S.network = { first_day: FROM, first_day_exact: true };
  assert.equal(V.networkFirstDay(S), FROM);
  // chain 1: as before
  const one = day(FROM - 1, FROM);
  one.network = null;
  assert.equal(V.chainNumber(one), 1);
  assert.equal(V.networkFirstDay(one), V.MAINNET_FIRST_DAY);
});

// ---------------------------------------------------------------- day one's rule, on each chain
// rc.9: chain 1's lease carries into chain 2, so chain
// 2's first day is an ordinary day. "On day one only the accounts that
// sign take part" belongs to chain 1's day one alone.
const P = await import("../assets/pages.js");
const N = await import("../assets/network.js");
function firstDay(chain) {
  const d = chain === 2 ? FROM : V.MAINNET_FIRST_DAY;
  const c = cert(d, { final: true, acc: 5, signed: 5, sw: 100 });
  Object.assign(c, { roster_accounts: 5, w: 100, signed_weight: 100 });
  const r = rec(d, "CERTIFIED", { computed: true, cert: c, keys: [{ ...outcome({ outcome: "SIGNED", inCert: true, published: d * DAY + 960 }), signed_unix: d * DAY + 900 }] });
  const st = status({ today: d, grantedFor: ACCOUNT, lastSigned: d, now: d * DAY + 20 * 3600, cycles: [r] });
  st.network.signed_tdh_from = FROM;
  if (chain === 2) st.network.chain_id = "6529-validator-2";
  const S = state(st, { recent: [c], grants: [grant({ from: d, state: "EFFECTIVE" })] });
  S.network = { ...S.network, first_day: d, first_day_exact: true };
  return { S, d };
}
const certText = (S, d) => textOf(V.certificate(S, actions(), d, 1).main).replace(/\u00a0/g, " ");

test("chain 1's day one keeps day one's rule", () => {
  store.clear();
  const { S, d } = firstDay(1);
  assert.equal(V.dayOneRule(S, d), true);
  const t = certText(S, d);
  assert.match(t, /On day one only the identities that sign take part\./);
  assert.match(t, /By its TDH on day one itself, which had no day before\./);
  assert.match(V.agreedLede(S, S.status.cycles[0].certificate), /On day one only the identities that sign take part/);
});

test("chain 2's first day is an ordinary day: the past week counts, by the day before", () => {
  store.clear();
  const { S, d } = firstDay(2);
  assert.equal(V.networkFirstDay(S), d, "still the network's first day by name");
  assert.equal(V.dayOneRule(S, d), false);
  const t = certText(S, d);
  assert.doesNotMatch(t, /On day one only the identities that sign take part|TDH that took part|which had no day before/);
  assert.match(t, /Only identities that signed in the past week count\./);
  assert.match(t, /By its TDH on Sat 7 Nov, the day before\./);
  assert.doesNotMatch(V.agreedLede(S, S.status.cycles[0].certificate), /On day one/);
  assert.equal(V.agreedHow(V.dayOneRule(S, d)), V.AGREED_HOW);
  // Network's figures: validating TDH, never "taking part"
  const net = textOf(P.network(S, actions()).main);
  assert.doesNotMatch(net, /TDH taking part|On day one only/);
  assert.equal(typeof N.network, "function");
});

// ---------------------------------------------------------------- the TDH this release carries
// One TDH, burn addresses included, and no second figure
// (D168). The total this release carries (views.js BUNDLED, cycle
// 20757) and any day agreed before the switch left them out, so the join
// screens show no total until a day from the switch on is agreed.
test("the join screens show no total from before the switch, and no label for one", () => {
  store.clear();
  const S = day(FROM - 1, FROM);
  S.network = { ...S.network, newest_agreed_header: null };
  // the release's own figure is from the switch day: its total counts them
  const t = textOf(V.checkingCard(S, { this: "this computer", This: "This computer" }));
  assert.match(t, /^6529 Network's TDH for Sun 8 Nov 2,138,433,539 TDH TDH is spread across 10,272 identities\./);
  assert.doesNotMatch(t, /2,113,960,865|burn/);
  // an agreed day before the switch: no total either
  S.network.newest_agreed_header = { cycle_day: FROM - 2, total_tdh: 2_120_000_000, identity_count: 10_290 };
  assert.doesNotMatch(textOf(V.checkingCard(S, { this: "this computer", This: "This computer" })), /2,120,000,000|burn/);
  // a day after the release's agreed: its total, the burn addresses in it,
  // nothing to say
  const after = day(FROM + 2, FROM);
  after.network = { ...after.network, newest_agreed_header: { cycle_day: FROM + 1, total_tdh: 2_121_200_000, identity_count: 10_294 } };
  const a = textOf(V.checkingCard(after, { this: "this computer", This: "This computer" }));
  assert.match(a, /2,121,200,000 TDH TDH is spread across 10,294 identities\./);
  assert.doesNotMatch(a, /burn/);
});

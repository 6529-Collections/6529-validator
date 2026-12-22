// 0.31.1, the day ring (a tester on 0.31.0). Today's ring for Wed 2 Dec
// showed "Agreed" over 144.4M TDH with its 2/3 mark at 96.3M, and its list
// held 100 identities, while the 6529 chain's tally for the day was
// 449.47M of about 632.9M (421.93M needed) from 298 identities and 314
// keys. The ring took W from this computer's own certificate, on its own
// list of the identities whose votes it heard (protocol lease.rs). Now
// the ring and the certificate take the chain's tally and its bar where
// the node holds them (dayline.js chainBar), the list is the chain's
// roster, a page at a time, and where only this computer's own view
// exists it says so. Every figure is made up.
//
//   node --test crates/node-ui/tools/dayring311.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, KEY_ID, outcome, rec, grant, status, state, actions, root } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const SH = await import("../assets/shield.js");
const L = await import("../assets/lib.js");

// Wed 2 Dec 2026, the tester's day
const T = 20789;
const ROOT = root(T), OTHER = "0x" + "a7".repeat(32);
// The chain's root of the day is a dayRoot, never a certificate's
// cycleRoot: this computer's own, and the tally's unless o.root
const DAYROOT = "0x" + "0d".repeat(32);
const authorized = { grants: [grant({ from: V.MAINNET_FIRST_DAY, state: "EFFECTIVE" })] };
const O = { This: "This computer", this: "this computer", device: "Mac mini" };
const wallet = (i) => "0x" + (i + 1).toString(16).padStart(40, "0");

// This computer's own list for the day: n identities, the first k signed
// the leading result, the last one another result with all of its TDH,
// the rest didn't sign. With the tester's figures at n = 100, k = 90:
// 131.1M of 144.4M TDH, and 108K for another result.
function local(n, k) {
  const each = 1457000, last = 108000;
  const accounts = Array.from({ length: n }, (_, i) => {
    const weight = i === n - 1 ? last : each;
    const signed = i < k ? [{ root: ROOT, keys: 1, weight }] : i === n - 1 ? [{ root: OTHER, keys: 1, weight }] : [];
    return { wallet: wallet(i), tdh: weight, weight, limit: "NONE", own: false, keys: 1, signed };
  });
  const w = accounts.reduce((a, x) => a + x.weight, 0);
  const base = (r, sw, signers, unsigned, level) => ({
    cycle_day: T, cycle_root: r, level, signed_weight: sw, w, weight_own_node: 0, weight_verified: sw, raw_signed_tdh: sw, raw_registered_tdh: w, network_tdh: 3 * w,
    signing_accounts: signers.length, roster_count: n, roster_root: root(T + 1), weight_basis: root(T - 1), flags: ["FINAL"], excluded_accounts: 0, verified_here: true,
    ours: r === ROOT, key_count: n, signed_keys: signers.length, roster_accounts: n, signer_weights: signers, unsigned_weights: unsigned, own_weight: null, own_signed: 0, reported_by: 0, strong_unix: null,
  });
  const lead = base(ROOT, k * each, Array(k).fill(each), [...Array(n - 1 - k).fill(each), last], "STRONG");
  const other = base(OTHER, last, [last], Array(n - 1).fill(each), "WEAK");
  return { accounts, lead, other, w };
}

// The chain's roster for the day: 298 identities, 314 keys (the first 16
// identities run two), this computer's key under its own identity, the
// heaviest. Five identities are on their first day (F, 10M), ten haven't
// signed on the chain in the past day (17.105M), and the rest (X) hold
// 632.895M of W's 660M: the bar's base is max(X, 3/4 (W - F)) = X, whose
// 2/3, plus one, is the tally's needed.
const ROSTER_ACCOUNTS = 298, ROSTER_KEYS = 314;
const FIRST = new Set([293, 294, 295, 296, 297]), INACTIVE = new Set([280, 281, 282, 283, 284, 285, 286, 287, 288, 289]);
const X = 632895000, F_W = 10000000, IDLE_W = 17105000;
function roster() {
  const keys = [];
  for (let i = 0; i < ROSTER_ACCOUNTS; i++) {
    const account = i === 0 ? ACCOUNT : wallet(i);
    const n = i < ROSTER_KEYS - ROSTER_ACCOUNTS ? 2 : 1;
    for (let j = 0; j < n; j++) {
      const id = i === 0 && j === 0 ? KEY_ID : "0x" + (i * 4 + j + 1).toString(16).padStart(64, "0");
      const weight = FIRST.has(i) ? F_W / FIRST.size : INACTIVE.has(i) ? IDLE_W / INACTIVE.size : i === 0 ? 9000000 : 2000000 + (ROSTER_ACCOUNTS - i) * 1000;
      keys.push({ key_id: id, key_code: id.slice(-8), account, weight, active: !FIRST.has(i) && !INACTIVE.has(i), first: FIRST.has(i) });
    }
  }
  // the counted identities' weights add up to X: the last of them takes the rest
  const counted = keys.filter((k) => k.active);
  const last = counted[counted.length - 1];
  last.weight += X - counted.reduce((a, k) => a + k.weight, 0);
  for (const k of keys) k.weight = String(k.weight);
  const w = keys.reduce((a, k) => a + Number(k.weight), 0);
  return { day: T, date: "2026-12-02", state: "live", held: true, accounts: ROSTER_ACCOUNTS, validators: ROSTER_KEYS, w: String(w), active: counted.length, active_accounts: ROSTER_ACCOUNTS - FIRST.size - INACTIVE.size, keys, as_of: { height: 9, time: 9, final: false } };
}
// The tally's needed: more than 2/3 of X.
const NEEDED = Math.floor((2 * X) / 3) + 1;

// The chain's day: the tester's tally, passed and applied; o.root another
// result's, o.tally none (the day listed, nothing signed on the chain yet).
const chainDays = (o = {}) => ({
  active: true, catching_up: !!o.catching, agree_from_day: T - 10, agree_from_date: "x", next_day: o.tally === null ? T : T + 1,
  days: [{
    day: T, date: "2026-12-02", own: { state: "computed", root: DAYROOT }, attest: { state: "included", round: T, block: 52001, keys: 1 },
    tally: o.tally === null ? null : { round: T, root: o.root || DAYROOT, weight: "449470000", needed: String(NEEDED), by_class: [], passed: o.passed ?? true, ...(o.tally || {}) },
    applied: o.passed === false || o.tally === null ? null : { height: 52010, slot: 1, time: (T * DAY + 9000) * 1000 }, final: false,
    disagreeing: o.disagreeing || "108000", abstaining: "0", withholding: [], withholding_weight: "0",
  }],
});

// Today after the close, this computer's key in the certificate, its own
// list of n identities; o.chain: the chain's days, o.roster its roster.
function scene(o = {}) {
  const { accounts, lead, other } = local(o.n ?? 100, o.k ?? 90);
  const key = outcome({ outcome: "SIGNED", inCert: true, published: T * DAY + 960 });
  const r = rec(T, "CERTIFIED", { computed: true, keys: [key], cert: lead });
  r.other_roots = [other];
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 20 * 3600, cycles: [r] }), authorized);
  S.details[T] = { record: r, votes_by_root: [], reports: [], accounts };
  if (o.chain) S.chainDays = o.chain;
  if (o.roster) S.chainRoster = o.roster;
  return S;
}

const A = () => {
  const a = actions();
  a.rerender = () => {};
  return a;
};
const ringText = (main) => all(main.querySelector("svg.meter"), "text").map((t) => textOf(t));
const ringId = (key) => `ring-${key}-${T}`;

test("the tester's day: Today's ring is the chain's, its total, its 2/3 mark and its agreed, never this computer's 144.4M", () => {
  store.clear();
  const S = scene({ chain: chainDays(), roster: roster() });
  const mm = V.dayMeterModel(S, V.machine(S), T, { tdh: true });
  // 0.31.0 drew 144.4M, its 2/3 mark at 96.3M
  assert.equal(L.tdhShort(mm.w), "632.9M");
  // the whole is the TDH that counts: the roster's counted identities' X,
  // not its W, which holds first-day and idle identities too
  const R = roster();
  assert.equal(mm.w, R.keys.filter((k) => k.active).reduce((a, k) => a + Number(k.weight), 0));
  assert.equal(L.tdhShort(Number(R.w)), "660.0M");
  // the ring's 2/3 mark is the chain's own figure, to the unit
  assert.equal(SH.tdhNeeded(mm.w), NEEDED);
  assert.equal(NEEDED, 421930001);
  assert.equal(mm.mode, "total");
  assert.equal(mm.lead, 449470000);
  assert.equal(mm.second, 108000);
  assert.equal(SH.strongBy(NEEDED - 1, mm.w), false, "one short of needed is short of the mark");
  assert.equal(SH.strongBy(NEEDED, mm.w), true, "needed is past it");
  const v = V.today(S, A());
  const words = ringText(v.main);
  assert.ok(words.includes("Agreed") && words.includes("71.0% of TDH"), words.join(" | "));
  // none of this computer's own figures on the page
  const t = textOf(v.main);
  for (const old of ["144.4M", "131.1M", "96.3M"]) assert.ok(!t.includes(old), `${old} in ${t}`);
  assert.equal(textOf(all(v.main, "h1")[0]), `${L.dayDate(T)} is agreed.`);
  // The arc that signed, split as far as this computer saw it (0.31.5):
  // its 90 identities, then the rest of the chain's TDH that signed.
  assert.match(textOf(v.main.querySelector("figcaption.ringcap")), /^Each solid arc is an identity this computer saw sign, sized by its TDH; the paler arc is the rest of the TDH that signed on the 6529 chain\. The whole is the TDH that counts today\. Past the 2\/3 mark, the day is agreed\./);
  assert.match(v.main.querySelector("svg.meter").getAttribute("aria-label"), /71\.0% signed it and under 0\.1% another result; on the 6529 chain; this computer saw 90 identities sign it\.$/);
});

test("the chain's tally not yet past its bar: the ring says so, and the headline waits for the chain", () => {
  store.clear();
  const S = scene({ chain: chainDays({ passed: false, tally: { weight: "300000000" } }), roster: roster() });
  const v = V.today(S, A());
  const words = ringText(v.main);
  assert.ok(!words.includes("Agreed"), words.join(" | "));
  // the chain's figures, the TDH that signed each result of the chain's
  assert.ok(words.includes("300.0M and 108K of 632.9M TDH"), words.join(" | "));
  assert.equal(textOf(all(v.main, "h1")[0]), `${L.dayDate(T)} isn't agreed on the 6529 chain yet.`);
});

test("the ring's list is every identity on the chain's roster, 50 at a time, well past 100", () => {
  store.clear();
  const S = scene({ chain: chainDays(), roster: roster() });
  const a = A();
  const id = ringId("today");
  const button = V.today(S, a).main.querySelector("p.ringlinks").querySelector("button.ringall");
  assert.equal(textOf(button), "See every identity");
  button.click();
  assert.equal(S.ringAll[id], true);
  let main = V.today(S, a).main;
  assert.equal(textOf(main.querySelector("p.ringhead")), `The 298 identities on the 6529 chain's list for ${L.dayDate(T)}, heaviest first.`);
  assert.equal(main.querySelector("ol.ringlist").children.length, 50);
  assert.match(textOf(main.querySelector("p.ringpage")), /^50 of 298 shown\. Show 50 more$/);
  // yours first, the heaviest, by name; another with its two validators
  const rows = () => main.querySelector("ol.ringlist").children.map((li) => textOf(li));
  assert.match(rows()[0], /^Your identity 18,000,000 TDH, 2 validators\.$/);
  assert.match(rows()[1], /^0x0000…0002 Copy 4,594,000 TDH, 2 validators\.$/);
  for (const shown of [100, 150, 200, 250]) {
    main.querySelector("p.ringpage").querySelector("button").click();
    assert.equal(S.ringShown[id], shown);
    assert.equal(S.ringFocus, `${id}-i${shown - 50}`, "the focus on the first of the new page");
    main = V.today(S, a).main;
    assert.equal(main.querySelector("ol.ringlist").children.length, shown);
  }
  main.querySelector("p.ringpage").querySelector("button").click();
  main = V.today(S, a).main;
  const list = rows();
  assert.equal(list.length, 298, "every identity, none capped");
  assert.equal(new Set(list).size, 298, "each once");
  assert.equal(main.querySelector("p.ringpage"), null, "nothing left to show");
  assert.equal(S.chainRoster.keys.length, 314);
  // whose TDH doesn't count today says so: an idle identity, one on its
  // first day; a counted one says nothing more
  const row = (i) => list.find((x) => x.startsWith(`0x0000…${(i + 1).toString(16).padStart(4, "0")} `));
  assert.match(row(285), /^0x0000…011e Copy 1,710,500 TDH, 1 validator\. It hasn't signed on the 6529 chain in the past day, so its signature doesn't count today\.$/);
  assert.match(row(295), /^0x0000…0128 Copy 2,000,000 TDH, 1 validator\. Its first day on the list: it counts from the next day\.$/);
  assert.match(row(100), /^0x0000…0065 Copy [\d,]+ TDH, 1 validator\.$/);
});

// Each state of the chain's day, on Today and the certificate: the
// headline, the second result's line, the chain's verdict under it, the
// verdict and the receipt's Agreement, each from one source (0.31.1: the
// local certificate's 2.1% and Strong beside the chain's ring).
const OTHER2 = "0x" + "c3".repeat(32);
function views(o) {
  store.clear();
  const S = scene({ chain: o.chain, roster: roster() });
  const today = V.today(S, A()).main, cert = V.certificate(S, A(), T).main;
  const one = (main, sel) => textOf(main.querySelector(sel) || { childNodes: [] });
  return {
    S, today, cert,
    h1: textOf(all(today, "h1")[0]), certH1: textOf(all(cert, "h1")[0]),
    lede: textOf(all(today, "p.lede")[0]), certLede: textOf(all(cert, "p.lede")[0]),
    note: one(today, "p.splitnote"), certNote: one(cert, "p.splitnote"),
    behind: one(today, "p.chainbehind"),
    verdict: textOf(all(all(cert, "div").find((x) => x.getAttribute("id") === "verdict"), "b")[0]), certText: textOf(cert),
  };
}
const D = () => L.dayDate(T);

test("passed on the chain with a second result: agreed, the chain's share of it, the chain's verdict", () => {
  const v = views({ chain: chainDays() });
  assert.equal(v.h1, `${D()} is agreed.`);
  assert.equal(v.certH1, `${D()} is agreed.`);
  assert.equal(v.note, "Some validators signed a different result on the 6529 chain, under 0.1% of the TDH. It doesn't change the day.");
  assert.equal(v.certNote, v.note);
  assert.equal(v.lede, "The 6529 chain agreed it.");
  assert.equal(v.verdict, "Agreed on the 6529 chain");
  assert.match(v.certText, /Agreement Agreed on the 6529 chain\. More than 2\/3 of the TDH on the 6529 chain signed it\./);
  assert.doesNotMatch(v.certText, /2\.1%|Strong|Agreed, at the level/);
  // no second result on the chain: no line, even where this computer's
  // node saw the network sign two (its day.split)
  const none = views({ chain: chainDays({ tally: {} }) });
  none.S.chainDays.days[0].disagreeing = "0";
  assert.equal(textOf(V.today(none.S, A()).main.querySelector("p.splitnote") || { childNodes: [] }), "");
  none.S.status.day = { ...none.S.status.day, split: true };
  assert.equal(V.derive(none.S).split, true);
  assert.equal(all(V.today(none.S, A()).main, "p.splitnote").length, 0, "no 'Some validators signed a different result today.' under a ring of one result");
});

test("not yet past the chain's bar: not agreed on the chain yet, its second result so far, Split so far", () => {
  const v = views({ chain: chainDays({ passed: false, tally: { weight: "300000000" } }) });
  assert.equal(v.h1, `${D()} isn't agreed on the 6529 chain yet.`);
  assert.equal(v.certH1, v.h1);
  assert.equal(v.note, "So far some validators have signed a different result on the 6529 chain, under 0.1% of the TDH.");
  assert.equal(v.verdict, "Not agreed yet");
  // no time word until the chain applies the day: the certificate's own
  // Final isn't the chain's
  assert.equal(all(v.today, "span.tag").length, 0);
  assert.match(v.certText, /Agreement Not agreed on the 6529 chain yet, 47\.4% of its TDH so far\./);
  const words = ringText(v.today);
  assert.ok(words.includes("Split") && words.includes("two results so far, 47.4% and under 0.1%"), words.join(" | "));
});

test("the chain agreed another dayRoot than this computer's own: the headline is the chain's, its signature didn't count toward the day's result, the certificate keeps its own ring and can't be matched with the chain's", () => {
  // this computer's attestation of its own dayRoot, its key's 9M TDH, is
  // in the chain's disagreeing weight beside the 108K
  const v = views({ chain: chainDays({ root: OTHER2, disagreeing: "9108000" }) });
  assert.equal(v.h1, `${D()} is agreed.`);
  assert.equal(v.lede, "The 6529 chain agreed it.");
  assert.equal(textOf(v.today.querySelector("p.yourpart")), "This computer worked out a different result, so its signature didn't count toward the day's result. That isn't a fault.");
  assert.equal(v.note, "Some validators signed a different result on the 6529 chain, 1.4% of the TDH. It doesn't change the day.");
  assert.equal(v.certNote, v.note);
  // a dayRoot that differs says nothing of this certificate: never "another result"
  assert.equal(v.certLede.startsWith("The 6529 chain agreed the day."), true, v.certLede);
  // the certificate's ring is its own result's, as this computer sees it
  const mm = V.dayMeterModel(v.S, V.machine(v.S), T, { rec: V.recordOf(v.S, T), tdh: true, chain: false });
  assert.equal(mm.chain, undefined);
  assert.equal(mm.seen, true);
  const words = ringText(v.cert);
  assert.ok(words.includes("your validator sees"), words.join(" | "));
  // its centre: this result's TDH as this computer sees it, never a green
  // Agreed beside the chain's other result (0.31.1)
  assert.deepEqual(words.slice(words.indexOf("131.1M")), ["131.1M", "of 144.4M TDH", "your validator sees"], words.join(" | "));
  assert.ok(!words.includes("Agreed") && !words.includes("Split"), words.join(" | "));
  assert.equal(v.verdict, "The 6529 chain agreed the day");
  assert.match(v.certText, /Their TDH of the TDH your validator sees 131\.1M of 144\.4M/);
  assert.match(v.certText, /Agreement The 6529 chain agreed the day\./);
  assert.doesNotMatch(v.certText, /another result/);
  // still leading on the chain, not passed
  const lead = views({ chain: chainDays({ root: OTHER2, passed: false, disagreeing: "9108000" }) });
  assert.equal(lead.note, "So far some validators have signed a different result on the 6529 chain, 1.4% of the TDH.");
  assert.equal(lead.verdict, "Not agreed on the 6529 chain yet");
});

test("the chain decides the day and holds no tally yet: never 'is agreed', whatever this computer's certificate says", () => {
  const v = views({ chain: chainDays({ tally: null }) });
  assert.equal(V.recordOf(v.S, T).certificate.level, "STRONG", "this computer's own certificate is Strong");
  assert.equal(v.h1, `${D()} isn't agreed on the 6529 chain yet.`);
  assert.equal(v.certH1, v.h1);
  // the ring is this computer's own, said so, and never Agreed while the
  // chain hasn't counted the day (0.31.1); the second result
  // its own, with no word on the day's result
  const words = ringText(v.today);
  assert.deepEqual(words.slice(words.indexOf("131.1M")), ["131.1M", "of 144.4M TDH", "your validator sees"], words.join(" | "));
  assert.ok(!words.includes("Agreed"), words.join(" | "));
  // and its spoken words: the figures, no verdict word
  assert.match(v.today.querySelector("svg.meter").getAttribute("aria-label"), /: 90\.8% signed one result and 0\.1% another, as your validator sees it; /);
  assert.doesNotMatch(v.today.querySelector("svg.meter").getAttribute("aria-label"), /agreed|split/i);
  assert.equal(v.note, "Some identities signed a different result, 0.1% of the TDH your validator sees.");
  assert.equal(v.behind, "");
  // the certificate's verdict and Agreement follow the chain, not Strong
  assert.equal(v.verdict, "Not agreed on the 6529 chain yet");
  assert.match(v.certText, /Agreement Not agreed on the 6529 chain yet\. It holds no signatures of the day yet\./);
  assert.doesNotMatch(v.certText, /Agreed · Strong|Agreed, at the level/);
  // catching up with the chain: the chain may be further on
  const c = views({ chain: chainDays({ tally: null, catching: true }) });
  assert.equal(c.behind, `This computer is still catching up with the 6529 chain, so the chain may be further on with ${D()} than it shows.`);
  assert.equal(textOf(c.cert.querySelector("p.chainbehind")), c.behind);
});

test("without the chain: the certificate's own agreed, and its second result as this computer sees it", () => {
  const v = views({});
  assert.equal(v.h1, `${D()} is agreed.`);
  assert.equal(v.note, "Some identities signed a different result, 0.1% of the TDH your validator sees. It doesn't change the day's result.");
  assert.equal(v.verdict, "Agreed · Strong");
});

test("a day whose chain roster the page doesn't hold: the ring is the chain's, its list this computer's own, said so", () => {
  store.clear();
  const S = scene({ chain: chainDays() });
  const a = A();
  const id = ringId("today");
  const button = V.today(S, a).main.querySelector("p.ringlinks").querySelector("button.ringall");
  assert.equal(textOf(button), "See the identities your validator sees");
  button.click();
  const main = V.today(S, a).main;
  assert.equal(textOf(main.querySelector("p.ringhead")), "The 100 identities your validator sees, heaviest first. The 6529 chain's list for the day isn't here.");
  assert.equal(main.querySelector("ol.ringlist").children.length, 50);
  assert.match(textOf(main.querySelector("p.ringpage")), /^50 of 100 shown\. Show 50 more$/);
  assert.equal(S.ringAll[id], true);
});

test("the certificate's figures are the chain's where it holds this result's tally", () => {
  store.clear();
  const S = scene({ chain: chainDays(), roster: roster() });
  const t = textOf(V.certificate(S, A(), T).main);
  assert.match(t, /TDH signed on the 6529 chain 449\.5M of 632\.9M 71\.0%/);
  assert.match(t, /To be agreed, a day needs more than 2\/3 of that TDH 421\.9M 66\.7%/);
  assert.doesNotMatch(t, /144\.4M|96\.3M/);
  // this computer's own count, said as its own
  assert.match(t, /Identities that signed of the identities your validator sees 90 of 100/);
  assert.doesNotMatch(t, /90 of 100 identities/);
});

test("without the chain's figures, the ring is this computer's own view, and says so", () => {
  store.clear();
  const S = scene();
  const mm = V.dayMeterModel(S, V.machine(S), T, { tdh: true });
  assert.equal(mm.chain, undefined);
  assert.equal(mm.seen, true);
  const v = V.today(S, A());
  const words = ringText(v.main);
  assert.ok(words.includes("Agreed") && words.includes("your validator sees"), words.join(" | "));
  assert.match(textOf(v.main.querySelector("figcaption.ringcap")), /^Each arc is an identity your validator sees, sized by its TDH\. The mark is 2\/3 of their TDH\./);
  assert.equal(textOf(all(v.main, "p.lede")[0]), "Of the 100 identities your validator sees, 90 signed it.");
  assert.match(v.main.querySelector("svg.meter").getAttribute("aria-label"), /as your validator sees it/);
  const c = textOf(V.certificate(S, A(), T).main);
  assert.match(c, /Their TDH of the TDH your validator sees 131\.1M of 144\.4M/);
  assert.match(c, /To be agreed, a day needs more than 2\/3 of what your validator sees 96\.2M/);
});

test("this computer's own list pages too: 298 identities it heard from, 50 at a time", () => {
  store.clear();
  const S = scene({ n: 298, k: 280 });
  const a = A();
  const id = ringId("today");
  const button = V.today(S, a).main.querySelector("p.ringlinks").querySelector("button.ringall");
  assert.equal(textOf(button), "See the identities your validator sees");
  button.click();
  let main = V.today(S, a).main;
  assert.equal(textOf(main.querySelector("p.ringhead")), "The 298 identities your validator sees. The network may have more.");
  assert.equal(main.querySelector("ol.ringlist").children.length, 50);
  while (main.querySelector("p.ringpage")) {
    main.querySelector("p.ringpage").querySelector("button").click();
    main = V.today(S, a).main;
  }
  assert.equal(main.querySelector("ol.ringlist").children.length, 298);
  assert.equal(S.ringShown[id], 300);
});

test("one rule for the chain's roster: Network's today and the ring's day read it alike", async () => {
  store.clear();
  const N = await import("../assets/network.js");
  const D = await import("../assets/dayline.js");
  const S = scene({ roster: roster() });
  assert.equal(N.chainRosterOf(S), D.rosterOf(S, T));
  assert.equal(D.rosterOf(S, T - 1), null, "another day's isn't the ring's");
  S.chain = { network_id: "0x01", start_time: 1 };
  S.chainRosterOf = "0x02|1";
  assert.equal(N.chainRosterOf(S), null, "another chain's");
  assert.equal(D.rosterOf(S, T), null);
  assert.equal(N.chainOf(S), D.chainOf(S));
});

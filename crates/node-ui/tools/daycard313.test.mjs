// The day card on a day the 6529 chain holds (Fri 4 Dec 2026). A tester's
// card read "Of the 109 identities your validator sees, 99 signed a
// different result from the 6529 chain's" and "The 6529 chain agreed
// another result" while the chain had counted no other result: the page
// compared the network certificate's root (a cycleRoot) with the chain's
// tally root (a dayRoot), two hashes of one day that are never equal. The
// fixtures here are real-shaped: the two roots differ, as on the network,
// and what the chain's day read can hold is what the chain can produce
// (an attestation in a block always holds its award mark: the window
// refuses one once the next day applied). Now, on a day the chain holds a
// tally of, the card says the chain's verdict, this computer's part from
// the chain's read ("count" is counting toward the day's result, said
// only where the read shows it), and another result only where the chain
// counted one. Every figure and root is made up.
//
//   node --test crates/node-ui/tools/daycard313.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, KEY_ID, outcome, rec, grant, status, state, actions, root } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const DL = await import("../assets/dayline.js");
const L = await import("../assets/lib.js");

// Fri 4 Dec 2026
const T = 20791;
// The network certificate's root (a cycleRoot), and the chain's (a
// dayRoot): one honest day, two hashes.
const CYCLE = root(T), DAYROOT = "0x0af06c23" + "4d1e".repeat(13) + "9a2cb6f2";
const OTHER_CYCLE = "0x" + "a7".repeat(32), OTHER_DAY = "0x" + "5e".repeat(32);
const authorized = { grants: [grant({ from: V.MAINNET_FIRST_DAY, state: "EFFECTIVE" })] };
const wallet = (i) => "0x" + (i + 1).toString(16).padStart(40, "0");
const APPLIED_MS = T * DAY * 1000 + 9 * 3600 * 1000;

// This computer's own list for the day, as the tester's: 109 identities,
// 99 signed the leading result, one another, the rest didn't sign.
// o.mine: this computer's own result is the other one (the minority's).
function local(o = {}) {
  const n = 109, k = 99, each = 1457000, last = 108000;
  const accounts = Array.from({ length: n }, (_, i) => {
    const weight = i === n - 1 ? last : each;
    const signed = i < k ? [{ root: CYCLE, keys: 1, weight }] : i === n - 1 ? [{ root: OTHER_CYCLE, keys: 1, weight }] : [];
    return { wallet: wallet(i), tdh: weight, weight, limit: "NONE", own: false, keys: 1, signed };
  });
  const w = accounts.reduce((a, x) => a + x.weight, 0);
  const own = o.mine === "other" ? OTHER_CYCLE : CYCLE;
  const base = (r, sw, signers, unsigned, level) => ({
    cycle_day: T, cycle_root: r, level, signed_weight: sw, w, weight_own_node: 0, weight_verified: sw, raw_signed_tdh: sw, raw_registered_tdh: w, network_tdh: 3 * w,
    signing_accounts: signers.length, roster_count: n, roster_root: root(T + 1), weight_basis: root(T - 1), flags: ["FINAL"], excluded_accounts: 0, verified_here: true,
    ours: r === own, key_count: n, signed_keys: signers.length, roster_accounts: n, signer_weights: signers, unsigned_weights: unsigned, own_weight: null, own_signed: 0, reported_by: 0, strong_unix: null,
  });
  const lead = base(CYCLE, k * each, Array(k).fill(each), [...Array(n - 1 - k).fill(each), last], o.leadLevel || "STRONG");
  const other = base(OTHER_CYCLE, last, [last], Array(n - 1).fill(each), "WEAK");
  return { accounts, lead, other };
}

// The chain's day, as GET /chain/days answers it: o.own this computer's
// dayRoot, o.tally null for none yet, o.passed, o.final the applying
// block's, o.disagreeing the weight that signed another root, o.attest,
// o.award, o.next the next day applied.
function chainDays(o = {}) {
  const needed = 421930001;
  const tally = o.tally === null ? null : { round: o.tallyRound ?? T, root: DAYROOT, weight: o.weight || "449470000", needed: String(needed), by_class: [], passed: o.passed ?? true };
  const applied = tally && (o.passed ?? true) ? { height: 52010, slot: 1, time: o.appliedMs ?? APPLIED_MS } : null;
  const day = {
    day: T, date: "2026-12-04", own: { state: o.own === null ? "waiting" : "computed", root: o.own === undefined ? DAYROOT : o.own },
    attest: o.attest || { state: "included", round: T, block: 52001, keys: 1 },
    tally, applied, final: applied ? o.final ?? true : false,
    disagreeing: o.disagreeing || "0", abstaining: "0", withholding: [], withholding_weight: "0", award: o.award || null,
  };
  const next = o.next ? [{ ...day, day: T + 1, date: "2026-12-05", attest: { state: "none", round: null, block: null, keys: 0 }, applied: { height: 54800, slot: 2, time: APPLIED_MS + DAY * 1000 }, award: null }] : [];
  return { active: true, catching_up: !!o.catching, agree_from_day: T - 10, agree_from_date: "x", next_day: tally ? T + 1 : T, days: [day, ...next] };
}
// The award rule's read of the day for this computer's keys
const award = (state, keys, recorded, applied = true) => ({ state, keys, keys_recorded: recorded, by_day: T + 1, by_applied_ms: applied ? APPLIED_MS + DAY * 1000 : null, earliest_by_ms: (T + 1) * DAY * 1000 });
const SENT = { state: "signed", round: T, block: null, keys: 1 }, NONE = { state: "none", round: null, block: null, keys: 0 };

// The chain's roster of round T: this computer's key, active (in X) or
// not, and another identity's.
function chainRoster(active = true) {
  const keys = [
    { key_id: KEY_ID, key_code: KEY_ID.slice(-8), account: ACCOUNT, weight: "9000000", active, first: false },
    { key_id: "0x" + "77".repeat(32), key_code: "77777777", account: wallet(200), weight: "2000000", active: true, first: false },
  ];
  return { day: T, date: "2026-12-04", state: "live", held: true, accounts: 2, validators: 2, w: "11000000", active: 2, active_accounts: 2, keys, as_of: { height: 9, time: 9, final: false } };
}

// Today after the close, this computer's key in the certificate of its
// own result. o.mine "other": its own result is the minority's, so the
// page heads with another certificate; o.roster the chain's roster (else
// this computer's key active); o.chain GET /chain.
function scene(chain, o = {}) {
  store.clear();
  const { accounts, lead, other } = local(o);
  const key = o.missed ? outcome({ outcome: "NOT_SIGNED", reason: "OFFLINE", inCert: false }) : outcome({ outcome: "SIGNED", inCert: true, published: T * DAY + 960 });
  const mineOther = o.mine === "other";
  const r = rec(T, "CERTIFIED", { computed: true, keys: [key], cert: mineOther ? other : lead });
  if (mineOther) r.cycle_root = OTHER_CYCLE;
  r.other_roots = [mineOther ? lead : other];
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 20 * 3600, cycles: [r] }), authorized);
  S.details[T] = { record: r, votes_by_root: [], reports: [], accounts };
  if (chain) S.chainDays = chain;
  S.chainRoster = o.roster === undefined ? chainRoster() : o.roster;
  if (o.chain) S.chain = o.chain;
  if (o.dayState) S.status.day = { ...S.status.day, state: o.dayState };
  return S;
}
const A = () => { const a = actions(); a.rerender = () => {}; return a; };
const one = (main, sel) => textOf(main.querySelector(sel) || { childNodes: [] });
function card(chain, o = {}) {
  const S = scene(chain, o);
  const today = V.today(S, A()).main, cert = V.certificate(S, A(), T).main;
  const verdictBox = all(cert, "div").find((x) => x.getAttribute("id") === "verdict");
  return {
    S, today, cert, text: textOf(today), certText: textOf(cert),
    tag: one(today, "span.tag"), h1: textOf(all(today, "h1")[0]), lede: textOf(all(today, "p.lede")[0]),
    part: one(today, "p.yourpart"), note: one(today, "p.splitnote"),
    certTags: all(cert, "span.tag").map((x) => textOf(x)), certPart: one(cert, "p.yourpart"),
    // the page's lede, before its How? box on what a certificate proves
    certLede: textOf(all(cert, "p.lede")[0]).replace(/ What a certificate proves .*$/, ""),
    verdict: textOf(all(verdictBox, "b")[0]), verdictText: textOf(verdictBox),
  };
}
const D = () => L.dayDate(T);
const W = V.DAY_CARD;
// What the old card said on every day the chain held
const NEVER = [/a different result from the 6529 chain's/, /The 6529 chain agreed another result/, /Another result leads on the 6529 chain/, /Of the 109 identities your validator sees/];
const counted = "This computer signed it for your identity, and it counted toward the day's result.";
const differs = "This computer worked out a different result, so its signature didn't count toward the day's result. That isn't a fault.";

test("the fixtures are the network's: the certificate's root and the chain's are different hashes of one honest day", () => {
  const S = scene(chainDays());
  assert.notEqual(CYCLE.toLowerCase(), DAYROOT.toLowerCase());
  assert.equal(V.recordOf(S, T).certificate.cycle_root, CYCLE);
  assert.equal(DL.ownAgrees(DL.chainDayOf(S, T)), true, "this computer's own dayRoot is the tally's");
  assert.equal(V.chainHolds(S, T, V.recordOf(S, T), V.recordOf(S, T).certificate), true);
});

test("Today keeps the chain's share at application and refreshes a separate certificate", () => {
  const S = scene(chainDays({ final: false }));
  const c = S.status.cycles[0].certificate;
  Object.assign(c, { flags: [], signed_weight: 80000, w: 100000 });
  const view = () => V.today(S, A()).main;
  const ring = (page) => page.querySelector("svg.meter");
  const first = view();
  assert.match(textOf(ring(first)), /71\.0% of TDH at 09:00 UTC/);
  assert.match(ring(first).getAttribute("aria-label"), /Chain tally at 09:00 UTC/);
  assert.match(one(first, "div.rcstate"), /Certificate · 80\.0% of its TDH/);
  assert.match(one(first, "div.rcstate"), /At 20:00 UTC, identities holding 80,000 of 100,000 TDH/);
  // More signatures reached this validator. The applying block is final too.
  c.signed_weight = 96460;
  S.status.now_unix += 120;
  S.chainDays.days[0].final = true;
  const later = view();
  assert.equal(textOf(ring(later)), textOf(ring(first)));
  assert.match(one(later, "div.rcstate"), /Certificate · 96\.5% of its TDH/);
  assert.match(one(later, "div.rcstate"), /At 20:02 UTC/);
  assert.doesNotMatch(one(later, "div.rcstate"), /Final certificate/);
  c.flags = ["FINAL"];
  assert.match(one(view(), "div.rcstate"), /Final certificate · 96\.5%/);
});

test("Today omits the second share when the result or read cannot be checked", () => {
  for (const change of [
    (s) => { s.lost = true; },
    (s) => { s.chainDaysStale = true; },
    (s) => { s.chainDays.catching_up = true; },
    (s) => { s.now = () => s.status.now_unix + 61; },
    (s) => { s.chainDays.days[0].own.root = OTHER_DAY; },
    (s) => { s.chainDays.days[0].own.root = null; },
    (_, c) => { c.cycle_day--; },
    (_, c) => { c.verified_here = false; },
    (_, c) => { c.w = 0; },
    (_, c) => { c.signed_weight = c.w + 1; },
    (s) => { s.status.cycles[0].certificate = null; },
  ]) {
    const S = scene(chainDays());
    change(S, S.status.cycles[0].certificate);
    const page = V.today(S, A()).main;
    assert.doesNotMatch(textOf(page), /certificate · .*of its TDH/i, String(change));
    assert.match(textOf(page), /Later signatures leave it unchanged/, String(change));
  }
});

test("the cutoff appears only after application and belongs to that day", () => {
  const pending = card(chainDays({ passed: false, weight: "300000000" }));
  assert.doesNotMatch(pending.text, /The ring stops|of its TDH/);
  const S = scene(chainDays());
  S.status.today++;
  S.status.now_unix += DAY;
  const tomorrow = textOf(V.today(S, A()).main);
  assert.doesNotMatch(tomorrow, /The ring stops|of its TDH|at 09:00 UTC/);
});

test("the card's words live in one place: each line the card shows is DAY_CARD's", () => {
  const T1 = "This computer";
  assert.equal(W.agreed, "The 6529 chain agreed it.");
  assert.equal(W.counted(T1), counted);
  assert.equal(W.differs(T1), differs);
  assert.equal(W.finalLate(10), "Final later than the usual 10 min");
  assert.equal(W.tooLate, undefined, "a signature sent and never in a block can't be read once the next day applied");
  // one meaning of "count": toward the day's result, or before the day
  // passes toward the result leading so far
  for (const [k, f] of Object.entries(W)) {
    const s = String(typeof f === "function" ? f(T1, "x") : f);
    for (const m of s.matchAll(/\bcount(s|ed)?\b/g)) assert.match(s.slice(m.index), /^(count(ed)? toward the day's result|counts toward the result leading on the 6529 chain so far)/, `${k}: ${s}`);
  }
});

test("every key of DAY_CARD is used, and the card's functions hold no sentence of their own", async () => {
  const { readFileSync } = await import("node:fs");
  const src = readFileSync(new URL("../assets/views.js", import.meta.url), "utf8");
  const at = src.indexOf("export const DAY_CARD = {");
  const end = src.indexOf("\n};\n", at);
  assert.ok(at > 0 && end > at);
  const rest = src.slice(0, at) + src.slice(end);
  for (const k of Object.keys(W)) assert.match(rest, new RegExp(`DAY_CARD\\.${k}\\b`), `DAY_CARD.${k} unused`);
  // the card's own functions: no literal sentence (a capital, a word, a
  // space) left in them
  const body = (name) => {
    const i = rest.search(new RegExp(`(function|const) ${name}\\b`));
    assert.ok(i >= 0, name);
    return rest.slice(i, rest.indexOf("\n}\n", i) > 0 && name !== "catchingUpLine" ? rest.indexOf("\n}\n", i) : rest.indexOf("\n", i));
  };
  for (const name of ["dayHeadline", "signedCount", "chainVerdict", "chainPart", "splitNote", "catchingUpLine", "yourPart", "otherResultLine", "finalWait", "dayTime"]) {
    const b = body(name).replace(/\/\/.*$/gm, "");
    assert.doesNotMatch(b, /["'`][A-Z][a-z']+ [^"'`]*["'`]/, `${name} holds a sentence`);
  }
  // Today's "differs" and "missed" states: no sentence of their own
  for (const [from, to] of [['case "missed": {', 'case "error": {'], ['case "differs": {', 'case "elsewhere": {']]) {
    const i = rest.indexOf(from), j = rest.indexOf(to, i);
    assert.ok(i > 0 && j > i, from);
    const b = rest.slice(i, j).replace(/\/\/.*$/gm, "");
    assert.doesNotMatch(b, /["'`][A-Z][^"'`]* [^"'`]*\.["'`]/, `${from} holds a sentence`);
  }
  // nor the certificate page and Today: none of the chain-day sentences
  // outside DAY_CARD
  for (const s of ["the 6529 chain agreed", "isn't agreed on the 6529 chain", "catching up with the 6529 chain", "signed a different result. That", "Agreed on the 6529 chain", "holds no signatures of the day yet", "of its TDH so far", "has signed it so far", "signed it for your identity", "Some validators signed", "Some identities signed"]) {
    assert.ok(!rest.includes(s), `"${s}" outside DAY_CARD`);
  }
});

test("agreed and final on the chain: the chain's verdict, this computer's signature counted, no other result", () => {
  const v = card(chainDays());
  assert.equal(v.tag, "Final");
  assert.equal(v.h1, `${D()} is agreed.`);
  assert.equal(v.lede, "The 6529 chain agreed it.");
  assert.equal(v.part, counted);
  assert.match(v.text, /Nothing to do\./);
  assert.equal(v.note, "", "the chain counted no other result");
  for (const re of NEVER) {
    assert.doesNotMatch(v.text, re);
    assert.doesNotMatch(v.certText, re);
  }
  // the certificate page says the same, and its ring and verdict are the chain's
  assert.equal(v.certLede, "The 6529 chain agreed it.");
  assert.equal(v.certPart, counted);
  assert.equal(v.verdict, "Agreed on the 6529 chain");
  assert.match(v.certText, /Agreement Agreed on the 6529 chain\. More than 2\/3 of the TDH on the 6529 chain signed it\./);
  assert.match(v.certText, /TDH signed on the 6529 chain 449\.5M/);
  // the network certificate's own figures stay in its details
  assert.match(v.certText, /Identities 99 of 109 signed\./);
});

test("an attestation in a block whose counting the page can't show: that it signed on the chain, never 'counted'", () => {
  const on = "This computer signed it for your identity on the 6529 chain.";
  // its key not in X on the round's roster (a first-day or idle key)
  assert.equal(card(chainDays(), { roster: chainRoster(false) }).part, on);
  // the round's roster not held here
  assert.equal(card(chainDays(), { roster: null }).part, on);
  // in a block after the one that applied the day
  assert.equal(card(chainDays({ attest: { state: "included", round: T, block: 52020, keys: 1 } })).part, on);
  for (const v of [card(chainDays(), { roster: null })]) assert.doesNotMatch(v.text, /counted/);
});

test("agreed, the applying block not final yet: done, final in a few minutes; later than usual once that time passed", () => {
  const v = card(chainDays({ final: false }));
  assert.equal(v.tag, "Final in a few minutes");
  assert.ok(v.certTags.includes("Final in a few minutes"), v.certTags.join(" | "));
  assert.ok(!v.certTags.includes("Final"), v.certTags.join(" | "));
  assert.equal(v.h1, `${D()} is agreed.`);
  assert.equal(v.lede, "The 6529 chain agreed it.");
  assert.equal(v.part, counted);
  for (const re of NEVER) assert.doesNotMatch(v.text, re);
  // finality stalled: past the chain's usual 10 minutes since the
  // applying block, by the chain's head or, with no new block (a halted
  // chain), by this computer's clock
  const chain = (head) => ({ state: "live", final_after_ms: 600000, head: { height: 52100, slot: 9, time: head } });
  const nowMs = (T * DAY + 20 * 3600) * 1000;
  assert.equal(card(chainDays({ final: false }), { chain: chain(APPLIED_MS + 3600000) }).tag, "Final later than the usual 10 min");
  assert.equal(card(chainDays({ final: false, appliedMs: nowMs - 120000 }), { chain: chain(nowMs - 60000) }).tag, "Final in a few minutes");
  // halted: the head stayed by the applying block, the clock went on
  assert.equal(card(chainDays({ final: false }), { chain: chain(APPLIED_MS + 60000) }).tag, "Final later than the usual 10 min");
});

// A pair: the "didn't count" line follows the chain's read (this
// computer's own dayRoot against the tally's), never the network
// certificate's root, which is never the tally's.
test("(a) this computer worked out a different dayRoot: its signature didn't count toward the day's result", () => {
  // its own attestation of another root is in the chain's disagreeing weight
  const a = card(chainDays({ own: OTHER_DAY, disagreeing: "9000000" }));
  assert.equal(DL.ownAgrees(DL.chainDayOf(a.S, T)), false);
  assert.equal(a.h1, `${D()} is agreed.`);
  assert.equal(a.lede, "The 6529 chain agreed it.");
  assert.equal(a.part, differs);
  assert.equal(a.certPart, differs);
  assert.equal(a.note, "Some validators signed a different result on the 6529 chain, 1.4% of the TDH. It doesn't change the day.");
  // a dayRoot that differs says nothing of a certificate (the dayRoot
  // covers lists the cycleRoot leaves out): never "another result"
  assert.equal(V.chainHolds(a.S, T, V.recordOf(a.S, T), V.recordOf(a.S, T).certificate), null);
  assert.equal(a.verdict, "The 6529 chain agreed the day");
  assert.equal(a.certLede, "The 6529 chain agreed the day.");
  assert.match(a.verdictText, /The page can't tell whether this result is the one the 6529 chain agreed\./);
  assert.doesNotMatch(a.verdictText, /no result of its own/);
  for (const re of NEVER) {
    assert.doesNotMatch(a.text, re);
    assert.doesNotMatch(a.certText, re);
  }
});

test("(b) the same day with this computer's own dayRoot the tally's: counted, never the 'didn't count' line", () => {
  const b = card(chainDays({ own: DAYROOT }));
  assert.equal(DL.ownAgrees(DL.chainDayOf(b.S, T)), true);
  assert.equal(b.part, counted);
  assert.doesNotMatch(b.text, /worked out a different result|didn't count/);
  assert.doesNotMatch(b.certText, /worked out a different result|didn't count/);
});

test("a different dayRoot before the chain's tally passed, or with nothing signed: 'so far', and nothing said of a signature", () => {
  const before = card(chainDays({ own: OTHER_DAY, passed: false, weight: "300000000", disagreeing: "9000000" }));
  assert.equal(before.part, "This computer worked out a different result from the one leading on the 6529 chain so far. That isn't a fault.");
  assert.doesNotMatch(before.text, /didn't count/);
  const none = card(chainDays({ own: OTHER_DAY, attest: NONE }));
  assert.equal(none.part, "This computer worked out a different result from the one the 6529 chain agreed. That isn't a fault.");
  assert.doesNotMatch(none.part, /signature/);
});

test("this computer's own result is the minority's and its dayRoot isn't the tally's: the page can't match the certificate it heads with, and says so", () => {
  const v = card(chainDays({ own: OTHER_DAY, disagreeing: "9000000" }), { mine: "other" });
  const r = V.recordOf(v.S, T);
  assert.equal(r.cycle_root, OTHER_CYCLE);
  assert.equal(V.mainCert(r).cycle_root, CYCLE, "the page heads with the most-signed certificate");
  assert.equal(V.chainHolds(v.S, T, r, V.mainCert(r)), null);
  assert.equal(v.verdict, "The 6529 chain agreed the day");
  assert.match(v.verdictText, /The page can't tell whether this result is the one the 6529 chain agreed\./);
  assert.doesNotMatch(v.verdictText, /no result of its own/, "it has a result of its own");
  assert.equal(v.certPart, differs);
  assert.equal(v.part, differs);
});

test("this computer signed another network result and the chain's read says nothing of it: Today keeps the certificate's line", () => {
  // its own dayRoot not worked out on the chain's read, nothing signed
  // there, the time to attest still open
  const v = card(chainDays({ own: null, attest: NONE }), { mine: "other" });
  assert.equal(V.derive(v.S).state, "differs");
  assert.equal(v.part, "This computer signed a different result. That isn't a fault.");
});

test("this computer's own result is the chain's, and the page heads with another certificate: that one isn't the chain's, and its part is the certificate's, never the chain's", () => {
  const v = card(chainDays(), { mine: "other" });
  const r = V.recordOf(v.S, T);
  assert.equal(V.chainHolds(v.S, T, r, V.mainCert(r)), false);
  assert.equal(v.verdict, "The 6529 chain agreed another result");
  assert.equal(v.certLede, "The 6529 chain agreed another result.");
  assert.equal(v.certPart, "This computer signed a different result. That isn't a fault.");
  assert.doesNotMatch(v.certText, /counted toward the day's result/);
});

test("the chain counted another result: its share of the TDH, and that it doesn't change the day", () => {
  const v = card(chainDays({ disagreeing: "6300000" }));
  assert.equal(v.h1, `${D()} is agreed.`);
  assert.equal(v.note, "Some validators signed a different result on the 6529 chain, 1.0% of the TDH. It doesn't change the day.");
  assert.equal(one(v.cert, "p.splitnote"), v.note);
  assert.equal(v.part, counted);
  for (const re of NEVER) assert.doesNotMatch(v.text, re);
  // while the chain's tally is short of its bar: so far
  const s = card(chainDays({ passed: false, weight: "300000000", disagreeing: "6300000" }));
  assert.equal(s.note, "So far some validators have signed a different result on the 6529 chain, 1.0% of the TDH.");
});

test("the chain's tally short of its bar: its share so far, never the count of who signed", () => {
  const v = card(chainDays({ passed: false, weight: "300000000" }));
  // no time word until the chain applies the day (the network
  // certificate's own Final isn't the chain's)
  assert.equal(v.tag, "");
  assert.ok(!v.certTags.includes("Final"), v.certTags.join(" | "));
  assert.equal(v.h1, `${D()} isn't agreed on the 6529 chain yet.`);
  assert.equal(v.lede, "47.4% of the TDH on the 6529 chain has signed it so far. A day is agreed once more than 2/3 has.");
  // its weight is in this round's tally of the leading result only: so far
  assert.equal(v.part, "This computer signed it for your identity, and it counts toward the result leading on the 6529 chain so far.");
  assert.doesNotMatch(v.text, /counted toward the day's result/);
  assert.equal(v.note, "");
  for (const re of NEVER) assert.doesNotMatch(v.text, re);
  // sent, in no block yet, with the time to attest still open
  const sent = card(chainDays({ passed: false, weight: "300000000", attest: SENT, award: award("waiting", 1, 0, false) }));
  assert.equal(sent.part, "This computer signed it for your identity. Its signature isn't on the 6529 chain yet.");
});

test("the time to attest ended with no attestation of this computer's in a block: not in time to count toward the day's result", () => {
  // the next day applied: the read holds the day's attestation as none
  // (it is outside the attester's window), and the award rule's too_late
  const late = card(chainDays({ attest: NONE, award: award("too_late", 1, 0) }));
  assert.equal(late.part, "This computer didn't sign it on the 6529 chain in time to count toward the day's result.");
  assert.match(late.text, /Nothing to do\./);
  assert.doesNotMatch(late.text, /isn't on the 6529 chain yet|signed it for your identity/);
  // the same with nothing to earn that day: the next day's apply says it
  const read = card(chainDays({ attest: NONE, next: true }));
  assert.equal(read.part, late.part);
  // some of its keys in a block in time (an earlier round's)
  const some = card(chainDays({ attest: NONE, award: award("recorded", 1, 1), tallyRound: T + 1, next: true }));
  assert.equal(some.part, "This computer signed it for your identity on the 6529 chain.");
  // with the time to attest still open, nothing signed says nothing
  const open = card(chainDays({ attest: NONE, award: award("waiting", 1, 0, false) }));
  assert.doesNotMatch(open.part, /in time|too late/);
});

test("Today's 'differs' state on a day the chain holds a tally of: the chain's card, never the network's two results", () => {
  // this computer's own result is the minority's and no certificate is Strong
  const o = { mine: "other", leadLevel: "WEAK", dayState: "DIFFERS" };
  const v = card(chainDays({ own: OTHER_DAY, disagreeing: "9000000" }), o);
  assert.equal(V.derive(v.S).state, "differs");
  assert.equal(v.h1, `${D()} is agreed.`);
  assert.equal(v.lede, "The 6529 chain agreed it.");
  assert.equal(v.tag, "Final");
  assert.equal(v.part, differs);
  assert.doesNotMatch(v.text, /has two results|That isn't a fault, and your identity still takes part|Two results/);
  // with its own dayRoot the tally's: counted
  assert.equal(card(chainDays(), o).part, counted);
  // a day the chain holds no tally of: the network's two results, as before
  const p2p = card(null, o);
  assert.equal(p2p.h1, `${D()} has two results.`);
  assert.equal(p2p.lede, "That isn't a fault, and your identity still takes part.");
  assert.match(p2p.text, /Two results/);
});

test("Today's 'missed' state on a day the chain holds a tally of: the chain's card, never 'didn't sign' where the chain shows an attestation", () => {
  const o = { missed: true, dayState: "MISSED" };
  // the network's certificate lacks this computer's key, the chain holds
  // its attestation
  const v = card(chainDays(), o);
  assert.equal(V.derive(v.S).state, "missed");
  assert.equal(v.h1, `${D()} is agreed.`);
  assert.equal(v.lede, "The 6529 chain agreed it.");
  assert.equal(v.part, counted);
  assert.doesNotMatch(v.text, /didn't sign Fri|It was off or asleep/);
  // sent, in no block yet
  assert.equal(card(chainDays({ attest: SENT, award: award("waiting", 1, 0, false) }), o).part, "This computer signed it for your identity. Its signature isn't on the 6529 chain yet.");
  // nothing on the chain and the time to attest over: not in time
  const late = card(chainDays({ attest: NONE, next: true }), o);
  assert.equal(late.h1, `${D()} is agreed.`);
  assert.equal(late.part, "This computer didn't sign it on the 6529 chain in time to count toward the day's result.");
  // nothing on the chain yet: why this computer didn't sign, as its part
  const open = card(chainDays({ attest: NONE }), o);
  assert.equal(open.h1, `${D()} is agreed.`);
  assert.match(open.part, /^It was off or asleep .*\. Being offline is never a fault\.$/);
  assert.doesNotMatch(open.text, /This computer didn't sign Fri/);
  // a day the chain holds no tally of: as before
  const p2p = card(null, o);
  assert.equal(p2p.h1, `This computer didn't sign ${D()}.`);
  assert.match(p2p.lede, /^It was off or asleep .*\. Being offline is never a fault\.$/);
});

test("a signature sent and in no block: its mark isn't green once the chain applied the day", () => {
  const S = scene(chainDays({ attest: SENT }));
  const r = V.recordOf(S, T);
  const before = scene(chainDays({ attest: SENT, passed: false, weight: "300000000" }));
  assert.equal(V.yourPart(before, T, V.recordOf(before, T), V.recordOf(before, T).certificate, V.machine(before)).ok, true);
  const after = V.yourPart(S, T, r, r.certificate, V.machine(S));
  assert.equal(after.line, "This computer signed it for your identity. Its signature isn't on the 6529 chain yet.");
  assert.equal(after.ok, false);
});

test("the chain holds no tally of the day yet: the card as before, no certificate Final beside 'isn't agreed', and no root compared", () => {
  const v = card(chainDays({ tally: null }));
  assert.equal(v.h1, `${D()} isn't agreed on the 6529 chain yet.`);
  assert.equal(v.tag, "", "no certificate Final beside it");
  assert.ok(!v.certTags.includes("Final"), v.certTags.join(" | "));
  assert.equal(v.lede, "Of the 109 identities your validator sees, 99 signed it.");
  assert.equal(v.note, "Some identities signed a different result, 0.1% of the TDH your validator sees.");
  assert.equal(V.chainHolds(v.S, T, V.recordOf(v.S, T), V.recordOf(v.S, T).certificate), null);
  assert.doesNotMatch(v.text, /a different result from the 6529 chain's|The 6529 chain agreed another result/);
});

test("a day before the chain agreed days: the network certificate's card, as before", () => {
  const v = card(null);
  assert.equal(v.h1, `${D()} is agreed.`);
  assert.equal(v.tag, "Final");
  assert.equal(v.lede, "Of the 109 identities your validator sees, 99 signed it.");
  assert.equal(v.note, "Some identities signed a different result, 0.1% of the TDH your validator sees. It doesn't change the day's result.");
  assert.equal(v.verdict, "Agreed · Strong");
  const off = card({ active: false, days: [] });
  assert.equal(off.lede, v.lede);
});

test("this computer has no result of its own: the day's verdict, said so, never another result", () => {
  const v = card(chainDays({ own: null, attest: NONE }));
  // no dayRoot of its own on the chain's read: nothing to match with
  assert.equal(V.chainHolds(v.S, T, V.recordOf(v.S, T), V.recordOf(v.S, T).certificate), null);
  assert.equal(v.verdict, "The 6529 chain agreed the day");
  // no record of its own either
  const S = scene(chainDays({ own: null, attest: NONE }));
  const r = V.recordOf(S, T);
  r.cycle_root = null;
  assert.equal(V.chainHolds(S, T, r, r.certificate), null);
  const cert = V.certificate(S, A(), T).main;
  const box = textOf(all(cert, "div").find((x) => x.getAttribute("id") === "verdict"));
  assert.match(box, /This computer has no result of its own for the day to match with the 6529 chain's\./);
  assert.equal(textOf(all(cert, "p.lede")[0]).replace(/ What a certificate proves .*$/, ""), "The 6529 chain agreed the day.");
  for (const re of NEVER) assert.doesNotMatch(textOf(cert), re);
});

test("no page compares a network certificate's root with the chain's", async () => {
  const { readFileSync } = await import("node:fs");
  for (const f of ["views.js", "dayline.js", "ring.js", "network.js", "pages.js", "app.js"]) {
    const s = readFileSync(new URL(`../assets/${f}`, import.meta.url), "utf8");
    // the chain's tally or own root beside a cycle_root in one comparison
    assert.doesNotMatch(s, /(cb|chainBar\([^)]*\)|tally|\.own)\.root[^;\n]{0,40}cycle_root|cycle_root[^;\n]{0,40}(cb|tally|\.own)\.root/, f);
  }
});

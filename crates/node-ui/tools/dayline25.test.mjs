// rc.25: the day's TDH on the 6529 chain (assets/dayline.js), once the
// chain agrees days by attestation (rule version 5): one line of five
// steps, computed, attested, passing, applied and final, under Today's
// ring and in Chain's card, in every story the fake node tells
// (tools/fakechain.json's `tdh`, src/fake/chain/days.rs). Before that rule
// version, and from a node without the route, both pages are exactly
// what they were.
//
//   node --test crates/node-ui/tools/dayline25.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, cert, outcome, rec, grant, status, state, actions } from "./fixtures.mjs";

installDom();
const D = await import("../assets/dayline.js");
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const P = await import("../assets/chainpage.js");
const F = JSON.parse(readFileSync(new URL("./fakechain.json", import.meta.url), "utf8"));
const APP = readFileSync(new URL("../assets/app.js", import.meta.url), "utf8");
const CSS = readFileSync(new URL("../assets/app.css", import.meta.url), "utf8");

const TDH = F.tdh;
const live = F.stories.awards;
const T = Math.floor(live.now / 86400000);
const days = (name) => TDH[name].days;

// Today on the fake's day, signed and final, with the chain's days as given.
function todayState(chainDays) {
  const signed = rec(T, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: T * DAY + 900 })], cert: cert(T, { final: true, acc: 5, signed: 5 }) });
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 20 * 3600, cycles: [signed] }), { grants: [grant({ from: T - 10, state: "EFFECTIVE" })] });
  if (chainDays !== undefined) S.chainDays = chainDays;
  return S;
}
const todayMain = (S) => V.today(S, actions()).main;

// Chain on the live story, under the chain view of the TDH story.
function chainState(name, o = {}) {
  return {
    chain: name ? TDH[name].chain : live.chain, awards: live.awards, chainMe: live.me, chainAuth: live.auth.holder,
    status: { today: T, keys: [{ key: { pubkey: live.me.keys[0].pubkey }, granted_for: F.account }] },
    now: () => Math.floor(live.now / 1000), chainDays: name ? days(name) : undefined, ...o,
  };
}
const chainMain = (S) => P.chainPage(S, { rerender() {} }).main;
const html = (el) => el.outerHTML;

test("before the rule version, or with no route, Today and Chain are what they were", () => {
  const before = html(todayMain(todayState(undefined)));
  for (const v of [null, days("tdhsoon"), { active: true, days: [] }]) {
    assert.equal(html(todayMain(todayState(v))), before, JSON.stringify(v).slice(0, 60));
  }
  assert.equal(days("tdhsoon").active, false);
  assert.equal(days("tdhsoon").agree_from_day, T + 2);
  const chainBefore = html(chainMain(chainState(null)));
  for (const v of [null, days("tdhsoon")]) assert.equal(html(chainMain(chainState(null, { chainDays: v }))), chainBefore);
  // nothing of it in the words either
  assert.equal(all(todayMain(todayState(days("tdhsoon"))), ".dayline").length, 0);
});

// A node that lists no days under rule version 5 answers "in force, none
// listed": an rc.25 node, whose days weren't wired yet, and from rc.26 a
// node in its first passes after a start, while it reads its days from
// its chain (catching_up). Every view is then rc.24's, element for
// element: Today in each state of the day, and Chain in every story the
// fake tells, its chain view as it is.
test("with no days listed, every Today and Chain view is rc.24's", () => {
  const unwired = { agree_from_day: T - 1, agree_from_date: "2026-11-23", active: true, next_day: null, days: [] };
  const answers = [unwired, null, { ...unwired, days: undefined }, { ...unwired, next_day: T, catching_up: true }];
  const signed = rec(T, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: T * DAY + 900 })], cert: cert(T, { final: true, acc: 5, signed: 5 }) });
  const todays = [
    status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 240, cycles: [rec(T, "OPEN")] }),
    status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 960, cycles: [rec(T, "COMPUTING")] }),
    status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 15 * 3600, cycles: [rec(T, "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED", published: T * DAY + 900 })], cert: cert(T, { acc: 3, sw: 60 }) })] }),
    status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 20 * 3600, cycles: [signed] }),
    status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 20 * 3600, cycles: [rec(T, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "NOT_SIGNED", reason: "DUAL_RUN_MISMATCH" })], cert: cert(T, { final: true }) })] }),
  ];
  let checked = 0;
  for (const st of todays) {
    const make = (v) => { const S = state(st, { grants: [grant({ from: T - 10, state: "EFFECTIVE" })] }); if (v !== undefined) S.chainDays = v; return S; };
    const before = html(todayMain(make(undefined)));
    for (const v of answers) assert.equal(html(todayMain(make(v))), before, `Today, ${st.cycles[0].state}`);
    assert.equal(all(todayMain(make(unwired)), ".dayline").length, 0);
    checked++;
  }
  for (const [name, f] of Object.entries(F.stories)) {
    const make = (v) => ({
      chain: f.chain, awards: f.awards || null, chainMe: f.me || null, chainAuth: f.auth ? f.auth.holder : null,
      status: { today: Math.floor(f.now / 86400000), keys: [{ key: { pubkey: f.me && f.me.keys[0] ? f.me.keys[0].pubkey : null }, granted_for: F.account }] },
      now: () => Math.floor(f.now / 1000), ...(v === undefined ? {} : { chainDays: v }),
    });
    const before = html(chainMain(make(undefined)));
    for (const v of answers) assert.equal(html(chainMain(make(v))), before, `Chain, ${name}`);
    checked++;
  }
  // the tdh stories' own chain views too (rule version 5), unwired
  for (const [name, t] of Object.entries(TDH)) {
    const before = html(chainMain(chainState(null, { chain: t.chain })));
    assert.equal(html(chainMain(chainState(null, { chain: t.chain, chainDays: unwired }))), before, `Chain, ${name}`);
    checked++;
  }
  assert.ok(checked >= 30, `${checked} views checked`);
});

// Each story: the five steps' states, the word under each, the sentence.
// Applied's word while signatures come in: "Signing" on Today (the ring
// shows progress), the share signed of the whole on Chain
const SHARE = /^(Signing|\d{1,3}% signed)$/;
const CASES = {
  tdhwait: ["wait wait wait wait", ["Waiting", "", "", ""], /^Nothing is on the chain for this day yet\.$/],
  tdhsent: ["done now wait wait", ["Done", "Sending", "", ""], /^(?:Your validator|This computer)'s signature counts once it's in a block\.$/],
  // past 02:15 UTC on both pages' clocks: later than usual
  tdhpassing: ["done done now wait", ["Done", /^Block \d/, SHARE, ""], /^Later than usual\. Signatures are still coming in\.$/],
  tdhapplied: ["done done done now", ["Matches", /^Block \d/, /^Block \d/, "Soon"], /^Usually final in about 10 minutes\.$/],
  tdhfinal: ["done done done done", ["Matches", /^Block \d/, /^Block \d/, ""], /^The day's TDH is final on the chain\.$/],
  tdhdiffers: ["warn warn done done", ["Differs", "Other result", /^Block \d/, ""], /^The chain applied another result, and (?:your validator|this computer) follows it\.$/],
  // still to sign: a signature counts until the next day applies
  tdhlists: ["now wait done now", ["Needs a list", "", /^Block \d/, "Soon"], /^(?:Your validator|This computer) signs once it has \w{3}\s\d{1,2}\s\w{3}'s list\.$/],
  tdhabstain: ["warn warn done done", ["Held back", "No result", /^Block \d/, ""], /^The chain applied the day without (?:your validator|this computer)\.$/],
  tdhlate: ["done done now wait", ["Done", /^Block \d/, SHARE, ""], /^Later than usual\. 3 identities haven't signed yet\.$/],
};

// The sentence under the line, without its How?, its no-break spaces as
// spaces.
const sayOf = (line) => String(all(line, ".dl-say")[0].firstChild.textContent).replace(/\u00a0/g, " ").trim();

test("each day's steps say where it stands, on Today and on Chain", () => {
  for (const [name, [states, subs, say]] of Object.entries(CASES)) {
    const S = todayState(days(name));
    for (const main of [todayMain(S), chainMain(chainState(name))]) {
      const line = all(main, ".dayline")[0];
      assert.ok(line, `${name}: a line`);
      assert.equal(line.getAttribute("data-step"), states, name);
      const steps = all(line, "li.ds");
      assert.deepEqual(steps.map((li) => textOf(all(li, ".ds-name")[0])), D.STEP_NAMES, name);
      steps.forEach((li, i) => {
        const sub = textOf(all(li, ".ds-sub")[0]).replace(/\u00a0/g, "").trim();
        if (subs[i] instanceof RegExp) assert.match(sub, subs[i], `${name} step ${i}`);
        else assert.equal(sub, subs[i], `${name} step ${i}`);
        // each step is read out with its state
        assert.match(li.getAttribute("aria-label"), new RegExp(`^${D.STEP_NAMES[i]}, `), name);
      });
      assert.match(sayOf(line), say, name);
      // its How? at the sentence's end, under 35 words
      assert.equal(textOf(all(all(line, ".dl-say")[0], "summary")[0]), "How?", name);
    }
  }
});

test("both pages name this validator as the line's label does, and head the line for the page", () => {
  const t = sayOf(all(todayMain(todayState(days("tdhabstain"))), ".dayline")[0]);
  // Today names this computer, as its holder's line does; Chain, beside
  // its blocks and votes, "your validator" (1 Dec)
  assert.match(t, /^The chain applied the day without this computer\.$/);
  const c = sayOf(all(chainMain(chainState("tdhabstain")), ".dayline")[0]);
  assert.match(c, /^The chain applied the day without your validator\.$/);
  // each group under its label: this validator's two steps, the chain's three
  const labels = (main) => all(main, ".dsg-l").map((x) => textOf(x));
  assert.deepEqual(labels(todayMain(todayState(days("tdhfinal")))), ["This computer", "The chain"]);
  assert.deepEqual(labels(chainMain(chainState("tdhfinal"))), ["Your validator", "The chain"]);
  assert.deepEqual(all(chainMain(chainState("tdhfinal")), ".dsg").map((g) => all(g, "li.ds").length), [2, 2]);
  // Chain's card names the day; on Today the ring does, so its heading
  // says only where the line is
  assert.equal(textOf(all(chainMain(chainState("tdhfinal")), ".dl-head")[0]), `Today's TDH ${L.dayDate(T)}`);
  assert.equal(textOf(all(todayMain(todayState(days("tdhfinal"))), ".dl-head")[0]), "On the 6529 chain");
});

test("the How? says the steps in one breath, within its 35 words, and on Today what the ring is", () => {
  assert.ok(D.STEPS_HOW.split(/\s+/).length <= 35, D.STEPS_HOW);
  assert.ok(D.STEPS_HOW_TODAY.split(/\s+/).length <= 35, D.STEPS_HOW_TODAY);
  const how = (story) => textOf(all(all(todayMain(todayState(days(story))), ".dl-say")[0], "details")[0]);
  for (const story of ["tdhpassing", "tdhapplied", "tdhfinal"]) {
    assert.match(how(story), /The ring shows the chain's count\./, story);
    assert.match(how(story), /Later signatures leave the ring unchanged\./, story);
  }
  for (const story of ["tdhwait", "tdhsent"]) {
    assert.ok(how(story).includes(D.STEPS_HOW), story);
    assert.doesNotMatch(how(story), /ring/, story);
  }
  const previous = D.todaySteps({ day: T - 1, chain: {} }, T);
  const line = D.dayLine(todayState(days("tdhfinal")), T, { title: "On the 6529 chain", ...previous });
  assert.equal(textOf(all(line, ".dl-head")[0]), `On the 6529 chain ${L.dayDate(T)}`);
  assert.doesNotMatch(textOf(all(line, "details")[0]), /ring/);
  assert.doesNotMatch(textOf(all(all(chainMain(chainState("tdhfinal")), ".dl-say")[0], "details")[0]), /ring/);
  // a step's spoken label carries the share the bar draws
  const li = all(all(chainMain(chainState("tdhpassing")), ".dayline")[0], "li.ds")[2];
  assert.equal(li.getAttribute("aria-label"), "Applied, under way: 42% signed, more than 2/3 needed");
});

test("Chain's Agreed step draws the share so far as one bar; Today leaves it to the ring", () => {
  const line = all(chainMain(chainState("tdhpassing")), ".dayline")[0];
  const bars = all(line, "rect.ds-bar");
  assert.equal(bars.length, 1);
  assert.ok(Math.abs(Number(bars[0].getAttribute("width")) - 42) < 0.2, bars[0].getAttribute("width"));
  // its mark at 2/3
  assert.equal(all(line, "rect.ds-tick")[0].getAttribute("x"), "66.2");
  // its share in words over it on Chain; on Today none beside the ring's
  assert.equal(textOf(all(all(line, "li.ds")[2], ".ds-sub")[0]), "42% signed");
  assert.equal(textOf(all(all(all(todayMain(todayState(days("tdhpassing"))), ".dayline")[0], "li.ds")[2], ".ds-sub")[0]), "Signing");
  assert.equal(all(all(todayMain(todayState(days("tdhpassing"))), ".dayline")[0], "svg.ds-share").length, 0);
  // agreed, or before anything is signed, none: the step's mark says it
  assert.equal(all(all(chainMain(chainState("tdhfinal")), ".dayline")[0], "svg.ds-share").length, 0);
  assert.equal(all(all(chainMain(chainState("tdhsent")), ".dayline")[0], "svg.ds-share").length, 0);
});

test("the share of the bar is counted in whole thousandths, without losing digits", () => {
  const big = "340282366920938463463374607431768211455";
  assert.equal(D.permille({ weight: "1", needed: "3", passed: false }), 333);
  assert.equal(D.permille({ weight: big, needed: big, passed: false }), 1000);
  assert.equal(D.permille({ weight: "170141183460469231731687303715884105727", needed: big, passed: false }), 499);
  assert.equal(D.permille({ weight: "0", needed: "0", passed: false }), 0);
  assert.equal(D.permille({ weight: "5", needed: "9", passed: true }), 1000);
  assert.equal(D.permille({ weight: "x", needed: "9", passed: false }), 0);
  assert.equal(D.permille(null), 0);
});

test("a day the node doesn't list yet is drawn as waiting", () => {
  const v = { ...days("tdhfinal"), days: days("tdhfinal").days.filter((d) => d.day !== T) };
  const line = all(todayMain(todayState(v)), ".dayline")[0];
  assert.equal(line.getAttribute("data-step"), "wait wait wait wait");
  assert.match(sayOf(line), /^Nothing is on the chain for this day yet\.$/);
});

// The audit's row 15: while the node catches up with the chain, a day with
// nothing on its copy yet, not listed or listed with no signature and no
// apply, isn't said to have nothing on the chain: the node says it is
// catching up, as `validator status` does. A day with signatures, or
// applied, reads as it stands on the node's copy, on the pages and in the
// CLI alike.
test("while the node catches up, a day with nothing on its copy says so", () => {
  const v = { ...days("tdhfinal"), days: days("tdhfinal").days.filter((d) => d.day !== T), catching_up: true };
  for (const main of [todayMain(todayState(v)), chainMain(chainState("tdhfinal", { chainDays: v }))]) {
    const line = all(main, ".dayline")[0];
    assert.equal(line.getAttribute("data-step"), "wait wait wait wait");
    assert.match(sayOf(line), /^(?:Your validator|This computer) is catching up with the chain, so the day may be further on\.$/);
  }
  const waiting = { ...days("tdhwait"), catching_up: true };
  assert.match(sayOf(all(todayMain(todayState(waiting)), ".dayline")[0]), /^This computer is catching up/);
  const passing = { ...days("tdhpassing"), catching_up: true };
  const asItStands = sayOf(all(chainMain(chainState("tdhpassing")), ".dayline")[0]);
  assert.equal(sayOf(all(chainMain(chainState("tdhpassing", { chainDays: passing })), ".dayline")[0]), asItStands);
  const applied = { ...days("tdhfinal"), catching_up: true };
  assert.match(sayOf(all(todayMain(todayState(applied)), ".dayline")[0]), /^The day's TDH is final on the chain\.$/);
  // a node before rc.26 leaves the field out: as before
  assert.equal(D.chainDayOf({ chainDays: days("tdhwait") }, T).catching_up, undefined);
});

test("its words: short, plain, no internal names", () => {
  for (const name of Object.keys(CASES)) {
    const mains = [todayMain(todayState(days(name))), chainMain(chainState(name))];
    for (const main of mains) {
      const t = textOf(all(main, ".dayline")[0]);
      assert.doesNotMatch(t, /rule version|P61|D18\d|roster|TdhDay|0x[0-9a-f]{6}/i, name);
      assert.doesNotMatch(t, /ABSTAIN|TDH_/, name);
      const say = sayOf(all(main, ".dayline")[0]);
      assert.ok(say.split(/\s+/).filter((w) => /[\p{L}\p{N}]/u.test(w)).length <= 20, `${name}: ${say}`);
      for (const sub of all(main, ".ds-sub")) assert.ok(textOf(sub).length <= 16, textOf(sub));
      // on Today no percentage beside the ring's; on Chain one at most
      const pcts = (textOf(all(main, ".dsteps")[0]).match(/%/g) || []).length;
      assert.ok(main === mains[0] ? pcts === 0 : pcts <= 1, name);
    }
  }
});

test("the page reads the days only where it draws them, and the CSS has its rules", () => {
  assert.match(APP, /get\("chainDays", "\/api\/v1\/chain\/days"/);
  // and on the certificate, whose record's time state is the line's (views.js dayTime)
  // Network too, for the day's TDH card (0.31.0)
  assert.ok(APP.includes(String.raw`S.path === "/" || S.path === "/network" || /^\/certificate\//.test(S.path) || isChainPath(S.path))) get("chainDays"`));
  for (const sel of [".dsteps", ".dsg-l", ".ds.lit::before", ".ds.done .ds-dot", ".ds.now .ds-dot", ".ds.warn .ds-dot", ".ds.off .ds-dot", ".dl-say"]) assert.ok(CSS.includes(sel), sel);
  // a phone's column
  assert.match(CSS, /@media \(max-width: 760px\) \{\n  \/\* a column: each group's label, then its steps/);
});

// rc.10: How TDH is computed takes in the best of 6529
// Explained, its figures drawn by the page's one script (assets/tdh.js).
// Here the figures' numbers and words, against the TDH v1.4
// specification's formulas (BASE, FINAL) and the values the copy was
// checked with.
//
//   node --test crates/node-ui/tools/tdhfig10.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const SRC = readFileSync(new URL("../assets/tdh.js", import.meta.url), "utf8");
const HTML = readFileSync(new URL("../assets/tdh.html", import.meta.url), "utf8");

function load() {
  const ctx = {
    window: { addEventListener() {}, localStorage: { getItem: () => null } },
    document: { documentElement: { setAttribute() {} }, querySelector: () => null, querySelectorAll: () => [] },
  };
  vm.createContext(ctx);
  vm.runInContext(`${SRC}\nthis.TDH_FIG = TDH_FIG;`, ctx);
  return ctx.TDH_FIG;
}

test("the contents expose one current location and clear it when the heading changes", () => {
  function classes() {
    const values = new Set();
    return {
      add: name => values.add(name),
      remove: name => values.delete(name),
      contains: name => values.has(name),
      toggle: (name, on) => on ? values.add(name) : values.delete(name),
    };
  }
  const events = new Map();
  const frames = [];
  const tops = [100, 300];
  const parts = tops.map(() => ({ classList: classes() }));
  const links = parts.map((part, i) => {
    const attrs = new Map([["href", "#s" + (i + 1)]]);
    return {
      classList: classes(),
      getAttribute: name => attrs.get(name) ?? null,
      setAttribute: (name, value) => attrs.set(name, value),
      removeAttribute: name => attrs.delete(name),
      getBoundingClientRect: () => ({ top: 80, bottom: 100 }),
      closest: () => part,
    };
  });
  const toc = {
    classList: classes(),
    querySelector: () => parts[0],
    querySelectorAll: selector => selector === "li.tpart" ? parts : links,
    getBoundingClientRect: () => ({ top: 0, bottom: 600, height: 600 }),
    scrollTop: 0,
  };
  const ctx = {
    window: {
      addEventListener(name, fn) {
        if (!events.has(name)) events.set(name, []);
        events.get(name).push(fn);
      },
      localStorage: { getItem: () => null },
      requestAnimationFrame: fn => frames.push(fn),
    },
    location: { hash: "" },
    document: {
      documentElement: { setAttribute() {} },
      querySelector: selector => selector === "nav.toc" ? toc : null,
      querySelectorAll: () => [],
      addEventListener() {},
      getElementById: id => ({ getBoundingClientRect: () => ({ top: tops[Number(id.slice(1)) - 1] }) }),
    },
  };
  vm.createContext(ctx);
  vm.runInContext(SRC, ctx);
  for (const fn of events.get("DOMContentLoaded")) fn();

  function assertCurrent(index) {
    links.forEach((link, i) => {
      assert.equal(link.classList.contains("here"), i === index);
      assert.equal(link.getAttribute("aria-current"), i === index ? "location" : null);
    });
  }
  function scrollTo(a, b) {
    tops[0] = a;
    tops[1] = b;
    for (const fn of events.get("scroll")) fn();
    while (frames.length) frames.shift()();
  }
  assertCurrent(0);
  scrollTo(20, 110);
  assertCurrent(1);
  assert.equal(parts[0].classList.contains("open"), false);
  assert.equal(parts[1].classList.contains("open"), true);
  scrollTo(200, 400);
  assertCurrent(-1);
  scrollTo(100, 300);
  assertCurrent(0);
});

test("One copy, as an area: the specification's BASE and FINAL, the copy's checked values", () => {
  const F = load();
  // BASE(rate, days), FINAL(base, beta)
  assert.equal(F.base(1271, 100), 1271);
  assert.equal(F.final(1271, 102), 1296);
  assert.equal(F.final(1271, 180), 2288);
  assert.equal(F.base(394, 100), 394);
  assert.equal(F.final(394, 102), 402);
  assert.equal(F.base(100, 100), 100);
  assert.equal(F.final(100, 180), 180);
  // a part of a day counts for nothing; one day of a 310-copy Meme is 13
  assert.equal(F.base(1271, 0), 0);
  assert.equal(F.base(1271, 1), 13);
  assert.deepEqual([2, 3, 4, 5].map((d) => F.base(1271, d)), [25, 38, 51, 64]);
});

test("its readout, the figure's text equivalent", () => {
  const F = load();
  assert.equal(F.areaWords(1271, 100, 100, false), "1,271 TDH: 100 whole days × 12.71.");
  assert.equal(F.areaWords(1271, 100, 102, false), "1,296 TDH: 1,271 × 1.02, rounded to a whole number.");
  assert.equal(F.areaWords(1271, 100, 180, false), "2,288 TDH: 1,271 × 1.80, rounded to a whole number.");
  assert.equal(F.areaWords(1271, 1, 100, false), "13 TDH: 1 whole day × 12.71, rounded to a whole number.");
  assert.equal(F.areaWords(1271, 50, 100, false), "636 TDH: 50 whole days × 12.71, rounded to a whole number.");
  assert.equal(F.areaWords(1271, 0, 100, false), "0 TDH: a copy earns nothing of its own until it has been held a whole day.");
  assert.match(F.areaWords(1271, 100, 100, true), /^Sold\. Its days stop counting for you\. The buyer starts at zero/);
});

test("on the page: the figure after What counts, its controls, its readout as the svg's name", () => {
  const at = HTML.indexOf('<figure class="fig" id="fig-area" data-fig="area">');
  assert.ok(at > HTML.indexOf("What counts.") && at < HTML.indexOf('id="fig-curve"'), "after What counts, before the curve");
  const fig = HTML.slice(at, HTML.indexOf("</figure>", at));
  for (const k of ["rate", "days", "boost", "sell"]) assert.match(fig, new RegExp(`data-k="${k}"`));
  assert.match(fig, /<svg class="figsvg" viewBox="0 0 600 300" role="img" aria-labelledby="fig-area-read"><\/svg>/);
  assert.match(fig, /<p class="figread" id="fig-area-read" aria-live="polite">1,271 TDH: 100 whole days &times; 12\.71\.<\/p>/);
  // the page's one script, nothing inline
  assert.equal((HTML.match(/<script/g) || []).length, 1);
  assert.doesNotMatch(fig, / style="| on[a-z]+="/);
});

// When does a copy start to count? (pick 2). The count dated D is taken at
// the last block before D's 00:00:00 UTC (specification section 4.1),
// usually 23:59:59 the day before, or 12 seconds earlier when that slot is
// empty; a copy has held (cutoff - arrival) div 86,400 whole days (4.3).
test("When does a copy start to count: the whole days each count finds, from the specification's rules", () => {
  const F = load();
  const day = (d) => Date.UTC(2026, 10, d) / 1000; // 00:00 UTC on d Nov 2026
  const arrivals = { a: day(2) - 60, b: day(2) + 60 }; // 23:59 Sun 1, 00:01 Mon 2
  assert.equal(new Date(day(1) * 1000).getUTCDay(), 0, "1 Nov 2026 is a Sunday");
  for (const at of ["a", "b"]) {
    for (const slot of [1, 13]) {
      const found = [2, 3, 4, 5].map((d) => {
        const cutoff = day(d) - slot;
        return arrivals[at] > cutoff ? null : Math.floor((cutoff - arrivals[at]) / 86400);
      });
      assert.deepEqual(Array.from(F.firstRows(at, false).rows, (r) => r[0]), found, `${at}, cutoff ${slot} s before midnight`);
    }
  }
  assert.equal(F.firstRows("a", false).first, 1);
  assert.equal(F.firstRows("b", false).first, 2);
  // sold 17 hours after it arrives: before the next count, so no whole day
  for (const at of ["a", "b"]) {
    const sold = arrivals[at] + 17 * 3600;
    assert.ok(sold < day(3) - 13 && sold - arrivals[at] < 86400);
    const st = F.firstRows(at, true);
    assert.equal(st.first, -1);
    assert.deepEqual(Array.from(st.rows.slice(1), (r) => r[0]), [null, null, null]);
  }
  assert.deepEqual(Array.from(F.firstRows("a", true).rows[0]), [0, "under 1 min"]);
  assert.deepEqual(Array.from(F.firstRows("b", true).rows[0]), [null, "not yet held"]);
  // the first whole day of a 310-copy Meme, then 12 or 13 a day
  assert.deepEqual([1, 2, 3, 4, 5].map((d) => F.base(1271, d)), [13, 25, 38, 51, 64]);
});

test("its readouts and the answer to the guess", () => {
  const F = load();
  assert.equal(F.firstWords("a", false), "The counts dated Mon 2, Tue 3, Wed 4 and Thu 5 Nov find 0, 1, 2 and 3 whole days: its first whole day counts on Tue 3 Nov.");
  assert.equal(F.firstWords("b", false), "It arrives after the count dated Mon 2 Nov; the next three find 0, 1 and 2 whole days, so its first whole day counts on Wed 4 Nov.");
  assert.equal(F.firstWords("a", true), "Sold after 17 hours, before its first whole day, so it never earned you a day, and the buyer starts from zero.");
  const g = HTML.slice(HTML.indexOf('id="fig-first"'));
  assert.match(g, /<div class="figctl guesses" role="group" aria-label="Your guess" data-right="A day later" data-yes="Yes, a day later\." data-no="A day later\.">/);
});

test("on the page: the timeline after When the count is taken, the guess before the answer", () => {
  const at = HTML.indexOf('<figure class="fig" id="fig-first" data-fig="first">');
  assert.ok(at > HTML.indexOf("When the count is taken.") && at < HTML.indexOf("An example."), "between When the count is taken and An example");
  const fig = HTML.slice(at, HTML.indexOf("</figure>", at));
  const guess = fig.indexOf('data-guess="A minute later"');
  assert.ok(guess > 0 && guess < fig.indexOf('class="answer"') && fig.indexOf('class="answer"') < fig.indexOf('class="figafter"'));
  for (const d of ["A minute later", "A day later", "Two days later"]) assert.match(fig, new RegExp(`<button type="button" class="figbtn" data-guess="${d}">${d}</button>`));
  assert.match(fig, /value="a" data-k="at" checked> 23:59 on Sun 1 Nov/);
  assert.match(fig, /value="b" data-k="at"> 00:01 on Mon 2 Nov/);
  assert.match(fig, /data-k="sell" aria-pressed="false">Sell it before a day</);
  assert.match(fig, /<svg class="figsvg" viewBox="0 0 640 190" role="img" aria-labelledby="fig-first-read"><\/svg>/);
  assert.match(fig, /<p class="figread" id="fig-first-read" aria-live="polite">The count dated Tue 3 Nov counts its first whole day\. The one before found less than a minute\.<\/p>/);
  // shown without the script: nothing hidden in the page itself
  assert.doesNotMatch(fig, / hidden[ >]/);
  assert.doesNotMatch(fig, / style="| on[a-z]+="/);
});

// The boost (pick 3), against section 8.3 and the copy's checked table:
// 16 seasons pay today (tdh-v1.4 lists 17, the current one pays nothing).
test("The boost: ADD, and every row of the checked table", () => {
  const F = load();
  assert.deepEqual([0, 1, 2, 3, 4].map((n) => F.addSets(n)), [0, 0, 50000, 82645, 103959]);
  assert.equal(F.addSets(33), 144051);
  assert.equal(F.addSets(32), 144050);
  assert.equal(F.addSets(200), 144051);
  const b = (o, paying) => F.boostOf({ g: 0, s: 0, sets: 0, g13: false, m4: false, ...o }, paying).beta;
  assert.equal(b({}), 100);
  assert.equal(b({ g: 1 }), 102);
  for (const g of [5, 6, 7]) assert.equal(b({ g }), 110);
  assert.equal(b({ g13: true, m4: true }), 102);
  assert.equal(b({ s: 16 }), 180);
  assert.equal(b({ sets: 1 }), 180);
  assert.equal(b({ sets: 2 }), 185);
  assert.equal(b({ sets: 3 }), 188);
  assert.equal(b({ sets: 4 }), 190);
  assert.equal(b({ sets: 1, g: 5 }), 190);
  assert.equal(b({ sets: 33, g: 5 }), 204, "today's highest");
  assert.equal(b({ sets: 8, g: 5 }), 204, "eight or more sets reach it");
  assert.equal(b({ sets: 7, g: 5 }), 203);
  assert.equal(b({ sets: 33, g: 5 }, 20), 224, "once seasons 1 to 20 pay");
  // with season 1 complete, its first cards add nothing more
  assert.equal(b({ s: 1, g13: true, m4: true }), 105);
  assert.equal(b({ s: 2, g: 1 }), 112);
  // without all of season 1, its first cards pay beside other full seasons
  assert.equal(b({ s: 1, s1: false, g13: true, m4: true }), 107, "season 2 in full, Memes #1 to #4");
  assert.equal(b({ s: 2, s1: false, g13: true, m4: true }), 112);
  assert.equal(b({ s: 1, s1: true, g13: true, m4: true }), 105);
});

test("its readout", () => {
  const F = load();
  const w = (o) => F.boostWords({ g: 0, s: 0, sets: 0, g13: false, m4: false, ...o });
  assert.equal(w({ s: 2, g: 1 }), "Boost 1.12: 2 seasons in full, 0.10; one Gradient, 0.02.");
  assert.equal(w({ sets: 1, g: 5 }), "Boost 1.90: a full set, 0.80; 5 Gradients, 0.10.");
  assert.equal(w({ sets: 3 }), "Boost 1.88: 3 full sets, 0.88.");
  assert.equal(w({ sets: 33, g: 5 }), "Boost 2.04: 33 or more full sets, 0.94; 5 Gradients, 0.10.");
  assert.equal(w({ g: 6 }), "Boost 1.10: 6 Gradients, 0.10 (only five count).");
  assert.equal(w({ g13: true, m4: true }), "Boost 1.02: Memes #1, #2 and #3, 0.01; Meme #4, 0.01.");
  assert.equal(w({}), "Boost 1.00: nothing that raises it.");
  assert.equal(w({ s: 1 }), "Boost 1.05: one season in full, 0.05.");
  assert.equal(w({ s: 1, s1: false, g13: true, m4: true }), "Boost 1.07: one season in full, 0.05; Memes #1, #2 and #3, 0.01; Meme #4, 0.01.");
  // the parts, each to a hundredth, add up to the boost
  for (const sets of [0, 1, 2, 3, 4, 5, 10, 33]) for (const g of [0, 1, 5]) for (const s of [0, 1, 7, 16]) {
    const o = { g, s, sets, g13: false, m4: false };
    const m = w(o).match(/^Boost (\d\.\d\d): (.*)\.$/);
    const sum = [...m[2].matchAll(/, (\d\.\d\d)/g)].reduce((a, x) => a + Math.round(Number(x[1]) * 100), 100);
    assert.equal(sum, Math.round(Number(m[1]) * 100), JSON.stringify(o));
  }
});

test("on the page: the boost after its paragraph, steppers bounded", () => {
  const at = HTML.indexOf('<figure class="fig" id="fig-boost" data-fig="boost">');
  assert.ok(at > HTML.indexOf("The boost.") && at < HTML.indexOf("Your wallets."), "between The boost and Your wallets");
  const fig = HTML.slice(at, HTML.indexOf("</figure>", at));
  // no quiz the paragraph above has already answered
  assert.doesNotMatch(fig, /data-guess=/);
  assert.match(fig, /data-k="g" data-min="0" data-max="6">.*?<output data-o="g">1<\/output>/);
  assert.match(fig, /data-k="s" data-min="0" data-max="15">.*?<output data-o="s">1<\/output>/);
  assert.match(fig, /<input type="checkbox" data-k="s1" checked> All of it/);
  assert.match(fig, /<option value="33">33 or more<\/option>/);
  assert.match(fig, /<p class="figread" id="fig-boost-read" aria-live="polite">Boost 1\.12: 2 seasons in full, 0\.10; one Gradient, 0\.02\.<\/p>/);
  assert.match(fig, /2\.04, the highest today/);
  assert.match(fig, /2\.24, the highest once seasons 1 to 20 all pay/);
  assert.doesNotMatch(fig, / hidden[ >]| style="| on[a-z]+="/);
});

// Sales and moves (pick 4), against section 7.1's stacks and 7.3's
// account base (the sum of its wallets' bases, never recomputed).
test("Sales and moves: each wallet's list, the days and the base, in the four states", () => {
  const F = load();
  const st = (k) => JSON.parse(JSON.stringify(F.movesState(k)));
  assert.deepEqual(st("none"), { a: [10], b: [200], gone: null, days: 210, bases: [127, 2542], base: 2669, words: "Each copy keeps the time it arrived, and the account adds both copies’ days: 210." });
  assert.deepEqual(st("sell"), { a: [], b: [200], gone: { w: "a", days: 10 }, days: 200, bases: [2542], base: 2542, words: "Each wallet sends from its own list: A’s 10-day copy leaves, never B’s." });
  assert.deepEqual(st("move"), { a: [10, 200], b: [], gone: null, days: 210, bases: [2669], base: 2669, words: "Inside one account a move keeps a copy’s age: B’s 200 days arrive in A whole, on top of A’s list." });
  assert.deepEqual(st("both"), { a: [10], b: [], gone: { w: "a", days: 200 }, days: 10, bases: [127], base: 127, words: "The old copy left first. Moved in last, B’s 200-day copy sat on top of A’s list, so A’s sale took it: 200 days left, not 10." });
  assert.equal(F.movesAccount(F.movesState("none")), "Days counted: 210. On a 310-copy Meme: 127 + 2,542 = 2,669 TDH before the boost.");
  assert.equal(F.movesAccount(F.movesState("both")), "Days counted: 10. On a 310-copy Meme: 127 TDH before the boost.");
});

test("on the page: the moves after When a card moves, the first state shown without the script", () => {
  const at = HTML.indexOf('<figure class="fig" id="fig-moves" data-fig="moves">');
  assert.ok(at > HTML.indexOf("When a card moves.") && at < HTML.indexOf("When the count is taken."), "between When a card moves and When the count is taken");
  const fig = HTML.slice(at, HTML.indexOf("</figure>", at));
  for (const v of ["none", "sell", "move", "both"]) assert.match(fig, new RegExp(`value="${v}" data-k="mv"`));
  assert.match(fig, /<li class="cp">10 days<\/li>/);
  assert.match(fig, /<li class="cp old">200 days<\/li>/);
  assert.match(fig, /Days counted: 210\. On a 310-copy Meme: 127 \+ 2,542 = 2,669 TDH before the boost\./);
  assert.match(fig, /Send <i>n<\/i> copies: the last <i>n<\/i> leave\./);
  assert.match(fig, /Bought or received from outside your account: new entries, dated when they arrive\./);
  assert.doesNotMatch(fig, / hidden[ >]| style="| on[a-z]+="/);
});

// Your wallets count as one (pick 5). Part a: the specification's own
// example under Records. Part b: the grouping rule of section 6.3, checked
// first against the repository's grouping vectors, then case by case.
test("Linked or apart: two Gradients of base 100", () => {
  const F = load();
  const s = (k) => JSON.parse(JSON.stringify(F.linkState(k)));
  assert.equal(F.rate(3941, 101), 3902, "a Gradient, one of 101");
  assert.deepEqual(s("apart"), { one: false, beta: 102, base: 117, each: 119, total: 238, words: "Apart, each wallet is its own account, with one Gradient and a boost of 1.02: 119 and 119, 238 in all." });
  assert.deepEqual(s("linked"), { one: true, beta: 104, base: 117, each: 122, total: 244, words: "Linked both ways, they are one account holding two different Gradients, each boosted on its own by 1.04: 122 + 122 = 244." });
  assert.equal(s("oneway").total, 238);
  assert.match(s("oneway").words, /^A link counts only when both wallets make it\. Until B links back/);
});

const GATE = 1792022400; // consolidation_gate_activation_s, 2026-10-15 00:00:00 UTC
// Section 6.2's pair rows from REGISTER and REVOKE, then the confirmed pairs
function pairsOf(v) {
  const rows = new Map();
  const key = (a, b) => (a < b ? `${a}-${b}` : `${b}-${a}`);
  const evs = v.consolidation_events.filter((e) => e.block <= v.cycle.block)
    .sort((a, b) => a.block - b.block || a.tx_index - b.tx_index || a.log_index - b.log_index);
  for (const e of evs) {
    const a = e.from.toLowerCase(), b = e.to.toLowerCase(), k = key(a, b), r = rows.get(k), t = e.timestamp ?? null;
    if (e.kind === "REGISTER") {
      if (!r) rows.set(k, { w1: a, w2: b, block: e.block, ok: false, t1: t, t2: null });
      else if (r.w1 === a) { if (t != null) r.t1 = t; }
      else Object.assign(r, { block: e.block, ok: true, t2: t });
    } else if (r) {
      if (r.w1 === a && r.ok) rows.set(k, { w1: b, w2: a, block: e.block, ok: false, t1: r.t2, t2: null });
      else if (r.w1 === a) rows.delete(k);
      else Object.assign(r, { block: e.block, ok: false, t2: null });
    }
  }
  return [...rows.values()].filter((r) => r.ok)
    .map((r) => ({ x: r.w1, y: r.w2, block: r.block, fresh: r.t1 != null && r.t2 != null && r.t1 >= GATE && r.t2 >= GATE }));
}

test("the grouping rule against the repository's grouping vectors", () => {
  const F = load();
  const dir = new URL("../../../vectors/tdh/", import.meta.url);
  const names = ["89-four-wallet-fresh-links", "90-four-wallet-gate-fails", "91-gate-boundary-second", "92-reregistration-refreshes-time",
    "93-revoke-clears-time", "94-gate-member-m", "95-same-block-pair-key-order", "96-fifth-wallet-refused", "99-event-without-timestamp",
    "104-reregistration-without-time"];
  for (const n of names) {
    const v = JSON.parse(readFileSync(new URL(`${n}.json`, dir), "utf8"));
    const norm = (cs) => cs.filter((c) => c.length > 1).map((c) => [...c].map((w) => w.toLowerCase()).sort().join(" ")).sort();
    assert.deepEqual(norm(Array.from(F.clusters(pairsOf(v)), (c) => Array.from(c))), norm(v.expected.clusters), n);
  }
});

test("the grouping cases: accounts, wallets alone, readouts", () => {
  const F = load();
  const g = (k) => { const s = F.groupsState(k); return [JSON.stringify(Array.from(s.groups, (x) => Array.from(x))), Array.from(s.alone).join("")]; };
  assert.deepEqual(g("three"), ['[["A","B","C"]]', ""]);
  assert.deepEqual(g("missing"), ['[["B","C"]]', "A"]);
  assert.deepEqual(g("oldfour"), ['[["B","C","D"]]', "A"]);
  assert.deepEqual(g("add1"), ['[["A","D"],["B","C"]]', ""]);
  assert.deepEqual(g("add2"), ['[["A","B","D"]]', "C"]);
  assert.deepEqual(g("add3"), ['[["A","B","C","D"]]', ""]);
  assert.deepEqual(g("batch"), ['[["A","B","C","D"]]', ""]);
  assert.deepEqual(g("five"), ['[["B","C","D","E"]]', "A"]);
  assert.equal(F.groupsState("add1").words, "A and D count as one account, B and C as another. Split in two until D’s last link is made both ways: each account has its own boost.");
  assert.equal(F.groupsState("oldfour").words, "B, C and D count as one account; A counts alone. Links made before 15 Oct 2026 never form a group of four. To bring A in, link it with the other three again, both ways.");
  assert.equal(F.groupsState("oldfour").out, true);
  assert.equal(F.groupsState("missing").out, false);
});

test("on the page: both wallet figures after Your wallets", () => {
  const a = HTML.indexOf('<figure class="fig" id="fig-link" data-fig="link">');
  const b = HTML.indexOf('<figure class="fig" id="fig-groups" data-fig="groups">');
  assert.ok(a > HTML.indexOf("Your wallets.") && a < b && b < HTML.indexOf("When a card moves."));
  const fig = HTML.slice(b, HTML.indexOf("</figure>", b));
  for (const v of ["three", "missing", "oldfour", "add", "batch", "five"]) assert.match(fig, new RegExp(`<option value="${v}"`));
  assert.match(fig, /<svg class="figsvg net" viewBox="0 0 360 260" role="img" aria-labelledby="fig-groups-read"><\/svg>/);
  assert.doesNotMatch(HTML.slice(a, b) + fig, / style="| on[a-z]+="/);
});

// A figure selector must not also style unrelated elements in the guide.
test("the figures' CSS names no class the rest of the page uses", () => {
  const css = readFileSync(new URL("../assets/tdh.css", import.meta.url), "utf8");
  const block = css.slice(css.indexOf("/* the figures of What TDH is"), css.indexOf("/* ------------------------------------------------------------ part 3"));
  assert.ok(block.length > 1000);
  const outside = HTML.replace(/<figure class="fig"[\s\S]*?<\/figure>/g, "");
  const used = new Set();
  for (const m of outside.matchAll(/class="([^"]*)"/g)) for (const c of m[1].split(/\s+/)) used.add(c);
  const bad = [];
  for (const rule of block.replace(/\/\*[\s\S]*?\*\//g, "").matchAll(/([^{}@]+)\{[^{}]*\}/g)) {
    for (const sel of rule[1].split(",")) {
      const first = sel.trim().split(/\s+/)[0];
      for (const c of first.matchAll(/\.([\w-]+)/g)) if (used.has(c[1])) bad.push(`${sel.trim()} (.${c[1]})`);
    }
  }
  assert.deepEqual(bad, []);
});

// Why did my number change? (pick 6): one answer at a time, then questions.
test("Why did my number change: a move inside an account shifts a card's base by at most one", () => {
  const F = load();
  for (const r of [100, 394, 1271, 1314, 1970, 3941]) {
    for (let a = 0; a <= 80; a++) for (let b = 0; b <= 80; b++) for (let m = 0; m <= b; m++) {
      const d = F.base(r, a + m) + F.base(r, b - m) - F.base(r, a) - F.base(r, b);
      assert.ok(Math.abs(d) <= 1, `${r} ${a} ${b} ${m}`);
    }
  }
});

test("on the page: the picker closes What TDH is, five answers, the questions", () => {
  const at = HTML.indexOf('<figure class="fig" id="fig-why" data-fig="why">');
  assert.ok(at > HTML.indexOf("An example.") && at < HTML.indexOf("What it is for here.") , "after the example, before what it is for");
  const fig = HTML.slice(at, HTML.indexOf("</figure>", at));
  for (const k of ["grew", "down", "io", "moved", "added", "bought", "sold", "unlinked", "newcard", "season"]) {
    assert.match(fig, new RegExp(`value="${k}" data-k="why"`));
    assert.match(fig, new RegExp(`<div class="why" data-why="${k}">`));
  }
  assert.match(fig, /data-why="io"><p class="whyq">My number differs from 6529\.io<\/p><p>Compare the same UTC date and holdings\./);
  assert.equal((fig.match(/<details class="faq">/g) || []).length, 3);
  // the drawing, and the sentence under it that says the same
  assert.match(fig, /<svg class="figsvg net3" viewBox="0 0 300 90" aria-hidden="true">.*<\/svg><p class="fignote">A&ndash;B and B&ndash;C, but no A&ndash;C: only two count together, here B and C, whose link is newer\.<\/p>/);
  assert.doesNotMatch(fig, / hidden[ >]| style="| on[a-z]+="/);
});

// Every edition earns about the same (pick 7): RATE (section 8.1) and the
// edition floor of a card still minting (section 5.2).
test("RATE, its half-cent case, and each card's copies together", () => {
  const F = load();
  assert.deepEqual([310, 300, 303, 309, 1000, 3941, 100].map((d) => F.rate(3941, d)), [1271, 1314, 1301, 1275, 394, 100, 3941]);
  assert.equal(F.rate(3941, 200), 1970, "19.705 rounds down: the specification's half-cent example");
  // every edition's copies earn within a few cents of 3,941 a day
  for (let e = 1; e <= 3941; e++) assert.ok(Math.abs(e * F.rate(3941, e) - 394100) <= e / 2 + 1, String(e));
  const w = (e, m) => F.curveState(e, m).words;
  assert.equal(w(100, false), "100 copies × 39.41 = 3,941 TDH a day in all.");
  assert.equal(w(310, false), "310 copies × 12.71 = 3,940.10 TDH a day in all.");
  assert.equal(w(1000, false), "1,000 copies × 3.94 = 3,940 TDH a day in all.");
  assert.equal(w(3941, false), "FirstGM, counted at 3,941 copies (6,529 minted, less 2,588 the rules take off for one early burn) × 1.00 = 3,941 TDH a day in all.");
  assert.equal(w(310, true), "149 minted so far. A Meme under 300 with a claim counts at 310, the size its final airdrop brings it to, or at its claim’s limit if lower: 149 × 12.71 = 1,893.79 TDH a day in all.");
  // the note's real editions
  assert.deepEqual([300, 303, 309].map((e) => F.cents(e * F.rate(3941, e))), ["3,942", "3,942.03", "3,939.75"]);
});

test("on the page: the curve after What counts, before One copy, as an area", () => {
  const at = HTML.indexOf('<figure class="fig" id="fig-curve" data-fig="curve">');
  assert.ok(at > HTML.indexOf('id="fig-area"') && at < HTML.indexOf("The boost."));
  const fig = HTML.slice(at, HTML.indexOf("</figure>", at));
  for (const v of ["100", "310", "1000"]) assert.match(fig, new RegExp(`value="${v}" data-k="ed"`));
  assert.doesNotMatch(fig, /value="3941" data-k="ed"/);
  assert.match(fig, /data-k="minting" aria-pressed="false">A card still minting</);
  assert.match(fig, /<p class="figread" id="fig-curve-read" aria-live="polite">310 copies &times; 12\.71 = 3,940\.10 TDH a day in all\.<\/p>/);
  assert.doesNotMatch(fig, / hidden[ >]| style="| on[a-z]+="/);
});

// The whole calculation, by hand (pick 8): FINAL as the specification
// writes it (section 8.4), checked against vector 12b's ties and the tie
// list, then the table's steps.
test("FINAL at a tie: vector 12b, and the boosts where a tie rounds down", () => {
  const F = load();
  const v = JSON.parse(readFileSync(new URL("../../../vectors/tdh/12b-final-ties.json", import.meta.url), "utf8"));
  assert.ok(v.arithmetic.final_tdh.length >= 10);
  for (const t of v.arithmetic.final_tdh) assert.equal(F.final(t.base, t.beta_c), t.expected, JSON.stringify(t));
  const down = new Set();
  let smallest114 = null;
  for (let beta = 100; beta <= 224; beta++) for (let b = 1; b <= 20000; b++) {
    if ((b * beta) % 100 !== 50) continue;
    if (F.final(b, beta) === (b * beta - 50) / 100) { down.add(beta); if (beta === 114 && smallest114 == null) smallest114 = b; }
  }
  assert.deepEqual([...down].sort((a, b) => a - b), [113, 114, 115, 117, 138, 139, 141, 163, 201, 203, 205, 207, 209, 211]);
  assert.equal(smallest114, 25);
});

test("the calculation's steps, for the copy's default and others", () => {
  const F = load();
  const c = (o) => JSON.parse(JSON.stringify(F.calcState(o)));
  assert.deepEqual(c({ ed: 310, n: 1, d: 100, beta: 102 }), {
    edition: "310", rate: "12.71", days: "100", base: "1,271", boost: "1.02", tdh: "1,296", tomorrow: "base 1,284, TDH 1,310",
    words: "1 copy for 100 whole days at 12.71: base 1,271, × 1.02 = 1,296 TDH. Tomorrow 1,310.",
  });
  assert.equal(c({ ed: 3941, n: 1, d: 100, beta: 180 }).tdh, "180");
  assert.equal(c({ ed: 3941, n: 1, d: 100, beta: 180 }).edition, "3,941 (6,529 minted, less 2,588)");
  assert.equal(c({ ed: 300, n: 1, d: 100, beta: 100 }).rate, "13.14");
  assert.equal(c({ ed: 310, n: 2, d: 0, beta: 102 }).tdh, "0");
  assert.equal(c({ ed: 310, n: 2, d: 0, beta: 102 }).tomorrow, "base 25, TDH 26");
  // the worked example of What TDH is: 1,398 x 1.02 = 1,426
  assert.equal(F.final(1398, 102), 1426);
});

test("on the page: the calculation after An example, its nine steps", () => {
  const at = HTML.indexOf('<figure class="fig" id="fig-calc" data-fig="calc">');
  assert.ok(at > HTML.indexOf("An example.") && at < HTML.indexOf("What it is for here."));
  const fig = HTML.slice(at, HTML.indexOf("</figure>", at));
  assert.equal((fig.match(/<tr data-row=/g) || []).length, 9);
  assert.match(fig, /<td class="v" data-o="tomorrow">base 1,284, TDH 1,310<\/td>/);
  assert.match(fig, /<td class="v" data-o="count">usually 23:59:59<\/td>/);
  assert.doesNotMatch(fig, / hidden[ >]| style="| on[a-z]+="/);
});

// How TDH is computed (tdh.html): the theme the holder chose in the
// validator's page (Settings, kept in this browser as "validator.theme",
// app.js applyTheme), else the device's own (tdh.css follows
// prefers-color-scheme). The page reads fine without this script.
(function () {
  var t = null;
  try { t = window.localStorage.getItem("validator.theme"); } catch (_) { /* storage off */ }
  if (t === "light" || t === "dark") document.documentElement.setAttribute("data-theme", t);
})();

// A link to a theorem opens the folds around it first.
window.addEventListener("DOMContentLoaded", function () {
  function reveal(id) {
    var el = id && document.getElementById(id);
    for (var d = el && el.closest("details"); d; d = d.parentElement && d.parentElement.closest("details")) d.open = true;
  }
  document.addEventListener("click", function (e) {
    var a = e.target.closest && e.target.closest("a[href^='#t-']");
    if (a) reveal(a.getAttribute("href").slice(1));
  });
  if (location.hash.indexOf("#t-") === 0) reveal(location.hash.slice(1));
});

// The contents follow the reader: the last heading scrolled past is marked
// in the sidebar (a class, never a style).
window.addEventListener("DOMContentLoaded", function () {
  var toc = document.querySelector("nav.toc");
  if (!toc) return;
  toc.classList.add("folding");
  var first = toc.querySelector("li.tpart");
  if (first) first.classList.add("open");
  var marks = [];
  Array.prototype.forEach.call(toc.querySelectorAll("a[href^='#']"), function (a) {
    var el = document.getElementById(a.getAttribute("href").slice(1));
    if (el) marks.push({ a: a, el: el });
  });
  var current = null;
  var queued = false;
  function update() {
    queued = false;
    var best = null;
    var bestTop = -Infinity;
    for (var i = 0; i < marks.length; i++) {
      var top = marks[i].el.getBoundingClientRect().top;
      if (top <= 120 && top > bestTop) { bestTop = top; best = marks[i]; }
    }
    if (best === current) return;
    if (current) {
      current.a.classList.remove("here");
      current.a.removeAttribute("aria-current");
    }
    current = best;
    if (!current) return;
    current.a.classList.add("here");
    current.a.setAttribute("aria-current", "location");
    // only the part being read keeps its entries open
    var part = current.a.closest("li.tpart");
    Array.prototype.forEach.call(toc.querySelectorAll("li.tpart"), function (li) { li.classList.toggle("open", li === part); });
    var r = current.a.getBoundingClientRect();
    var tr = toc.getBoundingClientRect();
    if (r.top < tr.top + 40 || r.bottom > tr.bottom - 40) toc.scrollTop += r.top - tr.top - tr.height / 3;
  }
  window.addEventListener("scroll", function () {
    if (!queued) { queued = true; window.requestAnimationFrame(update); }
  }, { passive: true });
  update();
});

// ---------------------------------------------------------------- figures (rc.10)
// The figures of What TDH is, from 6529 Explained: drawn here from their
// controls, every number by the specification's own formulas (BASE, FINAL:
// a JavaScript number is a binary64, as the specification's B64), the
// readout sentence beside each its text equivalent.
var TDH_FIG = (function () {
  var SVG = "http://www.w3.org/2000/svg";
  function el(name, attrs, text) {
    var e = document.createElementNS(SVG, name);
    for (var k in attrs) if (Object.prototype.hasOwnProperty.call(attrs, k)) e.setAttribute(k, String(attrs[k]));
    if (text != null) e.textContent = text;
    return e;
  }
  function clear(svg) { while (svg.firstChild) svg.removeChild(svg.firstChild); }
  function fmt(n) { return String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ","); }
  // BASE(r, raw) = (r * raw + 50) div 100; FINAL(base, beta) = HALFUP(B64(base * B64(beta / 100)))
  function base(rateCents, days) { return Math.floor((rateCents * days + 50) / 100); }
  function final(b, beta) {
    var x = b * beta;
    if (x % 100 !== 50) return Math.floor((x + 50) / 100);
    var k = (x - 50) / 100;
    return b * (beta / 100) >= k + 0.5 ? k + 1 : k;
  }
  // the readout of One copy, as an area, its text equivalent
  function areaWords(rate, days, boost, sold) {
    var b = base(rate, days);
    var t = final(b, boost);
    if (sold) return "Sold. Its days stop counting for you. The buyer starts at zero, and its first whole day counts a day after it arrives.";
    if (days === 0) return "0 TDH: a copy earns nothing of its own until it has been held a whole day.";
    if (boost === 100) return fmt(t) + " TDH: " + days + " whole day" + (days === 1 ? "" : "s") + " \u00d7 " + (rate / 100).toFixed(2) +
      ((rate * days) % 100 ? ", rounded to a whole number." : ".");
    return fmt(t) + " TDH: " + fmt(b) + " \u00d7 " + (boost / 100).toFixed(2) + ", rounded to a whole number.";
  }
  // When does a copy start to count? The four counts dated Mon 2 to Thu 5
  // Nov, each taken at 23:59:59 the day before (the cycle date's 00:00:00
  // UTC closes the cycle, specification section 4.1), and the whole days
  // each finds: (cutoff - arrival) div 86,400 (section 4.3). Arrival "a" is
  // 23:59 on Sun 1 Nov, "b" 00:01 on Mon 2 Nov; sold, it leaves 17 hours
  // after it arrives. Each row: [days found or null, what was held].
  var COUNTS = ["Mon 2 Nov", "Tue 3 Nov", "Wed 4 Nov", "Thu 5 Nov"];
  function firstRows(at, sold) {
    var rows = at === "b"
      ? [[null, "not yet held"], [0, "under 24 h"], [1, "under 48 h"], [2, "under 72 h"]]
      : [[0, "under 1 min"], [1, "over 24 h"], [2, "over 48 h"], [3, "over 72 h"]];
    if (sold) rows = rows.map(function (r, i) { return i === 0 && at !== "b" ? r : [null, i === 0 ? r[1] : "sold"]; });
    var first = -1;
    for (var i = 0; i < rows.length; i++) if (rows[i][0] != null && rows[i][0] > 0) { first = i; break; }
    return { rows: rows, first: first };
  }
  function firstWords(at, sold) {
    if (sold) return "Sold after 17 hours, before its first whole day, so it never earned you a day, and the buyer starts from zero.";
    if (at === "b") return "It arrives after the count dated Mon 2 Nov; the next three find 0, 1 and 2 whole days, so its first whole day counts on Wed 4 Nov.";
    return "The counts dated Mon 2, Tue 3, Wed 4 and Thu 5 Nov find 0, 1, 2 and 3 whole days: its first whole day counts on Tue 3 Nov.";
  }
  // The boost (section 8.3), in micro-units: ADD(sets) for the extra full
  // sets, exact (first 50,000, ratio 6529/10000, half up), and the boost in
  // hundredths. paying is the number of boostable seasons: 16 today, of
  // tdh-v1.4's 17 listed seasons, the current one paying nothing.
  function addSets(sets) {
    if (sets <= 1) return 0;
    var n = BigInt(sets - 1), t = 10000n ** n;
    var a = 500000000n * (t - 6529n ** n), b = 3471n * t;
    return Number((2n * a + b) / (2n * b));
  }
  // o: g Gradients, s seasons held in full, s1 whether season 1 is one of
  // them (s >= 1 when not given), sets full sets, g13 and m4 the Memes held
  // without all of season 1
  function season1(o) { return o.s1 == null ? o.s >= 1 : !!o.s1; }
  function boostOf(o, paying) {
    paying = paying == null ? 16 : paying;
    var meme;
    if (o.sets >= 1) meme = 50000 * paying + addSets(o.sets);
    else meme = 50000 * Math.min(o.s, paying) + (!season1(o) ? 10000 * (o.g13 ? 1 : 0) + 10000 * (o.m4 ? 1 : 0) : 0);
    var grad = 20000 * Math.min(o.g, 5);
    return { meme: meme, grad: grad, beta: Math.floor((1000000 + meme + grad + 5000) / 10000) };
  }
  function hundredths(u) { return (Math.floor((u + 5000) / 10000) / 100).toFixed(2); }
  function boostWords(o) {
    var b = boostOf(o), parts = [];
    if (o.sets >= 1) parts.push((o.sets === 1 ? "a full set" : o.sets >= 33 ? "33 or more full sets" : o.sets + " full sets") + ", " + hundredths(b.meme));
    else {
      if (o.s > 0) parts.push((o.s === 1 ? "one season" : o.s + " seasons") + " in full, " + hundredths(50000 * o.s));
      if (!season1(o) && o.g13) parts.push("Memes #1, #2 and #3, 0.01");
      if (!season1(o) && o.m4) parts.push("Meme #4, 0.01");
    }
    if (o.g > 0) parts.push((o.g === 1 ? "one Gradient" : o.g + " Gradients") + ", " + hundredths(b.grad) + (o.g > 5 ? " (only five count)" : ""));
    return "Boost " + (b.beta / 100).toFixed(2) + ": " + (parts.length ? parts.join("; ") : "nothing that raises it") + ".";
  }
  // When you sell one of several copies, which one leaves? (section 7.1)
  // Each wallet's list, first in first; a send takes the last entries; a
  // move inside the account appends the moved entries with their times.
  // Days are whole days held; base per wallet BASE(1271, raw), the
  // account's base the sum of its wallets' (section 7.3).
  var MOVES = {
    none: "Each copy keeps the time it arrived, and the account adds both copies\u2019 days: 210.",
    sell: "Each wallet sends from its own list: A\u2019s 10-day copy leaves, never B\u2019s.",
    move: "Inside one account a move keeps a copy\u2019s age: B\u2019s 200 days arrive in A whole, on top of A\u2019s list.",
    both: "The old copy left first. Moved in last, B\u2019s 200-day copy sat on top of A\u2019s list, so A\u2019s sale took it: 200 days left, not 10."
  };
  function movesState(k) {
    var w = { a: [10], b: [200] }, gone = null;
    var send = function (from, to) {
      var c = w[from].pop();
      if (to) w[to].push(c); else gone = { w: from, days: c };
    };
    if (k === "sell") send("a");
    if (k === "move" || k === "both") send("b", "a");
    if (k === "both") send("a");
    var days = 0, bases = [];
    ["a", "b"].forEach(function (x) {
      var raw = w[x].reduce(function (s, d) { return s + d; }, 0);
      days += raw;
      if (w[x].length) bases.push(base(1271, raw));
    });
    var total = bases.reduce(function (s, b) { return s + b; }, 0);
    return { a: w.a, b: w.b, gone: gone, days: days, bases: bases, base: total, words: MOVES[k] };
  }
  function movesAccount(st) {
    var sum = st.bases.length > 1 ? st.bases.map(fmt).join(" + ") + " = " + fmt(st.base) : fmt(st.base);
    return "Days counted: " + fmt(st.days) + ". On a 310-copy Meme: " + sum + " TDH before the boost.";
  }
  // What changes when two wallets link? Each wallet one Gradient of base
  // 100; apart each is its own account (boost 1.02), linked one account
  // with two Gradients (1.04); a link one way only is no link.
  var LINK = {
    apart: "Apart, each wallet is its own account, with one Gradient and a boost of 1.02: 119 and 119, 238 in all.",
    linked: "Linked both ways, they are one account holding two different Gradients, each boosted on its own by 1.04: 122 + 122 = 244.",
    oneway: "A link counts only when both wallets make it. Until B links back, A and B count apart, each with a boost of 1.02."
  };
  function linkState(k) {
    var one = k === "linked";
    var beta = boostOf({ g: one ? 2 : 1, s: 0, sets: 0 }).beta;
    // each Gradient held 3 whole days: BASE(3902, 3) = 117
    var b = base(3902, 3);
    return { one: one, beta: beta, base: b, each: final(b, beta), total: 2 * final(b, beta), words: LINK[k] };
  }
  // The grouping (section 6.3): confirmed pairs, newest block first, within
  // a block by ascending pair key; a wallet joins a group if it is linked
  // with every member, and a fourth only if some member of the four has
  // fresh links (both directions on or after 15 Oct 2026) with the other
  // three; never more than four. pairs: [{x, y, block, fresh}].
  function pairKey(a, b) { return a < b ? a + "-" + b : b + "-" + a; }
  function clusters(pairs) {
    var P = {};
    pairs.forEach(function (p) { P[pairKey(p.x, p.y)] = p; });
    var linked = function (a, b) { return !!P[pairKey(a, b)]; };
    var fresh = function (a, b) { var p = P[pairKey(a, b)]; return !!p && !!p.fresh; };
    var canJoin = function (C, n) {
      for (var i = 0; i < C.length; i++) if (!linked(C[i], n)) return false;
      if (C.length < 3) return true;
      var all = C.concat([n]);
      return all.some(function (m) { return all.every(function (x) { return x === m || fresh(m, x); }); });
    };
    var Q = pairs.slice().sort(function (p, q) {
      var a = pairKey(p.x, p.y), b = pairKey(q.x, q.y);
      return q.block - p.block || (a < b ? -1 : a > b ? 1 : 0);
    });
    var used = {}, out = [];
    while (Q.length) {
      var p = Q.shift();
      if (used[p.x] || used[p.y]) continue;
      var C = [p.x, p.y], added = true;
      while (C.length < 4 && added) {
        added = false;
        for (var i = 0; i < Q.length; i++) {
          var c1 = Q[i].x, c2 = Q[i].y, n = null;
          if (C.indexOf(c1) >= 0 && C.indexOf(c2) < 0 && !used[c2]) n = c2;
          else if (C.indexOf(c2) >= 0 && C.indexOf(c1) < 0 && !used[c1]) n = c1;
          if (n != null && canJoin(C, n)) { C.push(n); Q.splice(i, 1); added = true; break; }
        }
      }
      C.forEach(function (w) { used[w] = true; });
      out.push(C);
    }
    pairs.forEach(function (p) {
      [p.x, p.y].forEach(function (w) { if (!used[w]) { used[w] = true; out.push([w]); } });
    });
    return out;
  }
  // The cases: [x, y, block, fresh]. Links among A, B and C made before
  // 15 Oct 2026 in blocks 1 to 3; new links from block 10.
  var OLD3 = [["A", "B", 1, 0], ["B", "C", 2, 0], ["A", "C", 3, 0]];
  var CASES = {
    three: { links: OLD3, words: "Every pair is linked both ways: one TDH, one boost." },
    missing: { links: OLD3.slice(0, 2), words: "Every pair must be linked both ways. A isn\u2019t linked with C, and B\u2013C, the newer link, groups first." },
    oldfour: { links: OLD3.concat([["A", "D", 4, 0], ["B", "D", 5, 0], ["C", "D", 6, 0]]), out: true,
      words: "Links made before 15 Oct 2026 never form a group of four. To bring A in, link it with the other three again, both ways." },
    add1: { links: OLD3.concat([["A", "D", 10, 1]]), step: "Linked so far: D\u2013A.",
      words: "Split in two until D\u2019s last link is made both ways: each account has its own boost." },
    add2: { links: OLD3.concat([["A", "D", 10, 1], ["B", "D", 11, 1]]), step: "Linked so far: D\u2013A, D\u2013B.",
      words: "Still split: C isn\u2019t linked with D yet." },
    add3: { links: OLD3.concat([["A", "D", 10, 1], ["B", "D", 11, 1], ["C", "D", 12, 1]]), step: "Linked so far: D\u2013A, D\u2013B, D\u2013C.",
      words: "D\u2019s last link is in: one account of four." },
    batch: { links: OLD3.concat([["A", "D", 13, 1], ["B", "D", 13, 1], ["C", "D", 13, 1]]), step: "A, B and C each register D first; D then registers all three in one transaction.",
      words: "No split: D\u2019s three links are made in one transaction, so no count sees a smaller group." },
    five: { links: [["A", "B", 10, 1], ["A", "C", 11, 1], ["A", "D", 12, 1], ["B", "C", 13, 1], ["B", "D", 14, 1], ["C", "D", 15, 1],
      ["A", "E", 16, 1], ["B", "E", 17, 1], ["C", "E", 18, 1], ["D", "E", 19, 1]], out: true,
      words: "Four at most. The group is built from the newest link, so a fifth wallet can push an older one out." }
  };
  function listWords(xs) { return xs.length < 2 ? xs.join("") : xs.slice(0, -1).join(", ") + " and " + xs[xs.length - 1]; }
  function groupsState(k) {
    var c = CASES[k];
    var cl = clusters(c.links.map(function (l) { return { x: l[0], y: l[1], block: l[2], fresh: !!l[3] }; }));
    var groups = cl.filter(function (g) { return g.length > 1; }).map(function (g) { return g.slice().sort(); });
    groups.sort(function (a, b) { return a[0] < b[0] ? -1 : 1; });
    var alone = cl.filter(function (g) { return g.length === 1; }).map(function (g) { return g[0]; }).sort();
    var w = groups.map(function (g, i) { return i === 0 ? listWords(g) + " count as one account" : listWords(g) + " as another"; }).join(", ");
    if (alone.length) w += (w ? "; " : "") + listWords(alone) + " count" + (alone.length === 1 ? "s" : "") + " alone";
    return { groups: groups, alone: alone, out: !!c.out, links: c.links, step: c.step || "", words: w + ". " + c.words };
  }
  // RATE(n, d) in cents: HALFUP(B64(B64(n / d) * 100)) (section 8.1);
  // exact half-up, except at an exact half cent, where binary64 decides.
  function rate(n, d) {
    var twice = 200 * n;
    if (twice % d === 0 && (twice / d) % 2 === 1) {
      var k = (twice / d - 1) / 2;
      return (n / d) * 100 >= k + 0.5 ? k + 1 : k;
    }
    return Math.floor((twice + d) / (2 * d));
  }
  function cents(c) { var s = fmt(Math.floor(c / 100)), r = c % 100; return r ? s + "." + (r < 10 ? "0" : "") + r : s; }
  // More copies, a lower rate: a card's copies earn copies x rate a day.
  // minting: 149 minted, a claim limit of 332, counted as 310 (section 5.2).
  function curveState(ed, minting) {
    var E = minting ? 310 : ed, held = minting ? 149 : ed, r = rate(3941, E), all = held * r;
    var lead = minting ? "149 minted so far. A Meme under 300 with a claim counts at 310, the size its final airdrop brings it to, or at its claim\u2019s limit if lower: 149" :
      ed === 3941 ? "FirstGM, counted at 3,941 copies (6,529 minted, less 2,588 the rules take off for one early burn)" : fmt(ed) + " copies";
    var words = lead + " \u00d7 " + (r / 100).toFixed(2) + " = " + cents(all) + " TDH a day in all.";
    return { edition: E, held: held, rate: r, all: all, words: words };
  }
  // The whole calculation, by hand: one wallet, one card (sections 5 and 8)
  function calcState(o) {
    var E = o.ed, r = rate(3941, E), raw = o.n * o.d, b = base(r, raw), t = final(b, o.beta);
    var raw2 = o.n * (o.d + 1), b2 = base(r, raw2), t2 = final(b2, o.beta);
    var words = (o.n === 1 ? "1 copy" : o.n + " copies") + " for " + fmt(o.d) + " whole day" + (o.d === 1 ? "" : "s") + " at " + (r / 100).toFixed(2) +
      ": base " + fmt(b) + ", \u00d7 " + (o.beta / 100).toFixed(2) + " = " + fmt(t) + " TDH. Tomorrow " + fmt(t2) + ".";
    return {
      edition: E === 3941 ? "3,941 (6,529 minted, less 2,588)" : fmt(E), rate: (r / 100).toFixed(2), days: fmt(raw), base: fmt(b),
      boost: (o.beta / 100).toFixed(2), tdh: fmt(t), tomorrow: "base " + fmt(b2) + ", TDH " + fmt(t2), words: words
    };
  }
  return {
    calcState: calcState,
    rate: rate, cents: cents, curveState: curveState,
    SVG: SVG, el: el, clear: clear, fmt: fmt, base: base, final: final, areaWords: areaWords,
    COUNTS: COUNTS, firstRows: firstRows, firstWords: firstWords,
    addSets: addSets, boostOf: boostOf, boostWords: boostWords,
    movesState: movesState, movesAccount: movesAccount,
    linkState: linkState, clusters: clusters, groupsState: groupsState
  };
})();

// One copy, as an area: whole days wide, its card's rate tall, the boost a
// band across the top.
function drawArea(fig) {
  var F = TDH_FIG;
  var svg = fig.querySelector("svg.figsvg");
  var read = fig.querySelector(".figread");
  var rate = Number(fig.querySelector("[data-k=rate]").value);
  var days = Number(fig.querySelector("[data-k=days]").value);
  var boost = Number(fig.querySelector("[data-k=boost]").value);
  var sold = fig.querySelector("[data-k=sell]").getAttribute("aria-pressed") === "true";
  var out = fig.querySelector("[data-o=days]");
  if (out) out.textContent = String(days);
  var b = F.base(rate, days);
  var W = Math.max(300, Math.min(640, Math.round(svg.getBoundingClientRect().width) || 600));
  var H = Math.round(W < 480 ? W * 0.72 : W * 0.5);
  svg.setAttribute("viewBox", "0 0 " + W + " " + H);
  var X0 = 44, X1 = W - 18, Y0 = 24, Y1 = H - 42;
  var xmax = days <= 200 ? 200 : 400, xstep = xmax === 200 ? 50 : 100;
  var top = (rate * boost) / 10000;
  var ymax = top > 14 ? 24 : 14, ystep = ymax === 24 ? 4 : 2;
  var sx = function (d) { return X0 + (d / xmax) * (X1 - X0); };
  var sy = function (v) { return Y1 - (v / ymax) * (Y1 - Y0); };
  F.clear(svg);
  var defs = F.el("defs", {});
  var pat = F.el("pattern", { id: "fig-hatch", width: 6, height: 6, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" });
  pat.appendChild(F.el("line", { x1: 0, y1: 0, x2: 0, y2: 6, "class": "hatch" }));
  defs.appendChild(pat);
  svg.appendChild(defs);
  // axes, ticks and their captions
  var g = F.el("g", { "class": "axis" });
  g.appendChild(F.el("line", { x1: X0, y1: Y1, x2: X1, y2: Y1 }));
  g.appendChild(F.el("line", { x1: X0, y1: Y0, x2: X0, y2: Y1 }));
  for (var d = 0; d <= xmax; d += xstep) {
    g.appendChild(F.el("line", { x1: sx(d), y1: Y1, x2: sx(d), y2: Y1 + 5 }));
    g.appendChild(F.el("text", { x: sx(d), y: Y1 + 20, "text-anchor": "middle" }, String(d)));
  }
  for (var v = 0; v <= ymax; v += ystep) {
    if (v > 0) g.appendChild(F.el("line", { x1: X0, y1: sy(v), x2: X1, y2: sy(v), "class": "grid" }));
    g.appendChild(F.el("text", { x: X0 - 8, y: sy(v) + 4, "text-anchor": "end" }, String(v)));
  }
  g.appendChild(F.el("text", { x: (X0 + X1) / 2, y: H - 6, "text-anchor": "middle", "class": "cap" }, "whole days held"));
  g.appendChild(F.el("text", { x: X0, y: 14, "class": "cap" }, "rate, TDH a day"));
  svg.appendChild(g);
  // the copy and its boost
  var w = sx(days) - X0;
  var r = rate / 100;
  if (days > 0) {
    svg.appendChild(F.el("rect", { x: X0, y: sy(r), width: w, height: Y1 - sy(r), "class": sold ? "area sold" : "area" }));
    if (boost > 100) {
      svg.appendChild(F.el("rect", { x: X0, y: sy(top), width: w, height: sy(r) - sy(top), "class": sold ? "band sold" : "band" }));
      if (!sold) {
        var bx = sx(days) + 6 > X1 - 48 ? sx(days) - 6 : sx(days) + 6;
        svg.appendChild(F.el("text", { x: bx, y: Math.max(Y0 + 12, sy(top) + (sy(r) - sy(top)) / 2 + 5), "text-anchor": bx < sx(days) ? "end" : "start", "class": "lab" }, "\u00d7 " + (boost / 100).toFixed(2)));
      }
    }
    var mid = sy(r) + (Y1 - sy(r)) / 2 + 5;
    var label = sold ? "left with the copy" : F.fmt(b);
    var inside = w >= (sold ? 150 : 60) && Y1 - sy(r) >= 22;
    var right = sx(days) + 6 > X1 - 120;
    svg.appendChild(F.el("text", inside ? { x: X0 + w / 2, y: mid, "text-anchor": "middle", "class": sold ? "lab warn" : "lab big" }
      : { x: right ? sx(days) - 6 : sx(days) + 6, y: Math.min(mid, Y1 - 6), "text-anchor": right ? "end" : "start", "class": sold ? "lab warn" : "lab" }, label));
  }
  read.textContent = F.areaWords(rate, days, boost, sold);
}

// When does a copy start to count? Time runs left to right from midday on
// Sun 1 Nov; each vertical line is a count, dated by the midnight it falls
// on; the bar is the copy, from its arrival to the right edge or its sale.
function drawFirst(fig) {
  var F = TDH_FIG;
  var svg = fig.querySelector("svg.figsvg");
  var read = fig.querySelector(".figread");
  var on = fig.querySelector("[data-k=at]:checked");
  var at = on ? on.value : "a";
  var sold = fig.querySelector("[data-k=sell]").getAttribute("aria-pressed") === "true";
  var st = F.firstRows(at, sold);
  var W = Math.max(300, Math.min(640, Math.round(svg.getBoundingClientRect().width) || 640));
  var H = 182;
  svg.setAttribute("viewBox", "0 0 " + W + " " + H);
  var X0 = 10, X1 = W - 10, pd = (X1 - X0) / 4;
  var tx = function (t) { return X0 + (t + 0.5) * pd; };
  F.clear(svg);
  // a label on the panel's own colour, so no line runs through its words
  var grounded = function (t) {
    svg.appendChild(t);
    try {
      var b = t.getBBox();
      svg.insertBefore(F.el("rect", { x: b.x - 3, y: b.y - 1, width: b.width + 6, height: b.height + 2, rx: 3, "class": "lbg" }), t);
    } catch (e) { /* not laid out */ }
  };
  // the counts, and the whole days each finds
  st.rows.forEach(function (r, i) {
    var x = tx(i), first = i === st.first;
    svg.appendChild(F.el("line", { x1: x, y1: 24, x2: x, y2: 136, "class": first ? "cl first" : "cl" }));
    svg.appendChild(F.el("text", { x: x, y: 16, "text-anchor": "middle", "class": "cnt" + (first ? " first" : "") + (W < 480 ? " sm" : "") }, F.COUNTS[i]));
    var none = r[0] == null;
    var top = none ? (r[1] === "sold" ? "not held" : r[1]) : r[0] + (r[0] === 1 ? " day" : " days");
    svg.appendChild(F.el("text", { x: x, y: 154, "text-anchor": "middle", "class": "found" + (none ? " none" : "") + (first ? " first" : "") }, top));
    if (!none || r[1] === "sold") {
      svg.appendChild(F.el("text", { x: x, y: 172, "text-anchor": "middle", "class": r[1] === "sold" ? "held warn" : "held" }, r[1]));
    }
  });
  // the copy: arrives a minute either side of the first line, drawn 8 px
  // off it so the side shows; sold 17 hours later
  var ax = at === "b" ? tx(0) + 8 : tx(0) - 8;
  var sx = sold ? tx((at === "b" ? 1 : -1) / 1440 + 17 / 24) : X1;
  svg.appendChild(F.el("rect", { x: ax, y: 66, width: Math.max(0, sx - ax), height: 8, rx: 4, "class": "hold" }));
  svg.appendChild(F.el("circle", { cx: ax, cy: 70, r: 6, "class": "dot" }));
  grounded(F.el("text", { x: ax - 6, y: 52, "class": "arr" }, at === "b" ? "arrives 00:01 Mon 2 Nov" : "arrives 23:59 Sun 1 Nov"));
  if (sold) {
    svg.appendChild(F.el("line", { x1: sx, y1: 58, x2: sx, y2: 82, "class": "tick" }));
    grounded(F.el("text", { x: sx, y: 98, "text-anchor": "middle", "class": "lab warn" }, at === "b" ? "sold 17:01" : "sold 16:59"));
  }
  read.textContent = F.firstWords(at, sold);
}

// The boost, part by part: one bar from 1.00, each part a segment, today's
// highest (2.04) and the ceiling once seasons 1 to 20 pay (2.24) as lines.
function boostState(fig) {
  var num = function (k) { var o = fig.querySelector("[data-o=" + k + "]"); return o ? Number(o.textContent) : 0; };
  var sets = Number(fig.querySelector("[data-k=sets]").value);
  var s1 = sets >= 1 || fig.querySelector("[data-k=s1]").checked;
  return {
    g: num("g"), s: sets >= 1 ? 16 : num("s") + (s1 ? 1 : 0), s1: s1, sets: sets,
    g13: fig.querySelector("[data-k=g13]").checked, m4: fig.querySelector("[data-k=m4]").checked
  };
}
function drawBoost(fig) {
  var F = TDH_FIG;
  var svg = fig.querySelector("svg.figsvg");
  var o = boostState(fig);
  // a full set holds every season; without all of season 1, its first cards count
  var sOut = fig.querySelector("[data-o=s]");
  var sStep = fig.querySelector(".step[data-k=s]");
  var s1Box = fig.querySelector("[data-k=s1]");
  if (o.sets >= 1) {
    if (!sStep.hasAttribute("data-was")) { sStep.setAttribute("data-was", sOut.textContent); sStep.setAttribute("data-s1", s1Box.checked ? "1" : "0"); }
    sOut.textContent = "15";
    s1Box.checked = true;
  } else if (sStep.hasAttribute("data-was")) {
    sOut.textContent = sStep.getAttribute("data-was");
    s1Box.checked = sStep.getAttribute("data-s1") === "1";
    sStep.removeAttribute("data-was");
    sStep.removeAttribute("data-s1");
    o = boostState(fig);
  }
  s1Box.disabled = o.sets >= 1;
  Array.prototype.forEach.call(fig.querySelectorAll(".step"), function (st) {
    var v = Number(st.querySelector("output").textContent);
    var locked = st === sStep && o.sets >= 1;
    st.querySelector("[data-d='-1']").disabled = locked || v <= Number(st.getAttribute("data-min"));
    st.querySelector("[data-d='1']").disabled = locked || v >= Number(st.getAttribute("data-max"));
  });
  var off = o.s1 || o.sets >= 1;
  ["g13", "m4"].forEach(function (k) { fig.querySelector("[data-k=" + k + "]").disabled = off; });
  var b = F.boostOf(o);
  var W = Math.max(300, Math.min(640, Math.round(svg.getBoundingClientRect().width) || 640));
  var H = o.g > 5 ? 134 : 108;
  svg.setAttribute("viewBox", "0 0 " + W + " " + H);
  var X0 = 10, X1 = W - 14, LO = 1, HI = 2.3;
  var x = function (v) { return X0 + ((v - LO) / (HI - LO)) * (X1 - X0); };
  var Y0 = 38, BH = 40;
  F.clear(svg);
  var defs = F.el("defs", {});
  var pat = F.el("pattern", { id: "fig-hatch-b", width: 5, height: 5, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" });
  pat.appendChild(F.el("line", { x1: 0, y1: 0, x2: 0, y2: 5, "class": "hatch" }));
  defs.appendChild(pat);
  var stripe = F.el("pattern", { id: "fig-stripe-b", width: 4, height: 4, patternUnits: "userSpaceOnUse" });
  stripe.appendChild(F.el("rect", { x: 0, y: 0, width: 2, height: 4, "class": "stripe" }));
  defs.appendChild(stripe);
  svg.appendChild(defs);
  svg.appendChild(F.el("rect", { x: X0, y: Y0, width: X1 - X0, height: BH, rx: 3, "class": "track" }));
  // the parts, in micro-units from 1.00
  var at = 0;
  var seg = function (u, cls) {
    if (u <= 0) return;
    var x0 = x(1 + at / 1e6), x1 = x(1 + (at + u) / 1e6);
    svg.appendChild(F.el("rect", { x: x0, y: Y0, width: Math.max(0.5, x1 - x0), height: BH, "class": "seg " + cls }));
    at += u;
  };
  var seasons = o.sets >= 1 ? 16 : Math.min(o.s, 16);
  for (var i = 0; i < seasons; i++) seg(50000, "s");
  if (o.sets >= 2) {
    // each extra full set a little less than the one before; the tail lumped
    var prev = 0;
    for (var k = 2; k <= o.sets; k++) {
      var add = F.addSets(k), part = add - prev;
      if (k < o.sets && x(1 + (at + part) / 1e6) - x(1 + at / 1e6) < 2.5) { seg(F.addSets(o.sets) - prev, "x"); break; }
      seg(part, "x");
      prev = add;
    }
  }
  if (o.sets === 0 && !o.s1) { if (o.g13) seg(10000, "m"); if (o.m4) seg(10000, "m"); }
  for (var j = 0; j < Math.min(o.g, 5); j++) seg(20000, "gr");
  // a sixth Gradient, outside the bar: it adds nothing
  if (o.g > 5) {
    var sx0 = x(1 + at / 1e6), sx1 = x(1 + (at + 20000) / 1e6);
    svg.appendChild(F.el("rect", { x: sx0 + 2, y: Y0 - 3, width: sx1 - sx0, height: BH + 6, "class": "six" }));
    var right = sx1 > X1 - 130;
    svg.appendChild(F.el("text", { x: right ? sx1 + 2 : sx0 + 2, y: 126, "text-anchor": right ? "end" : "start", "class": "lab warn" }, "a sixth adds nothing"));
  }
  // today's highest and the ceiling
  [[2.04, "ref"], [2.24, "ref dash"]].forEach(function (r) {
    svg.appendChild(F.el("line", { x1: x(r[0]), y1: Y0 - 6, x2: x(r[0]), y2: Y0 + BH + 6, "class": r[1] }));
    svg.appendChild(F.el("text", { x: x(r[0]), y: 26, "text-anchor": "middle", "class": "tag2" }, r[0].toFixed(2)));
  });
  svg.appendChild(F.el("text", { x: X0, y: 27, "class": "bv" }, "\u00d7 " + (b.beta / 100).toFixed(2)));
  // the scale
  var g = F.el("g", { "class": "axis" });
  var ticks = W < 480 ? [1, 1.5, 2] : [1, 1.25, 1.5, 1.75, 2];
  ticks.forEach(function (t) {
    g.appendChild(F.el("line", { x1: x(t), y1: Y0 + BH + 2, x2: x(t), y2: Y0 + BH + 8 }));
    g.appendChild(F.el("text", { x: x(t), y: Y0 + BH + 24, "text-anchor": t === 1 ? "start" : "middle" }, t.toFixed(2)));
  });
  svg.appendChild(g);
  fig.querySelector(".figread").textContent = F.boostWords(o);
}

// Sales and moves: the two wallets' lists as chips, first in at the bottom;
// a copy that left shows above its wallet's list, dashed.
function drawMoves(fig) {
  var F = TDH_FIG;
  var on = fig.querySelector("[data-k=mv]:checked");
  var st = F.movesState(on ? on.value : "none");
  ["a", "b"].forEach(function (x) {
    var wal = fig.querySelector(".wal[data-w=" + x + "]");
    var list = wal.querySelector("ol.stack");
    while (list.firstChild) list.removeChild(list.firstChild);
    st[x].forEach(function (d) {
      var li = document.createElement("li");
      li.className = d === 200 ? "cp old" : "cp";
      li.textContent = d + " days";
      list.appendChild(li);
    });
    var empty = wal.querySelector(".empty");
    if (!st[x].length && !empty) {
      empty = document.createElement("p");
      empty.className = "empty";
      empty.textContent = "no copies";
      wal.appendChild(empty);
    } else if (st[x].length && empty) wal.removeChild(empty);
    var gone = wal.querySelector(".gone");
    if (gone) wal.removeChild(gone);
    if (st.gone && st.gone.w === x) {
      gone = document.createElement("p");
      gone.className = "gone";
      gone.textContent = "sold, " + st.gone.days + " days";
      wal.insertBefore(gone, list);
    }
  });
  fig.querySelector("[data-o=acct]").textContent = F.movesAccount(st);
  fig.querySelector(".figread").textContent = st.words;
}

// What changes when two wallets link: one account box or two.
function drawLink(fig) {
  var F = TDH_FIG;
  var on = fig.querySelector("[data-k=lk]:checked");
  var st = F.linkState(on ? on.value : "apart");
  var row = fig.querySelector("[data-o=lk]");
  while (row.firstChild) row.removeChild(row.firstChild);
  var mk = function (tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  var account = function (ws, label, line) {
    var box = mk("div", st.one ? "acct" : "acct apart");
    box.appendChild(mk("p", "acctl", label));
    var wl = mk("div", ws.length > 1 ? "wallets" : "wallets one");
    ws.forEach(function (w) {
      var wal = mk("div", "wal");
      wal.appendChild(mk("p", "wall", "Wallet " + w));
      var ol = mk("ol", "stack");
      ol.appendChild(mk("li", "cp", "Gradient, base " + st.base));
      wal.appendChild(ol);
      wl.appendChild(wal);
    });
    box.appendChild(wl);
    box.appendChild(mk("p", "accts", line));
    return box;
  };
  var b = "\u00d7 " + (st.beta / 100).toFixed(2);
  if (st.one) row.appendChild(account(["A", "B"], "One account", b + ": " + st.each + " + " + st.each + " = " + st.total));
  else ["A", "B"].forEach(function (w) { row.appendChild(account([w], "Account", b + " = " + st.each)); });
  fig.querySelector(".figread").textContent = st.words;
}

// How wallets become one account: wallets as lettered circles, links as
// lines (muted old, accent new), each account a rounded hull round its
// wallets, a wallet alone in a dashed ring (warn when the rule left it out).
var NET_AT = { A: [80, 62], B: [280, 62], C: [280, 192], D: [80, 192] };
var NET_FIVE = { A: [36, 130], B: [150, 62], C: [310, 62], D: [310, 198], E: [150, 198] };
function hullPath(pts, R) {
  // convex hull (monotone chain), then the hull grown by R with round corners
  pts = pts.slice().sort(function (a, b) { return a[0] - b[0] || a[1] - b[1]; });
  var cross = function (o, a, b) { return (a[0] - o[0]) * (b[1] - o[1]) - (a[1] - o[1]) * (b[0] - o[0]); };
  var lo = [], hi = [];
  pts.forEach(function (p) { while (lo.length >= 2 && cross(lo[lo.length - 2], lo[lo.length - 1], p) <= 0) lo.pop(); lo.push(p); });
  pts.slice().reverse().forEach(function (p) { while (hi.length >= 2 && cross(hi[hi.length - 2], hi[hi.length - 1], p) <= 0) hi.pop(); hi.push(p); });
  var h = lo.slice(0, -1).concat(hi.slice(0, -1));
  var n = h.length, d = "";
  var normal = function (a, b) { var dx = b[0] - a[0], dy = b[1] - a[1], l = Math.sqrt(dx * dx + dy * dy); return [dy / l, -dx / l]; };
  for (var i = 0; i < n; i++) {
    var a = h[i], b = h[(i + 1) % n], c = h[(i + 2) % n];
    var n1 = normal(a, b), n2 = normal(b, c);
    var p1 = [a[0] + R * n1[0], a[1] + R * n1[1]], p2 = [b[0] + R * n1[0], b[1] + R * n1[1]], p3 = [b[0] + R * n2[0], b[1] + R * n2[1]];
    if (i === 0) d += "M" + p1[0].toFixed(1) + " " + p1[1].toFixed(1);
    d += "L" + p2[0].toFixed(1) + " " + p2[1].toFixed(1) + "A" + R + " " + R + " 0 0 1 " + p3[0].toFixed(1) + " " + p3[1].toFixed(1);
  }
  return d + "Z";
}
function drawGroups(fig) {
  var F = TDH_FIG;
  var svg = fig.querySelector("svg.figsvg");
  var sel = fig.querySelector("[data-k=case]");
  var next = fig.querySelector("[data-k=next]");
  var k = sel.value;
  if (k === "add") {
    var n = Number(next.getAttribute("data-n") || "1");
    k = "add" + n;
    next.hidden = false;
    next.textContent = n === 3 ? "Start again" : "Next link";
  } else { next.hidden = true; next.setAttribute("data-n", "1"); }
  var st = F.groupsState(k);
  var at = k === "five" ? NET_FIVE : NET_AT;
  var names = {};
  st.links.forEach(function (l) { names[l[0]] = 1; names[l[1]] = 1; });
  F.clear(svg);
  st.groups.forEach(function (g) {
    svg.appendChild(F.el("path", { d: hullPath(g.map(function (w) { return at[w]; }), 32), "class": "hull" }));
  });
  var newest = Math.max.apply(null, st.links.map(function (l) { return l[2]; }));
  st.links.forEach(function (l) {
    var a = at[l[0]], b = at[l[1]];
    svg.appendChild(F.el("line", { x1: a[0], y1: a[1], x2: b[0], y2: b[1], "class": l[3] ? "lk new" : "lk old" }));
  });
  // the newest link (or links, made together) named where the group starts
  st.links.filter(function (l) { return l[2] === newest; }).forEach(function (l) {
    var a = at[l[0]], b = at[l[1]], mx = (a[0] + b[0]) / 2, my = (a[1] + b[1]) / 2;
    var t = F.el("text", { x: mx, y: my + 4, "text-anchor": "middle", "class": "newest" }, "newest");
    svg.appendChild(t);
    try {
      var bb = t.getBBox();
      svg.insertBefore(F.el("rect", { x: bb.x - 4, y: bb.y - 1, width: bb.width + 8, height: bb.height + 2, rx: 4, "class": "lbg" }), t);
    } catch (e) { /* not laid out */ }
  });
  Object.keys(names).sort().forEach(function (w) {
    var p = at[w];
    if (st.alone.indexOf(w) >= 0) svg.appendChild(F.el("circle", { cx: p[0], cy: p[1], r: 27, "class": "ring" }));
    svg.appendChild(F.el("circle", { cx: p[0], cy: p[1], r: 18, "class": "wnode" }));
    svg.appendChild(F.el("text", { x: p[0], y: p[1] + 6, "text-anchor": "middle", "class": "wname" }, w));
  });
  fig.querySelector("[data-o=step]").textContent = st.step;
  fig.querySelector(".figread").textContent = st.words;
}

// Why did my number change: the chosen answer only.
function drawWhy(fig) {
  var on = fig.querySelector("[data-k=why]:checked");
  var k = on ? on.value : "grew";
  Array.prototype.forEach.call(fig.querySelectorAll(".why[data-why]"), function (a) { a.hidden = a.getAttribute("data-why") !== k; });
}

// More copies, a lower rate: each card's copies a rectangle from the
// origin, copies wide and rate tall, all under the curve copies x rate =
// 3,941; the chosen one filled, a card still minting dashed.
function drawCurve(fig) {
  var F = TDH_FIG;
  var svg = fig.querySelector("svg.figsvg");
  var on = fig.querySelector("[data-k=ed]:checked");
  var ed = on ? Number(on.value) : 310;
  var minting = fig.querySelector("[data-k=minting]").getAttribute("aria-pressed") === "true";
  var st = F.curveState(ed, minting);
  var W = Math.max(300, Math.min(640, Math.round(svg.getBoundingClientRect().width) || 600));
  var H = Math.round(W < 480 ? W * 0.78 : W * 0.5);
  svg.setAttribute("viewBox", "0 0 " + W + " " + H);
  var X0 = 40, X1 = W - 16, Y0 = 26, Y1 = H - 42;
  var CMAX = 1200;
  var sx = function (c) { return X0 + (Math.min(c, CMAX) / CMAX) * (X1 - X0); };
  var sy = function (r) { return Y1 - (r / 40) * (Y1 - Y0); };
  F.clear(svg);
  var g = F.el("g", { "class": "axis" });
  g.appendChild(F.el("line", { x1: X0, y1: Y1, x2: X1, y2: Y1 }));
  g.appendChild(F.el("line", { x1: X0, y1: Y0, x2: X0, y2: Y1 }));
  (W < 480 ? [0, 400, 800, 1200] : [0, 200, 400, 600, 800, 1000, 1200]).forEach(function (c) {
    g.appendChild(F.el("line", { x1: sx(c), y1: Y1, x2: sx(c), y2: Y1 + 5 }));
    g.appendChild(F.el("text", { x: sx(c), y: Y1 + 20, "text-anchor": c === CMAX ? "end" : "middle" }, F.fmt(c)));
  });
  [0, 10, 20, 30, 40].forEach(function (r) {
    if (r > 0) g.appendChild(F.el("line", { x1: X0, y1: sy(r), x2: X1, y2: sy(r), "class": "grid" }));
    g.appendChild(F.el("text", { x: X0 - 8, y: sy(r) + 4, "text-anchor": "end" }, String(r)));
  });
  g.appendChild(F.el("text", { x: (X0 + X1) / 2, y: H - 4, "text-anchor": "middle", "class": "cap" }, "copies"));
  g.appendChild(F.el("text", { x: X0, y: 14, "class": "cap" }, "rate, TDH a day"));
  svg.appendChild(g);
  // the curve, copies x rate = 3,941
  var pts = [];
  for (var i = 0; i <= 60; i++) { var c = 99 * Math.pow(CMAX / 99, i / 60); pts.push(sx(c).toFixed(1) + "," + sy(3941 / c).toFixed(1)); }
  svg.appendChild(F.el("polyline", { points: pts.join(" "), "class": "curve" }));
  // the cards, the chosen one last
  if (minting) svg.appendChild(F.el("rect", { x: X0, y: sy(12.71), width: sx(310) - X0, height: Y1 - sy(12.71), "class": "card faint" }));
  var r = st.rate / 100;
  svg.appendChild(F.el("rect", { x: X0, y: sy(r), width: sx(st.held) - X0, height: Y1 - sy(r), "class": minting ? "card on minting" : "card on" }));
  // its total inside, where the box has room
  var bw = sx(st.held) - X0, bh = Y1 - sy(r);
  if (bw >= 76 && bh >= 22) svg.appendChild(F.el("text", { x: X0 + bw / 2, y: sy(r) + bh / 2 + 5, "text-anchor": "middle", "class": minting ? "lab warn" : "lab" }, F.cents(st.all) + " a day"));
  var label = minting ? "149 minted \u00d7 12.71" : ed === 3941 ? "FirstGM, 3,941 \u00d7 1.00, on past the edge" : F.fmt(ed) + " \u00d7 " + r.toFixed(2);
  var lx = sx(st.held) + 8, ly = sy(r) - 8, end = lx > X1 - 150;
  svg.appendChild(F.el("text", { x: end ? sx(st.held) : lx, y: Math.max(Y0 + 12, ly), "text-anchor": end ? "end" : "start", "class": minting ? "lab warn halo" : "lab halo" }, label));
  fig.querySelector(".figread").textContent = st.words;
}

// The whole calculation, by hand: the table's values from the controls.
function drawCalc(fig) {
  var F = TDH_FIG;
  var o = {
    ed: Number(fig.querySelector("[data-k=ed]").value), n: Number(fig.querySelector("[data-o=n]").textContent),
    d: Number(fig.querySelector("[data-k=d]").value), beta: Number(fig.querySelector("[data-k=beta]").value)
  };
  fig.querySelector("[data-o=d]").textContent = String(o.d);
  var st = F.calcState(o);
  ["edition", "rate", "days", "base", "boost", "tdh", "tomorrow"].forEach(function (k) { fig.querySelector("[data-o=" + k + "]").textContent = st[k]; });
  Array.prototype.forEach.call(fig.querySelectorAll(".step"), function (stp) {
    var v = Number(stp.querySelector("output").textContent);
    stp.querySelector("[data-d='-1']").disabled = v <= Number(stp.getAttribute("data-min"));
    stp.querySelector("[data-d='1']").disabled = v >= Number(stp.getAttribute("data-max"));
  });
  fig.querySelector(".figread").textContent = st.words;
}

window.addEventListener("DOMContentLoaded", function () {
  var DRAW = { calc: drawCalc, curve: drawCurve, why: drawWhy, area: drawArea, first: drawFirst, boost: drawBoost, moves: drawMoves, link: drawLink, groups: drawGroups };
  Array.prototype.forEach.call(document.querySelectorAll("figure.fig[data-fig]"), function (fig) {
    var draw = DRAW[fig.getAttribute("data-fig")];
    if (!draw) return;
    fig.addEventListener("input", function () { draw(fig); });
    var w0 = 0;
    window.addEventListener("resize", function () {
      var svg = fig.querySelector("svg.figsvg");
      var w = svg ? Math.round(svg.getBoundingClientRect().width) : 0;
      if (!svg) return;
      if (w && w !== w0) { w0 = w; draw(fig); }
    });
    fig.addEventListener("change", function () { draw(fig); });
    var mint = fig.querySelector("[data-k=minting]");
    if (mint) mint.addEventListener("click", function () {
      mint.setAttribute("aria-pressed", mint.getAttribute("aria-pressed") === "true" ? "false" : "true");
      draw(fig);
    });
    var sell = fig.querySelector("[data-k=sell]");
    if (sell) {
      var off = sell.textContent;
      sell.addEventListener("click", function () {
        var on = sell.getAttribute("aria-pressed") !== "true";
        sell.setAttribute("aria-pressed", on ? "true" : "false");
        sell.textContent = on ? "Keep it" : off;
        draw(fig);
      });
    }
    // Adding D: the next link, then start again
    var nx = fig.querySelector("[data-k=next]");
    if (nx) nx.addEventListener("click", function () {
      var n = Number(nx.getAttribute("data-n") || "1");
      nx.setAttribute("data-n", String(n === 3 ? 1 : n + 1));
      draw(fig);
    });
    var cs = fig.querySelector("[data-k=case]");
    if (cs) cs.addEventListener("change", function () { if (nx) nx.setAttribute("data-n", "1"); });
    // steppers: one fewer, one more, within their bounds
    Array.prototype.forEach.call(fig.querySelectorAll(".step"), function (st) {
      Array.prototype.forEach.call(st.querySelectorAll(".stepb"), function (btn) {
        btn.addEventListener("click", function () {
          var out = st.querySelector("output");
          var v = Number(out.textContent) + Number(btn.getAttribute("data-d"));
          out.textContent = String(Math.max(Number(st.getAttribute("data-min")), Math.min(Number(st.getAttribute("data-max")), v)));
          draw(fig);
          if (btn.disabled) { var other = st.querySelector(".stepb:not([disabled])"); if (other) other.focus(); }
        });
      });
    });
    // guess first: the answer and the figure show once a guess is made
    var guesses = fig.querySelectorAll("[data-guess]");
    var gbox = fig.querySelector(".guesses");
    if (guesses.length && gbox) {
      var answer = fig.querySelector(".answer"), after = fig.querySelector(".figafter");
      answer.hidden = true;
      if (after) after.hidden = true;
      Array.prototype.forEach.call(guesses, function (b) {
        b.setAttribute("aria-pressed", "false");
        b.addEventListener("click", function () {
          var g = b.getAttribute("data-guess"), want = gbox.getAttribute("data-right");
          Array.prototype.forEach.call(guesses, function (o) {
            var right = o.getAttribute("data-guess") === want;
            o.setAttribute("aria-pressed", o === b ? "true" : "false");
            o.classList.toggle("right", right);
            o.classList.toggle("wrong", o === b && !right);
          });
          fig.querySelector("[data-o=verdict]").textContent = gbox.getAttribute(g === want ? "data-yes" : "data-no");
          answer.hidden = false;
          if (after) { after.hidden = false; draw(fig); }
        });
      });
    }
    draw(fig);
  });
});

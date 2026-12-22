// The top of Transactions (3 Dec): what waits for you, then what you did.
// "Waiting for you" is a chip for each item the families give (waiting.js
// waitingItems), amber for a change that waits for a date; "Recent" is this
// computer's last five transactions, newest first, each with when it was
// and where it stands (txhistory.js recentRecords), then All your
// transactions. With nothing waiting and nothing recent the top is one
// line, and only once both have answered.
//
//   node --test crates/node-ui/tools/txtop312.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";

installDom();
const T = await import("../assets/transactions.js");
const H = await import("../assets/txhistory.js");
const W = await import("../assets/waiting.js");

const CSS = readFileSync(new URL("../assets/app.css", import.meta.url), "utf8");
// The at-sign the made-up test handles are built with (scripts/scrub_check.py).
const AT = "@";
// Thu 3 Dec 2026, 12:00 UTC, as the node says it
const NOW = Date.UTC(2026, 11, 3, 12, 0, 0);
const S0 = (o = {}) => ({ path: "/transactions", now: () => NOW / 1000, txReads: {}, ...o });
// A family that gives these waiting items, with one read behind them.
const family = (items, read = true) => ({
  txWaiting: () => items,
  ...(read ? { txReads: () => [{ key: "fam.waiting", url: "/api/v1/sample" }] } : {}),
});
const ITEMS = [
  { key: "fam.claim", count: 2, words: "payments to claim", route: "/claim" },
  { key: "fam.sign", count: 1, words: "request to sign", route: "/transactions/sign" },
  { key: "fam.change", count: 1, words: "change waiting, applies Sat 5 Dec", route: "/identity" },
  { key: "fam.none", count: 0, words: "proposals to approve", route: "/shared" },
];
// A recent row as All your transactions gives it: its record's own words
// and state, when, and where it was sent from.
const row = (words, key, at, own = "out") => ({ txId: "0x" + "ab".repeat(32), rec: { words: [words], state: { key } }, at, href: "/chain/tx/0x" + "ab".repeat(32), own });
const at = (d, hh, mm) => Date.UTC(2026, 11, d, hh, mm);

test("Waiting for you: a chip for each waiting item, its count, its words and its link; a change that waits for a date is amber, every other chip yours", () => {
  const S = S0({ txReads: { "fam.waiting": {} } });
  const top = T.transactionsTop(S, { families: [family(ITEMS)], recent: [] });
  const cs = all(top, ".txp-chip");
  assert.deepEqual(cs.map(textOf), ["2 payments to claim ›", "1 request to sign ›", "1 change waiting, applies Sat 5 Dec ›"], "an item with nothing waiting has no chip");
  assert.deepEqual(cs.map((c) => c.getAttribute("href")), ["/claim", "/transactions/sign", "/identity"]);
  assert.deepEqual(cs.map((c) => (c.classList.contains("wait") ? "wait" : c.classList.contains("you") ? "you" : "?")), ["you", "you", "wait"]);
  assert.equal(textOf(all(top, "h2")[0]), "Waiting for you");
  // an item may say it waits for a date itself
  const told = T.transactionsTop(S, { items: [{ key: "x.y", count: 3, words: "escrows with a deadline", route: "/escrow", tone: "wait" }], recent: [], known: true });
  assert.ok(all(told, ".txp-chip")[0].classList.contains("wait"));
  // a route that isn't a page of this app is no link
  const away = T.transactionsTop(S, { items: [{ key: "x.y", count: 1, words: "request to sign", route: "https://elsewhere.example/sign" }, { key: "x.z", count: 1, words: "request to sign", route: "//elsewhere.example" }], recent: [], known: true });
  assert.equal(all(away, "a.txp-chip").length, 0);
  assert.equal(all(away, "span.txp-chip").length, 2);
});

test("Recent: at most five, newest first, each its record's sentence, when it was and where it stands, then All your transactions", () => {
  const recent = [
    row(`you claimed the handle ${AT}sample.`, "in_block", at(3, 8, 2)),
    row("you put 100.00 $fake6529 in escrow.", "final", at(1, 18, 30)),
    row(`you gave ${AT}example 1,000 REP.`, "final", at(2, 21, 15)),
    row(`you sent 12.00 $fake6529 to ${AT}sample.`, "waiting_for_block", null),
    row("you set new signing rules.", "final", at(2, 18, 30)),
    row("you made a change long ago.", "final", at(1, 9, 0)),
    row("you made another long ago.", "final", at(1, 8, 0)),
  ];
  const top = T.transactionsTop(S0(), { items: [], recent, known: true });
  const rows = all(all(top, ".txp-recent")[0], "li");
  assert.equal(rows.length, 5, "at most five");
  assert.deepEqual(rows.map((r) => textOf(all(r, ".txp-what")[0])), [
    `You sent 12.00 $fake6529 to ${AT}sample.`, `You claimed the handle ${AT}sample.`, `You gave ${AT}example 1,000 REP.`, "You set new signing rules.", "You put 100.00 $fake6529 in escrow.",
  ], "newest first: one no block holds yet before every other");
  assert.deepEqual(rows.map((r) => textOf(all(r, ".txp-when")[0])), ["", "Today, 08:02 UTC", "Yesterday, 21:15 UTC", "Yesterday, 18:30 UTC", "Tue 1 Dec, 18:30 UTC"]);
  assert.deepEqual(rows.map((r) => textOf(all(r, ".txp-state")[0])), ["Sent. Confirming…", "In a block", "Final", "Final", "Final"]);
  const more = all(top, "a.txp-all")[0];
  assert.equal(textOf(more), "All your transactions ›");
  assert.equal(more.getAttribute("href"), H.HISTORY_PATH);
  assert.equal(all(top, ".txp-chips").length, 0, "nothing waiting: no chips row");
  assert.equal(textOf(all(top, "h2")[0]), "Recent");
});

test("a row's chip says only what its record's state is, and no state it doesn't know", () => {
  const chip = (key, own) => T.stateChip({ rec: { state: { key } }, own });
  assert.deepEqual(chip("waiting_for_block"), { cls: "sent", words: "Sent. Confirming…" });
  assert.deepEqual(chip("lost", "out"), { cls: "sent", words: "Sent. Confirming…" });
  assert.deepEqual(chip("lost", "in"), { cls: "not", words: "Not on the chain" });
  assert.deepEqual(chip("in_block"), { cls: "block", words: "In a block" });
  assert.deepEqual(chip("final"), { cls: "final", words: "Final" });
  assert.deepEqual(chip("failed"), { cls: "failed", words: "Failed" });
  for (const k of ["refused", "expired", "replaced"]) assert.deepEqual(chip(k), { cls: "not", words: "Not sent" }, k);
  assert.equal(chip("unknown"), null);
  assert.equal(chip(undefined), null);
  const top = T.transactionsTop(S0(), { items: [], recent: [row("you did a thing.", "unknown", at(3, 9, 0))], known: true });
  assert.equal(all(top, ".txp-state").length, 0, "no chip for a state this release doesn't know");
});

test("nothing waiting and nothing recent: one line, and only once both have answered", () => {
  const line = (o) => T.transactionsTop(S0(), { items: [], ...o });
  const none = line({ recent: [], known: true });
  assert.equal(textOf(none), "Nothing waits for you.");
  assert.equal(all(none, ".txp-chips").length + all(none, ".card").length + all(none, "h2").length, 0, "no empty chips row, no empty card");
  assert.equal(line({ recent: null, known: true }), null, "the recent list hasn't answered");
  assert.equal(line({ recent: [], known: false }), null, "the waiting reads haven't answered");
  // the families' reads answered or not, from S
  const fam = [family([])];
  assert.equal(T.transactionsTop(S0({ txReads: {} }), { families: fam, recent: [] }), null);
  assert.equal(textOf(T.transactionsTop(S0({ txReads: { "fam.waiting": null } }), { families: fam, recent: [] })), "Nothing waits for you.");
});

test("the top and Waiting for you say \"Nothing waits for you.\" on the same reads: pending, failed or answered", () => {
  const fam = [family([])];
  const cases = [
    ["not answered yet", S0({ txReads: {} }), false],
    ["failed at its last try", S0({ txReads: {}, txReadsFailed: { "fam.waiting": true } }), false],
    ["answered, nothing waiting", S0({ txReads: { "fam.waiting": {} } }), true],
    ["no route on this node (a 404)", S0({ txReads: { "fam.waiting": null } }), true],
  ];
  for (const [what, S, nothing] of cases) {
    const top = T.transactionsTop(S, { families: fam, recent: [] });
    const page = W.waitingPage(S, null, fam);
    assert.equal(textOf(top) === "Nothing waits for you.", nothing, `the top, ${what}`);
    assert.equal(/Nothing waits for you\./.test(textOf(page.main)), nothing, `Waiting for you, ${what}`);
  }
});

test("on a phone each row's state goes under its sentence", () => {
  const top = T.transactionsTop(S0(), { items: [], recent: [row("you sent 1.00 $fake6529.", "final", at(3, 9, 0))], known: true });
  const li = all(all(top, ".txp-recent")[0], "li")[0];
  assert.equal(li.children.length, 2, "the sentence and when, then the state");
  assert.ok(li.children[1].classList.contains("txp-state"));
  const phone = CSS.slice(CSS.indexOf("/* a phone: each row's state under its sentence */") - 40);
  const block = phone.slice(phone.indexOf("@media (max-width: 760px)"), phone.indexOf("}\n}") + 3);
  assert.match(block, /\.txp-recent li \{ grid-template-columns: minmax\(0, 1fr\);/);
  assert.match(block, /\.txp-recent \.txp-state \{ justify-self: start; \}/);
});

test("the waiting tone is a token in both themes, legible on the page", () => {
  const lum = (hex) => { const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4)); return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]; };
  const contrast = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
  const prop = (body, name) => (body.match(new RegExp(`${name}:\\s*([^;]+);`)) || [])[1];
  const root = CSS.slice(CSS.indexOf(":root {"), CSS.indexOf("}", CSS.indexOf(":root {")));
  const light = CSS.slice(CSS.indexOf(':root[data-theme="light"] {'), CSS.indexOf("}", CSS.indexOf(':root[data-theme="light"] {')));
  for (const [name, body] of [["dark", root], ["light", light]]) {
    for (const k of ["--wait", "--wait-tint", "--wait-edge"]) assert.ok(prop(body, k), `${name} ${k}`);
    assert.ok(contrast(prop(body, "--wait").trim(), prop(body, "--panel").trim()) >= 4.5, `${name}: amber words on a card`);
  }
});

test("the page draws the top between its heading and its groups, and the top reads nothing itself", () => {
  const S = S0({ chain: { state: "live", currency: { symbol: "$fake6529" } }, txReads: { "fam.waiting": {} } });
  const v = T.transactionsPage(S, null, () => true, [family(ITEMS)]);
  const wrap = all(v.main, ".wrap")[0];
  const order = wrap.children.map((c) => (c.getAttribute("class") || "").split(" ").find((k) => k.startsWith("txp-")));
  assert.deepEqual(order.slice(0, 3), ["txp-head", "txp-top", "txp-groups"]);
  assert.equal(all(v.main, ".txp-chip").length, 3);
  // no read or post of its own: no fetch in its code
  const src = readFileSync(new URL("../assets/transactions.js", import.meta.url), "utf8");
  const topSrc = src.slice(src.indexOf("// ---------------------------------------------------------------- the top"), src.indexOf("// `has`: as groups()'s; `families`: txfamilies.js FAMILIES."));
  assert.doesNotMatch(topSrc, /getJson|postJson|fetch\(/);
});

test("the top's words: the page's own, no offer, nothing about who built it", () => {
  const recent = [row(`you sent 12.00 $fake6529 to ${AT}sample.`, "final", at(3, 9, 41))];
  const top = T.transactionsTop(S0({ txReads: { "fam.waiting": {} } }), { families: [family(ITEMS)], recent });
  const t = textOf(top);
  assert.doesNotMatch(t, /\b(buy|earn|get more|offer|deal|free|now!|coordinator|judge|lane|owner|builder)\b/i);
  assert.doesNotMatch(t, /!/);
});

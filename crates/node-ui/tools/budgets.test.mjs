// shots.mjs --words fails a render over any budget of docs/ui-words.md,
// with that page's exceptions (UI-04: three screens were over and every
// render still passed).
//
//   node --test crates/node-ui/tools/budgets.test.mjs

import { test } from "node:test";
import { runInNewContext } from "node:vm";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { budgetProblems, BUDGET } from "./budgets.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const ok = { answer: 30, first: 100, page: 150, headline: 6, lede: 15, hows: [{ summary: "How?", words: 20 }] };

test("a screen inside every budget passes", () => {
  assert.deepEqual(budgetProblems("/", 1440, {}, ok), []);
  assert.deepEqual(budgetProblems("/keys", 390, {}, { ...ok, first: 90 }), []);
});

test("each budget fails a render over it", () => {
  assert.match(budgetProblems("/history", 1440, {}, { ...ok, page: 257 }).join(), /W page: 257 words, budget 160/);
  assert.match(budgetProblems("/setup/authorize", 1440, {}, { ...ok, first: 166 }).join(), /W first screen: 166 words, budget 120/);
  assert.match(budgetProblems("/keys/move", 390, {}, { ...ok, first: 115 }).join(), /W first screen: 115 words, budget 90/);
  assert.match(budgetProblems("/", 1440, {}, { ...ok, answer: 41 }).join(), /W answer: 41 words, budget 40/);
  assert.match(budgetProblems("/", 1440, {}, { ...ok, headline: 9 }).join(), /W headline/);
  assert.match(budgetProblems("/", 1440, {}, { ...ok, lede: 21 }).join(), /W lede/);
  assert.match(budgetProblems("/", 1440, {}, { ...ok, hows: [{ summary: "Why", words: 36 }] }).join(), /W How\? "Why": 36 words, budget 35/);
});

test("the documented exceptions: setup's answer, Settings' page, Help, opened folds", () => {
  assert.deepEqual(budgetProblems("/setup/welcome", 1440, {}, { ...ok, answer: 70 }), []);
  assert.equal(budgetProblems("/setup/welcome", 1440, {}, { ...ok, answer: 71 }).length, 1);
  assert.deepEqual(budgetProblems("/settings", 1440, {}, { ...ok, page: 782 }), []);
  assert.equal(budgetProblems("/settings", 1440, {}, { ...ok, first: 121 }).length, 1, "Settings' first screen still counts");
  assert.deepEqual(budgetProblems("/help/day", 1440, {}, { ...ok, first: 300, page: 1500, lede: 63 }), []);
  assert.equal(budgetProblems("/help/day", 1440, {}, { ...ok, hows: [{ summary: "How?", words: 40 }] }).length, 1, "a Help How? still has 35 words");
  assert.deepEqual(budgetProblems("/", 1440, { act: "openhow" }, { ...ok, answer: 113, first: 152, page: 211 }), []);
  assert.equal(budgetProblems("/", 1440, { act: "openhow" }, { ...ok, lede: 21 }).length, 1, "an opened view's lede still counts");
});

test("one named notice is exempt, while it applies; any other name counts", () => {
  const over = { ...ok, first: 133, page: 170, answer: 45 };
  assert.equal(budgetProblems("/", 1440, {}, over).length, 3);
  // D168's line on Today before the switch day: its words aren't Today's
  const notice = { "switch-notice": { first: 13, page: 13, answer: 13 } };
  assert.deepEqual(budgetProblems("/", 1440, {}, { ...over, exempt: notice }), []);
  // the screen's own words still count beside it
  assert.equal(budgetProblems("/", 1440, {}, { ...over, first: 134, exempt: notice }).length, 1);
  // an unknown name exempts nothing
  assert.equal(budgetProblems("/", 1440, {}, { ...over, exempt: { other: { first: 13, page: 13, answer: 13 } } }).length, 3);
  // The browser-side date boundary is exercised by countNotice below.
  const doc = readFileSync(join(HERE, "..", "..", "..", "docs", "ui-words.md"), "utf8");
  assert.match(doc, /switch-notice/, "the exception is written down");
  assert.match(doc, /release-line/, "the second exception is written down");
  assert.deepEqual(budgetProblems("/network", 1440, {}, { ...over, answer: 20, first: 100, page: 175, exempt: { "release-line": { first: 0, page: 15, answer: 0 } } }), []);
});

test("the budgets are docs/ui-words.md's, and shots.mjs fails on them", () => {
  const doc = readFileSync(join(HERE, "..", "..", "..", "docs", "ui-words.md"), "utf8");
  for (const n of [BUDGET.answer, BUDGET.setupAnswer, BUDGET.first1440, BUDGET.first390, BUDGET.page, BUDGET.headline, BUDGET.lede, BUDGET.how]) assert.match(doc, new RegExp(`(^|[^0-9])${n} words?`), `${n} in docs/ui-words.md`);
  assert.match(doc, /data-words="data"/, "the data rule is written down");
  const shots = readFileSync(join(HERE, "shots.mjs"), "utf8");
  assert.match(shots, /budgetProblems\(path, width, o, words\)/);
  assert.match(shots, /\[data-words="data"\]/);
});

// Network is a page of figures: its whole page has 240 words, not 160;
// the rest of its budgets are every page's.
test("Network's whole page has 240 words; over them it fails; its answer, first screens, headline, lede and How?s count as every page's", () => {
  assert.equal(BUDGET.networkPage, 240);
  assert.deepEqual(budgetProblems("/network", 1440, {}, { ...ok, page: 240 }), []);
  assert.match(budgetProblems("/network", 1440, {}, { ...ok, page: 241 }).join(), /W page: 241 words, budget 240/);
  assert.match(budgetProblems("/network", 390, {}, { ...ok, page: 300 }).join(), /W page: 300 words, budget 240/);
  assert.equal(budgetProblems("/network", 1440, {}, { ...ok, first: 121 }).length, 1);
  assert.equal(budgetProblems("/network", 390, {}, { ...ok, first: 91 }).length, 1);
  assert.equal(budgetProblems("/network", 1440, {}, { ...ok, answer: 41 }).length, 1);
  assert.equal(budgetProblems("/network", 1440, {}, { ...ok, lede: 21 }).length, 1);
  assert.equal(budgetProblems("/network", 1440, {}, { ...ok, hows: [{ summary: "How?", words: 36 }] }).length, 1);
  // only Network: every other page's whole page has 160
  assert.match(budgetProblems("/keys", 1440, {}, { ...ok, page: 234 }).join(), /budget 160/);
  assert.match(budgetProblems("/networks", 1440, {}, { ...ok, page: 234 }).join(), /budget 160/);
  const doc = readFileSync(join(HERE, "..", "..", "..", "docs", "ui-words.md"), "utf8");
  assert.match(doc, /\*\*Network\*\* has 240 words for its whole page/, "the exception is written down");
});

// Execute the actual browser-side counter with one fictional, visible text node.
function countNotice(today, until) {
  const shots = readFileSync(join(HERE, "shots.mjs"), "utf8");
  const start = shots.indexOf("const WORDS_OF =");
  const end = shots.indexOf(";", shots.indexOf("})()`", start)) + 1;
  assert.ok(start >= 0 && end > start);
  const program = runInNewContext(shots.slice(start, end) + "\nWORDS_OF(100)");
  const marker = {
    getAttribute: (name) => ({
      "data-today": today, "data-until": until, "data-words-exempt": "release-line",
    })[name] ?? null,
  };
  const el = {
    closest: (selector) => selector === "[data-words-exempt]" ? marker :
      selector === "[data-answer]" ? el : null,
  };
  const main = { querySelector: () => null, querySelectorAll: () => [] };
  const node = { parentElement: el, nodeValue: "Fictional notice" };
  const document = {
    querySelector: () => main,
    createTreeWalker: () => { let once = false; return { nextNode: () => once ? null : (once = true, node) }; },
    createRange: () => ({ selectNodeContents() {}, getClientRects: () => [{ top: 0, bottom: 10, width: 20, height: 10 }] }),
  };
  return JSON.parse(runInNewContext(program, {
    document, NodeFilter: { SHOW_TEXT: 4 }, SVGElement: class {},
    getComputedStyle: () => ({ visibility: "visible", opacity: "1" }),
    window: { scrollY: 0 },
  }));
}

test("notice date markers must both be valid before any words are exempt", () => {
  for (const [today, until] of [
    [null, "10"], ["", "10"], ["   ", "10"], ["abc", "10"],
    ["1.5", "10"], ["-1", "10"], ["0x1", "10"], ["1", null],
    ["1", ""], ["1", "  "], ["1", "Infinity"], ["1", "9007199254740992"],
    ["10", "10"], ["11", "10"],
  ]) {
    const result = countNotice(today, until);
    assert.equal(result.page, 2);
    assert.equal(result.first, 2);
    assert.equal(result.answer, 2);
    assert.deepEqual(result.exempt, {}, JSON.stringify([today, until]));
  }
  for (const [today, until] of [["0", "10"], ["9", "10"]]) {
    assert.deepEqual(countNotice(today, until).exempt, {
      "release-line": { page: 2, first: 2, answer: 2 },
    });
  }
});

// Release notes in the page (rc.13; docs/releases-feed.md section 9):
// notes.js draws a release's full notes as a plain subset of Markdown, as
// text; the Update page shows every release since this one before Install;
// Today shows What's new once after an update; Settings › About opens the
// Release notes page. The notes come from the node (GET /api/v1/releases),
// never from 6529.io.
//
//   node --test crates/node-ui/tools/notes13.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { installDom, textOf, all } from "./dom.mjs";

const { store } = installDom();
const N = await import("../assets/notes.js");
const { h } = await import("../assets/lib.js");
const P = await import("../assets/pages.js");

const HERE = dirname(fileURLToPath(import.meta.url));
const ASSETS = join(HERE, "..", "assets");
const SRC = readFileSync(join(ASSETS, "notes.js"), "utf8");
const APP = readFileSync(join(ASSETS, "app.js"), "utf8");
const PAGES = readFileSync(join(ASSETS, "pages.js"), "utf8");
const CHANGELOG = readFileSync(join(HERE, "..", "..", "..", "CHANGELOG.md"), "utf8");

// Every element of a tree, depth first.
function walk(n, out = []) {
  for (const c of n.childNodes || []) {
    if (c instanceof Element) {
      out.push(c);
      walk(c, out);
    }
  }
  return out;
}

// rc.10's notes, in the form they are written.
const RC10 = `# 6529 validator 0.1.0-rc.10

The sixth release for testers. It computes TDH v1.4, rule version
\`tdh-v1.4\`.

Download it from [6529.io/validator](https://6529.io/validator).

## Sunday's switch

rc.10 runs Sunday's switch exactly as rc.9 does.

- If you run rc.9, you don't need to update before Sunday.
- If you run rc.8 or older, update before Sunday 8 November, 00:00 UTC,
  to rc.9 or rc.10. A vote from rc.8 or older no longer counts from then.

## If you're upgrading from rc.9

1. On Windows and Linux, install rc.10 over rc.9 the same way.
2. If it shows "Files in use", press **Ignore**:
   - Setup stops the service itself.
   - Close any \`validator\` command first.

   Then open the app.

\`\`\`text
validator status
\`\`\`
`;

test("rc.10's notes as blocks: the title dropped, headings, paragraphs, lists nested by indent, code", () => {
  const b = N.parseNotes(RC10);
  assert.deepEqual(b.map((x) => x.type), ["para", "para", "heading", "para", "ul", "heading", "ol", "code"]);
  assert.equal(b[0].text, "The sixth release for testers. It computes TDH v1.4, rule version `tdh-v1.4`.");
  assert.deepEqual([b[2].level, b[2].text], [2, "Sunday's switch"]);
  assert.equal(b[4].items.length, 2);
  assert.equal(b[4].items[1][0].text, "If you run rc.8 or older, update before Sunday 8 November, 00:00 UTC, to rc.9 or rc.10. A vote from rc.8 or older no longer counts from then.");
  const second = b[6].items[1];
  assert.deepEqual(second.map((x) => x.type), ["para", "ul", "para"]);
  assert.equal(second[1].items.length, 2);
  assert.equal(second[2].text, "Then open the app.");
  assert.equal(b[7].text, "validator status");
});

test("rc.10's notes drawn: the words as written, links that open in a new tab", () => {
  const el = N.notesView(RC10);
  const t = textOf(el);
  assert.ok(!t.includes("6529 validator 0.1.0-rc.10"), "the title line is the page's");
  assert.ok(t.includes("Sunday's switch"));
  assert.ok(t.includes("press Ignore"), t);
  assert.equal(all(el, "h2").length, 2);
  assert.equal(all(el, "ol").length, 1);
  assert.deepEqual(all(el, "span").filter((x) => x.classList.contains("reln")).map(textOf), ["1.", "2."]);
  assert.equal(all(el, "ul").length, 2);
  assert.equal(all(el, "pre").length, 1);
  const a = all(el, "a");
  assert.equal(a.length, 1);
  assert.equal(a[0].getAttribute("href"), "https://6529.io/validator");
  assert.equal(a[0].getAttribute("target"), "_blank");
  assert.equal(a[0].getAttribute("rel"), "noopener noreferrer");
  assert.equal(textOf(all(el, "b")[0]), "Ignore");
  assert.deepEqual(all(el, "code").map(textOf), ["tdh-v1.4", "validator", "validator status"]);
});

// Every attribute anywhere in a drawn tree is one notes.js sets itself:
// a class, or an https link's href, target and rel.
function onlyOwnAttributes(el) {
  for (const e of walk(el)) {
    for (const [k, v] of e.attrs) {
      if (k === "class") continue;
      assert.equal(e.tagName, "A", `${e.tagName} has ${k}`);
      if (k === "href") assert.match(v, /^https:\/\/[A-Za-z0-9.-]+/, v);
      else assert.ok(k === "target" || k === "rel", k);
    }
  }
}

test("hostile notes stay text: no element, attribute or address of theirs", () => {
  const hostile = [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "[click](javascript:alert(1))",
    "[data](data:text/html,<b>x</b>)",
    "[plain](http://example.com)",
    "[rel](/settings)",
    "![image](https://example.com/pixel.png)",
    "&lt;b&gt; &amp; &#x3C;",
    "<a href=\"https://evil.example\" onclick=\"x()\">a</a>",
    "**<iframe src=https://example.com>**",
    "`<svg onload=alert(1)>`",
    "[x](https://example.com\" onmouseover=\"alert(1))",
    "https://example.com/\"onmouseover=alert(1)",
  ].join("\n\n");
  const el = N.notesView(hostile);
  onlyOwnAttributes(el);
  const tags = new Set(walk(el).map((e) => e.tagName));
  for (const t of tags) assert.ok(["DIV", "P", "B", "CODE", "A"].includes(t), t);
  const t = textOf(el);
  for (const raw of ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>", "javascript:alert(1)", "&lt;b&gt;"]) assert.ok(t.includes(raw), raw);
  // The image is a link to its address at most; nothing is loaded.
  const hrefs = all(el, "a").map((a) => a.getAttribute("href"));
  assert.ok(hrefs.every((x) => x.startsWith("https://")), hrefs.join(" "));
  assert.ok(!hrefs.some((x) => /["'<> ]/.test(x)), hrefs.join(" "));
});

test("notes.js never parses HTML, writes markup or loads anything", () => {
  const code = SRC.replace(/^\s*\/\/.*$/gm, "");
  for (const bad of ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "DOMParser", "createContextualFragment", "fetch(", "XMLHttpRequest", "new Image", "src:", "srcset", "style:"]) {
    assert.ok(!code.includes(bad), bad);
  }
  // The page reads the notes from its own node only.
  assert.ok(APP.includes('"/api/v1/releases"'));
  assert.ok(!/6529\.io\/validator\/download/.test(APP + PAGES + SRC), "the page never fetches from 6529.io");
});

test("lists number as written, and only a 1 or a bullet ends a paragraph", () => {
  const b = N.parseNotes("Install steps:\n\n3. Third\n4. Fourth\n\nThe switch came on 8 November\n2026. Then it ran.\n\nA line\n- a bullet\n\nAnother line\n1. one");
  assert.deepEqual(b.map((x) => x.type), ["para", "ol", "para", "para", "ul", "para", "ol"]);
  assert.deepEqual(b[1].marks, ["3.", "4."]);
  assert.equal(b[2].text, "The switch came on 8 November 2026. Then it ran.");
  const el = N.notesView("2) second\n3) third");
  assert.deepEqual(all(el, "span").map(textOf), ["2.", "3."]);
});

test("a heading keeps its words: closing #s go, a # inside stays", () => {
  const b = N.parseNotes("intro\n\n## C# and F#\n\n### Fixed ###\n\n#### #\n");
  assert.deepEqual(b.slice(1).map((x) => [x.level, x.text]), [[2, "C# and F#"], [3, "Fixed"], [4, ""]]);
});

// The renderer's work, counted rather than timed: a loaded machine makes
// wall-clock bounds fail (64 KiB of "[" took 1,323 ms against 1,000).
// Its look-ahead (notes.js find) calls String.prototype.startsWith once
// a position, so those calls are its steps. More than `bound` stops the
// render at once with an error, so a renderer without its bound fails
// here instead of hanging the run.
function steps(work, bound) {
  const own = String.prototype.startsWith;
  let n = 0;
  String.prototype.startsWith = function (...a) {
    if (++n > bound) throw new Error(`more than ${bound} steps`);
    return own.apply(this, a);
  };
  try {
    return { out: work(), n };
  } finally {
    String.prototype.startsWith = own;
  }
}
// This process's CPU time in ms: for a pattern that could backtrack inside
// one match, where no step is counted. Time waiting for a CPU isn't in it.
const cpuMs = () => { const u = process.cpuUsage(); return (u.user + u.system) / 1000; };
// Only against a hang: the bounds above are what the test checks.
const HANG_MS = 10000;

test("deep nesting, long lines of brackets and 64 KiB stay quick and bounded", () => {
  // 250 nested levels, about what 64 KiB of indentation holds.
  const deep = Array.from({ length: 250 }, (_, i) => `${" ".repeat(2 * i)}- level ${i}`).join("\n");
  const t0 = Date.now();
  const b = N.parseNotes(deep);
  let depth = 0;
  for (let x = b[0]; x && x.type === "ul"; x = x.items[0] && x.items[0][1]) depth++;
  // Written out, so a depth raised or removed fails here.
  assert.equal(depth, 6, "lists nest at most 6 deep");
  assert.equal(N.MAX_DEPTH, 6);
  assert.ok(textOf(N.notesView(deep)).includes("level 249"), "deeper lines are still shown, as text");
  for (const line of ["[".repeat(65536), "**x".repeat(21845), `a${"`".repeat(65535)}`, "[a](".repeat(16384), "https://a".repeat(7000), `https://a/${")".repeat(65000)}`, `[a](https://a/${"(".repeat(65000)}`, "- a ".repeat(16000)]) {
    const t1 = Date.now();
    // The look-ahead reaches 600 characters: at most 1,000 steps a
    // character, and no more text out than in.
    const { out, n } = steps(() => N.notesView(line), 1000 * line.length);
    const shown = textOf(out).length;
    assert.ok(shown > 0 && shown <= line.length, `${JSON.stringify(line.slice(0, 12))}: ${shown} characters shown of ${line.length}`);
    assert.ok(n <= 1000 * line.length);
    assert.ok(Date.now() - t1 < HANG_MS, `${JSON.stringify(line.slice(0, 12))}: ${Date.now() - t1} ms`);
  }
  // Runs of spaces where a pattern could backtrack: a heading, a list
  // item, a paragraph that a heading or an item would end, and the line
  // separator a script reads as a line break. Each takes a few ms of CPU
  // when every pattern is anchored; a backtracking one takes seconds.
  const sp = " ".repeat(65000);
  for (const t of [`## a${sp}b`, `#${sp}\u2028`, `- ${sp}\u2028`, `para\n## a${sp}b`, `- item\n  ## a${sp}b`, `1.${sp}x`, `-${sp}`]) {
    const c1 = cpuMs();
    const t1 = Date.now();
    N.parseNotes(t);
    assert.ok(cpuMs() - c1 < 1000, `${JSON.stringify(t.slice(0, 8))}: ${Math.round(cpuMs() - c1)} ms of CPU`);
    assert.ok(Date.now() - t1 < HANG_MS, `${JSON.stringify(t.slice(0, 8))}: ${Date.now() - t1} ms`);
  }
  const big = `${"## A heading\n\n- an item with **bold** and `code` and [a link](https://6529.io)\n".repeat(800)}`.slice(0, 65536);
  const { out } = steps(() => N.notesView(big), 1000 * big.length);
  assert.ok(textOf(out).length <= big.length);
  assert.ok(Date.now() - t0 < 3 * HANG_MS, `took ${Date.now() - t0} ms`);
});

test("a wrapped item line without its indent stays in the item; a rule; brackets inside an address", () => {
  const b = N.parseNotes("- An item that wraps\nwithout indent\n- the next\n\n* * *\n\nSee https://en.wikipedia.org/wiki/Tor_(network). And [the page](https://6529.io/validator/a_(b)).");
  assert.deepEqual(b.map((x) => x.type), ["ul", "rule", "para"]);
  assert.deepEqual(b[0].items.map((it) => it[0].text), ["An item that wraps without indent", "the next"]);
  const links = b[2].runs.filter((r) => r.type === "link").map((r) => r.href);
  assert.deepEqual(links, ["https://en.wikipedia.org/wiki/Tor_(network)", "https://6529.io/validator/a_(b)"]);
  assert.equal(all(N.notesView("a\n\n---\n\nb"), "hr").length, 1);
  // An item's wrapped line doesn't swallow a heading, a fence or another item.
  assert.deepEqual(N.parseNotes("- one\n## Two").map((x) => x.type), ["ul", "heading"]);
  // A table shows as written, in a block of its own.
  const t = N.parseNotes("Builds:\n| Build | Runs on |\n| --- | --- |\n| .dmg | macOS |\nAfter.");
  assert.deepEqual(t.map((x) => x.type), ["para", "code", "para"]);
  assert.equal(t[1].text, "| Build | Runs on |\n| --- | --- |\n| .dmg | macOS |");
  // An address longer than a link is looked for stays text, never a cut-off link.
  assert.equal(all(N.notesView(`See https://6529.io/validator/${"a".repeat(700)} now`), "a").length, 0);
});

// Keep the long-note cases independent of how many releases this tree records.
// Use the same Markdown forms as the page and include one note over 48,000 characters.
function exampleSections() {
  const forms = [
    "### Before you install\n\nCheck **Today** for your last signature.",
    "- Read the date.\n- Compare your result.\n  - Check its name.\n  - Check its weight.",
    "1. Choose **Settings**.\n2. Read the version under **About**.",
    "Use `validator status` to check whether the service is running on this computer and which day it has reached.\n\n```text\nvalidator status\n```",
    "The first computer’s result matched the second computer’s result.",
    "A signed day can still be waiting for a block. Read the next line for the date.",
  ];
  return Array.from({ length: 44 }, (_, i) => {
    const parts = Array.from({ length: i === 43 ? 810 : 5 + 4 * i }, (_, j) => forms[(i + j) % forms.length]);
    return `## 0.0.0-example.${i}\n\n${parts.join("\n\n")}\n`;
  });
}

test("every release section of CHANGELOG.md and the example notes draw whole: no leftover marks, every word kept", () => {
  const releases = CHANGELOG.split(/\n(?=## \d)/).filter((x) => /^## \d/.test(x));
  assert.ok(releases.some((s) => /^## 0\.31\.18\b/.test(s)));
  const sections = [...releases, ...exampleSections()];
  assert.ok(sections.length >= 45, `${sections.length} sections`);
  assert.ok(sections.some((s) => s.length > 48000));
  assert.ok(sections.reduce((total, s) => total + s.length, 0) > 330000);
  const words = (t) => t.replace(/[`*\[\]()#>\-]/g, " ").split(/\s+/).filter((w) => /[A-Za-z]{3}/.test(w)).length;
  for (const sec of sections) {
    const t1 = Date.now();
    const el = N.notesView(sec);
    const t = textOf(el);
    const head = sec.split("\n")[0];
    assert.ok(Date.now() - t1 < 1000, `${head}: ${Date.now() - t1} ms`);
    assert.ok(!/\*\*/.test(t), `${head}: a leftover **`);
    assert.ok(!t.includes("`"), `${head}: a leftover backtick`);
    // Every word shows: a section's "## 0.1.0-rc.N" line is a heading
    // here (only a "# " title is dropped), so its words count too ("not
    // yet released").
    const body = sec;
    assert.ok(Math.abs(words(t) - words(body)) <= words(body) * 0.02, `${head}: ${words(t)} words drawn of ${words(body)}`);
  }
});

test("inline: escapes, an unclosed bold or code, a link inside bold, a bare https address", () => {
  const runs = N.inline("a \\*\\*b\\*\\* **c [d](https://6529.io/validator/x) e** `f` **g https://6529.io/validator/y. `h");
  assert.deepEqual(runs.map((r) => r.type), ["text", "bold", "text", "code", "text", "link", "text"]);
  assert.equal(runs[0].text, "a **b** ");
  assert.deepEqual(runs[1].kids.map((r) => r.type), ["text", "link", "text"]);
  assert.equal(runs[5].href, "https://6529.io/validator/y");
  assert.equal(runs[6].text, ". `h");
});

// The Update page, Today's card and the Releases page, with the node's
// GET /api/v1/releases.
const REL = (version, o = {}) => ({ version, channel: "test", date: "2026-11-08", severity: null, reason: null, summary: `The summary of ${version}.`, notes_url: `https://6529.io/validator/releases#${version}`, full: "HELD", text: `# 6529 validator ${version}\n\n## Fixed\n\n- Something in ${version}.\n`, why: null, ...o });
const LIST = { current: "0.1.0-rc.11", listed: true, channel: "test", sequence: 9, releases: [REL("0.1.0-rc.13"), REL("0.1.0-rc.12", { full: "FAILED", text: null, why: "6529.io doesn't offer them yet" }), REL("0.1.0-rc.11"), REL("0.1.0-rc.10", { full: "WAITING", text: null })] };

test("the releases since this one, newest first, as the validator marks them; by place from an older one", () => {
  // The validator's marks: a running release the list no longer names.
  const marked = { releases: { ...LIST, releases: LIST.releases.map((r) => ({ ...r, newer: r.version > "0.1.0-rc.11" })) } };
  assert.deepEqual(N.releasesBetween(marked, "0.1.0-rc.13", "0.1.0-rc.9").map((r) => r.version), ["0.1.0-rc.13", "0.1.0-rc.12"]);
  const S = { releases: LIST };
  assert.deepEqual(N.releasesBetween(S, "0.1.0-rc.13", "0.1.0-rc.11").map((r) => r.version), ["0.1.0-rc.13", "0.1.0-rc.12"]);
  assert.deepEqual(N.releasesBetween(S, "0.1.0-rc.13", "0.0.1").map((r) => r.version), ["0.1.0-rc.13"]);
  assert.deepEqual(N.releasesBetween(S, "0.2.0", "0.1.0-rc.11"), []);
  assert.deepEqual(N.releasesBetween({}, "0.1.0-rc.13", "0.1.0-rc.11"), []);
});

test("a release without its full notes shows the summary and why, quietly", () => {
  const rels = N.releasesBetween({ releases: LIST }, "0.1.0-rc.13", "0.1.0-rc.11");
  assert.deepEqual(rels.map((r) => r.version), ["0.1.0-rc.13", "0.1.0-rc.12"]);
  const el = h("div", N.whatsNewNotes(rels, "0.1.0-rc.13"));
  const t = textOf(el);
  assert.ok(t.includes("Something in 0.1.0-rc.13."));
  // The earlier one, folded: its summary, then why its full notes are missing, in a quiet line.
  assert.ok(t.includes("The summary of 0.1.0-rc.12. Couldn't get the full notes: 6529.io doesn't offer them yet."), t);
  const why = all(el, "p").filter((p) => p.classList.contains("wnwhy"));
  assert.equal(why.length, 1);
  assert.ok(why[0].classList.contains("cap"), "quiet");
  assert.equal(why[0].getAttribute("data-words"), null, "the page's words, not the notes'");
  assert.ok(!t.includes("0.1.0-rc.11."), "this release's notes aren't new");
  // The check for new releases off: its one line too.
  assert.equal(textOf(all(h("div", N.whatsNewNotes([REL("0.1.0-rc.13", { full: "OFF", text: null })], "0.1.0-rc.13")), "p").find((p) => p.classList.contains("wnwhy"))), "The full notes come only while Check for new releases is on (Settings › About).");
  assert.equal(N.notesMissing(REL("x", { full: "WAITING", text: null })), "The full notes come with the next check for new releases.");
  assert.equal(N.notesMissing(REL("x", { full: "NONE", text: null })), null);
  assert.equal(N.notesMissing(REL("x", { full: "FAILED", text: null, why: null })), "Couldn't get the full notes.");
  // One link out, the newest release's; none of the earlier ones'.
  assert.deepEqual(all(el, "a").map((a) => a.getAttribute("href")), ["https://6529.io/validator/releases#0.1.0-rc.13"]);
  // No box of its own to scroll, anywhere.
  assert.equal(N.notesBox, undefined);
  assert.equal(N.releasesNotes, undefined);
  assert.ok(!/relscroll/.test(readFileSync(join(ASSETS, "app.css"), "utf8")));
  // Release notes are content: counted as data, not the page's words.
  assert.equal(N.releaseNotes(REL("x")).getAttribute("data-words"), "data");
});

function statusWith(whats) {
  return { update: { current: "0.1.0-rc.13", latest: "0.1.0-rc.13", newer: false, whats_new: whats } };
}

// The words as a browser shows them: dom.mjs glues no space after a
// version (lib.js keeps it whole, a no-wrap run), where the page has one.
const shown = (el) => textOf(el).replace(/\s*·\s*/g, " · ");

test("Today's What's new: once, until closed; closing tells the node, or this browser on a read-only page", () => {
  const sent = [];
  const A = { control: (c) => { sent.push(c); return Promise.resolve({}); }, rerender() {} };
  const S = { status: statusWith({ version: "0.1.0-rc.13", releases: ["0.1.0-rc.13", "0.1.0-rc.12"] }), releases: LIST, session: { admin: true } };
  const card = N.whatsNewCard(S, A);
  const t = shown(card);
  // A quiet line with the release and its day, then its headline.
  assert.ok(t.startsWith("What's new in 0.1.0-rc.13 · Sun 8 Nov The summary of 0.1.0-rc.13."), t);
  assert.equal(card.getAttribute("aria-label"), "What's new in 0.1.0-rc.13");
  assert.equal(all(card, "button")[0].getAttribute("aria-label"), "Close What's new");
  all(card, "button")[0].click();
  assert.deepEqual(sent, [{ command: "whats_new_seen", version: "0.1.0-rc.13" }]);
  assert.equal(N.whatsNewCard(S, A), null, "gone once closed");
  // A page that can only look keeps it in this browser.
  const R = { status: statusWith({ version: "0.1.0-rc.13", releases: ["0.1.0-rc.13"] }), releases: LIST, session: { admin: false } };
  all(N.whatsNewCard(R, A), "button")[0].click();
  assert.equal(sent.length, 1);
  assert.equal(store.getItem("validator.whatsnew"), "0.1.0-rc.13");
  assert.equal(N.whatsNewCard({ ...R, whatsNewClosed: undefined }, A), null);
  // A page that can change things asks the node, whatever this browser kept.
  assert.ok(N.whatsNewCard({ ...R, whatsNewClosed: undefined, session: { admin: true } }, A));
  store.removeItem("validator.whatsnew");
  // Nothing due, or a node before rc.13: no card.
  assert.equal(N.whatsNewCard({ status: statusWith(null), releases: LIST }, A), null);
  assert.equal(N.whatsNewCard({ status: { update: {} } }, A), null);
  // Before the list is read: no card yet, as its lead may name a date
  // already past (1 Dec), so it never shows, then goes
  const pending = { status: statusWith({ version: "0.1.0-rc.13", releases: ["0.1.0-rc.13"] }), session: {} };
  assert.equal(N.whatsNewCard(pending, A), null);
  // but it is still due, so the page reads the list (app.js)
  assert.ok(N.whatsNewDue(pending));
  // the list read, with notes or without: the card
  const reading = N.whatsNewCard({ ...pending, releases: { ...LIST, releases: [REL("0.1.0-rc.13", { full: "WAITING", text: null })] } }, A);
  assert.equal(all(reading, "button").length, 1, "it closes before its notes come too");
});

// 1 Dec: "Waves move to the 6529 chain on Tuesday 1 December 00:00
// UTC" still showed on Tuesday evening. A lead that names a moment says it
// in the future tense, so What's new leaves Today once it has passed; the
// notes stay under Settings › About.
test("What's new leaves Today once the moment its lead names has passed", () => {
  const DEC1 = Date.UTC(2026, 11, 1) / 1000;
  const lead = "**Waves move to the 6529 chain on Tuesday 1 December 00:00 UTC.** Rule version 7 starts at slot 50,400.\n\nFrom rule version 7, $fake6529 is held at addresses.";
  const r = REL("0.29.0", { date: "2026-11-30", summary: lead });
  assert.equal(N.headlineMoment(r), DEC1);
  // no time named: the end of that day
  assert.equal(N.headlineMoment(REL("0.29.0", { date: "2026-11-30", summary: "Waves move to the 6529 chain on Tuesday 1 December." })), DEC1 + 86400);
  // a date in the new year, from a December release
  assert.equal(N.headlineMoment(REL("0.40.0", { date: "2026-12-20", summary: "The switch is on Friday 8 January 12:00 UTC." })), Date.UTC(2027, 0, 8, 12) / 1000);
  // only the lead counts, and only a weekday with its date
  assert.equal(N.headlineMoment(REL("0.29.0", { date: "2026-11-30", summary: "Faster restarts.\n\nThe old list goes on Tuesday 1 December." })), null);
  assert.equal(N.headlineMoment(REL("0.29.0", { date: "2026-11-30", summary: "Fixed on 1 December." })), null);
  assert.equal(N.headlineMoment(REL("0.29.0", { date: null, summary: lead })), null);
  const at = (now) => ({ status: { now_unix: now, update: { current: "0.29.0", latest: "0.29.0", newer: false, whats_new: { version: "0.29.0", releases: ["0.29.0"] } } }, releases: { ...LIST, releases: [r] }, session: { admin: true } });
  assert.ok(N.whatsNewCard(at(DEC1 - 60), QUIET), "before the moment: shown");
  assert.equal(N.whatsNewDue(at(DEC1)), null, "from the moment: gone");
  assert.equal(N.whatsNewCard(at(DEC1 + 19 * 3600), QUIET), null, "that evening: gone");
});

// rc.18's notes as they are written: a one-line summary, then
// bullets, some with a bold lead.
const RC18 = "Your validator now picks its own sentries and says which ones it uses.\n\n- **Sentries.** Settings › Network lists each sentry.\n- **Faster restarts.** The chain catches up in under a minute.\n- Busy relays drop their slowest peers first.";
// Summaries in the form rc.16's and rc.17's take: paragraphs only.
const PARAS = "Votes from validators behind sentries now reach the whole network. The chain needs them to finalize.\n\nNothing to do if automatic updates are on.\n\nAlso faster when the chain goes a while without finalizing.";
const SUM = (version, summary, o = {}) => REL(version, { summary, full: "NONE", text: null, ...o });
const due = (version, releases, list) => ({ status: statusWith({ version, releases }), releases: { ...LIST, releases: list }, session: { admin: true } });
const QUIET = { control: () => Promise.resolve({}), rerender() {} };

test("What's new: the headline is the summary's first line, or its first sentence where more follow", () => {
  assert.deepEqual(N.headOf(RC18), { head: "Your validator now picks its own sentries and says which ones it uses.", rest: "- **Sentries.** Settings › Network lists each sentry.\n- **Faster restarts.** The chain catches up in under a minute.\n- Busy relays drop their slowest peers first." });
  const p = N.headOf(PARAS);
  assert.equal(p.head, "Votes from validators behind sentries now reach the whole network.");
  assert.ok(p.rest.startsWith("The chain needs them to finalize.\n\nNothing to do"), p.rest);
  // A stop inside a version, an abbreviation or a bold run ends no sentence.
  assert.equal(N.headOf("Runs on more systems, e.g. Windows and Linux. Then more.").head, "Runs on more systems, e.g. Windows and Linux.");
  assert.equal(N.headOf("This validator updates to 0.1.0-rc.17. Then more.").head, "This validator updates to 0.1.0-rc.17.");
  assert.equal(N.headOf("**Sentries. Faster.** And more words here.").head, "**Sentries. Faster.** And more words here.");
  assert.equal(N.headOf("**The chain runs.**\n\n- one").head, "The chain runs.");
  // The rest of the first line keeps its own paragraph before the bullets under it.
  assert.equal(N.headOf("A first sentence that is long enough. A second one.\n- a\n- b").rest, "A second one.\n\n- a\n- b");
  // No headline: bullets first, a lead line over bullets, or too long for one.
  for (const x of ["- only bullets\n- here", "In this release:\n- a", `${"word ".repeat(40)}end.`, "", null]) assert.equal(N.headOf(x).head, null, String(x));
  assert.equal(N.headOf("- a\n- b").rest, "- a\n- b");
});

test("a summary draws lead lines in bold over their bullets, bullets as a list, bold runs as bold", () => {
  const b = N.summaryBlocks("One line.\n\nFixed:\nThe relays.\nThe chain.\n\nThe chain\n- votes\n- blocks\n\n**Awards**\n\n- **Sentries.** listed\n- plain\n\nTwo plain\nlines");
  assert.deepEqual(b.map((x) => x.type), ["p", "lead", "lead", "lead", "ul", "ul"]);
  assert.equal(b[1].items.length, 2);
  assert.equal(b[2].items.length, 2);
  assert.deepEqual(b[3].items, []);
  const el = h("div", N.summaryOf("Lead line\n- **Bold.** rest\n- plain `code` https://6529.io/validator"));
  assert.deepEqual(all(el, "p").map(textOf), ["Lead line"]);
  assert.ok(all(el, "p")[0].classList.contains("rellead"));
  assert.deepEqual(all(el, "li").map(textOf), ["Bold. rest", "plain code https://6529.io/validator"]);
  assert.deepEqual(all(el, "b").map(textOf), ["Bold."]);
  assert.ok(!textOf(el).includes("**"), "no leftover marks");
  assert.equal(all(el, "a")[0].getAttribute("href"), "https://6529.io/validator");
  // Hostile words in a summary stay text, as in the full notes.
  const bad = h("div", N.summaryOf("<img src=x onerror=alert(1)>\n- [x](javascript:alert(1))\n- **<script>**"));
  onlyOwnAttributes(bad);
  assert.ok(textOf(bad).includes("<img src=x onerror=alert(1)>"));
});

test("What's new: no box of its own to scroll; the newest release in full, the version once, one link to 6529.io", () => {
  const card = N.whatsNewCard(due("0.1.0-rc.18", ["0.1.0-rc.18"], [SUM("0.1.0-rc.18", RC18, { date: "2026-11-16" }), SUM("0.1.0-rc.17", PARAS)]), QUIET);
  assert.equal(walk(card).filter((e) => e.getAttribute("role") === "region" || e.classList.contains("relscroll") || e.getAttribute("tabindex") === "0").length, 0, "no nested scroll box");
  const fn = SRC.slice(SRC.indexOf("export function whatsNewCard"), SRC.indexOf("// The key this browser keeps a closed automatic update"));
  assert.ok(fn.length > 100 && !fn.includes("notesBox("), "What's new draws no scroll box");
  const t = textOf(card);
  assert.equal(t.split("0.1.0-rc.18").length - 1, 1, `the version once: ${t}`);
  assert.equal(shown(all(card, "p").find((p) => p.classList.contains("wnkick"))), "What's new in 0.1.0-rc.18 · Mon 16 Nov");
  // The headline is the summary's one line, as a heading; the bullets under it.
  assert.deepEqual(all(card, "h2").map(textOf), ["Your validator now picks its own sentries and says which ones it uses."]);
  assert.deepEqual(all(card, "li").map(textOf), ["Sentries. Settings › Network lists each sentry.", "Faster restarts. The chain catches up in under a minute.", "Busy relays drop their slowest peers first."]);
  assert.deepEqual(all(card, "b").map(textOf), ["Sentries.", "Faster restarts."]);
  // Nothing cut: every word of the summary shows.
  for (const w of RC18.replace(/\*\*|^- /gm, "").split(/\s+/)) assert.ok(t.includes(w), w);
  // One link out, quiet: the 6529.io notes of this release.
  const out = all(card, "a");
  assert.equal(out.length, 1);
  assert.equal(textOf(out[0]), "Full release notes on 6529.io");
  assert.equal(out[0].getAttribute("href"), "https://6529.io/validator/releases#0.1.0-rc.18");
  assert.equal(out[0].getAttribute("target"), "_blank");
  // A release alone: nothing folded.
  assert.equal(all(card, "details").length, 0);
  // The notes are data, not the page's words.
  const data = [...all(card, "h2"), ...all(card, "div").filter((d) => d.classList.contains("wnbody"))];
  assert.equal(data.length, 2);
  for (const x of data) assert.equal(x.getAttribute("data-words"), "data");
  // The Close: a quiet ✕ button, reachable by keyboard, named in words.
  const close = all(card, "button")[0];
  assert.equal(close.getAttribute("type"), "button");
  assert.ok(close.classList.contains("xbtn") && !close.classList.contains("btn"));
  assert.equal(close.getAttribute("aria-label"), "Close What's new");
  assert.equal(all(close, "svg").length, 1);
});

test("What's new: earlier releases fold under the newest, each opening in place", () => {
  const rels = [SUM("0.1.0-rc.18", RC18), SUM("0.1.0-rc.17", PARAS, { date: "2026-11-14" }), SUM("0.1.0-rc.16", "Your validator now runs the 6529 chain.\n\nIt started on 13 November.", { date: "2026-11-12" })];
  // One earlier release: it shows whole when its fold opens.
  const two = N.whatsNewCard(due("0.1.0-rc.17", ["0.1.0-rc.17", "0.1.0-rc.16"], rels.slice(1)), QUIET);
  const folds = all(two, "details");
  assert.equal(folds.length, 1);
  assert.ok(folds[0].classList.contains("wnearlier") && !folds[0].hasAttribute("open"), "closed until opened");
  assert.equal(folds[0].getAttribute("data-key"), "whatsnew-earlier", "kept open across redraws");
  assert.equal(textOf(all(folds[0], "summary")[0]), "Earlier releases");
  assert.deepEqual(all(two, "h2").map(textOf), ["Votes from validators behind sentries now reach the whole network."]);
  assert.deepEqual(all(folds[0], "h3").map(textOf), ["Your validator now runs the 6529 chain."]);
  assert.ok(shown(folds[0]).includes("0.1.0-rc.16 · Thu 12 Nov Your validator now runs the 6529 chain. It started on 13 November."), shown(folds[0]));
  // The newest above the fold, in full; each version once.
  const head = textOf(two).slice(0, textOf(two).indexOf("Earlier releases"));
  assert.ok(head.includes("The chain needs them to finalize.") && head.includes("Also faster when the chain goes a while without finalizing."), head);
  for (const v of ["0.1.0-rc.17", "0.1.0-rc.16"]) assert.equal(textOf(two).split(v).length - 1, 1, v);
  // Several: each its own closed fold, its headline and day on its summary.
  const three = N.whatsNewCard(due("0.1.0-rc.18", ["0.1.0-rc.18", "0.1.0-rc.17", "0.1.0-rc.16"], rels), QUIET);
  const inner = all(three, "details").filter((d) => d.classList.contains("wnold"));
  assert.deepEqual(inner.map((d) => d.getAttribute("data-key")), ["whatsnew-0.1.0-rc.17", "whatsnew-0.1.0-rc.16"]);
  assert.ok(inner.every((d) => !d.hasAttribute("open")));
  assert.deepEqual(inner.map((d) => shown(all(d, "summary")[0])), ["0.1.0-rc.17 · Sat 14 Nov Votes from validators behind sentries now reach the whole network.", "0.1.0-rc.16 · Thu 12 Nov Your validator now runs the 6529 chain."]);
  // A summary's words stay plain: a heading inside one is flattened by screen readers.
  for (const d of inner) for (const tag of ["h1", "h2", "h3", "h4", "h5", "h6"]) assert.equal(all(all(d, "summary")[0], tag).length, 0, tag);
  // The one link out is the newest release's.
  assert.deepEqual(all(three, "a").map((a) => a.getAttribute("href")), ["https://6529.io/validator/releases#0.1.0-rc.18"]);
});

test("What's new with the full notes: the summary's headline over them, a first paragraph that says it again dropped", () => {
  const r = REL("0.1.0-rc.18", { summary: "Faster restarts.\n\nMore below.", text: "# 6529 validator 0.1.0-rc.18\n\nFaster restarts.\n\n## Fixed\n\n- The chain catches up.\n" });
  const card = N.whatsNewCard(due("0.1.0-rc.18", ["0.1.0-rc.18"], [r]), QUIET);
  assert.deepEqual(all(card, "h2").map(textOf), ["Faster restarts."]);
  assert.deepEqual(all(card, "h3").map(textOf), ["Fixed"], "the notes' headings one level under the headline");
  assert.equal(textOf(card).split("Faster restarts.").length - 1, 1);
  assert.ok(textOf(card).includes("The chain catches up."));
  assert.ok(!textOf(card).includes("More below."), "the full notes stand for the summary");
  // A summary with no headline in it: the quiet line titles the notes.
  const bare = N.whatsNewCard(due("0.1.0-rc.18", ["0.1.0-rc.18"], [SUM("0.1.0-rc.18", "- one\n- two")]), QUIET);
  assert.equal(all(bare, "h2").length, 0);
  assert.deepEqual(all(bare, "li").map(textOf), ["one", "two"]);
});

test("What's new's look: a reading measure, the type scale's sizes, a quiet ✕", () => {
  const CSS = readFileSync(join(ASSETS, "app.css"), "utf8");
  const rule = (sel) => { const m = new RegExp(`(^|\\n)${sel.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")} \\{([^}]*)\\}`).exec(CSS); return m ? m[2] : ""; };
  // a reading measure in ch, about 73 characters of this font (54ch), nearly the
  // card's width inside 680 px, 15 px at 1.55 (0.29.0)
  assert.match(rule(".relnotes-wrap"), /max-width: 54ch; font-size: var\(--fs-title\); line-height: 1\.55/);
  assert.match(rule(".relbody"), /max-width: 54ch; font-size: var\(--fs-title\); line-height: 1\.55/);
  assert.match(rule(".relnotes li"), /padding-left: 20px; font-size: var\(--fs-title\); line-height: 1\.55/);
  assert.match(rule(".relnotes"), /gap: 10px/);
  assert.match(rule(".wnhead"), /font-size: var\(--fs-lede\); line-height: var\(--lh-lede\)/);
  // the quiet line: a small grey label, with room under it before the headline
  assert.match(rule(".wnkick"), /font-size: var\(--fs-label\); line-height: var\(--lh-label\);[^}]*color: var\(--ink-3\)/);
  assert.match(rule(".wnhead"), /margin: 14px 0 0/);
  assert.match(rule(".xbtn"), /color: var\(--ink-3\)/);
  assert.match(rule(".xbtn"), /width: 36px; height: 36px/);
  assert.doesNotMatch(CSS, /\n\.(?:wn[a-z]*|xbtn|rel[a-z-]*)\b[^{}\n]*\{[^}]*font-size: (?:[0-9]|1[01])px/, "nothing under 12 px");
  // The card follows its notes, at most 680 px; the headline takes its whole width (56ch of 17 px).
  assert.match(rule(".wnhead"), /max-width: 56ch/);
  assert.match(rule(".card.whatsnew, .card.autolast"), /max-width: 680px/);
  // the update's own card: its Close stays in the corner beside a line that wraps
  assert.match(rule(".autolast > .spread"), /flex-wrap: nowrap; align-items: flex-start/);
  assert.match(rule(".autolast .quietline"), /min-width: 0/);
  assert.doesNotMatch(rule(".wnold .wnhead"), /max-width/);
  // One ✕ and one Close: the icon set's x, lib.js closeButton, the xbtn look.
  const ICONS = readFileSync(join(ASSETS, "icons.js"), "utf8");
  assert.ok(ICONS.includes("  x: [[") && !ICONS.includes("  close: [["));
  const SCRIPTS = ["notes.js", "netawards.js", "pages.js", "views.js", "app.js"].map((f) => readFileSync(join(ASSETS, f), "utf8")).join("\n");
  assert.ok(!/button\.(?:iconbtn\.na-x|btn[^"]*)", \{[^}]*"aria-label": "Close/.test(SCRIPTS), "no other Close button");
  assert.ok(!/na-x/.test(CSS), "no second Close look");
  // A heading's rule in one place.
  assert.equal((CSS.match(/\n\.relbody \.relh \{/g) || []).length, 1);
});

const pageOf = (o) => P.releases({ status: { update: { current: "0.1.0-rc.11", check: true } }, ...o });

test("the Release notes page: every release, newest first, this one marked and open", () => {
  const v = pageOf({ releases: LIST });
  assert.equal(v.title, "Release notes");
  assert.equal(textOf(all(v.main, "h1")[0]), "Release notes");
  assert.equal(all(v.main, "[data-answer]").length, 1, "the page's head, as every page has it");
  const cards = all(v.main, "details");
  assert.deepEqual(cards.map((c) => textOf(all(c, "summary")[0]).split(" ")[0]), ["0.1.0-rc.13", "0.1.0-rc.12", "0.1.0-rc.11", "0.1.0-rc.10"]);
  assert.deepEqual(cards.map((c) => c.hasAttribute("open")), [true, false, true, false]);
  assert.ok(textOf(cards[2]).includes("This validator"));
  // "This validator" once in the lead.
  assert.ok(textOf(v.main).includes("The releases 6529's signed list offers, newest first. This validator runs 0.1.0-rc.11."));
  assert.equal(N.releasesParts({ releases: LIST }, null).lede, "The releases 6529's signed list offers to this validator, newest first.");
  const none = { ...LIST, releases: [], sequence: null };
  assert.ok(textOf(pageOf({ releases: none }).main).includes("It asks 6529.io for the signed list 15 to 75 seconds after it starts"));
  assert.ok(textOf(P.releases({ releases: none, status: { update: { check: false } } }).main).includes("The check for new releases is off, so it waits for another validator to pass one on."));
  assert.ok(textOf(pageOf({}).main).includes("Reading the release list…"));
  assert.ok(textOf(pageOf({ releases: { ...LIST, releases: [], sequence: null } }).main).includes("then once an hour."));
  // A read that failed says so, not that there is no list.
  assert.ok(textOf(pageOf({ releases: null }).main).includes("This validator didn't answer with its release list."));
  // The date as Update writes it.
  assert.ok(textOf(cards[0]).includes("Sun 8 Nov") && !textOf(cards[0]).includes("2026"), textOf(cards[0]));
});

test("the page routes /releases, redraws when the releases come, and Settings › About links to it", () => {
  assert.ok(APP.includes('if (p === "/releases") return releasesPage(S);'));
  // The render key holds the releases' fingerprint, not the notes, so a
  // finished read redraws.
  assert.match(APP, /const key = JSON\.stringify\(\[[^\]]*S\.releasesKey[,\]]/);
  assert.equal(N.releasesKey(LIST), N.releasesKey(JSON.parse(JSON.stringify(LIST))));
  assert.notEqual(N.releasesKey(LIST), N.releasesKey({ ...LIST, releases: [REL("0.1.0-rc.14"), ...LIST.releases] }));
  assert.ok(N.releasesKey(LIST).length < 400, "short, whatever the notes");
  // Today asks for the releases only while its card is due here.
  assert.ok(APP.includes('(S.path === "/" && whatsNewDue(S))'));
  assert.ok(PAGES.includes('h("a", { href: "/releases", "data-nav": "" }, tr("Every release, newest first"))'));
  const routes = readFileSync(join(HERE, "..", "src", "routes.rs"), "utf8");
  assert.ok(routes.includes('"/releases",'));
});

test("What's new: a bullet that starts with bold words reads as a lead; the parser is the same", async () => {
  const { summaryBlocks, notesView } = await import("../assets/notes.js");
  const text = "Headline.\n\n- **Waves** move to the chain.\n- Update **before** then.\n- Plain words.";
  // the parser: as before
  assert.deepEqual(summaryBlocks(text).map((b) => b.type), ["p", "ul"]);
  const v = notesView("- **Waves** move to the chain.\n- Update **before** then.\n- Plain words.");
  const lis = all(v, "li");
  assert.deepEqual(lis.map((li) => li.getAttribute("class")), ["lead", null, null], "only a bullet whose first words are bold");
  const CSS = readFileSync(join(ASSETS, "app.css"), "utf8");
  assert.match(CSS, /\.relnotes li\.lead > b:first-child, \.relnotes li\.lead > p:first-child > b:first-child \{ color: var\(--ink-1\); font-weight: 600; \}/);
});

import { tr } from "./language.js";
// A release's full notes (docs/releases-feed.md section 9): the file the
// validator fetched beside the release's other files and checked against
// 6529's signed list (releases::notes). The page never fetches them itself;
// they come from GET /api/v1/releases.
//
// A plain subset of Markdown, drawn as text: headings, paragraphs, lists
// (nested by indent, numbered as written), bold, code and https links,
// which open in a new tab, and a line of three dashes or stars as a rule.
// Everything else shows as written, but for a code block's language word
// after its opening fence. Elements are made with h() and text is set as
// text: nothing is parsed as HTML, no attribute but an https link's href
// comes from the notes, and nothing is loaded (an image's Markdown is a
// link at most).
//
// Every pattern here is anchored and bounded: a line is classified by its
// first few characters, and a code span, a bold run or a link is looked for
// at most REACH characters ahead, so hostile text costs time in proportion
// to its length.

import { h, btn, icon, closeButton, store, dayDate, localDate, DAY } from "./lib.js";

// Lists nest at most this deep; deeper lines read as text.
export const MAX_DEPTH = 6;
// How far a code span, a bold run or a link is looked for.
const REACH = 600;

const FENCE = /^ {0,3}```/;
const HEADING_HEAD = /^ {0,3}(#{1,6})(?:[ \t]|$)/;
const ITEM_HEAD = /^( *)([-*+]|\d{1,9}[.)])(?:[ \t]|$)/;
const LINK = /^https:\/\/[A-Za-z0-9.-]+(?::\d{1,5})?(?:[/?#][^\s<>"'`\\]*)?$/;
const BARE = /^https:\/\/[^\s<>"'`\\]+/;

const blank = (l) => l.trim() === "";
const lead = (l) => l.length - l.trimStart().length;
const space = (c) => c === " " || c === "\t";

// Where `needle` is in s from `from`, ending before `limit`; -1 if not.
function find(s, needle, from, limit) {
  const stop = Math.min(s.length, limit) - needle.length;
  for (let k = from; k <= stop; k++) if (s.startsWith(needle, k)) return k;
  return -1;
}

// Leading tabs as spaces, to the next multiple of four.
function untab(l) {
  let n = 0;
  while (n < l.length && space(l[n])) n++;
  const ws = l.slice(0, n);
  if (!ws.includes("\t")) return l;
  let col = 0;
  for (const c of ws) col = c === "\t" ? col + 4 - (col % 4) : col + 1;
  return " ".repeat(col) + l.slice(n);
}

// A heading's level and words, or null. Closing #s go when a space comes
// before them ("## Fixed ##"); "C#" keeps its #.
function heading(line) {
  const m = HEADING_HEAD.exec(line);
  if (!m) return null;
  const t = line.slice(m[0].length).trim();
  let k = t.length;
  while (k > 0 && t[k - 1] === "#") k--;
  const text = k < t.length && (k === 0 || space(t[k - 1])) ? t.slice(0, k).trim() : t;
  return { level: m[1].length, text };
}

// A list item's indent, marker, the column its words start at and the
// words, or null.
function item(line) {
  const m = ITEM_HEAD.exec(line);
  if (!m || rule(line)) return null;
  let col = m[1].length + m[2].length;
  while (col < line.length && space(line[col])) col++;
  return { indent: m[1].length, mark: m[2], ordered: /\d/.test(m[2]), col, text: line.slice(col) };
}

// A line of three or more of one of - * _ (spaces between allowed): a rule.
function rule(line) {
  const t = line.replace(/[ \t]/g, "");
  return t.length >= 3 && lead(line) < 4 && /^(?:-+|\*+|_+)$/.test(t);
}

// A table's line: it starts with "|". Its lines show as written, in a
// block of their own.
const table = (line) => line.trimStart().startsWith("|");

// Where a link's address ends: the ")" that closes it, nested pairs of
// brackets allowed (a page about "Tor_(network)"); -1 if none in reach.
function closing(s, from, limit) {
  let depth = 0;
  const stop = Math.min(s.length, limit);
  for (let k = from; k < stop; k++) {
    if (s[k] === "(") depth++;
    else if (s[k] === ")") {
      if (depth === 0) return k;
      depth--;
    } else if (s[k] === " " || s[k] === "\t") return -1;
  }
  return -1;
}

// A bare address as written, less the punctuation after it and a ")" that
// closes a bracket around it.
function bareEnd(url) {
  let open = 0;
  let shut = 0;
  for (const c of url) {
    if (c === "(") open++;
    else if (c === ")") shut++;
  }
  let k = url.length;
  while (k > 8) {
    const c = url[k - 1];
    if (".,;:!?*_".includes(c)) k--;
    else if (c === ")" && shut > open) {
      shut--;
      k--;
    } else break;
  }
  return url.slice(0, k);
}

// Whether `line` ends a paragraph: a fence, a heading, or a list item with
// words, a numbered one only from 1 (so a wrapped line that starts with
// "2026." stays in its paragraph).
function interrupts(line, depth) {
  if (FENCE.test(line) || heading(line) || rule(line) || table(line)) return true;
  const it = depth < MAX_DEPTH ? item(line) : null;
  return !!it && !blank(it.text) && (!it.ordered || parseInt(it.mark, 10) === 1);
}

// The notes as blocks: {type: "heading", level, text, runs}, {type:
// "para", text, runs}, {type: "code", text} (a fenced block, or a table's
// lines as written), {type: "rule"}, {type: "ul", items} and {type: "ol",
// items, marks}, each item a list of blocks. A leading "# " title is
// dropped: the page names the release itself.
export function parseNotes(text) {
  let lines = String(text == null ? "" : text).replace(/\r\n?/g, "\n").replace(/[\u2028\u2029]/g, " ").split("\n").map(untab);
  const first = lines.findIndex((l) => !blank(l));
  if (first >= 0 && /^ {0,3}#[ \t]/.test(lines[first])) lines = lines.slice(first + 1);
  return blocks(lines, 0);
}

function blocks(lines, depth) {
  const out = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    let hd;
    if (blank(line)) {
      i++;
    } else if (FENCE.test(line)) {
      const body = [];
      i++;
      while (i < lines.length && !FENCE.test(lines[i])) body.push(lines[i++]);
      i++;
      out.push({ type: "code", text: body.join("\n") });
    } else if ((hd = heading(line))) {
      out.push({ type: "heading", level: hd.level, text: hd.text, runs: inline(hd.text) });
      i++;
    } else if (rule(line)) {
      out.push({ type: "rule" });
      i++;
    } else if (table(line)) {
      const body = [];
      while (i < lines.length && table(lines[i])) body.push(lines[i++].trim());
      out.push({ type: "code", text: body.join("\n") });
    } else if (depth < MAX_DEPTH && item(line)) {
      const r = list(lines, i, depth);
      out.push(r.block);
      i = r.next;
    } else {
      const para = [line.trim()];
      i++;
      while (i < lines.length && !blank(lines[i]) && !interrupts(lines[i], depth)) para.push(lines[i++].trim());
      const t = para.join(" ");
      out.push({ type: "para", text: t, runs: inline(t) });
    }
  }
  return out;
}

// One list from lines[start]: its items while they keep its indent and
// kind; each item's lines (those indented under it, blank lines between
// them included) read as blocks of their own.
function list(lines, start, depth) {
  const first = item(lines[start]);
  const { indent, ordered } = first;
  const sibling = (l) => {
    const it = l == null ? null : item(l);
    return !!it && it.indent === indent && it.ordered === ordered;
  };
  const items = [];
  const marks = [];
  let i = start;
  while (i < lines.length && sibling(lines[i])) {
    const it = item(lines[i]);
    marks.push(`${it.mark.slice(0, -1)}.`);
    const body = [it.text];
    i++;
    while (i < lines.length) {
      const l = lines[i];
      if (blank(l)) {
        let j = i;
        while (j < lines.length && blank(lines[j])) j++;
        if (j < lines.length && lead(lines[j]) > indent) {
          for (; i < j; i++) body.push("");
          continue;
        }
        break;
      }
      if (lead(l) <= indent) {
        // A wrapped line of the item's words, not indented: it goes on, as
        // long as it starts nothing of its own.
        const prev = body[body.length - 1];
        const lazy = prev != null && !blank(prev) && !FENCE.test(prev) && !item(l) && !interrupts(l, depth + 1);
        if (!lazy) break;
        body.push(l.trim());
        i++;
        continue;
      }
      body.push(l.slice(Math.min(lead(l), it.col)));
      i++;
    }
    items.push(blocks(body, depth + 1));
    // Blank lines between two items of the list.
    let j = i;
    while (j < lines.length && blank(lines[j])) j++;
    if (j > i && sibling(lines[j])) i = j;
  }
  return { block: ordered ? { type: "ol", items, marks } : { type: "ul", items }, next: i };
}

// A line's words as runs: {type: "text", text}, {type: "code", text},
// {type: "bold", kids}, {type: "link", href, kids}. Bold holds no bold, a
// link no link.
export function inline(s, inBold = false, inLink = false) {
  const out = [];
  let text = "";
  const flush = () => {
    if (text) out.push({ type: "text", text });
    text = "";
  };
  let i = 0;
  while (i < s.length) {
    const c = s[i];
    if (c === "\\" && i + 1 < s.length && /[!-/:-@[-`{-~]/.test(s[i + 1])) {
      text += s[i + 1];
      i += 2;
      continue;
    }
    if (c === "`") {
      let n = 1;
      while (n < 16 && s[i + n] === "`") n++;
      const run = "`".repeat(n);
      const end = find(s, run, i + n, i + n + REACH);
      if (end > i) {
        flush();
        out.push({ type: "code", text: s.slice(i + n, end) });
        i = end + n;
      } else {
        text += run;
        i += n;
      }
      continue;
    }
    if (!inBold && s.startsWith("**", i)) {
      const end = find(s, "**", i + 2, i + 2 + REACH);
      if (end > i + 2) {
        flush();
        out.push({ type: "bold", kids: inline(s.slice(i + 2, end), true, inLink) });
        i = end + 2;
      } else {
        text += "**";
        i += 2;
      }
      continue;
    }
    if (!inLink && c === "[") {
      const close = find(s, "](", i + 1, i + REACH);
      const end = close > 0 ? closing(s, close + 2, i + REACH) : -1;
      const label = close > 0 ? s.slice(i + 1, close) : "";
      const href = end > 0 ? s.slice(close + 2, end).trim() : "";
      if (end > 0 && label && !label.includes("[") && LINK.test(href)) {
        flush();
        out.push({ type: "link", href, kids: inline(label, inBold, true) });
        i = end + 1;
        continue;
      }
    }
    if (!inLink && c === "h" && (i === 0 || /[\s(]/.test(s[i - 1]))) {
      const m = BARE.exec(s.slice(i, i + REACH));
      // One that runs past REACH would link to a cut-off address: text.
      const url = m && m[0].length < REACH ? bareEnd(m[0]) : "";
      if (url.length > 8 && LINK.test(url)) {
        flush();
        out.push({ type: "link", href: url, kids: [{ type: "text", text: url }] });
        i += url.length;
        continue;
      }
    }
    text += c;
    i++;
  }
  flush();
  return out;
}

const EXT = { target: "_blank", rel: "noopener noreferrer" };
// A quiet link out of the page, its ↗ after its words: one look for every
// link to a release's notes.
const outLink = (href, words) => h("a", { href, ...EXT }, h("span", words), icon("out", ""));

function ink(runs) {
  return runs.map((r) => {
    if (r.type === "code") return h("code", r.text);
    if (r.type === "bold") return h("b", ink(r.kids));
    if (r.type === "link") return h("a", { href: r.href, ...EXT }, ink(r.kids));
    return r.text;
  });
}

// A bullet that starts with bold words: they read as its lead (app.css
// li.lead). `runs`: a line's inline runs; for a full note's item, its
// first block's.
const leadsBold = (runs) => Array.isArray(runs) && !!runs[0] && runs[0].type === "bold";

// One block, its headings one level below `top` (h2 under a page's h1, h3
// under a release's own h2).
function draw(b, top) {
  const d = (x) => draw(x, top);
  if (b.type === "heading") return h(`h${Math.min(6, top + (b.level <= 2 ? 0 : 1))}.relh${b.level <= 2 ? "" : ".relsub"}`, ink(b.runs));
  if (b.type === "code") return h("pre.relcode", h("code", b.text));
  if (b.type === "rule") return h("hr.rule.relrule");
  if (b.type === "ul") return h("ul.relnotes.relfull", b.items.map((it) => h(it[0] && it[0].type === "para" && leadsBold(it[0].runs) ? "li.lead" : "li", it.map(d))));
  if (b.type === "ol") return h("ol.relnotes.relfull", b.items.map((it, k) => h("li", h("span.reln", b.marks[k]), it.map(d))));
  return h("p", ink(b.runs));
}

// Parsed notes by their text: the page draws them again on every redraw.
const PARSED = new Map();

// The notes, drawn: one block of the page; `top`: the level of their
// highest heading (2, or 3 under a release's version).
export function notesView(text, top = 2) {
  const key = String(text == null ? "" : text);
  let b = PARSED.get(key);
  if (!b) {
    if (PARSED.size >= 64) PARSED.clear();
    b = parseNotes(key);
    PARSED.set(key, b);
  }
  return h("div.relbody", b.map((x) => draw(x, top)));
}

// ---------------------------------------------------- the releases' notes

const BULLET = /^[-*•][ \t]+/;

// A line that is bold as a whole ("**Sentries**"): its words, else null.
function boldWhole(l) {
  const m = /^\*\*(.+)\*\*$/.exec(l);
  return m && !m[1].includes("**") ? m[1].trim() : null;
}

// The list's summary as blocks (blank lines between them): {type: "p",
// runs}; {type: "ul", items}, where a block's lines are bullets or several
// plain lines; and {type: "lead", runs, items}, a lead line before the
// bullets under it (a block's first line when bullets follow it, or it
// ends in ":"), or a line bold as a whole. Bold, code and https links as
// in the full notes.
export function summaryBlocks(text) {
  const blocks = String(text || "").replace(/\r/g, "").split(/\n\s*\n/).map((b) => b.split("\n").map((l) => l.trim()).filter(Boolean)).filter((b) => b.length);
  const item = (l) => inline(l.replace(BULLET, ""));
  return blocks.map((lines) => {
    const [first, ...more] = lines;
    if (BULLET.test(first)) return { type: "ul", items: lines.map(item) };
    const whole = boldWhole(first);
    if (!more.length) return whole == null ? { type: "p", runs: inline(first) } : { type: "lead", runs: inline(whole), items: [] };
    if (whole != null || /:$/.test(first) || more.some((l) => BULLET.test(l))) return { type: "lead", runs: inline(whole == null ? first : whole), items: more.map(item) };
    return { type: "ul", items: lines.map(item) };
  });
}

function drawSummary(b) {
  if (b.type === "p") return h("p", ink(b.runs));
  const list = b.items.length ? h("ul.relnotes", b.items.map((r) => h(leadsBold(r) ? "li.lead" : "li", ink(r)))) : null;
  if (b.type === "ul") return list;
  return list ? h("div.relgroup", h("p.rellead", ink(b.runs)), list) : h("p.rellead", ink(b.runs));
}

// The list's summary as written: a paragraph per line, a list where a
// block has several lines (or bullets), a lead line in bold over its
// bullets.
export function summaryOf(text) {
  return summaryBlocks(text).map(drawSummary);
}

// The longest headline: about two lines of a phone, one of a desktop.
const HEAD_MAX = 140;
// Where a sentence ends: . ! or ? before a space and a capital, a digit or
// a "$"; one bracket or quote may come between.
const STOP = /[.!?](?=[ \t]+["'(‘“]?[A-Z0-9$])/g;
// A word a stop doesn't end a sentence after ("e.g.", one letter).
const ABBR = /(?:^|[\s(])(?:e\.g|i\.e|etc|vs|approx|incl|no|nr|st|mr|mrs|ms|dr|[A-Za-z])$/i;
const even = (s, mark) => s.split(mark).length % 2 === 1;

// A release's headline from its summary, and the rest as a summary of its
// own: the first line, or that line's first sentence where more follow
// (they start the rest). None (head null) where the summary starts with a
// bullet, the line ends in ":" (a lead line over bullets) or it runs past
// HEAD_MAX.
export function headOf(summary) {
  const text = String(summary || "").replace(/\r/g, "").trim();
  const nl = text.indexOf("\n");
  const first = (nl < 0 ? text : text.slice(0, nl)).trim();
  const after = nl < 0 ? "" : text.slice(nl + 1);
  const none = { head: null, rest: text };
  if (!first || BULLET.test(first) || /:$/.test(first)) return none;
  const whole = boldWhole(first);
  const line = whole == null ? first : whole;
  // Only stops a headline can end at are looked at.
  let cut = -1;
  STOP.lastIndex = 0;
  for (let m = STOP.exec(line); m && m.index < HEAD_MAX && cut < 0; m = STOP.exec(line)) {
    const before = line.slice(0, m.index);
    if (before.length >= 16 && !ABBR.test(before) && even(before, "**") && even(before, "`")) cut = m.index + 1;
  }
  const head = cut > 0 && cut <= HEAD_MAX ? line.slice(0, cut) : line.length <= HEAD_MAX ? line : null;
  if (!head) return none;
  const more = line.slice(head.length).trim();
  return { head, rest: [more, after.trim()].filter(Boolean).join("\n\n") };
}

// What the page redraws on when GET /api/v1/releases comes back: each
// release's version, state and the length of its notes, not the notes.
export const releasesKey = (v) => (v && Array.isArray(v.releases)
  ? `${v.sequence}|${v.current}|${v.releases.map((r) => `${r.version}:${r.full}:${r.newer ? 1 : 0}:${(r.text || "").length}:${(r.why || "").length}`).join(",")}`
  : "none");

// GET /api/v1/releases, as app.js keeps it: the releases offered to this
// validator, newest first.
export const releaseList = (S) => (S.releases && Array.isArray(S.releases.releases) ? S.releases.releases : []);

// The releases from `top` down to, not including, `below`, newest first:
// those the validator marks newer than the one it runs (its `newer`), so
// a running release the list no longer names still gets every one; from
// a validator before it said so, by their place in the list, and only
// `top` when `below` isn't in it.
export function releasesBetween(S, top, below) {
  const list = releaseList(S);
  const i = list.findIndex((r) => r.version === top);
  if (i < 0) return [];
  if (list.some((r) => typeof r.newer === "boolean" && r.newer)) return list.slice(i).filter((r) => r.newer === true);
  const j = below == null ? -1 : list.findIndex((r) => r.version === below);
  return list.slice(i, j > i ? j : i + 1);
}

// `YYYY-MM-DD` as the page writes a day ("Thu 12 Nov", as Update does).
export const releaseDate = (d) => (/^\d{4}-\d{2}-\d{2}$/.test(d || "") ? dayDate(Math.floor(Date.parse(d) / 1000 / DAY)) : null);

// Why a release shows its summary instead of its full notes.
export function notesMissing(r) {
  if (r.full === "FAILED") return r.why ? `Couldn't get the full notes: ${r.why}.` : "Couldn't get the full notes.";
  if (r.full === "OFF") return "The full notes come only while Check for new releases is on (Settings › About).";
  if (r.full === "WAITING") return "The full notes come with the next check for new releases.";
  return null;
}

// One release's notes: the full notes the validator checked, else the
// list's summary and why, with the link to 6529.io unless the place shows
// it already (`link: false`). Counted as data, not the page's words.
export function releaseNotes(r, o = {}) {
  if (r.text) return h("div", { "data-words": "data" }, notesView(r.text, o.top || 2));
  const why = notesMissing(r);
  return h("div.relnotes-wrap", { "data-words": "data" }, summaryOf(r.summary),
    why ? h("p.cap", why) : null,
    r.notes_url && o.link !== false ? h("p.wnlink", outLink(r.notes_url, "Full release notes on 6529.io")) : null);
}

// The key this browser keeps a closed What's new under, for a page that
// can only look (the validator keeps it for one that can change things).
const CLOSED = "validator.whatsnew";

// The moment a release's lead names, "on Tuesday 1 December 00:00 UTC", as
// Unix seconds: that minute, or the end of the day where it names no time,
// in the first year from the release's own date. The lead is the summary's
// first paragraph (its headline, or the bold line that stands for one).
// Null where it names no date, or the release has none.
const MONTHS = ["january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november", "december"];
export function headlineMoment(r) {
  const lead = String((r && r.summary) || "").replace(/\r/g, "").trim().split(/\n\s*\n/)[0].replace(/\*\*/g, "").replace(/\s+/g, " ");
  const m = /\b(?:mon|tues|wednes|thurs|fri|satur|sun)day,? (\d{1,2}) (january|february|march|april|may|june|july|august|september|october|november|december)\b(?:,? (\d{1,2}):(\d{2}) UTC)?/i.exec(lead);
  if (!m || !/^\d{4}-\d{2}-\d{2}$/.test((r && r.date) || "")) return null;
  const from = Date.parse(r.date) / 1000;
  const at = (y) => Date.UTC(y, MONTHS.indexOf(m[2].toLowerCase()), Number(m[1]), m[3] != null ? Number(m[3]) : 24, m[4] != null ? Number(m[4]) : 0) / 1000;
  const y = new Date(from * 1000).getUTCFullYear();
  return at(y) >= from - DAY ? at(y) : at(y + 1);
}

// The What's new still to show on this page (UpdateView.whats_new), or
// null once it is closed here.
export function whatsNewDue(S) {
  const u = S.status && S.status.update;
  const w = u && u.whats_new;
  if (!w || !w.version || S.whatsNewClosed === w.version) return null;
  // A lead that names a moment says it in the future tense: past that
  // moment What's new leaves Today (1 Dec: "Waves move to the 6529
  // chain on Tuesday 1 December" still showed that evening). The notes
  // stay under Settings › About › Release notes.
  const r = releaseList(S).find((x) => x.version === w.version);
  const at = r ? headlineMoment(r) : null;
  const now = S.now ? S.now() : S.status && S.status.now_unix;
  if (at != null && now != null && now >= at) return null;
  // A page that can only look keeps a close in this browser.
  return !(S.session && S.session.admin) && store(CLOSED) === w.version ? null : w;
}

// A release's day after its name in a quiet line: " · Sat 14 Nov".
export function whenOf(r) {
  const d = r ? releaseDate(r.date) : null;
  return d ? h("span.wndate", h("span.wndot", " · "), d) : null;
}

// One release's notes as What's new draws them: its headline (the
// summary's first line or sentence, headOf), a heading of level `level`
// (plain words on a fold's summary, `inSummary`, where a screen reader
// would flatten a heading), and under it the rest; or the full notes where
// the validator holds them, less a first paragraph that only says the
// headline again, else one quiet line on why they are missing. The notes
// count as data, not the page's words.
function whatsNewParts(r, level, inSummary) {
  const { head, rest } = headOf(r.summary);
  let body;
  if (r.text) {
    const b = parseNotes(r.text);
    const said = (x) => String(x || "").replace(/\*\*/g, "").replace(/\s+/g, " ").trim();
    const again = b[0] && b[0].type === "para" && head && (said(b[0].text) === said(head) || said(b[0].text) === said(String(r.summary).split(/\n\s*\n/)[0]));
    body = h("div.relbody", (again ? b.slice(1) : b).map((x) => draw(x, level + 1)));
  } else {
    const parts = summaryOf(rest);
    body = parts.length ? h("div.relnotes-wrap", parts) : null;
  }
  const why = r.text ? null : notesMissing(r);
  return {
    head: head ? h(inSummary ? "span.wnhead" : `h${level}.wnhead`, { "data-words": "data" }, ink(inline(head))) : null,
    body: body ? h("div.wnbody", { "data-words": "data" }, body) : null,
    why: why ? h("p.cap.wnwhy", why) : null,
  };
}

// What's new in `version`, from `rels` (newest first, as the validator
// marks them): the newest release in full, its headline, its notes and a
// quiet link to its full notes on 6529.io (with `o.links`, more of the
// same look); the earlier ones fold under it, each its own fold that opens
// in place, one alone shown whole with the fold. One look for Today's What's
// new and Update's card; `o.key` keeps their folds apart across redraws.
export function whatsNewNotes(rels, version, o = {}) {
  const newest = rels.find((r) => r.version === version) || null;
  const earlier = rels.filter((r) => r !== newest);
  const key = o.key || "whatsnew";
  const top = newest ? whatsNewParts(newest, 2) : null;
  const links = [newest && newest.notes_url ? outLink(newest.notes_url, "Full release notes on 6529.io") : null, ...(o.links || []).map(([href, words]) => outLink(href, words))].filter(Boolean);
  return [
    top ? [top.head, top.body, top.why] : null,
    links.length ? h("p.wnlink", links) : null,
    earlier.length ? h("details.wnearlier", { "data-key": `${key}-earlier` },
      h("summary", tr("Earlier releases")),
      h("div.wnolds", earlier.map((r) => {
        const one = earlier.length === 1;
        const p = whatsNewParts(r, 3, !one);
        const kick = h("span.wnkick", r.version, whenOf(r));
        return one ? h("div.wnold", h("div.wnoldtop", kick, p.head), p.body, p.why)
          : h("details.wnold", { "data-key": `${key}-${r.version}` }, h("summary", h("span.wnoldtop", kick, p.head)), p.body, p.why);
      }))) : null,
  ];
}

// The updater's line that What's new says itself: it updated to the very
// release What's new is about. A release that went back or didn't install
// keeps its own line, in the warning look.
function autoFolded(S, w) {
  const l = autoLastDue(S);
  return l && w && l.outcome === "UPDATED" && l.to === w.version ? l : null;
}

// What's new, once after an update, until the holder closes it: a card on
// Today, its quiet line what's new in which release and when ("Updated to"
// where the updater's line would say the same), its one Close for both.
export function whatsNewCard(S, A) {
  const w = whatsNewDue(S);
  // Not before the list is read: its headline's date may have passed
  // (whatsNewDue), and the card would show for a moment, then go.
  if (!w || S.releases === undefined) return null;
  const list = releaseList(S);
  const rels = (w.releases || [w.version]).map((v) => list.find((r) => r.version === v)).filter(Boolean);
  const newest = rels.find((r) => r.version === w.version) || null;
  const auto = autoFolded(S, w);
  const admin = !!(S.session && S.session.admin);
  const close = () => {
    S.whatsNewClosed = w.version;
    if (auto) S.autoLastClosed = auto.at_unix;
    if (!admin) {
      store(CLOSED, w.version);
      if (auto) store(AUTO_CLOSED, String(auto.at_unix));
    }
    if (!A) return;
    A.rerender();
    if (!admin) return;
    A.control({ command: "whats_new_seen", version: w.version }, null);
    if (auto) A.control({ command: "auto_result_seen", at_unix: auto.at_unix }, null);
  };
  const title = tr`What's new in ${w.version}`;
  return h("section.card.mt20.whatsnew", { "aria-label": title, "data-auto": auto ? "UPDATED" : null },
    // After an automatic update, the day it updated, not the release's
    // date (review, rc.18: "Updated to rc.15 · Mon 9 Nov" for an update
    // made on the 14th).
    h("div.wnbar", h("p.wnkick", auto ? [`Updated to ${w.version}`, h("span.wndate", h("span.wndot", " · "), localDate(auto.at_unix))] : [title, whenOf(newest)]), closeButton(tr("Close What's new"), close)),
    newest ? null : h("p.small.dim.mt8", tr("Its notes aren't on this validator yet.")),
    whatsNewNotes(rels, w.version));
}

// The key this browser keeps a closed automatic update's line under, for a
// page that can only look, as What's new's.
const AUTO_CLOSED = "validator.autolast";

// The automatic update's last outcome still to show on this page
// (UpdateView.auto.last: the updater's one line), or null once closed.
export function autoLastDue(S) {
  const u = S.status && S.status.update;
  const l = u && u.auto && u.auto.last;
  if (!l || !l.line || l.at_unix == null || S.autoLastClosed === l.at_unix) return null;
  return !(S.session && S.session.admin) && store(AUTO_CLOSED) === String(l.at_unix) ? null : l;
}

// The updater's last outcome on Today, one plain line in a strip above What's
// new, until the holder closes it; none while What's new says "Updated to"
// the same release itself. Updated is a quiet note; a release that
// went back or didn't install looks like a warning, in the page's own
// warning look, and is never an alert: the alerts stay the node's.
export function autoLastCard(S, A) {
  const l = autoLastDue(S);
  if (!l || autoFolded(S, whatsNewDue(S))) return null;
  const warn = l.outcome === "ROLLED_BACK" || l.outcome === "FAILED";
  const close = () => {
    S.autoLastClosed = l.at_unix;
    if (!(S.session && S.session.admin)) store(AUTO_CLOSED, String(l.at_unix));
    if (!A) return;
    A.rerender();
    if (S.session && S.session.admin) A.control({ command: "auto_result_seen", at_unix: l.at_unix }, null);
  };
  return h(`section.card.tight.mt20.autolast${warn ? ".you" : ".dashed"}`, { "aria-label": tr("Automatic update"), "data-outcome": l.outcome },
    h("div.spread.wrapgap",
      h("p.small.quietline.m0", icon(warn ? "alert" : "checkc", warn ? "g you" : "g dim"), h("span", l.line)),
      closeButton(tr("Close the automatic update's note"), close)));
}

// Settings › About › Release notes, its words and body (pages.js draws
// the page): every release the list offers to this validator, newest
// first, this one marked. Read from the validator, so it works offline
// with what the validator checked last.
export function releasesParts(S, cur) {
  const list = releaseList(S);
  const check = !(S.status && S.status.update && S.status.update.check === false);
  let body;
  if (S.releases === undefined) body = h("p.small.dim", tr("Reading the release list…"));
  else if (S.releases === null) body = h("p.small.dim", tr("This validator didn't answer with its release list. This page asks again within a minute."));
  else if (!list.length) {
    body = h("p.small.dim", check ? tr`This validator holds no release list yet. It asks ${"6529.io"} for the signed list 15 to 75 seconds after it starts, then once an hour.`
      : tr("This validator holds no release list yet. The check for new releases is off, so it waits for another validator to pass one on."));
  } else {
    body = list.map((r, i) => h("details.card.mt12.foldcard.relcard", { open: i === 0 || r.version === cur ? true : null, "data-key": `rel-${r.version}` },
      h("summary", h("div.spread.wrapgap",
        h("span.relhead", h("h2.relver", r.version), r.version === cur ? h("span.tag", tr("This validator")) : null, r.severity ? h("span.tag.urgent", tr("Urgent")) : null),
        releaseDate(r.date) ? h("span.cap", releaseDate(r.date)) : null)),
      h("div.mt12", releaseNotes(r, { top: 3 }))));
  }
  const lede = cur ? `The releases 6529's signed list offers, newest first. This validator runs ${cur}.` : tr("The releases 6529's signed list offers to this validator, newest first.");
  return { lede, body };
}

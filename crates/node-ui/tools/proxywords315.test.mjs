// Proxy TDH's words: the pTDH row says "proxy TDH", never a word WORDS
// matches. Every string and template literal in the pTDH assets is read from
// the source, outside comments, and none of them may say those words; the
// only ones left are the code keys below, which no one reads.
// The Transactions group and its four actions read by their names; the
// four names a proxy goes by read word for word; and no address of the row
// says those words, the old one sent on to Grant proxy TDH. Of those
// literals, in each form a record's placeholders take, one alone says
// "given to": a rating's, "the REP for Art given to" an account.
//
//   node --test crates/node-ui/tools/proxywords315.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom } from "./dom.mjs";

installDom();
const T = await import("../assets/ptdh.js");
const R = await import("../assets/records.js");

const FILES = ["ptdh.js", "identity.js", "records.js", "rules.js", "sponsor.js", "cosign.js", "wallet-rules.js", "explorer.js", "idcontrol.js"];
// code keys: the side a list shows, a read's key and a storage key
const KEYS = new Set(["lent", "ptdh:lent", "validator.identity.lend"]);
// the names a proxy goes by, word for word, and the words they took over from
const NAMES = ["Grant proxy TDH", "Proxy TDH you granted", "Proxy TDH you hold", "End a proxy"];
const OLD_NAMES = /\b(given to you|take back|give back|taken back|given back|taking back|giving back|give proxy TDH|gave proxy TDH|given proxy TDH|giving proxy TDH|proxy TDH you gave|proxy TDH you give)\b/i;
// "given to", in each form a record's placeholders take (records.js
// pronounForms), so "given to {it}" is caught as well; proxy TDH is held
const GIVEN_TO = /\bgiven to\b/i;
// the one literal that says it: records.js ratingWords, of a rating's account
const RATING_GIVEN = [`records.js ${JSON.stringify(" given to ")}`];
// identity.js takes back a rating set to 0 in those words, never proxy TDH
const RATING_BACK = ["You take back the ", "Rating taken back.", "Your rating is being taken back.", "The rating wasn't taken back."];
const src = (file) => readFileSync(new URL(`../assets/${file}`, import.meta.url), "utf8");
const WORDS = /\b(lent|lend|lends|lending|lender|lenders|loan|loans)\b/i;
const OPENS_REGEX = /^$|^[(,=:[!&|?{};+\-*%<>~^]$/;
const KEYWORDS = new Set(["return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "else", "do", "yield", "await"]);

// The text of every string literal and every template literal's own text
// (the code inside ${...} read for its literals too), with its line.
function literals(src) {
  const out = [];
  const n = src.length;
  let i = 0, line = 1, prev = "", depth = 0;
  const stack = [];
  const quoted = (q) => {
    const at = line;
    let s = "";
    i++;
    while (i < n && src[i] !== q) {
      if (src[i] === "\\") { s += src[i] + src[i + 1]; i += 2; continue; }
      if (src[i] === "\n") line++;
      s += src[i++];
    }
    i++;
    out.push({ line: at, text: s });
  };
  // reads a template's text up to its end (false) or a ${ (true)
  const quasi = () => {
    const at = line;
    let s = "";
    while (i < n) {
      const c = src[i];
      if (c === "\\") { s += c + src[i + 1]; i += 2; continue; }
      if (c === "`") { i++; out.push({ line: at, text: s }); return false; }
      if (c === "$" && src[i + 1] === "{") { i += 2; out.push({ line: at, text: s }); return true; }
      if (c === "\n") line++;
      s += c;
      i++;
    }
    return false;
  };
  while (i < n) {
    const c = src[i];
    if (c === "\n") { line++; i++; continue; }
    if (c === "/" && src[i + 1] === "/") { while (i < n && src[i] !== "\n") i++; continue; }
    if (c === "/" && src[i + 1] === "*") {
      const e = src.indexOf("*/", i + 2);
      line += (src.slice(i, e).match(/\n/g) || []).length;
      i = e + 2;
      continue;
    }
    if (c === "\"" || c === "'") { quoted(c); prev = "a"; continue; }
    if (c === "`") { i++; if (quasi()) { stack.push(depth); depth = 0; } prev = "a"; continue; }
    if (/[A-Za-z_$0-9]/.test(c)) {
      let w = "";
      while (i < n && /[A-Za-z_$0-9]/.test(src[i])) w += src[i++];
      prev = KEYWORDS.has(w) ? "(" : "a";
      continue;
    }
    if (c === "/" && OPENS_REGEX.test(prev)) {
      i++;
      let cls = false;
      while (i < n) {
        const d = src[i];
        if (d === "\\") { i += 2; continue; }
        if (d === "[") cls = true;
        else if (d === "]") cls = false;
        else if (d === "/" && !cls) break;
        i++;
      }
      i++;
      while (i < n && /[a-z]/.test(src[i])) i++;
      prev = "a";
      continue;
    }
    if (c === "{") depth++;
    if (c === "}") {
      if (depth === 0 && stack.length) {
        i++;
        depth = stack.pop();
        if (quasi()) { stack.push(depth); depth = 0; }
        prev = "a";
        continue;
      }
      depth--;
    }
    if (!/\s/.test(c)) prev = c;
    i++;
  }
  return out;
}

const saying = (file) => literals(readFileSync(new URL(`../assets/${file}`, import.meta.url), "utf8"))
  .filter((l) => !KEYS.has(l.text) && WORDS.test(l.text))
  .map((l) => `${file}:${l.line} ${JSON.stringify(l.text)}`);

test("the reader finds the literals: strings, template text, the strings inside ${...}, not comments or regexes", () => {
  const src = "// a lent comment\nconst a = \"one\", b = /it's \"x\"/, c = `two ${d ? \"three\" : `four ${e}`} five`; /* six */\nreturn /'/.test(f) ? 'seven' : \"\";";
  assert.deepEqual(literals(src).map((l) => [l.line, l.text]),
    [[2, "one"], [2, "two "], [2, "three"], [2, "four "], [2, ""], [2, " five"], [3, "seven"], [3, ""]]);
});

test("no user-facing literal in the pTDH assets has a word in WORDS: proxy TDH, granted, the identity that granted it", () => {
  for (const f of FILES) assert.deepEqual(saying(f), [], f);
  // the code keys stay as they were
  for (const k of ["\"validator.identity.lend\"", "\"ptdh:lent\"", "\"lent\""]) assert.ok(src("ptdh.js").includes(k), k);
});

test("the granting side is the identity that granted it: never the giver or the grantor", () => {
  // an API path names its field (by-grantor), which no one reads
  const other = /\b(givers?|grantors?)\b/i;
  const api = /\/ptdh\//;
  for (const f of FILES) {
    const hits = literals(readFileSync(new URL(`../assets/${f}`, import.meta.url), "utf8"))
      .filter((l) => other.test(l.text) && !api.test(l.text)).map((l) => `${f}:${l.line} ${JSON.stringify(l.text)}`);
    assert.deepEqual(hits, [], f);
  }
  assert.ok(literals(src("ptdh.js")).some((l) => /\bthe identity that granted it\b/.test(l.text)));
});

test("the Transactions group is Proxy TDH, its four actions by their names", () => {
  const has = () => true;
  const g = T.txEntries({}, { identity: { principalId: "0x" + "a1".repeat(32) }, has });
  assert.equal(g.label, "Proxy TDH");
  assert.deepEqual(g.entries.map((e) => e.name), ["Grant proxy TDH", "End a proxy", "Change when a proxy ends", "Rate with proxy TDH"]);
  assert.equal(g.entries[0].line, "Someone votes or rates for you with part of your TDH until a date you choose. A wallet in your identity signs.");
  for (const e of g.entries) assert.doesNotMatch(`${e.name} ${e.line}`, WORDS, e.name);
});

test("the four names, word for word, and none of the words they took over from", () => {
  // Identity's proxy TDH section and its screens (ptdh.js) say all four;
  // Control and safety's short list (idcontrol.js) all but End a proxy
  for (const f of ["ptdh.js", "idcontrol.js"]) {
    const said = literals(src(f));
    for (const name of NAMES.filter((n) => f === "ptdh.js" || n !== "End a proxy")) assert.ok(said.some((l) => l.text === name), `${f}: ${name}`);
    assert.deepEqual(said.filter((l) => OLD_NAMES.test(l.text)).map((l) => `${f}:${l.line} ${JSON.stringify(l.text)}`), [], f);
  }
  // identity.js, with the proxy TDH screens' titles and ledes: none of
  // those words but a rating's own
  const id = literals(src("identity.js"));
  for (const t of RATING_BACK) assert.ok(id.some((l) => l.text === t), t);
  assert.deepEqual(id.filter((l) => OLD_NAMES.test(l.text) && !RATING_BACK.includes(l.text)).map((l) => `identity.js:${l.line} ${JSON.stringify(l.text)}`), []);
  // either side ends the same proxy: one name for both, done or not
  assert.deepEqual(T.PTDH_DONE.PTDH_GIVE_BACK, T.PTDH_DONE.PTDH_REVOKE);
  assert.equal(T.PTDH_LABEL.PTDH_GIVE_BACK, T.PTDH_LABEL.PTDH_REVOKE);
});

test("\"given to\" in one literal alone, a rating's: every literal, in each form its placeholders take", () => {
  const hits = FILES.flatMap((f) => literals(src(f)).filter((l) => R.pronounForms(l.text).some((s) => GIVEN_TO.test(s))).map((l) => ({ at: `${f}:${l.line}`, is: `${f} ${JSON.stringify(l.text)}` })));
  assert.deepEqual(hits.map((x) => x.is), RATING_GIVEN, hits.map((x) => `${x.at} ${x.is}`).join("; "));
  // the placeholders proxy TDH takes, held in a done record and holds in a
  // list of kinds: the signer's words, yours, and an allowance's list
  assert.deepEqual(R.pronounForms("with proxy TDH {it holds}"), ["with proxy TDH it holds", "with proxy TDH you hold", "with proxy TDH they hold"]);
  assert.deepEqual(R.pronounForms("with proxy TDH {it held}"), ["with proxy TDH it held", "with proxy TDH you held", "with proxy TDH they held"]);
});

test("no address of the pTDH row has a word in WORDS; the old one is sent on to Grant proxy TDH", () => {
  assert.equal(T.LEND_PATH, "/identity/tdh/proxy");
  for (const p of T.PTDH_PATHS) assert.doesNotMatch(p, WORDS, p);
  // the server serves the page at each (routes.rs PAGES), and at no path that says the words
  const routes = readFileSync(new URL("../src/routes.rs", import.meta.url), "utf8");
  const at = routes.indexOf("pub const PAGES");
  const pages = [...routes.slice(at, routes.indexOf("];", at)).matchAll(/"(\/[^"]*)"/g)].map((m) => m[1]);
  for (const p of T.PTDH_PATHS) assert.ok(pages.includes(p), p);
  assert.deepEqual(pages.filter((p) => WORDS.test(p)), []);
  // the old address answers with a redirect to the new one (routes.rs
  // MOVED_PAGES; its Rust test, a_moved_page_opens_at_its_new_path)
  assert.ok(routes.includes(`("/identity/tdh/lend", "${T.LEND_PATH}"),`));
});

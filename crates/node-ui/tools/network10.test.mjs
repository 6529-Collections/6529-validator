// rc.10: the Network page family within its 160 words (docs/ui-words.md),
// by saying things once and shorter, never by dropping what a holder needs:
// the time zone in this computer's own mark, the columns' meaning on
// demand, a key's days and share counted as rows of data as Network's
// validators are.
//
//   node --test crates/node-ui/tools/network10.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { installDom, textOf } from "./dom.mjs";

installDom();
const V = await import("../assets/views.js");

const HERE = dirname(fileURLToPath(import.meta.url));
const src = (f) => readFileSync(join(HERE, "..", "assets", f), "utf8");
const T = V.MAINNET_FIRST_DAY + 6;

test("a key's days on Keys are a row of data; a sentence in its place is read", () => {
  const row = V.daysLine([{ day: T - 1, st: "signed", root: null }, { day: T, st: "signed", root: null, today: true }], T - 1, T);
  assert.equal(row.getAttribute("data-words"), "data");
  assert.equal(textOf(row), "2 of the last 2 days signed");
  const none = V.daysLine([], T + 1, T);
  assert.equal(none.getAttribute("data-words"), null, "No signing days yet: a sentence");
  // the share, a figure, only where it is one
  assert.match(src("pages.js"), /h\("p\.small\.kwt", listed && !\(r\.mine && excluded\) \? \{ "data-words": "data" \} : \{\}, share\)/);
});

test("Network: the columns' meaning on demand, the reports' source said once, shorter lines", () => {
  const net = src("network.js");
  // rc.26: what "Not known here" and "On or before" mean, said there too
  assert.match(net, /howBox\(mem\.chain \? COLUMNS_HOW_CHAIN : COLUMNS_HOW, "certificate", "weight", tr\("What the columns mean"\)\)/);
  // rc.26: from the chain's roster a row can be a validator with no record here
  assert.match(net, /export const COLUMNS_HOW_CHAIN = "Weight is each validator's part of the counted TDH\. Not yet: off or joining\. Not known here: this computer has no record of that day or validator\. On or before: it may have signed earlier\.";/);
  assert.match(net, /export const COLUMNS_HOW = "Weight is each validator's part of the counted TDH\. Not yet: off or joining\. Not known here: this computer has no final certificate of the day\. On or before: it may have signed earlier\.";/);
  assert.doesNotMatch(net, /Counts of the \$\{plural/);
  // (rc.18: the countries named are a chart of their own, tested as the page
  // draws them: network96.test.mjs)
  assert.match(net, /"Validators with an identity prove which keys they run\. The others don't say\. "/);
  assert.match(net, /h\("p\.cap\.mt16", h\("a", \{ href: "\/settings#peers", "data-nav": "" \}, tr\("Add another validator's address"\)\), tr\(" only if Today asks for one\."\)\)/);
  assert.match(net, /"Validators and Ethereum servers can't see where it is\."/);
  // getting ready, on Network and Keys: Today says the rest
  assert.match(net, /h\("p\.cap\.mt8", tr\("The rest happens by itself\."\)\)/);
  assert.doesNotMatch(net, /carries on when it's on again/);
});

// rc.10, the RC10 list's answers over 40 words: Tor blocked, connecting,
// a network's sign-in page, and the app's grant step.
test("answers within 40 words: what a line under it already says, said once", () => {
  const w = { allFailed: true, bridges: false, reason: "TIMEOUT", attempts: [] };
  const O = { This: "This computer", this: "this computer" };
  // the trying is the now-line's ("Connecting to Tor: 7 min"); the lede
  // says when it signs again
  assert.equal(V.torBlockedLede(w, O), "Every connection to Tor timed out. It keeps trying.");
  assert.equal(V.torBlockedLede(w, O, { noTrying: true }), "Every connection to Tor timed out.");
  const views = src("views.js");
  assert.match(views, /const said = torBlockedLede\(w, O, \{ noTrying: true \}\);/);
  assert.match(views, /stage === "PEERS" \? `\$\{O\.This\} looks for validators with the history\.`/);
  assert.match(views, /"Open any web page in a browser to sign in\. Then it goes on by itself\."/);
  // the app's grant step: the button and what it does are the answer; a
  // wallet in another browser is the other way, after it
  const grant = src("grant.js");
  assert.match(grant, /h\("div\.mt24\.mb16\.browsersign", h\("div", \{ "data-answer": "" \}, h\("div\.btns", browserButton/);
  assert.match(grant, /signInRow\(S, A, entryPath\(variant, plan\), false, tr\("Wallet in another browser\?"\)\)/);
});

// rc.10: while this computer downloads the history, Network
// leaves the getting-ready card to Today and folds Validators by location.
test("Network while joining: Validators by location in a fold, no getting-ready card", () => {
  const net = src("network.js");
  // rc.26: of the list the page shows, the chain's roster where it is today's
  assert.match(net, /whereTheyRun\(S, A, O, list, \{ fold: noHistory \}\)/);
  assert.match(net, /o\.fold \? h\("details\.card\.foldcard\.mt32\.wherefold", \{ "data-key": "wherefold" \}, h\("summary", head\), body\)/);
  assert.doesNotMatch(net, /noHistory \? readyBrief\(/);
});

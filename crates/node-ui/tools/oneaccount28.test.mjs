// 0.31.7, the family pack (several accounts on one install): an install
// with one account must not change: its pages stay what the last release
// drew. Each page a one-account computer opens is drawn from
// one fixture (an account with this computer's key and another computer's,
// a day signed and final) and written out whole, tags, attributes and text;
// the result is compared with tools/golden/one-account-pages.txt, written
// once from the last release's head with this file (ONE_ACCOUNT_WRITE=1,
// ONE_ACCOUNT_SOURCE the commit; refused in CI). The same file runs there
// and here (oneaccount28b.test.mjs pins two more states the same way): with
// family.js (0.31.7) each page goes through its viewOf, which with one
// account is the status itself, and the top bar's family parts are none.
// The one change allowed, Keys' "Add another identity" link, is taken out of
// the drawing before the comparison, where it must be once, on Keys.
//
//   node --test crates/node-ui/tools/oneaccount28.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { createHash } from "node:crypto";
import { installDom } from "./dom.mjs";
import { DAY, ACCOUNT, KEY_ID, PUB, cert, rec, grant, outcome, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const N = await import("../assets/network.js");
const G = await import("../assets/grant.js");
// A release before 0.31.7 has no family.js: there each page is drawn from the status itself.
const F = await import("../assets/family.js").catch(() => null);

const T = V.MAINNET_FIRST_DAY + 20;
const NOW = T * DAY + 20 * 3600;
const OTHER = "0x" + "c1".repeat(32);
const OTHER_PUB = "0x" + "c2".repeat(44) + "b10f8947";
const GOLDEN = new URL("./golden/one-account-pages.txt", import.meta.url);
// The commit the golden was written from (release/0.31.5's head, b786abe15,
// and the family pack's recorders), and the file's SHA-256 as written there.
const PIN = { source: "54fd4a9d1", sha256: "c56e55feb01155858556dbdc06f51941b0f06b7e87c586fe8ec5126a9d282d26" };

// A tree written out whole: each element's tag, its attributes sorted, its
// children; text as it is. Handlers aren't attributes, so they don't show.
function written(n, depth = 0) {
  if (n == null || n === false) return "";
  if (Array.isArray(n)) return n.map((c) => written(c, depth)).join("");
  const pad = "  ".repeat(depth);
  if (n.tagName === undefined) return n.data !== undefined ? `${pad}${JSON.stringify(n.data)}\n` : "";
  const attrs = [...n.attrs.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([k, v]) => ` ${k}=${JSON.stringify(v)}`).join("");
  return `${pad}<${n.tagName.toLowerCase()}${attrs}>\n${n.childNodes.map((c) => written(c, depth + 1)).join("")}`;
}
// The pictures' own ids count up across drawings (shield.js "mt" and "wb",
// network.js "nsb"): written by their order on the page, in ids and their
// url(#…) references only, so a class such as mt16 stays as it is.
const view = (name, v) => {
  const seen = new Map();
  const text = `=== ${name}\n${written([v.banner, v.main].filter(Boolean))}--- top ${JSON.stringify(v.top || {})}\n`;
  return text.replace(/(id="|url\(#)(mt|wb|nsb)(\d+)/g, (_, at, p, n) => {
    if (!seen.has(p + n)) seen.set(p + n, `${p}#${seen.size + 1}`);
    return at + seen.get(p + n);
  });
};

// This computer signs for its account with its key; the account's other
// computer signs too. Two days held, the newest signed and final.
function fixture() {
  store.clear();
  const k = [outcome({ outcome: "SIGNED", inCert: true })];
  const cycles = [rec(T, "SIGNED", { computed: true, keys: k, cert: cert(T, { final: true }) }), rec(T - 1, "CERTIFIED", { computed: true, keys: k, cert: cert(T - 1, { final: true }) })];
  const st = status({ today: T, now: NOW, grantedFor: ACCOUNT, lastSigned: T, cycles });
  const g = grant({ version: 2, state: "EFFECTIVE", from: T - 15, keys: [[KEY_ID, 5000], [OTHER, 5000]] });
  g.pubkeys = [PUB, OTHER_PUB];
  const S = state(st, { grants: [g] });
  S.keys.account_keys = [{ key_id: OTHER, pubkey: OTHER_PUB, standing: "AUTHORIZED", counts_from_day: T - 15, listed_since_day: T - 15, listed_since_settled: true, days_from: T - 10, days_to: T, signed_days: [T - 3, T - 2, T - 1, T], place: null }];
  return S;
}

// Each page as app.js's route() draws it: with family.js through its
// viewOf, which with one account is the status itself: the path the page
// takes is pinned, not only the pages.
function pages() {
  const A = { ...actions(), rerender() {} };
  const out = [];
  const at = (path, f) => {
    const S = fixture();
    S.path = path;
    const V0 = F ? F.viewOf(S) : S;
    assert.equal(V0, S, `${path}: one account, no lens`);
    out.push(view(path, f(V0)));
  };
  at("/", (S) => V.today(S, A));
  for (const sub of ["", "replace", "stop", "add"]) at(`/keys${sub ? `/${sub}` : ""}`, (S) => P.keys(S, A, sub));
  at("/history", (S) => P.history(S, A));
  at("/network", (S) => N.network(S, A));
  at("/settings", (S) => P.settings(S, A, ""));
  at("/leave", (S) => P.leave(S, A, ""));
  at("/grant", (S) => G.grantPage(S, A));
  return out.join("\n");
}

// The one change 0.31.7 makes to these pages: Keys' "Add another identity"
// link (family.js addLink), an element of its own with its children.
function withoutAddLink(text) {
  const lines = text.split("\n");
  const out = [];
  const taken = [];
  for (let i = 0; i < lines.length; i++) {
    const m = /^( *)<p class="[^"]*\baddacct\b[^"]*">$/.exec(lines[i]);
    if (!m) { out.push(lines[i]); continue; }
    const pad = m[1].length;
    let j = i + 1;
    while (j < lines.length && lines[j].length - lines[j].trimStart().length > pad) j++;
    // The block with the three lines before it (the card above's last link,
    // "Stop a lost computer's key"), so its place shows too.
    taken.push(lines.slice(i - 3, j).join("\n"));
    i = j - 1;
  }
  return { text: out.join("\n"), taken };
}

// The one block 0.31.7 adds, word for word, with the three lines before it
// (the end of the card above, "Stop a lost computer's key"): its words and
// its place on Keys.
const ADD_LINK = [
  '            "Stop a lost computer\'s key "',
  '            <svg aria-hidden="true" class="g" focusable="false" viewBox="0 0 24 24">',
  '              <path d="M5 12h13M13 6.5l5.5 5.5-5.5 5.5" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="2">',
  '        <p class="small mt16 addacct">',
  '          <a data-nav="" href="/keys/add-account">',
  '            "Add another identity "',
  '            <svg aria-hidden="true" class="g" focusable="false" viewBox="0 0 24 24">',
  '              <path d="M5 12h13M13 6.5l5.5 5.5-5.5 5.5" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="2">',
].join("\n");

// The one line the shorter day card changes on these pages: Today's line
// on your node's signature (views.js DAY_CARD.signedHere).
const SIGNED_WAS = '            "This computer signed it for your identity."';
const SIGNED_IS = '            "Your node signed."';
const asReleased = (text) => text.split("\n").map((l) => (l === SIGNED_IS ? SIGNED_WAS : l)).join("\n");

const SOURCE = "# source: ";

test("a one-account install draws what the last release drew", () => {
  const drawn = pages();
  const again = pages();
  if (again !== drawn) {
    const a = drawn.split("\n"), b = again.split("\n");
    const i = a.findIndex((l, j) => l !== b[j]);
    assert.fail(`two drawings of the fixture differ at line ${i + 1}:\n- ${a[i]}\n+ ${b[i]}\n${a.slice(Math.max(0, i - 8), i).join("\n")}`);
  }
  if (process.env.ONE_ACCOUNT_WRITE) {
    assert.ok(!process.env.CI && !process.env.GITHUB_ACTIONS, "ONE_ACCOUNT_WRITE is set in CI: the golden is written by hand from a release head");
    assert.ok(process.env.ONE_ACCOUNT_SOURCE, "ONE_ACCOUNT_SOURCE: the commit it is written from");
    mkdirSync(new URL("./golden/", import.meta.url), { recursive: true });
    writeFileSync(GOLDEN, `${SOURCE}${process.env.ONE_ACCOUNT_SOURCE}\n${drawn}`);
    return;
  }
  const file = readFileSync(GOLDEN, "utf8").replace(/\r\n/g, "\n");
  const [first, ...rest] = file.split("\n");
  assert.ok(first.startsWith(`${SOURCE}${PIN.source}:`), `written from ${PIN.source}: ${first}`);
  assert.equal(createHash("sha256").update(file).digest("hex"), PIN.sha256, "the file written from the pin, not one written again");
  const held = rest.join("\n");
  assert.equal(drawn.split("\n").filter((l) => l === SIGNED_IS).length, 1, "your node's line once");
  const { text, taken } = withoutAddLink(asReleased(drawn));
  assert.equal(withoutAddLink(held).taken.length, 0, "the release's drawing has no Add another identity link");
  if (F) {
    // 0.31.7: the link once, on Keys.
    assert.equal(taken.length, 1, `the link once: ${taken.length}`);
    assert.equal(taken[0], ADD_LINK, "the link's words and its place, word for word");
    const page = drawn.split("\n=== ").find((p) => p.includes("addacct"));
    assert.ok(page.startsWith("/keys\n"), "on Keys");
    // The top bar's family parts (app.js topbar): no account switch, the
    // pill Today's own, no "this page shows" note.
    const S = fixture();
    const A = { ...actions(), rerender() {} };
    assert.equal(F.accountSwitch(S, { open: false, toggle() {}, choose() {} }), null, "no switch");
    assert.equal(F.familyTops(S, A), null, "the pill Today's own");
    assert.equal(F.allNote(F.viewOf(S)), null, "no note");
  }
  if (held !== text) {
    const a = held.split("\n"), b = text.split("\n");
    const i = a.findIndex((l, j) => l !== b[j]);
    assert.fail(`the one-account pages changed from the last release's at line ${i + 1}:\n- ${a[i]}\n+ ${b[i]}`);
  }
});

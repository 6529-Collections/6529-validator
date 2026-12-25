// 0.31.7, the family pack: a one-account install's pages in two more states
//, beside oneaccount28.test.mjs's signed and final:
// a Replace on its way (the key in force still signing, the new key
// authorized from tomorrow) and a key before its authorization. Each page
// is written out whole and compared with tools/golden/one-account-pages-2.txt,
// written once from the last release's head with this file
// (ONE_ACCOUNT_WRITE=1, ONE_ACCOUNT_SOURCE the commit; refused in CI). The
// same file runs there and here: with family.js (0.31.7) each page goes
// through its viewOf, which with one account is the status itself. The one
// change allowed, Keys' "Add another identity" link, is taken out of the
// drawing before the comparison, where it must be once on an authorized
// install's Keys and nowhere else.
//
//   node --test crates/node-ui/tools/oneaccount28b.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { installDom } from "./dom.mjs";
import { DAY, ACCOUNT, KEY_ID, PUB, cert, rec, grant, outcome, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const G = await import("../assets/grant.js");
// A release before 0.31.7 has no family.js: there each page is drawn from the status itself.
const F = await import("../assets/family.js").catch(() => null);

const T = V.MAINNET_FIRST_DAY + 20;
const NOW = T * DAY + 20 * 3600;
const NEW_ID = "0x" + "d4".repeat(32);
const NEW_PUB = "0x" + "d5".repeat(44) + "4e7a51c3";
const GOLDEN = new URL("./golden/one-account-pages-2.txt", import.meta.url);
// The commit the golden was written from (release/0.31.5's head, b786abe15,
// and the family pack's recorders), and the file's SHA-256 as written there.
const PIN = { source: "54fd4a9d1", sha256: "b51f0fb13b02a6b889b1fd32f554eabdbaa2a868547d4111a018339148b755b8" };

// A tree written out whole, as oneaccount28.test.mjs writes it.
function written(n, depth = 0) {
  if (n == null || n === false) return "";
  if (Array.isArray(n)) return n.map((c) => written(c, depth)).join("");
  const pad = "  ".repeat(depth);
  if (n.tagName === undefined) return n.data !== undefined ? `${pad}${JSON.stringify(n.data)}\n` : "";
  const attrs = [...n.attrs.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([k, v]) => ` ${k}=${JSON.stringify(v)}`).join("");
  return `${pad}<${n.tagName.toLowerCase()}${attrs}>\n${n.childNodes.map((c) => written(c, depth + 1)).join("")}`;
}
// The pictures' ids renumbered by their order, in ids and their url(#…)
// references only, so a class such as mt16 stays as it is.
const view = (name, v) => {
  const seen = new Map();
  const text = `=== ${name}\n${written([v.banner, v.main].filter(Boolean))}--- top ${JSON.stringify(v.top || {})}\n`;
  return text.replace(/(id="|url\(#)(mt|wb|nsb)(\d+)/g, (_, at, p, n) => {
    if (!seen.has(p + n)) seen.set(p + n, `${p}#${seen.size + 1}`);
    return at + seen.get(p + n);
  });
};

// A Replace on its way: this computer's key in force signed today; the new
// key, made here, is in the account's authorization #3 from tomorrow.
function replacing() {
  store.clear();
  const k = [outcome({ outcome: "SIGNED", inCert: true })];
  const cycles = [rec(T, "SIGNED", { computed: true, keys: k, cert: cert(T, { final: true }) }), rec(T - 1, "CERTIFIED", { computed: true, keys: k, cert: cert(T - 1, { final: true }) })];
  const st = status({ today: T, now: NOW, grantedFor: ACCOUNT, lastSigned: T, cycles });
  st.keys.push({ key: { key_id: NEW_ID, pubkey: NEW_PUB, account: ACCOUNT, label: "Mac mini", created_unix: NOW - 3600 }, granted_for: null, share: null, weight: null, excluded_until: null, last_signed_day: null, streak_days: 0, locked: false, standing: "AUTHORIZED_LATER", counts_from_day: T + 1 });
  const now = grant({ version: 2, state: "EFFECTIVE", from: T - 15, keys: [[KEY_ID, 10000]] });
  now.pubkeys = [PUB];
  const next = grant({ version: 3, state: "SUBMITTED", from: T + 1, keys: [[NEW_ID, 10000]] });
  next.grant_hash = "0x" + "cd".repeat(32);
  next.pubkeys = [NEW_PUB];
  return state(st, { grants: [next, now] });
}

// Before its authorization: this computer's key, which no grant lists yet.
function unauthorized() {
  store.clear();
  const st = status({ today: T, now: NOW, cycles: [rec(T, "OPEN"), rec(T - 1, "CERTIFIED", { computed: true, cert: cert(T - 1, { final: true }) })] });
  return state(st, { grants: [] });
}

// Each page as app.js's route() draws it.
function pages() {
  const A = { ...actions(), rerender() {} };
  const out = [];
  for (const [name, fixture] of [["replacing", replacing], ["unauthorized", unauthorized]]) {
    const at = (path, f) => {
      const S = fixture();
      S.path = path;
      const V0 = F ? F.viewOf(S) : S;
      assert.equal(V0, S, `${name} ${path}: one account, no lens`);
      out.push(view(`${name} ${path}`, f(V0)));
    };
    at("/", (S) => V.today(S, A));
    for (const sub of ["", "replace", "add"]) at(`/keys${sub ? `/${sub}` : ""}`, (S) => P.keys(S, A, sub));
    at("/history", (S) => P.history(S, A));
    at("/grant", (S) => G.grantPage(S, A));
  }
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

// The lines written shorter since that release, each as it is now and as
// the release drew it: Today's line on your node's signature (views.js
// DAY_CARD.signedHere), and Authorize's gloss and its line on which wallet
// (grant.js purposeHow, `which`).
const SHORTER = new Map([
  ["Your node signed.", "This computer signed it for your identity."],
  ["“These keys” are the keys listed under it in your wallet, here only this computer's. “TDH roots” are the daily results. “This account” is your identity, or this wallet if it has none.",
    "“These keys” are the keys listed under it in your wallet, here only this computer's. “TDH roots” are the daily results, each packed into one short code. “This account” is your identity, or this wallet alone if it's in no identity. Signing allows nothing beyond the sentence."],
  ["Use any wallet in the identity that holds your TDH. No identity? Use the one with the most TDH.",
    "Use any of the wallets in the identity that holds your TDH. No identity? Use the wallet with the most TDH."],
]);
const asReleased = (text) => text.split("\n").map((l) => {
  const m = /^( *)"(.*)"$/.exec(l);
  return m && SHORTER.has(m[2]) ? `${m[1]}"${SHORTER.get(m[2])}"` : l;
}).join("\n");

const SOURCE = "# source: ";

test("a one-account install mid-Replace and before its authorization draws what the last release drew", () => {
  const drawn = pages();
  assert.equal(pages(), drawn, "two drawings of the fixtures differ");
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
  for (const now of SHORTER.keys()) assert.ok(drawn.includes(`"${now}"`), `drawn: ${now}`);
  const { text, taken } = withoutAddLink(asReleased(drawn));
  // The release drew no such link; 0.31.7 draws it once, on the authorized
  // install's Keys only.
  assert.equal(withoutAddLink(held).taken.length, 0, "the release's drawing has no Add another identity link");
  if (F) {
    assert.equal(taken.length, 1, `the link once: ${taken.length}`);
    assert.equal(taken[0], ADD_LINK, "the link's words and its place, word for word");
    const at = drawn.split("\n=== ").findIndex((p) => p.includes("addacct"));
    assert.ok(drawn.split("\n=== ")[at].startsWith("replacing /keys\n"), "on the authorized install's Keys");
  }
  if (held !== text) {
    const a = held.split("\n"), b = text.split("\n");
    const i = a.findIndex((l, j) => l !== b[j]);
    assert.fail(`the one-account pages changed from the last release's at line ${i + 1}:\n- ${a[i]}\n+ ${b[i]}\n${a.slice(Math.max(0, i - 6), i).join("\n")}`);
  }
});

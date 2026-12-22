// rc.6, from a test of rc.5 on a Windows PC: the app's window
// has no wallet, so its Authorize step leads with "Sign in your browser"
// and lists every other way at once; a browser keeps its wallets first,
// with the other ways beside them; the Authorize step moves on by itself
// once the node has an authorization signed elsewhere; and nothing says
// "Nothing to do." while signing is paused.
//
//   node --test crates/node-ui/tools/appsign.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, KEY_ID, cert, outcome, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const U = await import("../assets/setup.js");
const G = await import("../assets/grant.js");
const src = (f) => readFileSync(new URL(`../assets/${f}`, import.meta.url), "utf8");

const D1 = V.MAINNET_FIRST_DAY;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
// The links the page asks the node for, and the answers it gets.
const asked = [];
globalThis.fetch = async (path, o = {}) => {
  asked.push([path, o.body ? JSON.parse(o.body) : null]);
  const next = o.body ? JSON.parse(o.body).next : null;
  return { ok: true, status: 200, json: async () => ({ url: `http://127.0.0.1:6529/login?token=${"ab".repeat(32)}${next ? `&next=${next}` : ""}` }) };
};
const settle = () => new Promise((r) => setImmediate(r));

// Release night: the key is made, no wallet has authorized it.
function setup(o = {}) {
  store.clear();
  const st = status({ today: D1 - 1, now: (D1 - 1) * DAY + 20 * 3600, history: "NONE", cycles: [rec(D1 - 1, "OPEN")], pending: ["GRANT"] });
  const S = state(st, { setup: undefined });
  S.session.app = !!o.app;
  S.gf = { phase: "connect" };
  S.path = "/setup/authorize";
  return S;
}

test("the app's window leads with Sign in your browser, never a wallet search", async () => {
  asked.length = 0;
  const S = setup({ app: true });
  const A = actions();
  let rerenders = 0;
  A.rerender = () => { rerenders++; };
  // the first draw asks the node for a link that opens this step
  U.authorize(S, A);
  await settle();
  assert.deepEqual(asked.map(([p, b]) => [p, b && b.next]), [["/api/v1/session/login-url", "/setup/authorize"]]);
  assert.ok(rerenders > 0, "drawn again once the link is here");
  const v = U.authorize(S, A);
  const t = words(v);
  assert.doesNotMatch(t, /No wallet found|Wallets in this browser|Your wallet M/);
  // one primary action: a link to the default browser, made ahead
  const prim = [...all(v.main, "a"), ...all(v.main, "button")].filter((b) => b.classList.contains("btn-primary"));
  assert.deepEqual(prim.map(textOf), ["Sign in your browser"]);
  assert.equal(prim[0].getAttribute("target"), "_blank");
  assert.equal(prim[0].getAttribute("data-nav"), null, "the page's router leaves it to the window");
  assert.match(prim[0].getAttribute("href"), /^http:\/\/127\.0\.0\.1:6529\/login\?token=[0-9a-f]{64}&next=\/setup\/authorize$/);
  // B131: the default browser may not be the one with the wallet: the
  // step's sign-in link with its Copy under the button, said once
  assert.match(t, /Sign in your browser Sign with your phone's wallet This step opens in your default browser\. Wallet in another browser\? Link for this computer Link for another device Each link is private and works once, within 5 minutes\./);
  assert.equal(asked[0][1].local, true, "a link for this computer only");
  assert.doesNotMatch(t, /where your wallet is/);
  // every other way at once, one line each, the terminal folded
  const ways = all(v.main, "ul.ways4")[0];
  const items = all(ways, "li").filter((li) => li.parentNode === ways).map(textOf);
  assert.equal(items.length, 4, "another browser is the address under the button");
  assert.match(items[0], /^A hardware wallet. Through MetaMask or Rabby in your browser./);
  assert.match(items[1], /^Sign somewhere else and paste the signature Skip this unless you already use a signing tool\./);
  assert.match(items[2], /^A terminal The terminal commands are in Settings, under Advanced/);
  // 14 Nov: another computer's way is one of the ways, in their card
  assert.match(items[3], /^Another computer that runs the validator Paste the address of a wallet in your identity below\./);
  const folds = all(ways, "details.ways");
  assert.deepEqual(folds.map((d) => d.getAttribute("open")), [null, null, null], "the device form, the terminal and another computer start folded");
  // nothing on the side waits for a wallet to connect here
  assert.doesNotMatch(textOf(all(v.main, "aside")[0]), /Not connected yet/);
});

test("pressing it opens the browser, says to finish there, and makes the next link", async () => {
  asked.length = 0;
  const S = setup({ app: true });
  const A = actions();
  U.authorize(S, A);
  await settle();
  const v = U.authorize(S, A);
  const link = all(v.main, "a").find((a) => textOf(a) === "Sign in your browser");
  const first = link.getAttribute("href");
  let prevented = false;
  for (const f of link.listeners.click) f({ preventDefault() { prevented = true; } });
  assert.equal(prevented, false, "the window opens the link: the press goes through");
  await settle();
  const after = U.authorize(S, A);
  assert.match(words(after), /Finish in your browser\. This window moves on once you've signed\./);
  const again = all(after.main, "a").find((a) => textOf(a) === "Sign in your browser");
  assert.equal(asked.length, 2, "a link works once, so a second one is made");
  assert.equal(again.getAttribute("target"), "_blank");
  assert.ok(first, again.getAttribute("href"));
});

test("before the link is made, the press waits for it", () => {
  const S = setup({ app: true });
  S.signLink = { next: "/setup/authorize", url: null, at: Date.now() / 1000, busy: true };
  const A = actions();
  const v = U.authorize(S, A);
  const link = all(v.main, "a").find((a) => textOf(a) === "Sign in your browser");
  assert.equal(link.getAttribute("aria-disabled"), "true");
  let prevented = false;
  for (const f of link.listeners.click) f({ preventDefault() { prevented = true; } });
  assert.ok(prevented);
  assert.match(A.calls.find((c) => c[0] === "flash")[1], /Press again/);
});

test("a browser keeps connecting its wallet first, with every other way beside it", () => {
  const S = setup();
  const v = U.authorize(S, actions());
  const t = words(v);
  // this DOM announces no wallet: in a browser that is true, and said,
  // with the way to the browser that has one as its card (UI-04)
  assert.match(t, /No wallet in this browser Open this step where your wallet is, with a one-time link\. Link for this computer Link for another device Each link is private and works once, within 5 minutes\./);
  assert.doesNotMatch(t, /Sign in your browser/);
  const ways = all(v.main, "ul.ways4")[0];
  assert.equal(all(ways, "li").filter((li) => li.parentNode === ways).length, 4);
  assert.match(textOf(ways), /A hardware wallet\. Through MetaMask or Rabby\./);
  // no way is hidden behind a button any more
  assert.ok(!all(v.main, "button").some((b) => /Other ways to sign|Elsewhere/.test(textOf(b))));
  assert.ok(t.indexOf("No wallet in this browser") < t.indexOf("Other ways to sign"), "the wallets first");
  // no empty account card beside a browser with no wallet (UI-04)
  assert.doesNotMatch(textOf(all(v.main, "aside")[0]), /Not connected yet/);
});

test("the browser's copy link opens the same step in the other browser", async () => {
  asked.length = 0;
  const S = setup();
  const A = actions();
  const v = U.authorize(S, A);
  const copy = all(v.main, "button").find((b) => textOf(b) === "Link for this computer");
  copy.click();
  await settle();
  assert.deepEqual(asked.map(([, b]) => b && [b.next, b.local]), [["/setup/authorize", true]], "made on the press, for this computer");
});

test("on Keys the app opens the page where the change is chosen", async () => {
  asked.length = 0;
  store.clear();
  const st = status({ today: D1 + 12, grantedFor: ACCOUNT, cycles: [rec(D1 + 12, "OPEN")] });
  const S = state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  S.session.app = true;
  S.grantPlan = { variant: "add", keys: [[KEY_ID, 10000]], account: ACCOUNT };
  S.gf = { phase: "connect" };
  G.grantPage(S, actions());
  await settle();
  const v = G.grantPage(S, actions());
  const link = all(v.main, "a").find((a) => textOf(a) === "Sign in your browser");
  assert.match(link.getAttribute("href"), /&next=\/keys\/add$/);
  assert.match(words(v), /Keys opens in your default browser\. Make the same change there and sign\./);
  assert.doesNotMatch(words(v), /No wallet found/);
  assert.equal(G.entryPath("revoke"), "/keys/stop");
  assert.equal(G.entryPath("setup"), "/setup/authorize");
});

test("the app's window says where the message for a signing tool was saved", () => {
  const S = setup({ app: true });
  S.gf.x = { account: ACCOUNT, sig: "", err: null, typed: { message: {} }, digest: "0x" + "11".repeat(32) };
  assert.match(words(U.authorize(S, actions())), /Saved to your Downloads folder as grant\.json\./);
  const B = setup();
  B.gf.x = { account: ACCOUNT, sig: "", err: null, typed: { message: {} }, digest: "0x" + "11".repeat(32) };
  assert.match(words(U.authorize(B, actions())), /Saved as grant\.json\./);
});

// -------------------------------------------------------------- the step follows the node
test("the Authorize step moves on once the status shows an authorization signed elsewhere", () => {
  const S = setup({ app: true });
  // the step opens: the key isn't authorized; nothing to follow yet
  assert.equal(U.signedElsewhere(S), false);
  assert.equal(U.signedElsewhere(S), false, "the same status again");
  // the browser signs; the node's next status lists the key
  S.status = { ...S.status, setup_pending: [] };
  S.status.keys = [{ ...S.status.keys[0], granted_for: ACCOUNT }];
  S.keys = { keys: S.status.keys, grants: [grant({ from: D1 })] };
  assert.equal(U.signedElsewhere(S), true);
});

test("a step opened on an authorized key waits for a newer authorization", () => {
  const S = setup();
  S.status.setup_pending = [];
  S.status.keys[0].granted_for = ACCOUNT;
  S.keys = { keys: S.status.keys, grants: [grant({ from: D1 })] };
  assert.equal(U.signedElsewhere(S), false);
  assert.equal(U.signedElsewhere(S), false);
  S.keys = { keys: S.status.keys, grants: [{ ...grant({ from: D1 + 1, version: 2 }), grant_hash: "0x" + "cd".repeat(32) }] };
  assert.equal(U.signedElsewhere(S), true);
});

// rc.10, a tester: Keys › Add a computer signed on the laptop listed this
// computer's key from tomorrow; the desktop's page, opened or reloaded on
// the Authorize step after the node held it, kept asking to authorize.
test("a key an authorization counts, today or from a later day, never stays on Authorize", () => {
  for (const standing of ["AUTHORIZED_LATER", "AUTHORIZED"]) {
    const S = setup();
    S.status.setup_pending = [];
    S.status.keys[0].standing = standing;
    S.keys = { keys: S.status.keys, grants: [grant({ from: D1 + 1 })] };
    assert.equal(U.signedElsewhere(S), true, `${standing}: moves on at once`);
  }
  // a key the newest authorization doesn't count: Sign again stays
  const N = setup();
  N.status.setup_pending = [];
  N.status.keys[0].standing = "NOT_COUNTED";
  N.keys = { keys: N.status.keys, grants: [grant({ from: D1 })] };
  assert.equal(U.signedElsewhere(N), false);
  assert.equal(U.signedElsewhere(N), false, "waits for a newer one");
  // this page's own wallet signing: its own flow
  const W = setup();
  W.gf.phase = "signing";
  W.status.setup_pending = [];
  W.status.keys[0].standing = "AUTHORIZED_LATER";
  assert.equal(U.signedElsewhere(W), false);
});

test("this page's own signature goes on through its own flow", () => {
  for (const phase of ["signing", "done"]) {
    const S = setup();
    assert.equal(U.signedElsewhere(S), false);
    S.gf.phase = phase;
    S.status.setup_pending = [];
    S.status.keys[0].granted_for = ACCOUNT;
    assert.equal(U.signedElsewhere(S), false, phase);
  }
});

test("app.js reads the node on every look and follows it to You're a validator", () => {
  const app = src("app.js");
  // after every status read, before drawing
  assert.match(app, /if \(jobs\.length\) await Promise\.allSettled\(jobs\);\n  if \(await follow\(\)\) return;\n  render\(\);/);
  assert.match(app, /if \(following \|\| S\.path !== "\/setup\/authorize" \|\| !signedElsewhere\(S\)\) return false;/);
  assert.match(app, /go\("\/setup\/done", true\);/);
  // each visit notes what the node holds then
  assert.match(app, /if \(S\.path === "\/setup\/authorize"\) S\.authAtOpen = undefined;/);
  // a page that comes back into view reads the node at once
  assert.match(app, /document\.addEventListener\("visibilitychange", wake\);/);
  assert.match(app, /window\.addEventListener\("focus", wake\);/);
});

// -------------------------------------------------------------- paused
const update = (o = {}) => ({ state: "CURRENT", check: true, current: "0.1.0-rc.5", listed: true, latest: "0.1.0-rc.5", newer: false, download_url: "https://6529.io/validator", files: [], deadline_unix: null, unsafe_reason: null, ...o });
// Authorized on release night, as one holder was: paused on Sun 1 Nov.
function authorizedNight(paused, o = {}) {
  store.clear();
  const T = D1 + 12;
  const st = status({ today: T, history: "NETWORK_AGREED", peers: 8, now: T * DAY + 15 * 3600, cycles: [rec(T, "OPEN", { waiting: "WAITING_HISTORY" })], alerts: o.alerts });
  st.keys[0].standing = "AUTHORIZED_LATER";
  st.keys[0].counts_from_day = T + 1;
  st.signing_paused = paused;
  st.paused_unix = paused ? T * DAY + 9 * 3600 : null;
  st.update = o.update || update();
  return state(st, { grants: [grant({ from: T + 1 })], recent: [] });
}

test("holderStep: the one rule, an urgent release, a due one, an alert, then paused", () => {
  assert.equal(V.holderStep(authorizedNight(false)), null);
  assert.equal(V.holderStep(authorizedNight(true)), "paused");
  assert.equal(V.holderStep(authorizedNight(true, { update: update({ state: "URGENT", newer: true, latest: "0.1.1" }) })), "urgent");
  const alert = { code: "CLOCK", level: "AL2", cycle_day: D1 + 12, message: "off", raised_unix: 0, acknowledged: false };
  assert.equal(V.holderStep(authorizedNight(true, { alerts: [alert] })), "alert");
  // paused isn't counted in the top bar: it says Paused, and the step is Resume
  assert.equal(P.needsYou(authorizedNight(true).status.alerts), 0);
});

test("You're a validator says signing is paused, with Resume as its one action", () => {
  const A = actions();
  const v = U.peak(authorizedNight(true), A);
  const t = words(v);
  assert.doesNotMatch(t, /Nothing to do/);
  assert.match(t, /You're a validator\. Signing is paused\. This computer signs nothing until you resume\./);
  // no day for a first signature while paused
  assert.doesNotMatch(t, /first signature|Its first signature|signs from/i);
  const prim = [...all(v.main, "a"), ...all(v.main, "button")].filter((b) => b.classList.contains("btn-primary"));
  assert.deepEqual(prim.map(textOf), ["Resume"]);
  prim[0].click();
  assert.deepEqual(A.calls.find((c) => c[0] === "control")[1], { command: "resume_signing" });
  // Today stays a way on, quietly
  assert.ok(all(v.main, "a").some((a) => textOf(a) === "Go to Today" && a.classList.contains("btn-quiet")));
  // not paused: as before
  const calm = words(U.peak(authorizedNight(false), actions()));
  assert.match(calm, /Go to Today Nothing to do\./);
});

test("Today says paused with Resume, and never Nothing to do", () => {
  const v = V.today(authorizedNight(true), actions());
  const t = words(v);
  assert.doesNotMatch(t, /Nothing to do/);
  assert.match(t, /Signing is paused\./);
  assert.equal(all(v.main, "button").filter((b) => textOf(b) === "Resume").length, 1);
  assert.equal(v.top.status, "paused");
});

test("Today paused after today's signature: today counts, and Resume shows once, in the action slot", () => {
  store.clear();
  const T = D1 + 13;
  const signed = rec(T, "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: T * DAY + 900 })], cert: cert(T, { acc: 5, signed: 5 }) });
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 15 * 3600, cycles: [signed] });
  st.signing_paused = true;
  st.update = update();
  const v = V.today(state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions());
  const t = words(v);
  assert.doesNotMatch(t, /Nothing to do/);
  assert.match(t, /Signing is paused from tomorrow\./);
  const resume = all(v.main, "button").filter((b) => textOf(b) === "Resume");
  assert.equal(resume.length, 1);
  assert.ok(resume[0].classList.contains("btn-primary"));
});

test("This computer says paused with one Resume, and no first signature's day", () => {
  const S = authorizedNight(true);
  S.status.data.history = "NONE";
  const v = P.thisMachine(S, actions());
  const t = words(v);
  assert.match(t, /Signing is paused\./);
  assert.doesNotMatch(t, /first signature (is|[A-Z][a-z]{2} \d|today|once)/i);
  const resumes = all(v.main, "button").filter((b) => /Resume/.test(textOf(b)));
  assert.equal(resumes.length, 1);
  assert.ok(resumes[0].classList.contains("btn-primary"));
  assert.ok(!all(v.main, "button").some((b) => textOf(b) === "Pause signing"));
  // not paused: Pause in Controls, and the first signature's day
  const N = authorizedNight(false);
  N.status.data.history = "NONE";
  const n = P.thisMachine(N, actions());
  assert.ok(all(n.main, "button").some((b) => textOf(b) === "Pause signing"));
  assert.match(words(n), /First signature \w{3} \d+ \w{3}, about /);
});

// Polish round 5: every finding fixed in the page, as a
// test of what the holder reads (tools/fixtures.mjs, tools/dom.mjs).
//
//   node --test crates/node-ui/tools/round5.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, PUB, KEY_ID, cert, outcome, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const E = await import("../assets/explain.js");
const U = await import("../assets/setup.js");
const G = await import("../assets/grant.js");
const Pe = await import("../assets/peers.js");
const Pic = await import("../assets/picture.js");

const ASSETS = join(dirname(fileURLToPath(import.meta.url)), "..", "assets");
const CSS = readFileSync(join(ASSETS, "app.css"), "utf8");
const APP = readFileSync(join(ASSETS, "app.js"), "utf8");
const D1 = V.MAINNET_FIRST_DAY;
const R0 = D1 - 1;
const T = D1 + 5;
const NB = "\u00a0";
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
const signedIn = (day, o = {}) => rec(day, o.state || "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: day * DAY + 900 })], cert: cert(day, { final: true, acc: o.acc ?? 5, signed: o.acc ?? 5, flags: o.flags }) });
const missedDay = (day) => rec(day, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "NOT_SIGNED", reason: "WINDOW_CLOSED" })], cert: cert(day, { final: true, ours: false }) });
const alert = (code, day) => ({ id: day, code, severity: "INFO", cycle_day: day, message: "", raised_unix: day * DAY + 20 * 3600, acknowledged: false });
const PUB2 = "0x" + "c4".repeat(44) + "5e6f7a8b";
const KEY2 = "0x" + "7b".repeat(32);
// The last rule for a selector in app.css (the round 5 block overrides).
const lastRule = (sel) => { const re = new RegExp(`(^|\\n)${sel.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")} \\{([^}]*)\\}`, "g"); let m, out = null; while ((m = re.exec(CSS))) out = m[2]; return out; };
const setup = (o) => ({ detected_mode: "home", reason: "", os: "macos", device: "Mac mini", headless: false, cores: 8, ram_gb: 16, disk_free_gb: 412, tier: "GOOD", continent_guess: "EUROPE", own_node_found: false, key_password: false, forget_password: false, configurable: [], settings: null, ...o });

// -------------------------------------------------------------- Keys: the account card
test("the account card's labels keep one line and its values wrap in their own column", () => {
  assert.match(lastRule(".kv"), /grid-template-columns: max-content minmax\(0, 1fr\)/);
  assert.match(lastRule(".kv dt"), /white-space: nowrap/);
  assert.match(lastRule(".kv dd"), /overflow-wrap: anywhere/);
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 1, cycles: [rec(T, "OPEN"), signedIn(T - 1)] });
  st.account = { address: ACCOUNT, wallets: [ACCOUNT], tdh: 11589, tdh_source: "own", tdh_day: T - 1, weight_ppm: 111000, latest_grant: null };
  const v = P.keys(state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions(), "");
  const kv = all(v.main, "dl.kv")[0];
  const dts = all(kv, "dt").map(textOf);
  assert.deepEqual(dts, ["Authorization", "Keys authorized", "TDH", "Wallets"]);
  // the TDH names its day (subjects round 5: two numbers, neither dated)
  // ...beneath the value (B70), with the account's share of the weight
  // language round 6: the date named as the TDH's, and the account's part
  // of today's TDH left to Today ("it sits under Fri 13 Nov and says today")
  assert.match(textOf(kv), new RegExp(`11,589 as of ${L.dayDate(T - 1)}`));
  assert.deepEqual(all(kv, ".ddsub").map(textOf), [`as of ${L.dayDate(T - 1)}`]);
});

// -------------------------------------------------------------- Keys › Replace names the old key
test("the replace screen says the new key replaces the old one, by their own codes", () => {
  const plan = { variant: "replace", pubkeys: [PUB2], replaces: "9f3a2c71" };
  assert.equal(G.replaceLine(plan, null), "It lists 5e6f7a8b instead of 9f3a2c71.");
  // after the grant the machine's first key is the new one: never "instead of" itself
  const me = { key: { key_id: KEY2, pubkey: PUB2 } };
  assert.equal(G.replaceLine({ variant: "replace", pubkeys: [PUB2] }, me), "It lists 5e6f7a8b, the new key.");
  // Keys › Replace hands the old key's code to the plan before anything is signed
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 1, cycles: [rec(T, "OPEN"), signedIn(T - 1)] });
  const S = state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  S.freshKey = { key_id: KEY2, pubkey: PUB2 };
  const v = P.keys(S, actions(), "replace");
  const go = all(v.main, "button").find((b) => /Continue to your wallet/.test(textOf(b)));
  go.click();
  assert.equal(S.grantPlan.replaces, "9f3a2c71");
});

// -------------------------------------------------------------- Today: said once
test("the first signature's lede says it's in once", () => {
  store.clear();
  const win = rec(T, "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: T * DAY + 1800 })], cert: cert(T, { acc: 4, sw: 80 }) });
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T, cycles: [win] });
  st.keys[0].first_signed_day = T;
  const t = words(V.today(state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions()));
  // B58: the lede says what was signed, never a slogan
  // language round 4: what the share means, said with it
  // lean (docs/ui-words.md): who signed and their share; the 2/3 is the ring's mark and its How?
  // 1 Dec: one count, of how many could sign; the share is the ring's
  assert.match(t, /Of the 4 identities your validator sees, 4 have signed it\./);
  assert.doesNotMatch(t, /Your signature is in|Your first signature/);
  // no inline icon in the headline (round 5)
  assert.equal(all(all(V.today(state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions()).main, "h1")[0], "svg").length, 0);
});

test("a signature a certificate counts is in today's window, sent or not; one no validator took yet is sending (D161)", () => {
  store.clear();
  const early = rec(T, "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true })], cert: cert(T, { acc: 5, sw: 90 }) });
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, cycles: [early] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  // nothing is private any more: a page that can only look reads the same
  for (const authenticated of [true, false]) {
    S.session.authenticated = authenticated;
    assert.equal(V.derive(S).state, "window");
  }
  assert.equal(V.privatePhase, undefined, "no private phase");
  const alone = rec(T, "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED" })], cert: cert(T, { acc: 5, sw: 90 }) });
  const S2 = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, cycles: [alone] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  assert.equal(V.derive(S2).state, "sending");
  const t = words(V.today(S2, actions()));
  assert.match(t, /sends the signature when another validator connects\./);
  assert.doesNotMatch(t, /random|private|hides the times|Why it waits/i);
});

test("paused after today's signature: made before the pause, whenever it went out", () => {
  store.clear();
  const sent = rec(T, "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED", published: T * DAY + 1800 })], cert: cert(T, { acc: 3, sw: 50 }) });
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T, cycles: [sent] });
  st.signing_paused = true;
  const t = words(V.today(state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions()));
  assert.match(t, /Today's signature was made before you paused, so today counts\./);
  assert.doesNotMatch(t, /went out before you paused/);
});

test("'your first certificate', never '1st'", () => {
  store.clear();
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 20 * 3600, cycles: [signedIn(T)] }), { grants: [grant({ from: T, state: "EFFECTIVE" })] });
  const t = words(V.today(S, actions()));
  // B56, B58: no certificate count on Today, and the card on the certificate page
  assert.doesNotMatch(t, /your first certificate|1st|12th/i);
  assert.doesNotMatch(t, /Save today's card/);
  // the certificate beside the card (round 5), one link to it on the view
  const v = V.today(S, actions());
  const hrefs = all(v.main, "a").map((a) => a.getAttribute("href")).filter((x) => x === `/certificate/${T}`);
  assert.equal(hrefs.length, 1);
});

test("held back says what the network did without this machine", () => {
  store.clear();
  const err = rec(T, "NOT_SIGNED", { computed: true, keys: [outcome({ outcome: "NOT_SIGNED", reason: "DUAL_RUN_MISMATCH" })], cert: cert(T, { final: true, acc: 4 }) });
  const t = words(V.today(state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 1, now: T * DAY + 20 * 3600, cycles: [err, signedIn(T - 1)] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions()));
  // language round 6 (lean): the ring shows what the network did; the lede says what this computer does next
  assert.match(t, /It tries again tomorrow\./);
  // B91: never "the arc" under one piece; what it is, and why it isn't split
  assert.match(t, /The filled part is the TDH that signed, of the TDH your validator sees\. Without that day's list of identities, this computer can't split it\.|Each arc is an identity your validator sees, sized by its TDH\./);
  assert.doesNotMatch(t, /The arc is the TDH that signed/);
});

test("computing leads with the time, not the block number", () => {
  store.clear();
  const c = rec(T, "COMPUTING", { computed: true });
  const v = V.today(state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 1, cycles: [c] })), actions());
  const t = textOf(all(v.main, "p.lede")[0]);
  assert.doesNotMatch(t, /block/);
  // language round 6 (lean): no timeline; the day hour by hour is Help's
  assert.equal(all(v.main, "ol.timeline").length, 0);
});

// -------------------------------------------------------------- the moment card retires
test("the first-certificate card shows only beside a calm day, and only until the next final", () => {
  store.clear();
  const base = (cycles, o = {}) => { const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 2, cycles, ...o }); st.record = { certificates: 1, first_day: T - 2, last_day: T - 2, network_first_day: false }; return state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] }); };
  const calm = base([rec(T, "OPEN"), signedIn(T - 2)]);
  assert.ok(V.momentCard(calm, actions(), "waiting"), "beside a calm day");
  for (const s of ["paused", "missed", "error", "ended", "torblocked", "locked", "excluded"]) assert.equal(V.momentCard(calm, actions(), s), null, `never beside ${s}`);
  // the next final certificate retires it
  const later = base([signedIn(T - 1), signedIn(T - 2)]);
  later.status.record.certificates = 2;
  assert.equal(V.momentCard(later, actions(), "final"), null);
});

// -------------------------------------------------------------- one count, in words that agree
test("one certificate 'stays'; several 'stay'", () => {
  // language rounds 5 and 6: one set of words with Leave; public, never "six years"
  assert.equal(V.certsStay(1, "this computer"), "The one day this computer signed stays in the network's public record.");
  assert.equal(V.certsStay(4, "it"), "The 4 days it signed stay in the network's public record.");
  store.clear();
  const st = status({ today: T, cycles: [rec(T, "OPEN"), signedIn(T - 2)] });
  const S = state(st, { grants: [grant({ version: 2, keys: [], from: T - 1, state: "EFFECTIVE" })] });
  const l = words(P.leave(S, actions(), ""));
  // language round 4: the days; language round 6: public, with no six years
  assert.match(l, /The one day it signed stays in the network's public record\./);
  assert.doesNotMatch(l, /six years/);
  assert.doesNotMatch(l, /1 certificate|Nobody can remove/);
});

test("You're set: one date for the authorization, the first signature named as such", () => {
  store.clear();
  // authorized from day one, the history checked after it: the first
  // signature the day after (round 5)
  const S = state(status({ today: D1, peers: 4, now: D1 * DAY + 21 * 3600, cycles: [rec(D1, "NOT_SIGNED", { keys: [outcome({ outcome: "NOT_SIGNED", reason: "BEFORE_HISTORY" })], cert: cert(D1, { final: true, acc: 5 }) })] }), { grants: [grant({ from: D1 })], recent: [cert(D1, { final: true, acc: 5 })] });
  assert.equal(V.derive(S).state, "authorized");
  const t = words(V.today(S, actions()));
  assert.match(t, /First signature tomorrow/);
  // language round 6: the first signature's day, in the lede and on the card, never the authorization's beside it
  const dates = [...t.matchAll(/(?:authorized from|counts from|signs from|It signs|show here from|signing tomorrow,) ((?:Sun|Mon|Tue|Wed|Thu|Fri|Sat) \d+ \w+)/gi)].map((m) => m[1]);
  assert.ok(dates.length >= 1);
  assert.equal(new Set(dates).size, 1, `one date: ${dates.join(", ")}`);
});

// -------------------------------------------------------------- lost touch
test("lost touch: the pill says so, the clock stops, and the strip says what to do", () => {
  assert.match(APP, /lost: \["need", "alert", "Not answering"\]/);
  assert.match(APP, /const status = S\.lost \? "lost"/);
  assert.match(APP, /if \(!el \|\| !S\.status \|\| S\.lost\) return;/, "the clock stops");
  assert.match(APP, /startWords\(machine\(S\)\)/);
  assert.equal(P.startWords({ os: "win" }), "If the validator service isn't running, restart this computer. That starts it.");
  assert.equal(P.startWords({ os: "mac" }), "If the validator service isn't running, open 6529 Validator from Applications or restart this computer.");
  assert.match(P.startWords({ os: "pi" }), /validator status/);
});

// -------------------------------------------------------------- the wallet step
function review(o = {}) {
  store.clear();
  const st = status({ today: T, cycles: [rec(T, "OPEN")] });
  const S = state(st, { setup: undefined });
  S.session.mode = "node";
  S.grantPlan = o.plan || null;
  const typed = { message: { keys: [{ pubkey: PUB, share: "1" }], authVersion: String(o.version || 2), refBlockNumber: "26315346" } };
  S.gf = { phase: o.phase || "review", wallet: { info: { name: "MetaMask", uuid: "mm" }, provider: { request: async () => [] } }, account: ACCOUNT,
    acct: { address: ACCOUNT, wallets: [ACCOUNT], tdh: 100, tdh_source: "own", tdh_state: "COUNTED", latest_grant: null }, verdict: "ok",
    draft: { typed, text: "{}", digest: "0x" + "11".repeat(32), problems: [] }, others: 0, reply: o.reply || null };
  return S;
}

test("the review keeps the quote alone above the button, and the status comes into view on press", () => {
  const v = U.authorize(review(), actions());
  assert.equal(all(all(v.main, ".promise")[0], ".who").length, 0, "the short quote");
  assert.ok(all(v.main, "button").some((b) => b.classList.contains("alt") && /Use another wallet/.test(textOf(b))));
  assert.equal(G.showWaiting(), false, "no page, nothing to scroll");
  const src = readFileSync(join(ASSETS, "grant.js"), "utf8");
  assert.match(src, /G\.phase = "signing";\s*\n\s*A\.rerender\(\);[\s\S]{0,400}showWaiting\(\);/);
});

test("the eyebrow keeps an address's case; the connected card shares one baseline", () => {
  const S = review({ phase: "review" });
  S.grantPlan = { variant: "add", keys: [[KEY_ID, 1]] };
  S.status.account = { address: ACCOUNT, wallets: [ACCOUNT], tdh: 100, tdh_source: "own", latest_grant: grant({ state: "EFFECTIVE" }) };
  const v = G.grantPage(S, actions());
  const nc = all(v.main, ".nocase");
  assert.equal(nc.length, 1);
  assert.equal(textOf(nc[0]), L.short(ACCOUNT));
  assert.ok(all(v.main, ".acctrow").length >= 1);
});

test("no wallet: four ways in one card, each with its icon", () => {
  // rc.6: on the step itself, beside the wallets
  const v = U.authorize(review({ phase: "connect" }), actions());
  const ways = all(v.main, "ul.ways4")[0];
  // A wallet has answered (this fixture's MetaMask), so all four are here;
  // with no wallet at all the link to another browser is the page's own
  // card (UI-04, pages7.test.mjs).
  // and another computer's way (14 Nov: in their card)
  assert.equal(all(ways, "li").filter((li) => li.parentNode === ways).length, 5);
  assert.match(textOf(ways), /Another browser\. Open this step there with a one-time link\. Link for this computer Link for another device/);
  // language round 5: opened by who it is for
  assert.match(textOf(ways), /Sign somewhere else and paste the signature Skip this unless you already use a signing tool\./);
  // language round 6: one line each (lean, docs/ui-words.md)
  assert.match(textOf(ways), /A hardware wallet\. Through MetaMask or Rabby\. How\? Most hardware wallets show the words\./);
  assert.match(textOf(ways), /A terminal/);
});

test("a wallet outside the account: the answer beside it, and Later as tall as Try again", () => {
  const v = U.authorize(review({ phase: "wrongacct" }), actions());
  assert.match(words(v), /What counts as your identity/);
  // how many wallets count as one: the chain's most where the node gives
  // it (GET ops maxWalletsPerIdentity), else no number of the page's own
  assert.match(words(v), /All the wallets in an identity count as one\./);
  assert.doesNotMatch(words(v), /Up to \d+ wallets|\b16\b/);
  for (const cap of [16, 4]) {
    const S = review({ phase: "wrongacct" });
    S.idv = { ...(S.idv || {}), ops: { maxWalletsPerIdentity: cap } };
    assert.match(words(U.authorize(S, actions())), new RegExp(`Up to ${cap} wallets count as one identity\\.`));
  }
  const r = U.authorize(review({ phase: "rejected" }), actions());
  const later = all(r.main, "a").find((a) => textOf(a) === "Later");
  assert.ok(later.classList.contains("btn") && later.classList.contains("btn-ghost"));
});

test("the drawn wallet request draws no button to press", () => {
  const v = U.authorize(review({ phase: "connect" }), actions());
  assert.equal(all(v.main, ".wbtns").length, 0);
  assert.match(words(v), /You press Sign in MetaMask itself\./);
  // A picture, said so above it (B34).
  // language round 5: the grey names said as safe to pass over, with no
  // gloss of "salt" or "keys[0]"
  // language round 6: the grey names, and everything but who asked, the
  // purpose and the key, fold under "Everything MetaMask shows"
  // language round 6: the picture is a fold of its own
  assert.match(words(v), /The whole request (M )?MetaMask · Signature request Preview Request from/);
  assert.ok(all(v.main, "details.prevwrap").every((d) => !d.hasAttribute("open")), "folded");
  assert.match(words(v), /Everything MetaMask shows MetaMask also shows a technical name in grey beside each line\. You don't need to check them\./);
  const fold = all(v.main, "details.wfold")[0];
  assert.ok(fold && !fold.hasAttribute("open"), "folded");
  assert.ok(all(fold, "code.fld").length >= 3, "the grey names in the fold");
  assert.doesNotMatch(words(v), /Salt is a fixed code|first key in the list|You can ignore them/);
});

// -------------------------------------------------------------- the certificate
// Settings › Advanced: using a terminal, sent from day's certificate page.
const adv = (S, day) => { S.certDay = day; return { main: P.advancedCard(S, V.machine(S), "6529") }; };
const certCmds = (v) => all(v.main, "code.cmd").map((c) => c.getAttribute("data-cmd")).filter((c) => / cert /.test(c));
test("Check it yourself: export on the validator, then the exact command the CLI prints", () => {
  store.clear();
  const S = state(status({ today: T, devnet: true, grantedFor: ACCOUNT, cycles: [signedIn(T)] }));
  S.session.data_dir = "D:\\v\\dn\\node 3";
  const v = V.certificate(S, actions(), T, 1);
  // The certificate page shows no command: it points to Settings › Advanced.
  assert.deepEqual(all(v.main, "code.cmd"), []);
  assert.match(words(v), /The terminal commands for this day are in Settings, under Advanced ?\./);
  const cmds = certCmds(adv(S, T));
  assert.deepEqual(cmds, [
    `validator cert export ${L.isoDate(T)} --data-dir "D:\\v\\dn\\node 3"`,
    `validator verify cert certificate-${L.isoDate(T)}.ce --roster roster-${L.isoDate(T)}.ce --grants grants-${L.isoDate(T)}.ce --network devnet --devnet-genesis devnet.toml`,
    `validator verify cert certificate-${L.isoDate(T)}.ce --full --data-dir "D:\\v\\dn\\node 3"`,
  ]);
  assert.doesNotMatch(words(adv(S, T)), /\bDIR\b/);
  // mainnet: the validator finds its own folder
  const M = state(status({ today: T, grantedFor: ACCOUNT, cycles: [signedIn(T)] }));
  assert.ok(certCmds(adv(M, T)).every((c) => !/--data-dir/.test(c)));
  // the card beside the verdict; what a certificate proves at the end of
  // the lede (14 Nov: no fold alone on a line)
  const t = words(v);
  assert.ok(t.indexOf("What a certificate proves") < t.indexOf("Save the card"));
  assert.ok(t.indexOf("It shows") < t.indexOf("For terminal users"));
});

test("a command breaks only between its words, a flag kept with its value", () => {
  assert.deepEqual(L.cmdWords("validator verify cert c.ce --full --data-dir DIR"), ["validator", "verify", "cert", "c.ce", "--full", "--data-dir DIR"]);
  const c = L.cmd("validator verify cert c.ce --full --data-dir DIR");
  assert.equal(c.textContent, "validator verify cert c.ce --full --data-dir DIR");
  assert.equal(all(c, "span.cw").length, 6);
  assert.match(lastRule(".cmd .cw"), /white-space: nowrap/);
  assert.match(lastRule(".cmdrow .cmd"), /overflow-wrap: normal/);
});

test("release night's certificate names the network's first day and shows the frame it fills", () => {
  store.clear();
  const S = state(status({ today: R0, history: "NONE", peers: 4, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })], nextKeys: 5 });
  assert.match(APP, /function certDefault\(d, day\)/);
  const v = V.certificate(S, actions(), D1, 1);
  const t = words(v);
  assert.match(t, new RegExp(`The network's first certificate · ${L.dayDate(D1, true)}`));
  assert.match(t, /Day one isn't signed yet\./);
  // one count, identities (1 Dec)
  assert.match(t, /Identities that signed of the identities that sign day one – /);
  assert.doesNotMatch(t, /Validators that signed/);
  // one name for the state (language round 5)
  assert.match(t, /To be agreed, a day needs .* 66\.7%/);
  assert.equal(all(v.main, "svg.shield").length, 1);
  // final on the network while this validator has no history: said so
  const late = state(status({ today: D1, history: "NONE", peers: 4, now: D1 * DAY + 21 * 3600, cycles: [rec(D1, "OPEN")] }), { grants: [grant({ from: D1 })], nextKeys: 5 });
  assert.match(words(V.certificate(late, actions(), D1, 1)), /The network's first certificate is final\. This computer shows it once it has the history\./);
});

// -------------------------------------------------------------- typography
test("dates, times and counts never break; code keeps its spaces", () => {
  assert.equal(L.typeset("Sun 1 Nov 2026"), `Sun${NB}1${NB}Nov${NB}2026`);
  assert.equal(L.typeset("4 keys at 20:30 here (Sat 23:05 UTC)"), `4${NB}keys at 20:30${NB}here (Sat${NB}23:05${NB}UTC)`);
  assert.equal(L.typeset("since Sun 1 Nov"), `since Sun${NB}1${NB}Nov`);
  const p = L.h("p", "One of 5 identities on Mon 2 Nov.");
  assert.ok(p.textContent.includes(`5${NB}identities`) && p.textContent.includes(`Mon${NB}2${NB}Nov`));
  const code = L.h("code", "validator cert export 20758 --out 4 keys");
  assert.ok(!code.textContent.includes(NB));
  // "two-thirds" never breaks at its hyphen
  const q = L.h("p", "more than the two-thirds a strong day needs");
  assert.equal(all(q, "span.nw").map(textOf).join(), "two-thirds");
  assert.equal(textOf(q), "more than the two-thirds a strong day needs");
});

// -------------------------------------------------------------- the quilt and the month
test("the quilt starts at the network's day one, never with seats before it", () => {
  store.clear();
  const S = state(status({ today: D1 + 2, grantedFor: ACCOUNT, lastSigned: D1 + 1, cycles: [rec(D1 + 2, "OPEN"), signedIn(D1 + 1), signedIn(D1)] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  const days = V.keyDays(S, D1 - 4, D1 + 2, true);
  assert.equal(days[0].day, D1);
  assert.equal(days.length, 3);
  assert.ok(!days.some((d) => d.day < D1));
});

test("History on release night opens on the first day's month, day one marked, nothing before it a seat", () => {
  store.clear();
  const S = state(status({ today: R0, history: "NONE", peers: 4, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })] });
  assert.equal(P.historyMonth(S), D1);
  const v = P.history(S, actions());
  assert.match(words(v), new RegExp(L.monthName(D1)));
  assert.equal(all(v.main, ".mg-day.dayone").length, 1);
  assert.match(textOf(all(v.main, ".mg-day.dayone")[0]), /Network began/);
});

// -------------------------------------------------------------- History
test("History lists a missed day once, from the alert or the day, never both", () => {
  store.clear();
  const day = T - 1;
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 2, cycles: [rec(T, "OPEN"), missedDay(day), signedIn(T - 2)] });
  const S = state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  S.alerts = [alert("OFFLINE", day), { ...alert("OFFLINE", day), id: 99 }];
  const t = words(P.history(S, actions()));
  // language round 5: never "the window"; rc.18: the day's row says it,
  // and neither alert again
  assert.equal((t.match(/The signing time ended without its signature/gi) || []).length, 1);
  assert.doesNotMatch(t, /signing window|off or asleep/i);
});

test("History rows are the links; something to know comes before the calendar", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 1, cycles: [rec(T, "OPEN"), signedIn(T - 1), signedIn(T - 2)] });
  const S = state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  const v = P.history(S, actions());
  assert.equal(all(v.main, "a.more").filter((a) => /See the certificate/.test(textOf(a))).length, 0);
  assert.ok(all(v.main, "a.drow").some((a) => a.getAttribute("href") === `/certificate/${T - 1}`));
  // an alert that needs the holder: the list leads
  const A2 = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 1, cycles: [rec(T, "OPEN"), signedIn(T - 1)], alerts: [{ ...alert("TOR_BLOCKED", T), cycle_day: null }] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  A2.alerts = A2.status.alerts;
  const t = words(P.history(A2, actions()));
  assert.ok(t.indexOf("What happened") < t.indexOf(L.monthName(T)), "the list above the calendar");
  // one way back, never "bookmark it"
  assert.doesNotMatch(t, /bookmark/);
  // one thing per row, a missed week free, the release 6529's to publish (language round 3)
  // language round 4: no notifications, so look once a week (final copy pass: the fact first), B56's words for a day off, Settings › Updates, the restart
  // language round 5: "I'll forget to look"; the release's day with its
  // reason and what if it is late
  // language round 6: nothing lost said first, the card a closed fold, and
  // the day the earliest the upgrade can come (a blocker: "Ethereum changes
  // how it writes blocks on Tue 1 Dec" said a draft date as certain)
  assert.match(t, /How alerts reach you This release sends no notifications, so look here or at Today about once a week\. A day it doesn't sign is never a fault\. When something needs you, every page's top bar says “Needs you” in red\. /);
  // rc.25: the release's horizon is no line here (only the node's
  // alert says it, from 48 hours before it).
  assert.match(t, /A missed or held-back day needs nothing from you\. The validator service starts again by itself when (you log in after a restart|this \w+ starts)\. To see this page again, open 6529 Validator from Applications\./);
  assert.doesNotMatch(t, /changes how it writes blocks|signs until|next upgrade/);
  // How alerts reach you, and (rc.18) the month's pictures: closed folds
  assert.deepEqual(all(v.main, "details.foldcard").map((d) => [d.getAttribute("data-key"), !!d.open]), [["daypics", false], ["alertsfold", false]]);
  // the legend sits with the calendar's marks
  assert.ok(all(v.main, ".monthgrid")[0].parentNode.parentNode === all(v.main, ".evlegend")[0].parentNode);
});

test("after the holder stopped every key, History says 'Stopped' once", () => {
  store.clear();
  const st = status({ today: T, cycles: [rec(T, "NOT_SIGNED", { keys: [outcome({ outcome: "NOT_SIGNED", reason: "NOT_GRANTED" })] }), signedIn(T - 3)] });
  const S = state(st, { grants: [grant({ version: 2, keys: [], from: T - 1, state: "EFFECTIVE" })] });
  S.alerts = [alert("NOT_GRANTED", T - 1), alert("NOT_GRANTED", T)];
  const t = words(P.history(S, actions()));
  // rc.18: one short line, the rest in its fold
  assert.equal((t.match(/You stopped validating/g) || []).length, 1);
  assert.doesNotMatch(t, /isn't in your authorization for the day/);
});

test("Your record pins the network's first day", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 1, cycles: [rec(T, "OPEN"), signedIn(T - 1)] });
  st.record = { certificates: 6, first_day: D1, last_day: T - 1, network_first_day: true };
  const t = words(P.history(state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions()));
  assert.match(t, /The network's first day Signed/);
});

test("release night: with the release's checkpoint one validator is enough; without it, two (D156)", () => {
  store.clear();
  const S = state(status({ today: R0, history: "NONE", peers: 1, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })], nextKeys: 5 });
  const v = V.today(S, actions());
  const row = all(v.main, "li").find((li) => /Connect to the network/.test(textOf(li)));
  assert.ok(row.classList.contains("done"));
  // lean (docs/ui-words.md): a done step shows no sentence; the step's own words say one is enough
  assert.match(V.readiness(S).steps[0].detail, /Connected to 1 validator\./);
  const t = words(v);
  assert.doesNotMatch(t, /validators of two operators|practice run|The history needs two/);
  // nothing waits on the holder, so the page says so (language round 6)
  assert.doesNotMatch(t, /this page says Ready/);
  assert.match(t, /Nothing to do\./);
  // a node without a checkpoint says two, and one isn't done
  const S2 = state(status({ today: R0, history: "NONE", peers: 1, note: "waiting for two peers to serve the history of a STRONG cycle (1 connected)", cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })], nextKeys: 5 });
  const row2 = all(V.today(S2, actions()).main, "li").find((li) => /Connect to the network/.test(textOf(li)));
  assert.ok(!row2.classList.contains("done"));
  assert.match(textOf(row2), /It needs two to download the history\./);
  // language rounds 4 and 6: a holder you know whose validator has an address to send
  // (Help new validators find the network on), and an address can't change what it signs
  assert.match(words(V.today(S2, actions())), /This test build needs a second validator\. How\? A holder you know whose validator has Help new validators find the network on can send you its address\. Add it in Settings › Peers\. An address can't change what this computer signs\./);
  // the meter before day one: not started, and when it starts (B40)
  assert.match(textOf(all(v.main, "svg.shield")[0]), /Sun 1 Nov Not started starts/);
});

// -------------------------------------------------------------- Welcome and the key step
test("Welcome: the invitation is one label row; the machine's title is its verdict; the label's value under it", () => {
  store.clear();
  const S = state(status({ today: R0, noKey: true, history: "NONE", peers: 3, cycles: [rec(R0, "OPEN")], pending: ["KEY", "GRANT"] }), { nextKeys: 6 });
  const v = U.welcome(S, actions());
  assert.equal(all(v.main, "p.founding").length, 0, "no second lede");
  assert.equal(textOf(all(all(v.main, ".eyebrow1")[0], ".tag")[0]), "The network starts Sun 1 Nov · 6 computers set up so far");
  // the version in the footer (lean, docs/ui-words.md); language round 6:
  // "test version ..., on the main network" beside "This release is a test"
  // read as two answers, so the name and version alone, and the test
  // promise says it once
  assert.equal(textOf(all(v.main, ".eyebrow1")[0]), "The network starts Sun 1 Nov · 6 computers set up so far");
  assert.equal(U.testVersion("0.1.0-rc.5", S), "6529 Validator 0.1.0-rc.5");
  // 14 Nov: what is a test is the chain's currency
  assert.match(words(v), /\$fake6529 is a test currency\. How\? When awards start in \$6529, all \$fake6529 is deleted\. None converts\./);
  assert.doesNotMatch(words(v), /Nothing uses its result/);
  assert.match(APP, /f\.welcome && S\.status && isTest\(S\) \? h\("span", testVersion\(runningVersion\(S\), S\)\)/);
  const titles = all(all(v.main, ".detect")[0], "b").map(textOf);
  // one title for every machine, the fit as its status (language round 3)
  assert.ok(titles.includes("Hardware"));
  // language round 6: "Public" read as the holder's place made public
  assert.ok(titles.includes("In daily reports"));
  assert.ok(!titles.includes("Public label"));
  assert.match(textOf(all(v.main, ".checkmeans")[0]), /8 cores · 16 GB memory · 412 GB free\. More than a validator needs\./);
  // before day one nothing is on the ring: no ring (language
  // round 5: an empty dotted ring read as a placeholder)
  assert.equal(all(v.main, ".seatcard").length, 0);
  assert.match(lastRule(".detect li"), /grid-template-columns: 40px minmax\(0, 1fr\) 96px/);
  // once a day is drawn: the ring on the first screen at 390, and in the
  // side column at 1440; day one says who takes part, with no day before
  const c1 = cert(D1, { final: true, acc: 5 });
  const drawn = state(status({ today: D1, noKey: true, history: "NONE", peers: 3, now: D1 * DAY + 21 * 3600, cycles: [rec(D1, "NOT_SIGNED", { cert: c1 })] }), { recent: [c1] });
  const dv = U.welcome(drawn, actions());
  assert.equal(all(all(dv.main, ".phone-only")[0], ".seatcard").length, 1);
  assert.equal(all(all(dv.main, ".desk-only")[0], ".seatcard").length, 1);
  assert.match(textOf(all(dv.main, ".seatcard")[0]), /On day one only the identities that sign take part\. The day is agreed once more than 2\/3 of their TDH has signed one result\./);
  assert.doesNotMatch(textOf(all(dv.main, ".seatcard")[0]), /voted the day before/);
  // after setup the key is in, with no date on the ring (language round 5)
  const done = state(status({ today: D1, history: "NONE", peers: 3, now: D1 * DAY + 21 * 3600, cycles: [rec(D1, "NOT_SIGNED", { cert: c1 })] }), { grants: [grant({ from: D1 + 1 })], recent: [c1] });
  const d = words(U.welcome(done, actions()));
  assert.match(d, /Mac mini · authorized/);
  assert.doesNotMatch(d, /once you set it up|after setup|from Mon 2 Nov/);
});

test("the key step names no chore the holder can't do, and a Pi's own backup", () => {
  store.clear();
  const win = state(status({ today: T, cycles: [rec(T, "OPEN")], pending: ["GRANT"] }), { setup: setup({ os: "windows", device: "PC" }) });
  const t = words(U.lockKey(win, actions()));
  // File History and OneDrive are named as what is safe (B25),
  // never as a chore to set up.
  assert.doesNotMatch(t, /Leave it out of File History|Exclude it from/);
  assert.match(t, /File History and OneDrive leave the validator's folder out\. Restoring from them is safe once the validator on the old computer is off and stays off\./);
  const pi = state(status({ today: T, cycles: [rec(T, "OPEN")], pending: ["GRANT"] }), { setup: setup({ os: "linux", device: "Raspberry Pi 5", headless: true }) });
  pi.status.keys[0].key.label = "Raspberry Pi 5";
  // language round 6: "start the validator from a disk" meant nothing
  assert.match(words(U.lockKey(pi, actions())), /Keep its folder on this computer\. On a new computer, install the validator fresh\..*If you copy the SD card or disk, don't start the validator from that copy\./);
  // Back is a button beside the pill
  const fresh = state(status({ today: T, noKey: true, cycles: [rec(T, "OPEN")], pending: ["KEY", "GRANT"] }));
  const back = all(U.lockKey(fresh, actions()).main, "a").find((a) => textOf(a) === "Back");
  // one button system: Back is the ghost button
  assert.ok(back.classList.contains("btn-ghost"));
});

test("the key code's swatch is four solid segments", () => {
  const sw = Pic.stripes(PUB);
  assert.equal(all(sw, "rect").length, 4);
  assert.ok(all(sw, "rect").every((r) => Number(r.getAttribute("rx")) > 0));
});

// -------------------------------------------------------------- the peak
test("the peak keeps its count for the grant, finds the others aloud, and ends no line on '·'", () => {
  store.clear();
  const S = state(status({ today: R0, history: "NONE", peers: 4, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })], nextKeys: 4 });
  U.peak(S, actions());
  assert.ok(U.peakKept(S), "kept per grant");
  S.peakCount = null;
  S.network.next_keys = 9;
  const t = words(U.peak(S, actions()));
  assert.match(t, /So far 4 computers, yours among them, are set up for the network's first day\./);
  const cap = textOf(all(U.peak(S, actions()).main, ".peakcap")[0]);
  assert.doesNotMatch(cap, /·\s*$/);
  // language round 4: the day by its name, never "list of identities"
  // beside a count of computers
  assert.match(cap, new RegExp(`^Day one, ${L.dayDate(D1)}\\.`));
  // alone so far: the meter says it is connecting, and why
  store.clear();
  const lone = state(status({ today: R0, history: "NONE", peers: 0, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })], nextKeys: 1 });
  U.peak(lone, actions());
  assert.match(textOf(U.peakFigure(lone, 1)), /Connecting to the network Looking for other validators/);
  // a key that has signed goes to Today, never a recomputed peak
  // (0.31.7: Today as the account shown sees it, family.js viewOf)
  assert.match(APP, /if \(p === "\/setup\/done"\) return st && st\.keys\.length && firstSigned\(S\) != null \? today\(V, A\) : peak\(S, A\);/);
  assert.match(APP, /async granted\(g\) \{[\s\S]{0,200}await refresh\(true\)/);
});

// -------------------------------------------------------------- Network
test("Network: the cap only where it differs, as a tag; continents only once five declare", () => {
  store.clear();
  const a = signedIn(D1, { flags: ["CAP_INACTIVE"] }), b = signedIn(D1 + 1);
  const S = state(status({ today: D1 + 2, grantedFor: ACCOUNT, lastSigned: D1 + 1, cycles: [rec(D1 + 2, "OPEN"), b, a] }), { recent: [b.certificate, a.certificate], grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  const v = P.network(S, actions());
  const t = words(v);
  assert.equal(all(v.main, "th").filter((x) => textOf(x) === "Cap").length, 0);
  assert.doesNotMatch(t, /19\.99%/);
  // the cap is per certificate, so never "from now on"; the 30-day test
  // was defined nowhere (slop audit)
  assert.doesNotMatch(t, /from now on|30-day test/);
  // nothing finer than a continent and a kind of place, never "nothing is
  // shared" while Settings can show a country (slop audit)
  // B96: where validators run shows with who takes part, from each one's
  // report; no chart of squares, and none before the list
  assert.doesNotMatch(t, /Each square is one key|Where they run|Validators by location/);
});

test("Network: every day a row, newest first, with its accounts", () => {
  store.clear();
  const recs = [signedIn(D1 + 2, { acc: 6 }), signedIn(D1 + 1), signedIn(D1)];
  const S = state(status({ today: D1 + 3, grantedFor: ACCOUNT, lastSigned: D1 + 2, cycles: [rec(D1 + 3, "OPEN"), ...recs] }), { recent: recs.map((r) => r.certificate), grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  const v = P.network(S, actions());
  const rows = all(all(v.main, "table.daystable")[0], "tr").slice(1);
  assert.deepEqual(rows.map((r) => textOf(all(r, "td")[1])), ["6 identities", "5 identities", "5 identities"]);
  assert.ok(all(rows[2], "a")[0].getAttribute("href").endsWith(`/certificate/${D1}`));
});

// -------------------------------------------------------------- Settings, Update, Leave, Help
test("Settings: the phone link made here, no Python row it can't set, the promise first in About", () => {
  store.clear();
  const S = state(status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")] }));
  // language round 4: the link only once the page answers at home
  assert.doesNotMatch(words(P.settings(S, actions(), "access")), /Link for another device/);
  S.session.lan = true;
  const acc = words(P.settings(S, actions(), "access"));
  S.session.lan = false;
  assert.match(acc, /Link for another device/);
  assert.doesNotMatch(acc, /Link for this computer/, "Settings › Access is about other devices");
  assert.doesNotMatch(acc, /wallet step/);
  const v = P.settings(S, actions(), "");
  assert.doesNotMatch(words(v), /A third check \(Python\)/);
  const about = textOf(all(v.main, "#about")[0]);
  assert.ok(about.indexOf("Nothing updates by itself, ever.") < about.indexOf("Version"));
  // a test network: nothing about Ethereum servers seeing the address
  const dv = state(status({ today: T, devnet: true, cycles: [rec(T, "OPEN")] }));
  dv.status.tor.ethereum = false;
  assert.doesNotMatch(words(P.settings(dv, actions(), "")), /Ethereum servers are reached directly/);
});

test("Leave after Stop keys: done, with Uninstall next; Uninstall marks step 1 done", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN"), signedIn(T - 1)] });
  const S = state(st, { grants: [grant({ version: 2, keys: [], from: T + 1 })] });
  const t = words(P.leave(S, actions(), ""));
  assert.match(t, /Your keys are stopping\./);
  assert.match(t, /Keys stopped/);
  assert.doesNotMatch(t, /Stop keys/);
  const u = words(P.leave(S, actions(), "uninstall"));
  assert.match(u, new RegExp(`Done\\. No key signs from ${L.dayDate(T + 1)}\\.`));
  assert.doesNotMatch(u, /Step 1:/);
});

test("Help answers 'isn't answering' and says how to reopen, at the top", () => {
  const t = words(E.topic(state(status({ today: T })), actions(), "problems"));
  // how to reopen it, said once (Help round 6: the second sentence repeated the first)
  assert.match(t, /If the validator service isn't running, open 6529 Validator from Applications or restart this computer\./);
  assert.doesNotMatch(t, /To open this page again after a restart/);
  assert.match(t, /The page says the validator isn't answering/);
  assert.doesNotMatch(t, /this computer's page/);
});

test("Update needs no terminal check of a fingerprint", () => {
  const t = words(P.update(state(status({ today: T }))));
  assert.doesNotMatch(t, /fingerprint/);
  // language round 5: a build before notarization is signed ad hoc, so
  // the page claims no check by macOS
  assert.doesNotMatch(t, /macOS checks the app's signature/);
  assert.match(t, /Download it only from 6529\.io\/validator\./);
});

// -------------------------------------------------------------- Keys
test("Keys: two facts on the key row, 'Signing' only once it can sign, the machine's own name", () => {
  store.clear();
  // a joiner still without the history
  const st = status({ today: D1 + 1, history: "NONE", peers: 2, cycles: [rec(D1 + 1, "CLOSED", { waiting: "WAITING_HISTORY" })] });
  st.keys[0].standing = "AUTHORIZED";
  st.keys[0].counts_from_day = D1;
  const t = words(P.keys(state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })], recent: [cert(D1, { final: true })] }), actions(), ""));
  // language round 5: one date, the first signature's
  // language round 6: the chip says it is getting ready, the row its day
  // B92: the day and the time, never "or later" as a guess
  // its day's 00:15 UTC has passed without the history: it signs once it has it
  assert.match(t, /Getting ready 9f3a2c71 First signature once it has the history/);
  assert.doesNotMatch(t, /or later/);
  assert.doesNotMatch(t, /Counts from/);
  assert.doesNotMatch(t, /Signing ·/);
  // B70's days row: the week with its caption, never "0 of 0"
  assert.doesNotMatch(t, /0 of 0/);
  // a Pi is "This Pi"; Stop is the account keys page's danger button
  const pi = state(status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")] }), { setup: setup({ os: "linux", device: "Raspberry Pi 5", headless: true }) });
  pi.status.keys[0].key.label = "Raspberry Pi 5";
  const v = P.keys(pi, actions(), "");
  assert.ok(all(v.main, ".tag").some((x) => textOf(x) === "This computer"));
  const stop = all(v.main, "a").find((a) => textOf(a) === "Stop");
  assert.ok(stop.classList.contains("btn-danger"));
});

test("after a key replacement the glance names the new key's own day", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 1, cycles: [rec(T, "OPEN"), signedIn(T - 1)] });
  st.keys[0].first_signed_day = D1;
  const fresh = { key: { key_id: KEY2, pubkey: PUB2, account: ACCOUNT, label: "Mac mini", created_unix: 200 }, granted_for: null, share: null, weight: null, excluded_until: null, last_signed_day: null, streak_days: 0, locked: false, standing: "AUTHORIZED_LATER", counts_from_day: T + 1, first_signed_day: null };
  st.keys = V.orderKeys([st.keys[0], fresh]);
  const S = state(st, { grants: [grant({ version: 2, keys: [[KEY2, 1]], from: T + 1 })] });
  const g = textOf(all(V.today(S, actions()).main, ".glance")[0]);
  // the card's big line says when; the key's line names the new key
  // (14 Nov: the date said twice)
  assert.match(g, /First signature tomorrow/);
  assert.match(g, /Key ?5e6f7a8b/);
  assert.doesNotMatch(g, /5e6f7a8b signing since/);
});

// -------------------------------------------------------------- the card
test("the card names its day at the top and sets its hash on two deliberate lines", () => {
  store.clear();
  const v = V.card(state(status({ today: T, grantedFor: ACCOUNT, cycles: [signedIn(T)] })), actions(), T);
  const sheet = all(v.main, ".sharecard")[0];
  // round 6: the product's name and the date above, the day's name once
  const head = textOf(all(sheet, ".label")[0]);
  assert.equal(head, L.dayDate(T, true));
  assert.match(textOf(sheet), /^6529 Validator/);
  const hash = all(v.main, "p.hash")[0];
  assert.equal(all(hash, "br").length, 0);
  assert.doesNotMatch(textOf(hash), /·\s*$/);
});

// -------------------------------------------------------------- Settings › Peers
test("Add a peer takes a friend's two lines on a test network when one of them is new", () => {
  const onion = `/onion3/${"a".repeat(56)}:4001/p2p/12D3KooWFriend`;
  const local = "/ip4/127.0.0.1/tcp/4001/p2p/12D3KooWFriend";
  const v = { devnet: true, peers: [{ peer_id: "12D3KooWFriend", address: local, built_in: true }] };
  assert.equal(Pe.precheck(`${local}\n${onion}`, v), null, "the onion line is new");
  assert.notEqual(Pe.precheck(local, v), null, "the same line alone is listed already");
});

// -------------------------------------------------------------- CSS as measured
test("the hero's top, the seal's column and the glance band hold across states", () => {
  assert.match(lastRule(".hero"), /align-items: start/);
  assert.match(lastRule(".seal .sr"), /158px minmax\(0, 1fr\) 72px/);
  assert.match(lastRule(".glance"), /border: 1px solid var\(--line\)/);
  assert.match(CSS, /\.hero\.act-first \.hbody \{ order: 4; \}/);
});

// -------------------------------------------------------------- the pill and the top bar
test("release night and a joiner are 'Getting ready', and the bar's cluster fits the grid", () => {
  store.clear();
  const S = state(status({ today: R0, history: "NONE", peers: 4, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })], nextKeys: 5 });
  assert.equal(V.derive(S).state, "launch");
  // language round 2: "Getting ready", never a bare "Waiting"
  assert.equal(V.today(S, actions()).top.status, "busy");
  assert.match(CSS, /@media \(min-width: 1181px\) \{\n  \.topbar \.wrap \{ gap: 16px; \}/);
});

// -------------------------------------------------------------- the first certificate, for a later joiner and on a phone
test("the moment names a joiner's day and keeps the bead's words on a phone", () => {
  store.clear();
  const day = D1 + 2;
  const r = signedIn(day);
  const S = state(status({ today: day, grantedFor: ACCOUNT, lastSigned: day, now: day * DAY + 20 * 3600, cycles: [r] }), { grants: [grant({ from: day, state: "EFFECTIVE" })], recent: [r.certificate] });
  const v = V.firstCertificate(S, actions(), day);
  assert.match(words(v), /On day 3 of the network, 5 identities signed the same result, and yours is one of them\./);
  assert.match(textOf(all(v.main, "p.youline")[0]), /Mac mini · first signature/);
});

test("the wallet step on release night says what a wallet without TDH means, calmly", () => {
  const S = (() => { store.clear(); const st = status({ today: R0, history: "NONE", cycles: [rec(R0, "OPEN")] }); const X = state(st, { setup: undefined }); X.session.mode = "node";
    X.gf = { phase: "review", wallet: { info: { name: "MetaMask", uuid: "mm" }, provider: { request: async () => [] } }, account: ACCOUNT, acct: null, verdict: "unknown",
      draft: { typed: { message: { keys: [{ pubkey: PUB, share: "1" }], authVersion: "1", refBlockNumber: "1" } }, text: "{}", digest: "0x" + "11".repeat(32), problems: [] }, others: 0 }; return X; })();
  const t = words(U.authorize(S, actions()));
  // B31's words, then that every new validator is in this
  // state, which wallet (B28), and where a wrong one is said, all in view
  // (language round 5), and no filler closer.
  // language round 6: "it can't check, so sign anyway" read backwards; the
  // two sentences of B31, then where and when a wrong wallet is said
  assert.match(t, /Can't check this wallet yet\. This validator looks up your identity's TDH once it has downloaded Ethereum's history\. How\? If the wallet you sign with holds no TDH, Today says so once this computer has the history, on Sun 1 Nov or later, and you sign again with another\./);
  assert.doesNotMatch(t, /No new validator can check/);
  assert.doesNotMatch(t, /Nothing is at risk/);
});

test("Leave shows the pause time, a signature not sent yet or not (D161: no time is hidden)", () => {
  store.clear();
  const early = rec(T, "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED" })], cert: cert(T, { acc: 3, sw: 50 }) });
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T, cycles: [early] });
  st.signing_paused = true;
  st.paused_unix = T * DAY + 3600;
  const S = state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  assert.equal(V.derive(S).state, "sending");
  assert.match(words(P.leave(S, actions(), "")), /paused since/);
});

test("while Tor warms up the checklist says how long, and offers no peer to add yet", () => {
  store.clear();
  const st = status({ today: R0, history: "NONE", peers: 0, cycles: [rec(R0, "OPEN")] });
  st.tor.state = "STARTING";
  const v = V.today(state(st, { grants: [grant({ from: D1 })] }), actions());
  const row = all(v.main, "li").find((li) => /Connect to the network/.test(textOf(li)));
  assert.match(textOf(row), /Connecting privately through Tor\. It usually takes a few minutes\./);
  // no link to a fix (its How? links Help only)
  assert.equal(all(row, "a").filter((x) => !x.classList.contains("howmore")).length, 0);
  // nothing for the holder to do while Tor warms up (B45)
  assert.match(words(v), /Nothing to do\./);
  // plain words for the wait on peers (D156: never who runs them)
  // language round 5: the word order, and "did I install a development build?"
});

test("the waiting card wraps its button under its words on a phone, and the quote mark hangs clear", () => {
  assert.match(lastRule(".waitcard .grow"), /flex: 1 1 220px/);
  assert.match(CSS, /\.waitcard \{ flex-wrap: wrap; \}/);
  assert.match(CSS, /@media \(max-width: 760px\) \{\n  \.promise q::before \{ left: 5px; top: 16px; font-size: 30px; \}/);
});

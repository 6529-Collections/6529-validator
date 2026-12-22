// Merge round 6: what the node gave the page, as tests of what the
// holder reads (tools/fixtures.mjs, tools/dom.mjs): what two validators
// report of a day this node can't hold yet (heard_keys, heard_roster_keys,
// heard_weight_ppm) in the meter and the certificate, the days signed and
// not final yet (signed_not_final), a start day before the history, the
// password file's place, and the grant's salt in the wallet preview.
//
//   node --test crates/node-ui/tools/merge6.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, PUB, KEY_ID, cert, outcome, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const G = await import("../assets/grant.js");

const D1 = V.MAINNET_FIRST_DAY;
const R0 = D1 - 1;
const T = D1 + 5;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));

// What two validators report of a day, from this build (keys, roster, weight)
// or from an older one (accounts only).
const said = (day, o = {}) => ({
  cycle_day: day, why: "BEFORE_HISTORY", heard_accounts: o.acc ?? 3, heard_final: !!o.final, heard_strong: o.strong !== false,
  ...(o.old ? {} : { heard_keys: o.keys ?? 4, heard_roster_keys: o.roster ?? 6, heard_weight_ppm: o.ppm ?? 812345 }),
});
// A joiner on day one: no history, authorized for day one, three peers.
const joiner = (now, u, o = {}) => {
  const S = state(status({ today: D1, history: "NONE", peers: 3, now, devnet: o.devnet, cycles: [rec(D1, "OPEN")] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })], nextKeys: 5 });
  if (o.devnet) S.network.first_day = D1;
  S.network.unheld = u ? [u] : [];
  return S;
};

// -------------------------------------------------------------- what two validators report
test("a joiner's day one: the weight two validators state is the meter's reported arc, and Today names the accounts", () => {
  store.clear();
  const S = joiner(D1 * DAY + 3 * 3600, said(D1));
  assert.equal(V.derive(S).state, "launch");
  const m = V.dayMeterModel(S, V.machine(S), D1);
  assert.deepEqual([m.mode, m.lead, m.w, m.level, m.reported], ["total", 812345, 1e6, "STRONG", 2]);
  const v = V.today(S, actions());
  const svg = all(v.main, "svg").find((x) => all(x, ".m-reported").length);
  assert.ok(svg, "a hatched reported arc, never the green of a checked day");
  const t = words(v);
  assert.match(t, /Day one is agreed\./);
  // language round 6: the count in the circle, who reports it in the caption
  assert.match(t, /Agreed 3 identities signed/);
  assert.match(t, /Two validators this computer reached report it\. This computer checks it once it has the history\./);
  // from an older build: words, no arc
  const o = joiner(D1 * DAY + 3 * 3600, said(D1, { old: true }));
  assert.equal(V.dayMeterModel(o, V.machine(o), D1).mode, "connecting");
  assert.equal(all(V.today(o, actions()).main, ".m-reported").length, 0);
});

test("Certificate gives the reported counts once each, and the weight, and says agreed as Today does", () => {
  store.clear();
  const S = joiner(D1 * DAY + 3 * 3600, said(D1));
  const t = words(V.certificate(S, actions(), D1, 1));
  assert.match(t, /Day one is agreed\./);
  // one count, identities (1 Dec); the validators' count is a
  // day's own certificate's Details
  assert.doesNotMatch(t, /Validators that signed/);
  assert.match(t, /Identities that signed as two validators report 3/);
  // day one had no day before (language round 5)
  assert.match(t, /Their TDH of the TDH that took part, as two validators report 81\.2%/);
  assert.match(t, /This computer checks these figures itself once it has the history\./);
  // not Strong yet: still being signed
  const w = words(V.certificate(joiner(D1 * DAY + 3 * 3600, said(D1, { strong: false, ppm: 400000 })), actions(), D1, 1));
  assert.match(w, /Day one is being signed\./);
  // an older build's report keeps the dashes
  const o = words(V.certificate(joiner(D1 * DAY + 3 * 3600, said(D1, { old: true })), actions(), D1, 1));
  assert.match(o, /Identities that signed as two validators report 3/);
  assert.match(o, /The figures fill in once this computer has checked the history\./);
});

// -------------------------------------------------------------- one count of certificates
const signedToday = () => rec(T, "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED", published: T * DAY + 900 })] });
const signedIn = (day) => rec(day, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: day * DAY + 900 })], cert: cert(day, { final: true, acc: 5, signed: 5 }) });
const withRecord = (pending) => {
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 15 * 3600, cycles: [signedToday(), signedIn(T - 1), signedIn(T - 2)] });
  st.keys[0].first_signed_day = D1;
  st.record = { certificates: 2, first_day: T - 2, last_day: T - 1, network_first_day: false, signed_not_final: pending };
  return state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
};

test("History, Settings and Leave count today's signature with the certificates, as Today counts the days", () => {
  store.clear();
  const S = withRecord([T]);
  assert.deepEqual(V.record(S).pending, [T]);
  assert.match(words(P.history(S, actions())), /Certificates with your signature 2 final so far, and today's at 19:30 UTC/);
  // language round 6: no certificate count on a page of settings
  assert.equal(textOf(all(P.settings(S, actions(), "").main, ".lede")[0]), "Signing for 0x7a3f…c91e since day one");
  // language round 6: the record on Uninstall only, as public, with no
  // six years
  assert.match(words(P.leave(S, actions(), "uninstall")), /The 2 days this computer signed stay in the network's public record\. Today's signature joins its certificate at 19:30 UTC\./);
  assert.doesNotMatch(words(P.leave(S, actions())), /six years|stay in the network's/);
  // after 19:30 the node's list is empty and the count is the record's
  const after = withRecord([]);
  after.status.now_unix = T * DAY + 20 * 3600;
  after.status.cycles[0] = signedIn(T);
  after.status.record.certificates = 3;
  assert.deepEqual(V.record(after).pending, []);
  assert.match(words(P.history(after, actions())), /Certificates with your signature 3 /);
  assert.equal(textOf(all(P.settings(after, actions(), "").main, ".lede")[0]), "Signing for 0x7a3f…c91e since day one");
  // the first one still to come
  const first = withRecord([T]);
  first.status.record = { certificates: 0, first_day: null, last_day: null, network_first_day: false, signed_not_final: [T] };
  assert.equal(V.certsWords(first), "first certificate final at 19:30 UTC");
  assert.equal(V.certsWords(first, V.record(first), { dd: true }), "None final yet; today's at 19:30 UTC");
});

// -------------------------------------------------------------- the password file
test("the password file is named by its place on every system, never one only the validator can read", () => {
  const base = state(status()).setup;
  const on = (os, headless = false) => V.machine(state(status(), { setup: { ...base, os, headless } })).keychain;
  for (const [os, hl] of [["windows"], ["linux", true], ["macos"]]) assert.equal(on(os, hl), "a file next to the key");
  const S = state(status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")] }), { setup: { ...base, os: "windows" } });
  const t = words(P.settings(S, actions(), "keys"));
  assert.doesNotMatch(t, /only the validator can read/);
});

// -------------------------------------------------------------- the grant's salt in the preview
const review = (o = {}) => {
  const st = status({ today: R0, history: "NONE", peers: 3, devnet: o.devnet, cycles: [rec(R0, "OPEN")] });
  const S = state(st, { grants: [] });
  S.gf = { phase: "review", account: ACCOUNT, wallet: { info: { name: "MetaMask", icon: "" } }, verdict: "ok",
    draft: o.noDraft ? null : { typed: { domain: { name: "6529 Validator", version: "1", salt: o.salt || G.MAINNET_SALT }, message: { authVersion: "1", refBlockNumber: "26000000", keys: [{ pubkey: PUB, share: "1" }] } }, digest: "0x" + "11".repeat(32) } };
  S.grantPlan = { variant: "setup", account: ACCOUNT, keys: [[KEY_ID, 1]], pubkeys: [PUB] };
  return S;
};

test("the wallet preview shows the salt that names the network, as the wallet will", () => {
  store.clear();
  const S = review();
  const t = textOf(G.preview(S, S.gf, S.grantPlan));
  assert.match(t, /Network salt 0xa4d41ae1…12e52bf0 the 6529 validator network/);
  // before the draft: mainnet's own
  const N = review({ noDraft: true });
  assert.match(textOf(G.preview(N, N.gf, N.grantPlan)), /0xa4d41ae1…12e52bf0/);
  // a test network: its draft's salt, said to count only there; nothing before the draft
  const D = review({ devnet: true, salt: "0x" + "77".repeat(32) });
  assert.match(textOf(G.preview(D, D.gf, D.grantPlan)), /Network salt 0x77777777…77777777 this test network only/);
  const Dn = review({ devnet: true, noDraft: true });
  assert.match(textOf(G.preview(Dn, Dn.gf, Dn.grantPlan)), /Network salt set when you connect/);
});

// -------------------------------------------------------------- the start day before the history
test("before the history a later start day is the latest it can be; day one, and a node with the history, say the day", () => {
  store.clear();
  const L2 = (d) => V.fromWords(state(status({ today: D1 + 1, history: "NONE", cycles: [rec(D1 + 1, "OPEN")] })), d);
  assert.equal(L2(D1 + 1), "Mon 2 Nov at the latest");
  assert.equal(L2(D1), "Sun 1 Nov", "nothing counts before the network's first day");
  assert.equal(V.fromWords(state(status({ today: D1 + 1, cycles: [rec(D1 + 1, "OPEN")] })), D1 + 1), "Mon 2 Nov");
  // a node still checking the history it took holds none yet
  const S = state(status({ today: D1 + 1, cycles: [rec(D1 + 1, "OPEN")] }));
  S.status.data.history_progress_permille = 900;
  S.status.data.history_stage = "REBUILDING";
  assert.equal(S.status.data.history_held, false);
  assert.equal(V.fromWords(S, D1 + 1), "Mon 2 Nov at the latest");
  // a test network that names no first day: nothing to bound it by
  assert.equal(V.fromWords(state(status({ devnet: true, today: D1 + 1, history: "NONE", cycles: [rec(D1 + 1, "OPEN")] })), D1 + 1), "Mon 2 Nov");
  // Keys says it the same way
  const st = status({ today: D1 + 1, history: "NONE", peers: 3, now: (D1 + 1) * DAY + 3 * 3600, cycles: [rec(D1 + 1, "OPEN")] });
  st.keys[0].counts_from_day = D1 + 2;
  st.keys[0].standing = "LATER";
  const K = state(st, { grants: [grant({ from: D1 + 2, state: "EFFECTIVE" })] });
  // language round 5: one date, the first signature's
  // language round 6: the chip says it is getting ready
  // B92: the day and the time, never "or later" as a guess
  assert.match(words(P.keys(K, actions())), /Getting ready 9f3a2c71 .*signs tomorrow, Tue 3 Nov, at about /);
  assert.doesNotMatch(words(P.keys(K, actions())), /or later/);
});

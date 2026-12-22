// Polish round 6: the findings in the page, each as
// a test of what the holder reads (tools/fixtures.mjs, tools/dom.mjs).
//
//   node --test crates/node-ui/tools/round6.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, PUB, KEY_ID, cert, outcome, rec, grant, status, state, actions, root } from "./fixtures.mjs";

const { store } = installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const U = await import("../assets/setup.js");
const G = await import("../assets/grant.js");
const Sh = await import("../assets/shield.js");
const Pic = await import("../assets/picture.js");

const ASSETS = join(dirname(fileURLToPath(import.meta.url)), "..", "assets");
const CSS = readFileSync(join(ASSETS, "app.css"), "utf8");
const APP = readFileSync(join(ASSETS, "app.js"), "utf8");
const D1 = V.MAINNET_FIRST_DAY;
const R0 = D1 - 1;
const T = D1 + 5;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
const signedIn = (day, o = {}) => rec(day, o.state || "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: day * DAY + 900 })], cert: cert(day, { final: true, acc: o.acc ?? 5, signed: o.acc ?? 5, flags: o.flags }) });
const lastRule = (sel) => { const re = new RegExp(`(^|\\n)${sel.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")} \\{([^}]*)\\}`, "g"); let m, out = null; while ((m = re.exec(CSS))) out = m[2]; return out; };
const heardOf = (day, n, o = {}) => ({ cycle_day: day, why: "BEFORE_HISTORY", heard_accounts: n, heard_final: !!o.final, heard_strong: o.strong !== false });
// A joiner on day one: no history, authorized for day one, peers that
// report the day (NetworkView.unheld).
const joiner = (now, heard) => {
  const S = state(status({ today: D1, history: "NONE", peers: 3, now, cycles: [rec(D1, "OPEN")] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })], nextKeys: 5 });
  S.network.unheld = heard ? [heard] : [];
  return S;
};

// -------------------------------------------------------------- the no-break runs
test("a no-break run takes the font, colour and display of the words around it, whatever a '.x span' rule says", () => {
  const r = lastRule("span.nw");
  for (const p of ["display: inline !important", "font: inherit !important", "color: inherit !important", "white-space: nowrap !important", "margin: 0 !important"]) assert.ok(r.includes(p), p);
  // the two rules that restyled it are still there; the run wins over both
  assert.match(CSS, /\.verdict span \{ font-size: 14px; color: var\(--ink-3\); \}/);
  assert.match(CSS, /\.setrow span \{[^}]*display: block;/);
  // the verdict keeps "two-thirds" in one run, inside the title
  store.clear();
  const part = rec(T, "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: T * DAY + 900 })], cert: cert(T, { acc: 5, sw: 80 }) });
  const v = V.certificate(state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, cycles: [part] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions(), T, 1);
  const b = all(all(v.main, ".verdict")[0], "b")[0];
  // language round 4: the grade word as the title, what it means after it
  // language round 5: agreed or not, never "Majority so far" as a win
  assert.equal(textOf(b), "Agreed");
  assert.doesNotMatch(textOf(b), /two-thirds/, "the 2/3 form, which needs no no-break run");
});

// -------------------------------------------------------------- the picture
// Merge round 6: B41's meter replaced the ring of beads (shield()),
// so its tick and halo tests went with it; meter.test.mjs covers the meter.
test("the day's picture drops its edge hairline under an arc", () => {
  const circles = (g) => all(g, "circle").length;
  assert.equal(circles(Pic.rosette(root(T), 100)) - circles(Pic.rosette(root(T), 100, { bare: true })), 1);
});

// -------------------------------------------------------------- Today
test("Today's result is three checks in words with one hash, and says the day closed in the past tense", () => {
  store.clear();
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 20 * 3600, cycles: [signedIn(T)] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  const v = V.today(S, actions());
  const card = all(all(v.main, ".glance")[0], ".card")[1];
  const t = textOf(card);
  // lean (docs/ui-words.md): the rows say it, so the sentence that repeated them is gone
  // language rounds 5 and 6: why a name, behind its How?; the second check named as one
  assert.match(t, /Why a name A name made from the result's code, so results are easy to tell apart\. It isn't a card, and its words mean nothing\./);
  assert.match(t, /This computer computed it Second check on this computer same result The network same result/);
  // language round 6: the code is the certificate's ("gibberish" on Today)
  assert.equal((t.match(/0x/g) || []).length, 0, "no hash on Today");
  // before a result: "closed", never "closes", after midnight UTC
  const open = rec(T, "OPEN");
  const S2 = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 1, now: T * DAY + 420, cycles: [open, signedIn(T - 1)] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  const t2 = words(V.today(S2, actions()));
  // lean (docs/ui-words.md): the lede says when; the mechanism is the result card's How?
  assert.match(t2, /This computer computes the day's TDH once Ethereum confirms the day's last block, usually by 00:20 UTC\./);
  assert.match(t2, /The day's TDH is counted at Ethereum's last block before 00:00 UTC\. Ethereum confirms it about 13 to 20 minutes later\./);
  assert.doesNotMatch(t2, /Ethereum closes the day/);
});

test("no hollow circle before the first signature: the week shows once there is a day in it", () => {
  store.clear();
  const S = state(status({ today: T, cycles: [rec(T, "OPEN")] }), { grants: [grant({ from: T + 1, state: "SUBMITTED" })], recent: [cert(T - 1, { final: true, ours: false })] });
  assert.equal(V.derive(S).state, "authorized");
  const t = words(V.today(S, actions()));
  assert.doesNotMatch(t, /Last 7 days/);
  // the day once on the card, its big line (14 Nov)
  assert.match(t, /First signature tomorrow/);
  assert.doesNotMatch(t, new RegExp(`signs from ${L.dayDate(T + 1)}`));
  assert.doesNotMatch(t, /Your days show here/);
});

test("release night: one word per state, Getting ready before the first day, Ready once set, All good while it signs", () => {
  store.clear();
  const pre = (o) => state(status({ today: R0, history: o.history || "NONE", peers: o.peers ?? 3, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })], nextKeys: 5 });
  assert.equal(V.today(pre({}), actions()).top.status, "busy");
  assert.equal(V.today(pre({ history: "OWN" }), actions()).top.status, "ready");
  const on = state(status({ today: D1, history: "OWN", peers: 3, now: D1 * DAY + 3600, cycles: [rec(D1, "OPEN")] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })], nextKeys: 5 });
  assert.equal(V.derive(on).state, "launch");
  assert.equal(V.today(on, actions()).top.status, "ok");
});

// Merge round 6: B41's meter replaced the ring of beads; what
// two validators report is said in words and in the meter's centre.
test("a joiner on day one hears what two validators report: count and words, never an empty day", () => {
  store.clear();
  const S = joiner(D1 * DAY + 3 * 3600, heardOf(D1, 3, { strong: false }));
  assert.equal(V.derive(S).state, "launch");
  const t = words(V.today(S, actions()));
  // language round 6 (lean): day one's state, this computer's first signature; the count in the circle
  // B92: the day and the time, never "or later" as a guess
  assert.match(t, new RegExp(`Day one is being signed\\. This computer signs tomorrow, ${L.dayDate(D1 + 1)}, at about 00:15 UTC\\.`));
  assert.doesNotMatch(t, /or later/);
  assert.match(t, /3 identities as two validators say/);
  // Strong as two validators say: agreed, with the count in the circle
  const A2 = joiner(D1 * DAY + 3 * 3600, heardOf(D1, 3));
  const t2 = words(V.today(A2, actions()));
  assert.match(t2, /Day one is agreed\./);
  assert.match(t2, /Agreed 3 identities signed/);
  // day one final, as two validators report it: the count and Strong
  const F = joiner(D1 * DAY + 20 * 3600, heardOf(D1, 5, { final: true }));
  const tf = words(V.today(F, actions()));
  // lean (docs/ui-words.md): the headline is this computer's state; day one's figures stay below
  assert.match(tf, /Getting ready to sign\./);
  // language round 2: the lede never repeats the headline, and the limit is
  // said as starting
  // language round 3: who reports it, then what; one account can decide a
  // day while the network starts
  // language round 4: the count first, what few accounts mean, who says so
  // language round 5: the largest can outweigh the rest until six, and
  // who says so first; lean (docs/ui-words.md): in the ring's How?
  // language round 6: the count in the circle, who reports it in the caption, few accounts behind How?
  assert.match(tf, /Who signed it Until six identities take part, one large identity can outweigh the rest\./);
  assert.doesNotMatch(tf, /decide a day|decided the day alone/);
  assert.match(tf, /Agreed 5 identities signed/);
  assert.match(tf, /Two validators this computer reached report it\./);
});

test("Certificate and Network tell the joiner the same day-one story as Today", () => {
  store.clear();
  const S = joiner(D1 * DAY + 3 * 3600, heardOf(D1, 3));
  const c = words(V.certificate(S, actions(), D1, 1));
  assert.match(c, /Day one is agreed\./);
  // language round 5: who says so first; day one had no day before
  assert.match(c, /Two validators this computer reached say 3 identities have signed so far\. This computer checks it once it has the history\./);
  assert.match(c, /Not checked here yet/);
  assert.doesNotMatch(c, /isn't signed yet/);
  assert.match(words(V.today(S, actions())), /Day one is agreed\./);
  const tn = words(P.network(S, actions()));
  assert.match(tn, /Day one is agreed\./);
  // language round 6: a lede of 20 words
  assert.match(tn, /Validators this computer reached say 3 identities signed it\. This computer shows its certificate once it has the history\./);
});

test("the first signature heads the screen", () => {
  store.clear();
  const s = rec(T, "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED" })] });
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 3600, cycles: [s] });
  st.keys[0].first_signed_day = T;
  const v = V.today(state(st, { grants: [grant({ from: T, state: "EFFECTIVE" })] }), actions());
  assert.equal(V.derive(state(st, { grants: [grant({ from: T, state: "EFFECTIVE" })] })).state, "sending");
  assert.equal(textOf(all(v.main, "h1")[0]), "Your first signature.");
  assert.match(textOf(all(v.main, ".eyebrow")[0]), /Your first signature/);
  // language round 4: what it does and why, and nothing to do. D161: it
  // goes out right after it is signed, so this state means no validator
  // has taken it yet
  assert.match(words(v), /This computer signed Fri 6 Nov's result\. It sends the signature when another validator connects\. Nothing to do\./);
  assert.doesNotMatch(words(v), /random|Why it waits|hides the times/);
  assert.doesNotMatch(words(v), /Your signature is public/);
});

test("after local midnight a missed day is yesterday's, and the pill says so", async () => {
  // In UTC the local date never turns before the protocol's: the words for
  // today; the pill's own word stays the default.
  store.clear();
  const missed = rec(T, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "NOT_SIGNED", reason: "WINDOW_CLOSED" })], cert: cert(T, { final: true, ours: false }) });
  const v = V.today(state(status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 20 * 3600, cycles: [missed] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions());
  // the day by its network date (B58), so never "today" for the day before
  assert.equal(textOf(all(v.main, "h1")[0]), `This computer didn't sign ${L.dayDate(T)}.`);
  assert.equal(v.top.pillWord, null);
  assert.match(APP, /function statusPill\(k, word\)/);
  assert.match(APP, /statusPill\(status, word\)/);
});

test("held back in two sentences, the rest in its card; Tor blocked has one Add bridges; Excluded's button under step 2's title", () => {
  store.clear();
  const err = rec(T, "SIGNED", { computed: true, keys: [outcome({ outcome: "NOT_SIGNED", reason: "DUAL_RUN_MISMATCH" })], cert: cert(T, { acc: 4, sw: 70 }) });
  err.state = "NOT_SIGNED";
  const v = V.today(state(status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 3 * 3600, cycles: [err] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions());
  // the copy audit's words (B49)
  // Language round 3: two sentences, the rest in the card.
  // language round 6: what didn't happen, why, and nothing to do; the detail behind How?
  assert.equal(textOf(all(v.main, "h1")[0]), "This computer didn't sign today.");
  assert.equal(textOf(all(v.main, ".lede")[0]), "Its two programs got different results, so it held back. It tries again tomorrow.");
  assert.match(words(v), /Nothing to do\. What disagreed/);
  assert.doesNotMatch(words(v), /If tomorrow is held back too/);
  // language round 5: one pill, said of today, never a shrug
  assert.equal(v.top.pillWord, "Held back today");
  const tb = status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 3 * 3600, cycles: [rec(T, "OPEN")] });
  tb.tor.state = "BLOCKED";
  const vb = V.today(state(tb, { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions());
  assert.equal([...all(vb.banner, ".btn"), ...all(vb.main, ".btn")].filter((b) => /Add bridges/.test(textOf(b))).length, 1);
  const ex = status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 3 * 3600, cycles: [rec(T, "OPEN")] });
  ex.keys[0].excluded_until = T + 30;
  const ve = V.today(state(ex, { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions());
  // language rounds 5 and 6: one step, its sentence then its button, the causes behind How?
  const slot = textOf(all(all(ve.main, ".hbody")[0], "[data-answer]")[0]);
  assert.ok(slot.indexOf("A new key signs for it from") < slot.indexOf("Make a new key") && slot.indexOf("Make a new key") < slot.indexOf("Why it happened"), slot);
});

test("after the keys stop, Today shows the network carrying on and only the days signed", () => {
  store.clear();
  const days = [signedIn(T - 1), signedIn(T - 3)];
  const st = status({ today: T, now: T * DAY + 20 * 3600, cycles: [rec(T, "OPEN"), ...days] });
  st.keys[0].standing = "ENDED";
  const S = state(st, { grants: [grant({ version: 2, keys: [], from: T, state: "EFFECTIVE" })], recent: [days[0].certificate] });
  assert.equal(V.derive(S).state, "ended");
  const v = V.today(S, actions());
  assert.match(words(v), new RegExp(`The network carries on · 5 identities signed ${L.dayDate(T - 1)}`));
  const q = all(v.main, ".quilt")[0];
  assert.ok(all(q, ".d").every((d) => !/miss|none|today/.test(d.className)), "only the days signed");
});

// -------------------------------------------------------------- the certificate
test("the certificate says each count once on one column, the card after the record, day one by name, its commands in Settings", () => {
  store.clear();
  const d1 = signedIn(D1);
  d1.certificate.roster_accounts = 6;
  const S = state(status({ today: D1 + 1, grantedFor: ACCOUNT, lastSigned: D1, cycles: [rec(D1 + 1, "OPEN"), d1] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  const v = V.certificate(S, actions(), D1, 1);
  const t = words(v);
  // no colon fragment (language round 4); 1 Dec: the verdict as
  // Today says it, the one count, then the holder's part
  assert.equal(textOf(all(v.main, "h1")[0]), `${L.dayDate(D1)} is agreed.`);
  // the share is the ring's and the record's, said once
  assert.match(textOf(all(v.main, "p.lede")[0]), /^Of the 6 identities your validator sees, 5 signed it\. What a certificate proves/);
  assert.equal(textOf(all(v.main, "p.yourpart")[0]), "This computer signed it for your identity.");
  // the validators' count under Details (1 Dec: one count, identities, on the record)
  assert.match(textOf(all(v.main, "details.receipt2").at(-1)), /Validators that signed 5 of 5/);
  // language round 5: "which list?"
  assert.match(t, /Identities that signed of the identities that signed day one 5 of 6/);
  assert.equal(all(all(v.main, ".eq")[0], ".tnum").length, 3);
  assert.match(t, /Same result on this computer, from two separately written programs\./);
  const rec_ = all(v.main, ".record.final")[0];
  const kids = [...rec_.childNodes];
  const iList = kids.findIndex((x) => x.tagName === "UL"), iSave = kids.findIndex((x) => /Save the card/.test(textOf(x)));
  assert.ok(iList >= 0 && iSave > iList, "the card after the check lines");
  // the commands live in one place, Settings › Advanced
  assert.ok(all(v.main, "a").some((x) => x.getAttribute("href") === "/settings#advanced"));
});

test("a data folder in one separator style; a long command word may break", () => {
  assert.equal(V.normPath("D:/v/dn\\node-4"), "D:\\v\\dn\\node-4");
  assert.equal(V.normPath("D:/validator data"), "D:/validator data");
  assert.equal(V.normPath("/var/lib/validator"), "/var/lib/validator");
  const c = L.cmd(`validator grant draft --account ${ACCOUNT} --key 9f3a2c71`);
  assert.equal(all(c, ".cw.long").length, 1, "the flag with its 42-character address");
  assert.match(CSS, /\.cmd \.cw\.long \{ white-space: normal; overflow-wrap: anywhere; \}/);
});

// -------------------------------------------------------------- the moment and the card
// Merge round 6: the copy audit (B49) wrote the moment's words.
test("'You're in the record.': the founding line, the actions, and the page says when it can only look", () => {
  store.clear();
  const S = state(status({ today: D1, grantedFor: ACCOUNT, lastSigned: D1, now: D1 * DAY + 20 * 3600, cycles: [signedIn(D1, { acc: 4 })] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  const v = V.firstCertificate(S, actions(), D1);
  const t = words(v);
  assert.match(t, /On day one of the network, 4 identities signed the same result, and yours is one of them\./);
  assert.equal(all(v.main, "p.lede").length, 1);
  assert.ok(all(v.main, "a").some((a) => textOf(a) === "Save the card"));
  assert.equal(v.stripAfter, true, "a page that can only look says so under the moment");
});

test("the card: the product and the date above, the founding line in the statement, the hash and the day on one line", () => {
  store.clear();
  const S = state(status({ today: D1, grantedFor: ACCOUNT, cycles: [signedIn(D1)] }));
  const v = V.card(S, actions(), D1);
  const sheet = all(v.main, ".sharecard")[0];
  assert.equal(textOf(all(sheet, ".label")[0]), "Sun 1 Nov 2026");
  assert.equal(textOf(all(sheet, ".brandrow")[0]), "6529 Validator");
  assert.equal(textOf(all(sheet, "p.iheld")[0]), "I helped check everyone's TDH on 6529 on the network's first day, one of 5 identities.");
  assert.equal(all(sheet, ".cardfound").length, 0);
  // language round 4: no code on the card, on the page or in the image
  assert.equal(all(sheet, "p.hash").length, 0);
  const L2 = V.cardLayout((t) => t.length * 14, { name: "Quiet Orchard", iheld: "I helped check", sentence: "Strong", root: root(D1), day: D1, chain: "6529-validator-1", keys: 5, accounts: 4, release: "0.1.0" });
  assert.equal(L2.lines.filter((x) => x.kind === "hash").length, 0);
  assert.deepEqual(L2.lines.filter((x) => x.kind === "foot").map((x) => x.text), ["Signed by my key, one of 5 keys from 4 identities"]);
});

// -------------------------------------------------------------- Network
// Merge round 6: B46's Network page (network.js) replaced the
// four figures; meter.test.mjs covers it.
test("Network: fourteen bar slots from day one, the days ahead as ghosts", () => {
  const vals = [5, 5, 6];
  while (vals.length < 14) vals.push(undefined);
  const svg = Sh.dayBars(vals, 6, 2);
  assert.equal(all(svg, "rect").filter((r) => r.getAttribute("class") === "ghost").length, 11);
  const w = Number(all(svg, "rect")[0].getAttribute("width"));
  assert.ok(Math.abs(w - (100 / 14) * 0.36) < 0.01, "a fixed share of a fortnight's slot");
});

// -------------------------------------------------------------- Keys
// Merge round 6: the account keys page of B24 and B47 gives each key
// its share; the account card and the lost-computer words stay round 6's.
test("Keys: the account card and the lost computer's words for the page it is on", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 1, cycles: [rec(T, "OPEN"), signedIn(T - 1)] });
  st.account = { address: ACCOUNT, wallets: [ACCOUNT], tdh: 11589, tdh_source: "own", tdh_day: T - 1, weight_ppm: 111000, latest_grant: null };
  const v = P.keys(state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions(), "");
  const t = words(v);
  // the account's weight share sits under its wallets (B70)
  // the fixed base and word (language round 3)
  // language round 5: one phrase for the account's part on every page
  // language round 6: Today shows the account's part of today's TDH; Keys
  // dates the TDH it shows
  assert.doesNotMatch(t, /of the TDH counted today|of the TDH that votes/);
  assert.match(t, /TDH 11,589 as of /);
  assert.match(t, /100% share of your identity/);
  // lean (docs/ui-words.md): the reassurance, then the way; the Stop page says the rest
  assert.match(t, /If a computer is lost Its key can't move your NFTs or funds\. Stop a lost computer's key/);
  assert.doesNotMatch(t, /Keys › Stop a lost computer's key/);
});

// -------------------------------------------------------------- History
test("History: day one has its numeral, the first signature its mark, no weeks ahead, and today's exception leads", () => {
  store.clear();
  const st = status({ today: D1 + 3, grantedFor: ACCOUNT, lastSigned: D1 + 2, cycles: [rec(D1 + 3, "OPEN"), signedIn(D1 + 2), signedIn(D1 + 1)] });
  st.keys[0].first_signed_day = D1 + 1;
  const v = P.history(state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions());
  const cells = all(v.main, ".mg-day");
  const one = cells.find((c) => c.classList.contains("dayone"));
  assert.equal(textOf(all(one, ".mg-n")[0]), "1");
  assert.match(textOf(all(one, ".mg-mark")[0]), /^Network began/);
  assert.ok(cells.some((c) => /first/.test(textOf(all(c, ".mg-mark")[0] || { childNodes: [] }))), "the first signature marked");
  // Sun 1 Nov is a Sunday: the grid ends on the Sunday of today's week
  assert.equal(cells.length, Math.min(30, (D1 + 3) - L.monthStart(D1 + 3) + 1 + (6 - ((new Date((D1 + 3) * DAY * 1000).getUTCDay() + 6) % 7))));
  assert.doesNotMatch(words(v), /Next milestone|to go/, 'no milestones (B56)');
  // signed, not final: said as not done
  const s2 = status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 10 * 3600, cycles: [rec(T, "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED", published: T * DAY + 900 })] })] });
  assert.match(words(P.history(state(s2, { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions())), new RegExp(`${L.dayDate(T)} Signed (Your first signature\\. )?Network: Final at 19:30 UTC`));
  // a held-back today leads the page
  const err = rec(T, "NOT_SIGNED", { computed: true, keys: [outcome({ outcome: "NOT_SIGNED", reason: "DUAL_RUN_MISMATCH" })], cert: cert(T, { acc: 4, sw: 70 }) });
  const v3 = P.history(state(status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 3 * 3600, cycles: [err] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions());
  assert.equal(textOf(all(v3.main, "h1")[0]), "Nothing needs you.");
});

// -------------------------------------------------------------- Settings, Update, Leave, Help
// Merge round 6: the public label is the country picker now
// (locationRows), so the read-only tag went with the old row.
test("Settings: the line of belonging fits, a test network names no Ethereum date", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 1, cycles: [rec(T, "OPEN"), signedIn(T - 1)] });
  st.keys[0].first_signed_day = D1;
  st.record = { certificates: 5, first_day: D1, network_first_day: true };
  const v = P.settings(state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions(), "");
  const lede = textOf(all(v.main, ".lede")[0]);
  // language round 6: no certificate count on a page of settings
  assert.equal(lede, "Signing for 0x7a3f…c91e since day one");
  const dv = status({ devnet: true, today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")] });
  dv.update_by_unix = null;
  const td = words(P.settings(state(dv, { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions(), ""));
  // language round 5: the version and its last day as facts
  assert.match(td, /Version Test version 0\.1\.0 Reads A recorded test history/);
  assert.doesNotMatch(td, /reads Ethereum until|Signs until/);
  // rc.25: no horizon date on mainnet either; only the node's alert
  // says it, from 48 hours before it.
  const tm = words(P.settings(state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] }), actions(), ""));
  assert.doesNotMatch(tm, /Signs until|15 Jan|Install the next release before then/);
  const up = P.update(state(dv));
  assert.equal(up.top.crumb, undefined);
  assert.doesNotMatch(words(up), /15 Jan/);
  const um = words(P.update(state(status({ today: T }))));
  assert.doesNotMatch(um, /Today reminds you from|Signs until|15 Jan/);
  assert.match(um, /6529 publishes the next release on 6529\.io\/validator\. Install it once it's out\./);
});

test("Leave: today's signature still joins its certificate; once keys stop, the way back leads, not Pause", () => {
  store.clear();
  const s = rec(T, "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED", published: T * DAY + 900 })], cert: cert(T, { acc: 4, sw: 80 }) });
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 10 * 3600, cycles: [s, signedIn(T - 1), signedIn(T - 2)] });
  const S = state(st, { grants: [grant({ version: 2, keys: [], from: T + 1, state: "SUBMITTED" })] });
  const v = P.leave(S, actions(), "");
  assert.match(words(v), /Today's signature joins its certificate at 19:30 UTC\./);
  const lead = all(v.main, ".choice.lead");
  assert.equal(lead.length, 1);
  assert.match(textOf(lead[0]), /Keys stopped/);
});

// -------------------------------------------------------------- the grant page
const review = (o = {}) => {
  const st = status({ today: R0, history: "NONE", peers: 3, cycles: [rec(R0, "OPEN")] });
  const S = state(st, { grants: [] });
  S.session.mode = o.mode || "node";
  S.gf = { phase: o.phase || "review", account: ACCOUNT, wallet: { info: { name: "MetaMask", icon: "" } }, acct: { address: ACCOUNT, wallets: [ACCOUNT], tdh: 13843, tdh_source: "own", tdh_day: R0, latest_grant: null }, verdict: "ok", draft: { typed: { message: { authVersion: "1", refBlockNumber: "26000000", keys: [{ pubkey: PUB, share: "1" }] } }, digest: "0x" + "11".repeat(32) }, reply: o.reply || null };
  S.grantPlan = o.plan || { variant: "setup", account: ACCOUNT, keys: [[KEY_ID, 1]], pubkeys: [PUB] };
  if (o.lastGrant) S.lastGrant = o.lastGrant;
  return S;
};

test("the grant page: no 'replaces' on the first, the CLI's moment, the sign page's honest receipt", () => {
  store.clear();
  const S = review({ plan: { variant: "cli", account: ACCOUNT, keys: [[KEY_ID, 1]], pubkeys: [PUB] } });
  assert.doesNotMatch(words(G.grantPage(S, actions())), /It replaces your identity's last authorization/);
  const D = review({ phase: "done", mode: "sign_page", plan: { variant: "cli", account: ACCOUNT, keys: [[KEY_ID, 1]], pubkeys: [PUB] }, reply: { effective_from_day: D1 }, lastGrant: { version: 1, effective_from_day: D1 } });
  const t = words(G.grantPage(D, actions()));
  assert.match(t, /You're a validator\./);
  assert.doesNotMatch(t, /Done\./);
  assert.doesNotMatch(t, /Kept here, and sent as soon as/);
  assert.match(t, /The terminal that opened this page says whether the running validator has sent it/);
  // on the validator's own page the nav stays after signing
  const own = review({ phase: "done", plan: { variant: "add", account: ACCOUNT, keys: [[KEY_ID, 1]], pubkeys: [PUB] }, reply: { effective_from_day: D1 }, lastGrant: { version: 2, effective_from_day: D1 } });
  const v = G.grantPage(own, actions());
  assert.equal(v.top.on, "keys");
  // language round 4: one footer under the app's top bar, the app's
  // own; the CLI's sign page keeps the setup footer
  assert.equal(v.foot, undefined, "the app's footer on the validator's own page");
  assert.equal(G.grantPage(D, actions()).foot.setup, true, "the sign page's footer says what it asks");
  // one message, said the same on every page (copy audit)
  // language round 5: where the one signature is; the CLI's sign page
  // (foot.grant) says what it asks itself
  assert.match(APP, /In setup, your wallet signs one message, on the Authorize step\./);
  assert.match(APP, /This page asks your wallet to sign one message\./);
  assert.equal(G.grantPage(D, actions()).foot.grant, true);
  // a stop names the account's keys and the day (B58), with no
  // closing line (language round 5); before the history the day is
  // the latest it can be
  const rv = review({ phase: "done", plan: { variant: "revoke", account: ACCOUNT, keys: [] }, reply: { effective_from_day: T }, lastGrant: { version: 3, effective_from_day: T } });
  const rvv = G.grantPage(rv, actions());
  // language round 6: 8 words, the account in the eyebrow
  assert.equal(textOf(all(rvv.main, "h1")[0]), `Your keys stop signing on ${L.dayDate(T)} at the latest.`);
  assert.match(words(rvv), /The new authorization lists no keys\. It cost no gas\./);
  assert.doesNotMatch(words(rvv), /Thank you for validating|Watcher/);
});

test("the wallet step: the tile fits, the account before its TDH, the day it counts from by name, the check gives way while signing", () => {
  store.clear();
  // the tile beside the wallets this browser announces (none in this DOM)
  const GJ = readFileSync(join(ASSETS, "grant.js"), "utf8");
  // language round 3: "Another / way" wrapped at 1440. rc.6: no
  // tile at all, the other ways are listed under the wallets.
  assert.doesNotMatch(GJ, /"Elsewhere"/);
  assert.doesNotMatch(GJ, /hardware or device/);
  const R = review();
  const t = words(U.authorize(R, actions()));
  assert.ok(t.indexOf("Keys authorized so far") < t.indexOf("TDH 13,843"), "the account's keys before its TDH");
  // language round 5: a sentence, never "The first · counts from";
  // "valid from" is the authorization's own word for its day
  assert.match(t, /Your first authorization, valid from Sun 1 Nov, the network's first day\./);
  assert.doesNotMatch(t, /The first ·/);
  const other = all(U.authorize(R, actions()).main, "button").find((b) => textOf(b) === "Use another wallet");
  assert.ok(other.classList.contains("btn-quiet"));
  const W = review({ phase: "signing" });
  const vw = U.authorize(W, actions());
  assert.equal(all(vw.main, ".check1").length, 0, "the waiting card takes the check's place");
  assert.equal(all(vw.main, ".waitcard").length, 1);
  const rj = U.authorize(review({ phase: "rejected" }), actions());
  assert.ok(all(rj.main, ".card.dashed").some((x) => /You cancelled/.test(textOf(x))));
  // no date after a cancel (language round 5: one date per page)
  assert.match(words(rj), /Your key is still on this computer\. Sign whenever you're ready\./);
  assert.doesNotMatch(words(rj), /It counts from/);
  assert.match(CSS, /\.promise q::before \{ content: none; \}/);
});

// -------------------------------------------------------------- setup
test("Welcome: a neutral date tag, each status on its title's line, the hardware in plain figures", () => {
  store.clear();
  const S = state(status({ today: R0, noKey: true, history: "NONE", peers: 3, cycles: [rec(R0, "OPEN")], pending: ["KEY", "GRANT"] }), { nextKeys: 6 });
  const v = U.welcome(S, actions());
  const tag = all(all(v.main, ".eyebrow1")[0], ".tag")[0];
  assert.ok(!tag.classList.contains("dayone"), "not the blue 'you' style");
  const rows = all(all(v.main, ".detect2")[0], "li");
  assert.ok(rows.every((li) => all(all(li, ".dtitle")[0], ".st").length === 1), "the status on the title's line");
  assert.match(textOf(all(v.main, ".checkmeans")[0]), /8 cores · 16 GB memory · 412 GB free\. More than a validator needs\./);
});

test("the key step: Back as text, the button above the ticks, one action instead of a backup chore", () => {
  store.clear();
  const fresh = state(status({ today: T, noKey: true, cycles: [rec(T, "OPEN")], pending: ["KEY", "GRANT"] }));
  const back = all(U.lockKey(fresh, actions()).main, "a").find((a) => textOf(a) === "Back");
  // One button system (6529.io's look): Back is the ghost button.
  assert.ok(back.classList.contains("btn-ghost"));
  assert.equal(all(U.lockKey(fresh, actions()).main, ".stepno").length, 1);
  const win = state(status({ today: T, cycles: [rec(T, "OPEN")], pending: ["GRANT"] }), { setup: { ...fresh.setup, os: "windows", device: "PC" } });
  const v = U.lockKey(win, actions());
  // language round 3: the key and its button alone in the column,
  // the ticks in the card beside it
  const card = all(v.main, ".made")[0];
  assert.ok(all(card, "a").some((a) => /Authorize it/.test(textOf(a))), "the button in the key's card");
  assert.equal(all(card, "ul").length, 0, "no ticks under the button");
  assert.match(textOf(all(v.main, "aside")[0]), /It keeps a record of what it signed/, "the ticks beside it");
  const t = words(v);
  // B25's copies never to bring back, as what is safe and what
  // never to start from (language round 5)
  assert.match(t, /File History and OneDrive leave the validator's folder out\. Restoring from them is safe once the validator on the old computer is off and stays off\. If you copy your whole disk to another drive, don't start the validator from that copy\./);
  // under the key, in the step's column (language round 5: a void
  // under the key card); language round 6: one line
  assert.match(textOf(all(v.main, ".rise.d3")[0]), /Keep its folder on this computer\. File History and OneDrive leave it out\./);
  assert.doesNotMatch(t, /Signing record started|For a backup/);
});

test("the peak: 'so far' once, a calm line while it waits to send, what the shield protects", () => {
  store.clear();
  const S = state(status({ today: R0, grantedFor: ACCOUNT, history: "OWN", peers: 0, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1, state: "SUBMITTED" })], nextKeys: 5 });
  S.lastGrant = { version: 1, effective_from_day: D1 };
  const t = words(U.peak(S, actions()));
  assert.match(t, /Your authorization goes out by itself once this computer connects, usually within minutes\./);
  // no word on what TDH is for (2026-11-01)
  // language round 3: what the authorization allows; the steps say when it is ready
  // language round 6: the peak shows one step, so no "steps below"
  assert.match(t, /This computer's key can sign from day one, once it has finished getting ready\./);
  assert.doesNotMatch(t, /Votes and decisions/);
  // the peak's figure is the network's day as the meter draws it
  const fig = U.peakFigure(Object.assign(state(status({ today: R0, grantedFor: ACCOUNT, history: "OWN", peers: 3, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1, state: "SUBMITTED", seen: 3 })], nextKeys: 5 }), { peakCount: { keys: 5, accounts: null, resolved: false } }), 1);
  assert.doesNotMatch(textOf(fig), /so far/);
});

// -------------------------------------------------------------- the chrome
test("the machine is named by the node's own name, before its newest key's label", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")] });
  st.name = "closet pi";
  st.keys[0].key.label = "closet pi new";
  assert.equal(V.machine(state(st)).device, "closet pi");
});

test("lost touch is neutral; a celebration keeps its first screen; the footer's link on the right", () => {
  assert.match(APP, /h\("div\.flash\.lost", \{ role: "status" \}/);
  assert.doesNotMatch(APP, /div\.flash\.bad", \{ role: "alert" \}, h\("div\.wrap", icon\("alert"\), h\("span", h\("b", "The validator service isn't answering\."/);
  assert.match(APP, /if \(!view\.stripAfter\) parts\.push\(strip\);/);
  assert.match(CSS, /@media \(min-width: 761px\) \{ \.foot \.push \{ margin-left: auto; \} \}/);
  assert.match(CSS, /\.glance \.card a\.more \{ margin-top: auto;/);
});

// -------------------------------------------------------------- later additions
// Merge round 6: the peak's key count on Today went with the ring of
// beads; B40's meter says why it waits instead.
test("the farewell shows only days signed", () => {
  store.clear();
  // Leave, after the stop counts: the signed days only, no "today" ring
  const st = status({ today: T, cycles: [rec(T, "OPEN"), signedIn(T - 1), signedIn(T - 3)] });
  st.keys[0].first_signed_day = T - 3;
  const L0 = P.leave(state(st, { grants: [grant({ version: 2, keys: [], from: T, state: "EFFECTIVE" })] }), actions(), "");
  const q = all(L0.main, ".quilt")[0];
  assert.equal(all(q, ".d").length, 2);
});

test("the terminal commands name the data folder where the node names it, in one separator style; an unusable peer is a fact", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")] });
  st.cli_data_dir = "D:/v/dn\\node-4";
  // Settings › Advanced holds the commands now
  const t = words(P.settings(state(st), actions(), "advanced"));
  assert.ok(t.includes("validator status --data-dir D:\\v\\dn\\node-4"), t);
  const PJ = readFileSync(join(ASSETS, "peers.js"), "utf8");
  assert.match(PJ, /if \(!p\.reachable\) return h\("span\.mark\.calm", icon\("info"\)/);
});

test("the network's first certificate keeps the holder on the meter, with the day it counts from", () => {
  store.clear();
  const S = state(status({ today: D1 + 1, history: "NONE", peers: 3, now: (D1 + 1) * DAY + 3600, cycles: [rec(D1 + 1, "OPEN")] }), { grants: [grant({ from: D1 + 2, state: "EFFECTIVE" })], recent: [cert(D1, { final: true, acc: 5, signed: 5, keys: 5 })] });
  S.netfirstSession = true;
  assert.equal(V.derive(S).state, "netfirst");
  const v = V.today(S, actions());
  // B91: nothing of this computer's on a day it has no part in
  assert.doesNotMatch(textOf(all(v.main, "figure")[0]), new RegExp(`Mac mini from ${L.dayDate(D1 + 2)}`));
  // on a phone the network's day count leaves the eyebrow
  assert.match(CSS, /@media \(max-width: 760px\) \{ \.eyebrow \.dayof \{ display: none; \} \}/);
});

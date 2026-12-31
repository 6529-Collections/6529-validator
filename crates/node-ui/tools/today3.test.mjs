// Language round 3: Today in every state, the certificate,
// the card, the moment and the meter, as a holder reads them
// (tools/fixtures.mjs, tools/dom.mjs).
//
//   node --test crates/node-ui/tools/today3.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, KEY_ID, cert, outcome, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const M = await import("../assets/shield.js");
const U = await import("../assets/setup.js");

const D1 = V.MAINNET_FIRST_DAY;
const R0 = D1 - 1;
const T = D1 + 5;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
const signedIn = (day, o = {}) => rec(day, o.state || "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: day * DAY + 900 })], cert: cert(day, { final: true, acc: o.acc ?? 5, signed: o.acc ?? 5 }) });
const authorized = { grants: [grant({ from: D1, state: "EFFECTIVE" })] };

// Words a holder found baffling or false in round 3, on any Today state.
// Language round 5 asked for "stakers" back: "validators" means this
// network's own on every other line.
const BANNED = [/fingerprint/, /Program B/, /every collector/, /for good/, /kept private/, /TDH that votes\b/, /Ethereum's own validators/, /someone sent you/, /You're in the record/, /: it was off/, /didn't sign: /];

test("no state of Today says the words round 3 found false or baffling", () => {
  store.clear();
  const states = [
    state(status({ today: R0, history: "NONE", peers: 3, now: R0 * DAY + 20 * 3600, cycles: [rec(R0, "OPEN")] }), { grants: [grant({ from: D1 })], nextKeys: 5 }),
    state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 1, now: T * DAY + 20 * 3600, cycles: [signedIn(T), signedIn(T - 1)] }), authorized),
    state(status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 3 * 3600, cycles: [rec(T, "NOT_SIGNED", { computed: true, keys: [outcome({ outcome: "NOT_SIGNED", reason: "DUAL_RUN_MISMATCH" })], cert: cert(T, { acc: 4, sw: 70 }) })] }), authorized),
    state(status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 20 * 3600, cycles: [rec(T, "CERTIFIED", { computed: true, not_signed: "OFFLINE", keys: [outcome({ outcome: "NOT_SIGNED", reason: "OFFLINE" })], cert: cert(T, { final: true }) })] }), authorized),
  ];
  for (const S of states) {
    const t = words(V.today(S, actions()));
    for (const b of BANNED) assert.doesNotMatch(t, b, `${V.derive(S).state}: ${b}`);
  }
});

test("a key no authorization ever listed is 'not in it yet'; one an earlier one listed is 'no longer'", () => {
  store.clear();
  const st = status({ today: T, cycles: [rec(T, "NOT_SIGNED", { computed: true, keys: [outcome({ outcome: "NOT_SIGNED", reason: "NOT_GRANTED" })], cert: cert(T) })] });
  const other = grant({ version: 1, keys: [["0x" + "11".repeat(32), 1]], state: "EFFECTIVE", from: T - 2 });
  const yet = state(st, { grants: [other] });
  assert.equal(V.derive(yet).state, "notgranted");
  const v = V.today(yet, actions());
  const t = words(v);
  assert.match(t, /This computer's key isn't in your authorization yet\./);
  // language round 6 (lean): the fact and the fix in the lede's 20 words
  assert.match(t, /Your identity's authorization \(#1\) lists other keys\. Add this one with one wallet signature\./);
  assert.doesNotMatch(t, /no longer|without this one|back/);
  assert.ok(all(v.main, "a").some((a) => textOf(a) === "Add this key" && a.getAttribute("href") === "/keys/add"));
  // the node's REMOVED standing: an earlier authorization listed it
  const st2 = status({ today: T, cycles: st.cycles });
  st2.keys[0].standing = "REMOVED";
  const t2 = words(V.today(state(st2, { grants: [{ ...other, auth_version: 2 }] }), actions()));
  assert.match(t2, /This key is no longer in your authorization\./);
  assert.match(t2, /Add this key back/);
});

test("Tor blocked: no strip over the same headline, a bridge said in Welcome's words, the safe way first", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 3 * 3600, cycles: [rec(T, "OPEN")] });
  st.tor.state = "BLOCKED";
  const v = V.today(state(st, authorized), actions());
  assert.equal(v.banner, null, "the headline says it; no strip above it");
  const t = words(v);
  // language round 6: the needs-you pattern, the problem as its headline
  assert.equal(textOf(all(v.main, "h1")[0]), "Tor is blocked on this network.");
  // language rounds 4 to 6: “none” read as choosing no bridge, and
  // "transport=vanilla" as an ice cream: the site's name, the full address copied
  // merge, language round 6: Welcome's How? (lib.js bridgesHow), with the
  // QR code for the phone the grade asked for on Today too
  assert.match(t, /Add bridges Where to get bridges A bridge is a way into Tor that isn't on public lists, so networks that block Tor often miss it\. Open this address on another network, such as your phone's, and copy the bridges it shows\. bridges\.torproject\.org Copy/);
  assert.equal(all(all(v.main, "details.how").find((d) => /Where to get bridges/.test(textOf(d))), "svg.qr").length, 1, "the code for the phone, behind its How?");
  assert.equal(all(v.main, "svg.qr")[0].getAttribute("aria-label"), "QR code of bridges.torproject.org");
  assert.doesNotMatch(t, /“none”|https?:|transport=vanilla|unlisted entrance|To get bridges/);
  // B118, B119: the other things to do, in their order. An older node
  // can't connect without Tor on one network, so its last resort is the
  // switch in Settings, with its cost; no button (pages7.test.mjs has a
  // node that can).
  assert.match(t, /What you can do Check this computer and network\. .* Last, turn Tor off in Settings › Privacy\. How\? Servers and validators then see this computer's internet address\./);
  assert.doesNotMatch(t, /Connect without Tor on this network|where you live/);
  assert.match(t, /This computer can still sign today until /);
  assert.doesNotMatch(t, /The window is open/);
});

test("Ready to sign: the authorization is ticked once signed, so the count and the ticks agree; the checkpoint is said once", () => {
  store.clear();
  const st = status({ today: R0, history: "NONE", peers: 3, now: R0 * DAY + 20 * 3600, cycles: [rec(R0, "OPEN")] });
  const S = state(st, { grants: [grant({ from: D1 })], nextKeys: 5 });
  const R = V.readiness(S);
  const auth = R.steps.find((x) => x.id === "auth");
  assert.equal(auth.state, "done");
  assert.equal(auth.title, "Authorization");
  assert.equal(auth.detail, `Authorized. It counts from ${L.dayDate(D1)}.`);
  assert.equal(R.done, R.steps.filter((x) => x.state === "done").length, "the counter counts the ticks");
  const card = textOf(V.readyCard(S));
  // language round 4: "checkpoint" and "leads back" baffled every reader,
  // and on release night no agreed day is in the release itself
  assert.doesNotMatch(card, /checkpoint|leads back|written into the release/);
  // language round 5: "so in the end I trust 6529's signature?", and the
  // match gates the first signature only
  // language round 6: what the check does for the holder, once
  assert.match(card, /This computer downloads the network's history from other validators\. It takes the history only if it matches a record of an agreed day that 6529 signed, so a false history is refused\. Then this computer computes that day itself, and every day after it. Its first signature comes once its own result for that day matches the network's\. After that it signs its own result each day\./);
  // the steps left happen by themselves, and the computer may be off
  // (language round 6: "catches up" beside "doesn't sign that day")
  assert.match(card, /These steps happen by themselves\. If this computer is off, it carries on when it's on again\./);
  // round 6: the step finds the day, beside "Download the history"
  assert.match(card, /Find the agreed day/);
  assert.doesNotMatch(card, /History found|fingerprint|above/);
});

test("an authorization's day, said for sure or with the note that the node confirms it", () => {
  store.clear();
  const none = state(status({ today: D1, history: "NONE", cycles: [rec(D1, "OPEN")] }), { grants: [grant({ from: D1 + 1 })] });
  assert.equal(V.fromSure(none, D1 + 1), false);
  // language round 4: the two days it can be, by name
  assert.equal(V.fromSentence(none, D1 + 1), `${L.dayDate(D1)} or ${L.dayDate(D1 + 1)}. This computer works out which once it has the history.`);
  assert.equal(V.countsFromWords(none, D1 + 1), `${L.dayDate(D1)} or ${L.dayDate(D1 + 1)}`);
  // held here more than half an hour into the day before: drafted after its
  // snapshot block, so the day itself
  const late = state(status({ today: D1, history: "NONE", cycles: [rec(D1, "OPEN")] }), { grants: [grant({ from: D1 + 1, received: D1 * DAY + 1800 })] });
  assert.equal(V.fromSure(late, D1 + 1), true);
  assert.equal(V.fromSentence(late, D1 + 1), L.dayDate(D1 + 1));
  assert.equal(V.fromWords(none, D1 + 1), `${L.dayDate(D1 + 1)} at the latest`, "the other pages' words stay until they move to fromSentence");
  const held = state(status({ today: T, cycles: [rec(T, "OPEN")] }), authorized);
  assert.equal(V.fromSentence(held, T + 1), L.dayDate(T + 1));
});

test("a Signer without the history says when it first signs", () => {
  store.clear();
  const st = status({ today: D1, history: "NONE", grantedFor: ACCOUNT, now: D1 * DAY + 15 * 3600, cycles: [rec(D1, "OPEN")] });
  st.role = "SIGNER";
  st.keys[0].standing = "AUTHORIZED";
  st.keys[0].counts_from_day = D1;
  const r = V.roleOf(state(st, authorized));
  assert.equal(r.role, "Signer");
  // language round 6: one line for every computer that waits for the history
  assert.equal(r.words, "Getting ready to sign");
  // B92: the day and the time, never "or later" as a guess
  assert.equal(r.sub, `It signs tomorrow, ${L.dayDate(D1 + 1)}, at about 00:15 UTC.`);
  assert.equal(r.ready, true);
  st.data.history = "NETWORK_AGREED";
  assert.equal(V.roleOf(state(st, authorized)).sub, undefined);
});

test("the day's figures name the base in full, and the timeline says whose result this computer signed", () => {
  store.clear();
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 1, now: T * DAY + 20 * 3600, cycles: [signedIn(T, { acc: 4 }), signedIn(T - 1)] }), authorized);
  const v = V.today(S, actions());
  // 1 Dec: one count, of how many could sign, as the certificate says it
  assert.equal(textOf(all(v.main, "p.lede")[0]), "Of the 4 identities your validator sees, 4 signed it.");
  // lean (docs/ui-words.md): no timeline on a calm day; the result card says this computer's part
  assert.equal(all(v.main, "ol.timeline").length, 0);
  assert.match(textOf(all(all(v.main, ".glance")[0], ".card")[1]), /This computer computed it Second check on this computer same result The network same result/);
});

test("held back: the time column says the day, never 'not known'; where to report; the daily list", () => {
  store.clear();
  const err = rec(T, "NOT_SIGNED", { computed: true, keys: [outcome({ outcome: "NOT_SIGNED", reason: "DUAL_RUN_MISMATCH" })], cert: cert(T, { acc: 4, sw: 70 }) });
  const v = V.today(state(status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 3 * 3600, cycles: [err] }), authorized), actions());
  // language round 6: what didn't happen, then why, then nothing to do
  assert.equal(textOf(all(v.main, "h1")[0]), "This computer didn't sign today.");
  assert.equal(textOf(all(v.main, "p.lede")[0]), "Its two programs got different results, so it held back. It tries again tomorrow.");
  const t = words(v);
  assert.doesNotMatch(t, /not known this computer/);
  assert.match(t, /Nothing to do\./);
  // language round 6: no report request; the node's alert says what to do if it happens again
  assert.doesNotMatch(t, /If tomorrow is held back too|Report a problem/);
  assert.doesNotMatch(t, /still counts|DM|not a fault of/);
  // language round 5: a bug in the program I run? Behind How?
  assert.match(t, /Two separately written programs compute each day\. A bug in either shows up as a difference, never as a wrong signature\./);
  assert.doesNotMatch(t, /one of the programs has a bug/);
});

test("a page opened without its link says a signature's time is hidden on it", () => {
  store.clear();
  const day = rec(T, "SIGNED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true })], cert: cert(T, { acc: 4 }) });
  const S = state(status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 15 * 3600, cycles: [day] }), authorized);
  S.session.authenticated = false;
  // lean (docs/ui-words.md): a calm day shows no signature time, so none can leak; a
  // day with a timeline (two results) still says the time is hidden
  assert.doesNotMatch(words(V.today(S, actions())), /not known/);
  const S2 = state(status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 15 * 3600, cycles: [{ ...day, state: "SIGNED", certificate: { ...day.certificate, ours: false, flags: ["SPLIT"] } }] }), authorized);
  S2.session.authenticated = false;
  // language round 6 (lean): no timeline on any state, so no time to hide
  assert.equal(all(V.today(S2, actions()).main, "ol.timeline").length, 0);
  assert.doesNotMatch(words(V.today(S2, actions())), /not known/);
});

test("two results: who looks into it, and that the holder has nothing to do", () => {
  store.clear();
  const mine = cert(T, { root: "0x" + "ab".repeat(32), final: true, acc: 2, sw: 3, ours: true, flags: ["SPLIT"] });
  const most = { ...cert(T, { final: true, acc: 27, sw: 74, ours: false, flags: ["SPLIT"] }), roster_accounts: 30 };
  const r = rec(T, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: T * DAY + 900 })], cert: mine });
  r.cycle_root = mine.cycle_root;
  r.other_roots = [most];
  const v = V.today(state(status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 20 * 3600, cycles: [r] }), authorized), actions());
  const t = words(v);
  // language round 5: was my Mac wrong, and did my signature count? Said
  // first; "split" never unexplained
  // language round 6: "is my Mac wrong, should I act?" first; the developers behind How?
  // 1 Dec: the day first, as any agreed day, its one count, then
  // this computer's part in one line; no "Other result" in the bar
  assert.equal(textOf(all(v.main, "h1")[0]), `${L.dayDate(T)} is agreed.`);
  assert.equal(textOf(all(v.main, "p.lede")[0]), "Of the 30 identities your validator sees, 27 signed it.");
  assert.match(t, /This computer signed a different result\. That isn't a fault\. Nothing to do\./);
  assert.equal(v.top.status, "ok");
  assert.match(t, /Both results are public, so the validator's developers can compare them\. They look into every day with two results until they find the cause\./);
  assert.doesNotMatch(t, /Nobody can tell yet/);
  assert.doesNotMatch(t, /split like this/);
});

test("the record counts the days it could sign, and names the key's own first day", () => {
  assert.equal(V.recordWords({ signed: 12, total: 13, first: D1 + 1 }), "12 of 13 days signed");
  assert.equal(V.recordWords({ signed: 1, total: 1, first: T }, D1 + 1), `Signing since ${L.dayDate(D1 + 1)}`);
  assert.equal(V.recordWords({ signed: 1, total: 1, first: T }), `Signing since ${L.dayDate(T)}`);
});

test("the machine card says Tor once, and a newer release where Today starts", () => {
  store.clear();
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 1, now: T * DAY + 20 * 3600, cycles: [signedIn(T)] }), authorized);
  // lean (docs/ui-words.md): a calm day leaves the machine to the top bar; where the card
  // shows (getting ready), its headline says Tor once and What Tor hides says
  // the rest
  assert.equal(all(all(V.today(S, actions()).main, "section.glance")[0], "div.card").length, 2);
  const t = textOf(V.macCard(S, V.machine(S)));
  assert.match(t, /Connected privately through Tor Checks every answer from/);
  assert.equal(t.match(/through Tor/g).length, 1);
});

test("a key's copies: which folder, that the usual backups are fine, and the easy way to a new computer first", () => {
  // language round 5: "your usual backups are fine" and "never restore
  // it from a backup" read as opposite orders; the Authorize step's choice
  // in the words it shows; Migration Assistant moved to How keys work. The
  // words live in setup.js keepFolder, the key step's three lines (views.js
  // copyTraps, which said "Choose replace", went with the merge of round 5).
  const mac = U.keepFolder(V.machine(state(status({ today: T })))).join(" ");
  // language round 6: no "clone", and the choice by the label the step shows
  assert.equal(mac, "Time Machine leaves the validator's folder out. Restoring from Time Machine is safe once the validator on the old computer is off and stays off. If you copy your whole disk to another drive, don't start the validator from that copy. On a new computer, install the validator fresh. Its Authorize step asks about your old key. Choose “Keep only this computer's key”.");
  const pc = U.keepFolder({ os: "win" }).join(" ");
  // no Services app (language round 4: deep Windows settings)
  assert.match(pc, /On a new computer, install the validator fresh\. Its Authorize step asks about your old key\. Choose “Keep only this computer's key”\./);
  assert.doesNotMatch(pc, /Services app|startup type/);
  for (const t of [mac, pc, U.keepFolder({ os: "pi" }).join(" "), U.keepFolder({ os: null }).join(" ")]) assert.doesNotMatch(t, /for good|virtual machine|usual backups are fine|Never restore|Migration Assistant|transfer tool|replace/);
  // A restore is safe only with the old computer's validator off: an older
  // backup can still hold the folder, and the start floor guards past
  // signatures, not two copies running at once.
  assert.equal(U.copyDoes({ os: "mac", this: "this computer" })[0], "Running the same key on two computers can make it sign two different results for one day. This can happen if you copy the validator's folder to another computer or someone who can use this computer copies the key. If you restore from Time Machine, keep the validator on the old computer off.");
  assert.equal(V.copyTraps, undefined);
});

test("the certificate: both bases on its TDH row, the receipt in plain labels, another result without 'Split'", () => {
  store.clear();
  const c = { ...cert(T, { final: true, acc: 29, sw: 76 }), raw_signed_tdh: 160, raw_registered_tdh: 210, network_tdh: 1000, roster_accounts: 34 };
  const other = cert(T, { root: "0x" + "cd".repeat(32), final: true, acc: 2, sw: 3, ours: false });
  const r = rec(T, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: T * DAY + 900 })], cert: c });
  r.other_roots = [other];
  const S = state(status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 20 * 3600, cycles: [r] }), authorized);
  // a day from signed TDH on, whose total counts the burn addresses
  S.status.network.signed_tdh_from = T;
  S.details[T] = { record: r, votes_by_root: [], reports: [] };
  const v = V.certificate(S, actions(), T);
  const t = textOf(v.main);
  // language rounds 4 and 5: why the share of all TDH is small, and
  // whether it is enough
  // language round 6: the row's base only; the share of all TDH once, in the receipt
  // 1 Dec: never "counted TDH"
  assert.match(t, /Their TDH of the TDH your validator sees 76 of 100 76\.0%/);
  assert.doesNotMatch(t, /That is 16\.0% of all TDH/);
  for (const k of ["How each identity counts", "Limit per identity", "Also", "Rules", "Agreement", "Main program", "Second program"]) assert.ok(all(v.main, "dt, b, span.sk b").some((x) => textOf(x) === k) || t.includes(k), k);
  // language round 5 (D149): 6529 holds the keys that sign for the
  // network's two accounts, so never "no person does"; who 6529 Holdings is
  // language round 6: why they have none, and whose network
  // one fact a line (rc.18)
  const limit = all(v.main, "dt").find((x) => textOf(x) === "Limit per identity");
  const dd = limit.parentNode.children[limit.parentNode.children.indexOf(limit) + 1];
  assert.deepEqual(all(dd, "li").map(textOf), [
    "Once six or more identities take part, no identity counts for more than 19.99% of the TDH.",
    "No limit for 6529Research and the 6529 Network Museum. They hold the 6529 Network's own collection.",
    "6529 Holdings, 6529's own collecting identities, are under one control, so they share one 19.99% limit."]);
  assert.doesNotMatch(t, /network as a whole|no person does|itself controls|against itself/);
  assert.match(t, /The day is final\. Another result was also signed\. No identity is excluded\./);
  // the rules by their name alone (rc.18: "no need to mention 6529.io")
  // 1 Dec: the second result under Details, after the receipt's rows
  assert.match(t, /Rules TDH v1\.4 Another result /);
  assert.match(t, /Another result .*2 identities signed it, 3\.0% of TDH\./);
  assert.doesNotMatch(t, /Split|Program A|Program B|Flags|of the weight/);
  // language rounds 5 and 6: what a certificate is worth, in one line
  assert.match(t, /It shows which keys signed and how much TDH they hold\. It can't prove the result right\. When many holders' computers agree, a mistake is unlikely\. Certificate/);
  // both files folded inside the terminal fold
  const fold = all(v.main, "details.checkself")[0];
  assert.match(textOf(fold), /The day's figures for spreadsheets and programs/);
  assert.equal(all(v.main, "a").filter((a) => a.getAttribute("download")).length, all(fold, "a").filter((a) => a.getAttribute("download")).length);
  // the totals named once each
  assert.match(t, /Signed TDH \d[\d,]* of the \d[\d,]* TDH \(/);
  // the validators' count under Details, by the record's old name (1 Dec: one count, identities, above)
  assert.match(t, /29 of 34 signed\. Only identities that signed in the past week count. Those 34 hold 21\.0% of all TDH\. Validators that signed/);
  // false since the 6529 chain weighs its votes by the daily TDH (14 Nov)
  assert.doesNotMatch(t, /Nothing uses/);
  assert.doesNotMatch(t, /few holders/, "no claim about how many sign (B86)");
  // language round 6: the day computed and the day each account counts by, each named
  assert.match(t, /How each identity counts By its TDH on Thu 5 Nov, the day before\./);
  assert.doesNotMatch(t, /How they read Ethereum|TDH v1\.4 ·/);
});

test("the card: two plain sentences, no version code, the date in the header only", () => {
  store.clear();
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 20 * 3600, cycles: [signedIn(T, { acc: 29 })] }), authorized);
  const t = textOf(V.card(S, actions(), T).main);
  // language round 5: the holder's voice, in words a follower reads
  // language round 6: holders counted, their computers not ("29 or 38 computers?")
  assert.match(t, /I helped check everyone's TDH on 6529\. The computers of 29 holders worked out everyone's TDH from Ethereum and agreed on one result\./);
  assert.doesNotMatch(t, /voted the day before/);
  assert.doesNotMatch(t, /version|on this day/);
  const L2 = V.cardLayout((x) => x.length * 14, { name: "Late Quilt", iheld: "I helped check everyone's TDH on 6529.", sentence: "s", root: "0x" + "ab".repeat(32), keys: 38 });
  assert.equal(L2.lines.at(-1).text, "Signed by my key, one of 38 keys");
  // keys beside accounts (language round 4)
  assert.equal(V.cardFoot(38, 29), "Signed by my key, one of 38 keys from 29 identities");
});

test("the moment's headline is a fact, never the slogan B68 rejected", () => {
  store.clear();
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: T * DAY + 20 * 3600, cycles: [signedIn(T)] }), authorized);
  const v = V.firstCertificate(S, actions(), T);
  // the day and the holder's part in it (round 4)
  // language round 6: the 8-word headline
  assert.equal(textOf(all(v.main, "h1")[0]), `${L.dayDate(T)} is final, with your signature.`);
  // language rounds 4 and 6: is the card lost if I close it?
  assert.match(textOf(v.main), /You can see this day again on its certificate, and save the card there\./);
  // language round 6: the lede's 20 words hold the count and the holder's part; the share is
  // the ring's, and never "of that TDH" with nothing before it
  assert.doesNotMatch(textOf(v.main), /of that TDH/);
  assert.doesNotMatch(textOf(v.main), /You're in the record|every collector/);
});

test("the meter: whose share the arc is, and who reports a day this computer can't check yet", () => {
  const m = { day: T, mode: "total", lead: 1, second: 0, w: 1, level: "STRONG", final: true, reported: 2, accounts: 1, you: { label: "Mac mini", weight: 0, signed: 0, side: null, from: T + 1, sub: "from Mon" } };
  // language round 6: who reports it in the caption, how many signed in the circle
  assert.equal(M.meterCaption(m, "this computer"), "Two validators this computer reached report it. This computer checks it once it has the history.");
  assert.equal(M.meterCaption({ ...m, reported: 1 }, "this computer"), "1 validator this computer reached reports it. This computer checks it once it has the history.");
  // the cap's start joined to the reason (P53 §6.3), never one account deciding
  assert.match(V.FEW_ACCOUNTS, /^Until six identities take part, one large identity can outweigh the rest\./);
  // the 6529 chain weighs its votes by the daily TDH (14 Nov)
  assert.doesNotMatch(V.FEW_ACCOUNTS, /Nothing uses/);
  assert.equal(V.fewDecide(1, "day one"), "1 identity signed day one. Until six identities take part, one large identity can outweigh the rest. Once six or more identities take part, no identity counts above 19.99% of the counted TDH, except 6529Research and the 6529 Network Museum, which hold the 6529 Network's own collection.");
  // the ring's How?: within a How?'s 35 words (docs/ui-words.md)
  assert.ok(V.FEW_HOW.split(/\s+/).length <= 35, V.FEW_HOW);
});

test("Ethereum's state in a few words for a row of facts", () => {
  store.clear();
  const S = state(status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")] }), authorized);
  assert.equal(V.ethState(S).short, "Up to date (checked less than a minute ago)");
});

test("certificates stay in the record, said without an idiom", () => {
  // language round 6: what stays and that it is public, never "six years"
  assert.equal(V.certsStay(12, "this computer"), "The 12 days this computer signed stay in the network's public record.");
  assert.equal(V.REPORT_WHERE, "under “Report a problem” on 6529.io/validator");
  assert.ok(KEY_ID);
});

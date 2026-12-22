// The safety lane's GRANT_CHANGED on Today: the account's authorization
// changed, or went away, and this computer didn't submit the change. The
// node's day (node_api::display::day) puts it first while it needs the
// holder, over what a stolen wallet's grant brings about, but never over an
// exclusion or a key that signed elsewhere. Today says it in its own
// headline, the node's facts under it, and the two ways on: "What to do"
// (the keys help's wallet topic) and "That was me" (the node's Acknowledge).
//
//   node --test crates/node-ui/tools/display-grant.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, PUB, rec, grant, status, state, actions } from "./fixtures.mjs";

const { win } = installDom();
const V = await import("../assets/views.js");
const L = await import("../assets/lib.js");
const G = await import("../assets/grant.js");
const P = await import("../assets/pages.js");

const T = V.MAINNET_FIRST_DAY + 12;
const NOW = T * DAY + 15 * 3600;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
const primaries = (v) => all(v.main, ".btn-primary").map((a) => textOf(a));
const ghosts = (v) => all(v.main, ".btn-ghost").map((a) => textOf(a));
const CHANGED = "Your account's authorization changed, and it wasn't made on this computer. Wallet 0x2b90…41d7 signed it. It adds key 9f3a2c71 and keeps this computer's key.";
const GONE = "Your account has no authorization that counts from Sat 14 Nov 2026, so its keys don't sign. Wallet 0x2b90…41d7 signed one this computer didn't make.";
const changed = (o = {}) => ({ id: `GRANT_CHANGED:${o.day ?? T}`, code: "GRANT_CHANGED", level: "AL1", cycle_day: o.day ?? T, message: o.message ?? CHANGED, raised_unix: NOW - 600, acknowledged: false, ...(o.needs !== undefined ? { needs_you: o.needs } : {}) });

// A signer with today's signature sent (o.open: the day still open), and
// these alerts.
function signer(alerts, o = {}) {
  const day = o.open ? rec(T, "OPEN") : rec(T, "SIGNED", { keys: [{ outcome: "SIGNED", published_unix: NOW - 3600 }] });
  const st = status({ today: T, now: NOW, grantedFor: o.grantedFor === undefined ? ACCOUNT : o.grantedFor, lastSigned: T - 1, cycles: [day], alerts, pending: o.pending });
  return state(st, { grants: o.grants || [grant({ from: T - 5, state: "EFFECTIVE" })], alerts: st.alerts });
}

test("an authorization this computer didn't make leads Today, over a day signed: its words, What to do and That was me", () => {
  const S = signer([changed()]);
  assert.equal(S.status.day.state, "GRANT_CHANGED");
  const A = actions();
  const v = V.today(S, A);
  const t = words(v);
  assert.equal(textOf(all(v.main, "h1")[0]), "Your authorization changed, not on this computer.");
  assert.match(t, /Your authorization changed, not on this computer\. Wallet 0x2b90…41d7 signed it\. It adds key 9f3a2c71 and keeps this computer's key\. If it wasn't you, someone has one of your wallets\./, t.slice(0, 400));
  assert.equal(v.top.status, "need");
  // One primary, to the keys help's wallet topic; That was me beside it.
  assert.deepEqual(primaries(v), ["What to do"]);
  assert.equal(all(v.main, "a.btn-primary")[0].getAttribute("href"), "/help/keys#wallet");
  assert.deepEqual(ghosts(v), ["That was me"]);
  all(v.main, ".btn-ghost")[0].click();
  assert.deepEqual(A.calls[0], ["control", { command: "acknowledge", id: `GRANT_CHANGED:${T}`, raised_unix: NOW - 600 }]);
  // The node's first sentence isn't said twice, nor the signed line over it.
  assert.doesNotMatch(t, /it wasn't made on this computer|counted for your identity/);
});

test("gone: the day its keys stop signing, then why", () => {
  const S = signer([changed({ message: GONE, day: T + 1 })]);
  const v = V.today(S, actions());
  // Of the account, never "your keys don't sign": the stolen wallet's own
  // account can still list this computer's key (review 6).
  assert.equal(textOf(all(v.main, "h1")[0]), `No authorization counts from ${L.dayDate(T + 1)}.`);
  assert.match(words(v), /counts from [A-Z][a-z]{2} \d+ [A-Z][a-z]{2}\. Wallet 0x2b90…41d7 signed one this computer didn't make\./);
  assert.doesNotMatch(words(v), /keys don't sign/);
});

test("back to an earlier one: which wallet signed it, and what no longer counts", () => {
  const back = "Your account's authorization changed back to an earlier one, which wallet 0x2b90…41d7 signed. The one after it, which wallet 0x9c1e…07aa signed, no longer counts.";
  const v = V.today(signer([changed({ message: back })]), actions());
  assert.equal(textOf(all(v.main, "h1")[0]), "An earlier authorization counts again.");
  assert.match(words(v), /Wallet 0x2b90…41d7 signed it\. The one after it, which wallet 0x9c1e…07aa signed, no longer counts\. If it wasn't you, someone has one of your wallets\./);
  assert.doesNotMatch(words(v), /not on this computer/);
  // With other keys than the one before: its key sentence, rather than
  // which one no longer counts (the answer within 40 words).
  const keyed = V.today(signer([changed({ message: `${back} It adds key 9f3a2c71 and removes this computer's key.` })]), actions());
  assert.match(words(keyed), /counts again\. Wallet 0x2b90…41d7 signed it\. It adds key 9f3a2c71 and removes this computer's key\. If it wasn't you/);
  assert.doesNotMatch(words(keyed), /no longer counts/);
});

test("changed twice that day: the latest's words, and again", () => {
  const twice = `${CHANGED} Your account's authorization changed, and it wasn't made on this computer. Wallet 0x9c1e…07aa signed it. It adds key 1b2c3d4e and removes this computer's key.`;
  const v = V.today(signer([changed({ message: twice })]), actions());
  assert.equal(textOf(all(v.main, "h1")[0]), "Your authorization changed again, not here.");
  const t = words(v);
  assert.match(t, /Wallet 0x9c1e…07aa signed it\. It adds key 1b2c3d4e and removes this computer's key\. If it wasn't you, someone has one of your wallets\./);
  assert.doesNotMatch(t, /9f3a2c71|it wasn't made on this computer/);
  // The node's own two-change words (grant_watch.rs added_to, the copy
  // sim): the same keys signed again.
  const same = `${CHANGED} Your account's authorization changed, and it wasn't made on this computer. Wallet 0x9c1e…07aa signed it. It lists the same keys.`;
  const s = V.today(signer([changed({ message: same })]), actions());
  assert.equal(textOf(all(s.main, "h1")[0]), "Your authorization changed again, not here.");
  assert.match(words(s), /not here\. Wallet 0x9c1e…07aa signed it\. It lists the same keys\. If it wasn't you/);
  // That was me would dismiss both, and Today shows the latest only: it
  // stays on History's row, beside every change (review 4).
  assert.deepEqual(ghosts(s), ["See every change"]);
  assert.equal(all(s.main, "a.btn-ghost")[0].getAttribute("href"), "/history");
  assert.deepEqual(primaries(s), ["What to do"]);
  // Then back to the earlier one: the latest's words.
  const back = `${CHANGED} Your account's authorization changed back to an earlier one, which wallet 0x2b90…41d7 signed. The one after it no longer counts.`;
  assert.equal(textOf(all(V.today(signer([changed({ message: back })]), actions()).main, "h1")[0]), "An earlier authorization counts again.");
});

test("words of another shape: the headline alone, and the steps", () => {
  const v = V.today(signer([changed({ message: "cycle 20771: grant 0xab changed" })]), actions());
  assert.equal(textOf(all(v.main, "h1")[0]), V.GRANT_CHANGED_HEAD);
  assert.doesNotMatch(words(v), /cycle 20771/);
  assert.deepEqual(primaries(v), ["What to do"]);
});

test("a key the new authorization dropped: the alert, never Authorize with your wallet", () => {
  const S = signer([changed()], { open: true, grantedFor: null, pending: ["GRANT"], grants: [] });
  assert.equal(S.status.day.state, "GRANT_CHANGED");
  const v = V.today(S, actions());
  assert.doesNotMatch(words(v), /Authorize with your wallet|Add this key/);
  // Without it: Authorize, as before.
  const before = signer([], { open: true, grantedFor: null, pending: ["GRANT"], grants: [] });
  assert.equal(before.status.day.state, "NOT_AUTHORIZED");
});

test("paused before the signature: What to do stays the one primary, Resume the ghost", () => {
  const S = signer([changed()], { open: true });
  S.status.signing_paused = true;
  S.status.paused_unix = NOW - 60;
  assert.equal(S.status.day.state, "GRANT_CHANGED");
  const v = V.today(S, actions());
  assert.deepEqual(primaries(v), ["What to do"]);
  assert.ok(ghosts(v).some((x) => /Resume/.test(x)), ghosts(v).join(" | "));
});

test("dismissed, or past its four days: Today is the day's own again", () => {
  for (const a of [{ ...changed(), acknowledged: true }, changed({ needs: false }), changed({ day: T - 5 })]) {
    if (a.cycle_day === T - 5) a.raised_unix = (T - 5) * DAY + 600;
    const S = signer([a]);
    assert.notEqual(S.status.day.state, "GRANT_CHANGED", JSON.stringify(a));
    assert.doesNotMatch(words(V.today(S, actions())), /not on this computer/);
  }
});

test("an exclusion, or a key that signed elsewhere, comes first", () => {
  const x = signer([changed()], { open: true });
  x.status.keys[0].excluded_until = T + 30;
  assert.equal(x.status.day.state, "EXCLUDED");
  const e = signer([changed()], { open: true });
  e.status.keys[0].elsewhere = { evidence: "VOTE", cycle_day: T - 1, seen_unix: NOW - 600 };
  assert.equal(e.status.day.state, "ELSEWHERE");
});

test("no deadline strip over it: the step to take is the alert's", () => {
  // The list's own deadline in 5 days, nothing newer listed yet: a quiet
  // strip on a calm day, none over the alert.
  const due = (alerts) => {
    const S = signer(alerts);
    S.status.update = { state: "CURRENT", check: true, current: "0.1.0-rc.14", latest: "0.1.0-rc.14", newer: false, severity: null, download_url: "https://6529.io/validator", files: [], deadline_unix: NOW + 5 * DAY, deadline_reason: null, unsafe_reason: null, checked_unix: NOW - 60 };
    return V.today(S, actions()).banner;
  };
  assert.ok(due([]), "a calm day shows the strip");
  assert.equal(due([changed()]), null);
  void win;
});

// Review 7: after an authorization signed here that lists other computers'
// keys too, the done screen says those computers will raise GRANT_CHANGED,
// and which key to look for before That was me.
test("signed here beside other computers: the done screen says they will say it changed, and the key to look for", () => {
  const OTHER = "0x" + "c4".repeat(44) + "4c1b77e0";
  const done = (variant, pubkeys) => {
    const S = state(status({ today: T, now: NOW, grantedFor: ACCOUNT, lastSigned: T - 1, cycles: [rec(T, "OPEN")] }), { grants: [grant({ from: T - 5, state: "EFFECTIVE" })] });
    S.session.mode = "node";
    S.grantPlan = { variant, account: ACCOUNT, keys: [], keep_current: variant === "add" || undefined };
    S.gf = { phase: "done", wallet: { info: { name: "MetaMask" } }, account: ACCOUNT, reply: { effective_from_day: T + 1 },
      draft: { typed: { message: { keys: pubkeys.map((p) => ({ pubkey: p, share: "1" })), authVersion: "3" } }, text: "{}", digest: "0x" + "11".repeat(32), problems: [] } };
    return words(G.grantPage(S, actions()));
  };
  const code = L.keyCode(PUB);
  assert.match(done("add", [OTHER, PUB]), new RegExp(`If your other computer's alert names key ${code}, press That was me there\\.`));
  assert.match(done("move", [OTHER, OTHER.replace(/4c1b77e0$/, "aa00bb11"), PUB]), new RegExp(`If your other computers' alerts name key ${code}, press That was me on each\\.`));
  // Shares changed here: this key was listed already.
  assert.match(done("edit", [OTHER, PUB]), /Your other computer will show an alert: press That was me there\./);
  // This computer alone, or a stop: nothing to say.
  assert.doesNotMatch(done("setup", [PUB]), /That was me/);
  assert.doesNotMatch(done("revoke", []), /That was me/);
});

// The safety lane's split alert (node grant_watch.rs split_words, Left):
// each part by its wallets, never as yours or a thief's.
const SPLIT = "Your account split on Sat 14 Nov 2026 into two accounts: one of wallets 0xaaaa…aaaa and 0xcccc…cccc and one of wallet 0xbbbb…bbbb. This computer's key counts for the one of wallets 0xaaaa…aaaa and 0xcccc…cccc.";
const LEFT = "Wallet 0xbbbb…bbbb left your account on Sat 14 Nov 2026. It is now wallets 0xaaaa…aaaa and 0xcccc…cccc.";

test("a split account on Today: its parts by their wallets, which one this key counts for, and That was me", () => {
  const A = actions();
  const v = V.today(signer([changed({ message: SPLIT })]), A);
  assert.equal(textOf(all(v.main, "h1")[0]), "Your identity split.");
  assert.match(words(v), /One has wallets 0xaaaa…aaaa and 0xcccc…cccc, the other wallet 0xbbbb…bbbb\. This computer's key counts for the first\. If it wasn't you, someone has one of your wallets\./);
  assert.doesNotMatch(words(v), /thief|yours\b/);
  assert.deepEqual(primaries(v), ["What to do"]);
  assert.deepEqual(ghosts(v), ["That was me"]);
  // the key in the other part; three parts, none listing it
  const other = V.grantChangedWords({ message: SPLIT.replace("counts for the one of wallets 0xaaaa…aaaa and 0xcccc…cccc.", "counts for the one of wallet 0xbbbb…bbbb.") });
  assert.match(other.lede, /This computer's key counts for the other\.$/);
  const three = V.grantChangedWords({ message: "Your account split on Sat 14 Nov 2026 into three accounts: one of wallet 0xaaaa…aaaa, one of wallet 0xcccc…cccc and one of wallet 0xbbbb…bbbb. None lists this computer's key." });
  assert.equal(three.lede, "One has wallet 0xaaaa…aaaa, one wallet 0xcccc…cccc and one wallet 0xbbbb…bbbb. None lists this computer's key.");
});

test("a wallet that left on Today: who left, what the account is now", () => {
  const v = V.today(signer([changed({ message: LEFT })]), actions());
  assert.equal(textOf(all(v.main, "h1")[0]), "Wallet 0xbbbb…bbbb left your identity.");
  assert.match(words(v), /left your identity\. It is now wallets 0xaaaa…aaaa and 0xcccc…cccc\. If it wasn't you/);
  assert.doesNotMatch(words(v), /Sat 14 Nov 2026/);
  assert.equal(V.grantChangedWords({ message: "Wallets 0xbbbb…bbbb and 0xdddd…dddd left your account on Sat 14 Nov 2026. It is now wallet 0xaaaa…aaaa." }).h1, "Wallets 0xbbbb…bbbb and 0xdddd…dddd left your identity.");
});

test("a split, then a part's own change: the split leads, and That was me stays on History", () => {
  const ch = "Your account's authorization changed, and it wasn't made on this computer. Wallet 0x9c1e…07aa signed it. It lists the same keys.";
  const v = V.today(signer([changed({ message: `${SPLIT} ${ch}` })]), actions());
  assert.equal(textOf(all(v.main, "h1")[0]), "Your identity split.");
  assert.deepEqual(ghosts(v), ["See every change"]);
  // a change, then a wallet that left: the latest leads
  const w = V.grantChangedWords({ message: `${ch} ${LEFT}` });
  assert.equal(w.h1, "Wallet 0xbbbb…bbbb left your identity.");
  assert.equal(w.many, true);
  assert.deepEqual(V.grantSegments(`${SPLIT} ${ch}`), [SPLIT, ch]);
});

test("History's row says a split and a wallet that left as Today does, the parts by their wallets", () => {
  const S = signer([]);
  const row = (m) => P.alertText({ code: "GRANT_CHANGED", level: "AL1", message: m, cycle_day: T, raised_unix: NOW }, S);
  assert.equal(row(SPLIT), "**Your identity split.** One has wallets 0xaaaa…aaaa and 0xcccc…cccc, the other wallet 0xbbbb…bbbb. This computer's key counts for the first. If it wasn't you, someone has one of your wallets.");
  assert.equal(row(LEFT), "**Wallet 0xbbbb…bbbb left your identity.** It is now wallets 0xaaaa…aaaa and 0xcccc…cccc. If it wasn't you, someone has one of your wallets.");
  // with a later change: the node's words, every change, first sentence bold
  const ch = "Your account's authorization changed, and it wasn't made on this computer. Wallet 0x9c1e…07aa signed it. It lists the same keys.";
  assert.ok(row(`${SPLIT} ${ch}`).startsWith("**Your identity split on Sat 14 Nov 2026 into two identities:"), row(`${SPLIT} ${ch}`));
  assert.doesNotMatch(row(`${SPLIT} ${ch}`), /\baccounts?\b/);
});

// The split's fourth review: each part by its place after the list, the
// rest of the node's sentences under the facts, a split leading wherever
// it is, and the account a change names while several are watched.
test("the stolen wallet's removal: the parts by their place, and which has none counting under the facts", () => {
  const removal = "Your account split on Sat 14 Nov 2026 into two accounts: one of wallets 0xaaaa…aaaa and 0xcccc…cccc and one of wallet 0xbbbb…bbbb. This computer's key counts for the one of wallet 0xbbbb…bbbb. No authorization counts for the one of wallets 0xaaaa…aaaa and 0xcccc…cccc.";
  const v = V.today(signer([changed({ message: removal })]), actions());
  const t = words(v);
  assert.match(t, /Your identity split\. One has wallets 0xaaaa…aaaa and 0xcccc…cccc, the other wallet 0xbbbb…bbbb\. This computer's key counts for the other\. No authorization counts for the first\./);
  assert.equal(t.split("0xaaaa…aaaa").length - 1, 1, "each wallet named once");
  const w = V.splitWords("Your account split on Sat 14 Nov 2026 into three accounts: one of wallet 0xaaaa…aaaa, one of wallet 0xcccc…cccc and one of wallet 0xbbbb…bbbb. This computer's keys count for the one of wallet 0xaaaa…aaaa and the one of wallet 0xbbbb…bbbb. No authorization counts for the one of wallet 0xcccc…cccc.");
  assert.equal(w.lede, "One has wallet 0xaaaa…aaaa, one wallet 0xcccc…cccc and one wallet 0xbbbb…bbbb. This computer's keys count for the first and the third.");
  assert.equal(w.extra, "No authorization counts for the second.");
  // a split added to the day's earlier open alert still leads
  const ch = "Your account's authorization changed, and it wasn't made on this computer. Wallet 0x9c1e…07aa signed it. It lists the same keys.";
  assert.equal(V.grantChangedWords({ message: `${ch} ${removal}` }).h1, "Your identity split.");
});

test("while several accounts are watched, a change's account is said under its facts", () => {
  const msg = `${CHANGED} This is the account of wallets 0xaaaa…aaaa and 0xcccc…cccc.`;
  const v = V.today(signer([changed({ message: msg })]), actions());
  const t = words(v);
  assert.match(t, /keeps this computer's key\. This is the identity of wallets 0xaaaa…aaaa and 0xcccc…cccc\./);
  assert.doesNotMatch(t, /If it wasn't you/);
  assert.deepEqual(ghosts(v), ["That was me"]);
});

// History prints the node's sentences word for word after the first, so
// each one the node sends today (grant_watch.rs, "account") reads
// "identity" there too.
test("History given the node's real sentence shows 'identity'", () => {
  const S = signer([]);
  const row = (m) => P.alertText({ code: "GRANT_CHANGED", level: "AL1", message: m, cycle_day: T, raised_unix: NOW }, S);
  const real = [
    CHANGED,
    "Your account's authorization changed back to an earlier one, which wallet 0x2b90…41d7 signed. The one after it no longer counts.",
    "Your account has no authorization that counts from Sat 14 Nov 2026, so its keys don't sign. Wallet 0x2b90…41d7 signed one this computer didn't make.",
    `${SPLIT} ${CHANGED}`,
    `${CHANGED} ${LEFT}`,
    "Wallets 0xbbbb…bbbb and 0xdddd…dddd left your account on Sat 14 Nov 2026. It is now wallet 0xaaaa…aaaa.",
    `${CHANGED} This is the account of wallets 0xaaaa…aaaa and 0xcccc…cccc.`,
  ];
  for (const m of real) {
    assert.match(m, /\baccount\b/, "the node's own words");
    const t = row(m);
    assert.match(t, /\bidentity\b/, t);
    assert.doesNotMatch(t, /\baccounts?\b/, t);
  }
  assert.ok(row(real[1]).startsWith("**Your identity's authorization changed back to an earlier one, which wallet 0x2b90…41d7 signed.**"), row(real[1]));
});

// The node's alert words say "account" today (grant_watch.rs); the page
// says "identity" either way, and reads the node's words in either word,
// so it keeps working when the node's words change.
test("the node's grant alert in either word: the page says identity", () => {
  for (const word of ["account", "identity"]) {
    const split = V.grantChangedWords({ message: `Your ${word} split on Sat 14 Nov 2026 into two accounts: one of wallets 0xaaaa…aaaa and 0xcccc…cccc and one of wallet 0xbbbb…bbbb. This computer's key counts for the one of wallet 0xbbbb…bbbb.` });
    assert.equal(split.h1, "Your identity split.", word);
    const left = V.grantChangedWords({ message: `Wallet 0xbbbb…bbbb left your ${word} on Sat 14 Nov 2026.` });
    assert.equal(left.h1, "Wallet 0xbbbb…bbbb left your identity.", word);
    const none = V.grantChangedWords({ message: `Your ${word} has no authorization that counts from Sun 15 Nov 2026.`, cycle_day: null });
    assert.equal(none.h1, "No authorization of your identity counts.", word);
    const which = V.grantChangedWords({ message: `Your ${word}'s authorization changed on Sat 14 Nov 2026. It adds key 9f3a2c71. This is the ${word} of wallets 0xaaaa…aaaa and 0xcccc…cccc.` });
    assert.equal(which.small, "This is the identity of wallets 0xaaaa…aaaa and 0xcccc…cccc.", word);
  }
});

// The validator key in one set of words (reports B21, B25, B26, B28,
// B29, B39, B48): the explainer word for word as the archived key guide has it, and
// each screen's short version of it.
//
//   node --test crates/node-ui/tools/keys.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, PUB, KEY_ID, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const U = await import("../assets/setup.js");
const G = await import("../assets/grant.js");
const L = await import("../assets/lib.js");
const { VALIDATOR_COVER, COVER_BEFORE_SEAT } = await import("../assets/chain.js");

const HERE = dirname(fileURLToPath(import.meta.url));
const DOC = readFileSync(join(HERE, "..", "tests", "fixtures", "help", "keys.md"), "utf8");
const CSS = readFileSync(join(HERE, "..", "assets", "app.css"), "utf8");
const T = V.MAINNET_FIRST_DAY + 5;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
const flat = (s) => s.replace(/\s+/g, " ").trim();
const setup = (o) => ({ detected_mode: "home", reason: "", os: "windows", device: "PC", headless: false, cores: 8, ram_gb: 16, disk_free_gb: 412, tier: "GOOD", continent_guess: "EUROPE", own_node_found: false, key_password: false, forget_password: false, configurable: [], settings: null, ...o });
// What read as filler, and the claims that were wrong.
const WRONG = /For a backup|never a copy|the other signs|so both sign|signs from both|another computer can sign|votes and 6529|only the validator can read|A message, not a transaction|whole permission|holds your cards|won't do/;

// The answers under each "## " heading of the archived key guide, as plain text.
function docAnswers() {
  const out = new Map();
  for (const part of DOC.split(/^## /m).slice(1)) {
    const [q, ...rest] = part.split("\n");
    out.set(q.trim(), flat(rest.join("\n").replace(/^- /gm, "")));
  }
  return out;
}

// the archived key guide names the validator's page where the page says "this page"
// (pages.js STEP_INTRO), its one difference.
test("How keys work says what the archived key guide says, word for word, in the same order", () => {
  const doc = docAnswers();
  assert.deepEqual(P.KEY_FAQ.map(([q]) => q), [...doc.keys()]);
  const asDoc = (t) => t.replace(P.STEP_INTRO("this page"), P.STEP_INTRO("the validator's page"));
  for (const [q, blocks] of P.KEY_FAQ) {
    assert.equal(asDoc(flat(blocks.flat().join(" "))), doc.get(q), q);
  }
  assert.ok(doc.get("If someone gets a wallet in your identity").includes(P.STEP_INTRO("the validator's page")));
  assert.ok(flat(P.KEY_FAQ.flat(3).join(" ")).includes(P.STEP_INTRO("this page")));
  assert.equal(P.KEY_FAQ.length, 10);
});

// The stolen-wallet step by the rule this validator has read
// (30 Nov: no date on the page once it knows). the archived key guide can't switch,
// so it keeps the dated step, KEY_FAQ's, which the page shows only until
// the chain is read (recheck the date at each cut).
test("the stolen-wallet step: present tense under rule version 7, the identity's balance before it, dated until the chain is read", async () => {
  store.clear();
  const E = await import("../assets/explain.js");
  const C = await import("../assets/chain.js");
  const at = (chain) => { const S = state(status({ today: T })); S.chain = chain; return S; };
  const how = (S) => flat(words(P.keysHow(S, actions())));
  const help = (S) => flat(words(E.topic(S, actions(), "keys")));
  const now = at({ state: "live", rule_version: 7 }), before = at({ state: "live", rule_version: 6 }), unread = at(null);
  // these words, word for word
  assert.equal(P.LEAVE_STEPS.now, "Take each wallet you keep out of the identity: on the validator's page, open Identity and choose Leave this identity, signed by the wallet that leaves. The wallet that leaves pays its fee when the identity has too little left in it, so keep a little in that wallet. Send nothing to the stolen wallet.");
  assert.equal(P.LEAVE_STEPS.before, "Take each wallet you keep out of the identity: on the validator's page, open Identity and choose Leave this identity, signed by the wallet that leaves. Each leave's fee comes from the identity's balance. If it's empty, add a little first with Add $fake6529 on the same page, and leave right after, because the thief can take it too.");
  assert.equal(E.LEAVE_HOW_STEPS.now, "On Identity, take each wallet you keep out of the identity, signed by that wallet. The wallet that leaves pays its fee when the identity has too little left in it, so keep a little in that wallet, and send nothing to the stolen wallet.");
  assert.equal(E.LEAVE_HOW_STEPS.before, "On Identity, take each wallet you keep out of the identity, signed by that wallet. Each leave's fee comes from the identity's balance: if it's empty, add a little first and leave right after, because the thief can take it too.");
  // each state shows its own step, on How keys work and in Help
  for (const [S, step, other] of [[now, "now", ["before", "dated"]], [before, "before", ["now", "dated"]], [unread, "dated", ["now", "before"]]]) {
    assert.ok(how(S).includes(P.LEAVE_STEPS[step]), `How keys work, ${step}`);
    assert.ok(help(S).includes(E.LEAVE_HOW_STEPS[step]), `Help, ${step}`);
    for (const o of other) {
      assert.ok(!how(S).includes(P.LEAVE_STEPS[o]), `How keys work, ${step}: not ${o}`);
      assert.ok(!help(S).includes(E.LEAVE_HOW_STEPS[o]), `Help, ${step}: not ${o}`);
    }
    const t = `${how(S)} ${help(S)}`;
    assert.doesNotMatch(t, /rule version 7/i, step);
    if (step === "dated") assert.match(t, /From Tuesday 1 December, the wallet that leaves pays its fee/);
    else assert.doesNotMatch(t, /Tuesday 1 December|Before that, each leave/, step);
  }
  assert.doesNotMatch(`${how(before)} ${help(before)}`, /pays its fee/);
  assert.doesNotMatch(`${how(now)} ${help(now)}`, /Each leave's fee comes from/);
  // the archived key guide has the dated step, word for word
  assert.ok(flat(DOC.replace(/^- /gm, "")).includes(P.LEAVE_STEPS.dated));
  // a rule version read, and only then
  for (const c of [null, undefined, {}, { rule_version: null }, { rule_version: "" }]) assert.equal(C.ruleKnown(c), false, JSON.stringify(c));
  for (const c of [{ rule_version: 6 }, { rule_version: 7 }, { rule_version: "7" }]) assert.equal(C.ruleKnown(c), true, JSON.stringify(c));
});

// The stolen-wallet answer without signing rules (chain-tx control.rs:8-21):
// any wallet takes itself out, the long-standing wallets remove another,
// which the page can't do yet. How keys work, the archived key guide and Help say
// their shared words the same way.
test("the stolen-wallet answers in How keys work, the archived key guide and Help share their words", async () => {
  store.clear();
  const E = await import("../assets/explain.js");
  const C = await import("../assets/chain.js");
  const [, blocks] = P.KEY_FAQ.find(([q]) => q === "If someone gets a wallet in your identity");
  const how = flat(blocks.flat().join(" "));
  const doc = docAnswers().get("If someone gets a wallet in your identity");
  const help = flat(words(E.topic(state(status({ today: T })), actions(), "keys")));
  for (const words of [
    "can do that only with the wallet whose validator stands for your identity, or with a wallet that can change your rules by itself",
    "They can't move the NFTs in your other wallets.",
    "Without signing rules, ",
    "only your long-standing wallets can",
  ]) for (const [t, where] of [[how, "How keys work"], [doc, "the archived key guide"], [help, "Help"]]) assert.ok(t.includes(words), `${where}: ${words}`);
  assert.ok(help.includes("Without signing rules, a thief with one of your wallets can swap in validator keys of their own. With signing rules, they can do that only with the wallet whose validator stands for your identity, or with a wallet that can change your rules by itself. They can't move the NFTs in your other wallets. With signing rules, remove it on Identity: Remove a wallet. Without signing rules, only your long-standing wallets can remove another wallet, and this app can't do that yet, so take your wallets out and start again:"));
  assert.equal(P.LEAVE_TODAY, "Leave today too: if the stolen wallet is your only long-standing wallet, the thief can set signing rules at once that stop your wallets leaving on their own.");
  // right after the leave step, in the page as it shows each rule version, and in the archived key guide
  for (const c of [null, { state: "live", rule_version: 6 }, { state: "live", rule_version: 12 }]) {
    const steps = P.keyFaq({ chain: c }).find(([q]) => q === "If someone gets a wallet in your identity")[1].find(Array.isArray);
    const at = steps.indexOf(P.LEAVE_TODAY);
    assert.ok(at > 0 && Object.values(P.LEAVE_STEPS).includes(steps[at - 1]), JSON.stringify(c));
  }
  assert.ok(doc.includes(`${P.LEAVE_STEPS.dated} ${P.LEAVE_TODAY}`));
  // Help: the way with rules first, then the steps, the first today and the
  // leave with How keys work's warning right after it
  assert.ok(help.includes("They can't move the NFTs in your other wallets. With signing rules, remove it on Identity: Remove a wallet. Without signing rules, only your long-standing wallets can remove another wallet"), "Help: the way with rules");
  const helpSteps = all(E.topic(state(status({ today: T })), actions(), "keys").main, "li").map((li) => flat(textOf(li)));
  const leaveAt = helpSteps.findIndex((x) => /take each wallet you keep out of the identity/i.test(x));
  assert.ok(leaveAt > 0 && helpSteps[leaveAt + 1] === P.LEAVE_TODAY, `Help: the warning after the leave: ${JSON.stringify(helpSteps)}`);
  assert.ok(helpSteps[leaveAt - 1].startsWith("Today, move the NFTs out of the stolen wallet"), "Help: the first step today");
  for (const [t, where] of [[how, "How keys work"], [doc, "the archived key guide"], [help, "Help"]]) assert.doesNotMatch(t, /take only itself out|until a later update|add wallets to it, up to 16/, where);
  assert.equal(C.VALIDATOR_COVER_IN_GUIDE, blocks[1]);
  // a long-standing wallet removes at once a probationary wallet: one whose
  // join waited, signed by one wallet or by long-standing wallets short of
  // more than half, for 7 days after it binds (chain-exec control.rs:19,
  // :38-42, :70-71; a join signed by more than half binds otherwise,
  // membership.rs:120): right after the stolen wallet's changes that apply
  // at once, in How keys work and the archived key guide
  const atOnce = "If the stolen wallet is your only long-standing wallet, its changes apply at once. A long-standing wallet can also remove, at once, a wallet added in the past 7 days without more than half of your long-standing wallets signing. A change to a consolidation";
  for (const [t, where] of [[how, "How keys work"], [doc, "the archived key guide"]]) assert.ok(t.includes(atOnce), where);
  // the archived installation guide's theft line carries the same way out
  const install = flat(readFileSync(join(HERE, "..", "tests", "fixtures", "help", "INSTALL.md"), "utf8"));
  assert.ok(install.includes(`${P.STEP_INTRO("the validator's page").replace(/:$/, "")} move the NFTs out of the stolen wallet`), "the archived installation guide");
  assert.doesNotMatch(install, /take only itself out/, "the archived installation guide");
});

test("the explainer page shows the eight questions and the way back", () => {
  store.clear();
  const v = P.keysHow(state(status({ today: T })), actions());
  assert.deepEqual(all(v.main, "h2").map(textOf), P.KEY_FAQ.map(([q]) => q));
  assert.equal(v.title, "How keys work");
  assert.match(words(v), /Without signing rules, you can use any wallet in the identity that holds your TDH\. With signing rules, use the wallet they name for your validator\. A wallet in no identity counts on its own\. A vault such as a Safe can't sign this authorization\. Your wallet signs one message listing your validator keys and each key's share\. Signing this authorization costs no gas and moves nothing\. It usually counts from the next day's result and replaces the previous authorization\. Until it counts, your computer is a Watcher\. It follows the network and checks each day's result without signing\. From then on it's a Signer\./);
  const setupNow = P.keysHow(state(status({ today: T, pending: ["GRANT"] })), actions());
  assert.ok(all(setupNow.main, "a").some((a) => a.getAttribute("href") === "/setup/authorize"), "back to the step it came from");
  const routes = readFileSync(join(HERE, "..", "src", "routes.rs"), "utf8");
  assert.match(routes, /"\/keys\/how",/);
  assert.match(readFileSync(join(HERE, "..", "assets", "app.js"), "utf8"), /p === "\/keys\/how"\) return keysHow/);
});

test("the made key's card says what the key does, how it is kept, and what to do, on Windows", () => {
  store.clear();
  const S = state(status({ today: T, cycles: [rec(T, "OPEN")], pending: ["GRANT"] }), { setup: setup() });
  const t = words(U.lockKey(S, actions()));
  // language round 3: the wallet shows only the characters; language round
  // 4: picture.js stripes() draws the bars from the code's own 8
  // characters, two per bar, so the words say so
  // language round 6 (lean, docs/ui-words.md): the check in the open, the
  // bars behind their How?
  assert.match(t, /When you authorize it, check that your wallet shows 9f3a2c71\. What the bars mean The coloured bars are drawn from those 8 characters, so another key looks different\. Your wallet shows only the characters\./);
  // B25's disclosure behind "Who can use it", with what a
  // person at this computer can and can't do (language round 6: the open
  // card read as a password on a sticky note, and "by accident" calmed no
  // one)
  assert.match(t, /It can't move NFTs or funds, and it isn't your wallet\. Who can use it Its password sits in a file beside it, so the validator starts by itself\. Anyone who uses this computer could copy the key\. Keep access to it private\./);
  assert.match(t, /It signs your identity's daily TDH result\./);
  assert.doesNotMatch(t, /thief|misuse it by accident/);
  // language round 3: never "in one place"
  // 14 Nov: one fold a card; what the record needs is the folder
  // card's What a copy does
  assert.match(t, /It keeps a record of what it signed\. How keys work/);
  // language round 6: one line with what the system's backup does, the new
  // computer's step in the open, the rest in the fold; no "clone", and the
  // choice by the name the Authorize step shows (grant.js keepChoice)
  assert.match(t, /Keep its folder on this computer\. File History and OneDrive leave it out\. On a new computer, install the validator fresh\. Its Authorize step asks about your old key\. Choose “Keep only this computer's key”\./);
  assert.match(t, /What a copy does File History and OneDrive leave the validator's folder out\. Restoring from them is safe once the validator on the old computer is off and stays off\. If you copy your whole disk to another drive, don't start the validator from that copy\./);
  assert.doesNotMatch(t, /usual backups are fine|Never restore|clone/);
  // language round 3: who can cause it first, then the cost; language round
  // 6: "a year or more", the keys by what they are before anything is
  // authorized, and the transfer tool in Keys › How keys work
  assert.match(t, /Running the same key on two computers can make it sign two different results for one day\. This can happen if you copy the validator's folder to another computer or someone who can use this computer copies the key\. If you restore from File History or OneDrive, keep the validator on the old computer off\. If it happens, the network ignores your identity's signatures for 30 days, or a year or more if it has happened before in the past two years\. This key, and any key authorized with it, can't sign for your identity again\. You make a new key on each computer, and one wallet signature adds them\. Your NFTs, TDH and identity aren't affected\./);
  assert.doesNotMatch(t, /transfer tool|Settings › Apps|that authorization/);
  assert.doesNotMatch(t, /at least 30 days/);
  assert.match(t, /This computer has its validator key\. It's separate from your wallet and its seed phrase\./);
  // one date, the first signature's, and no role names here (language
  // round 5); a node with its history signs from the day it counts
  assert.match(t, /Once your wallet authorizes it, this computer signs each day by itself, from Sat 7 Nov\./);
  assert.doesNotMatch(t, /Watcher|Signer|the network's first day/);
  assert.doesNotMatch(t, /signs nothing/);
  assert.doesNotMatch(t, /Until this computer first signs|Watcher:/);
  assert.match(t, /How keys work/);
  assert.doesNotMatch(t, WRONG);
  assert.doesNotMatch(t, /can never sign twice/, "true only while it is the only copy");
});

test("before the key is made, one key, one computer is about copies, and a second computer is no backup", () => {
  store.clear();
  const S = state(status({ today: T, noKey: true, cycles: [rec(T, "OPEN")], pending: ["KEY", "GRANT"] }), { setup: setup() });
  const v = U.lockKey(S, actions());
  const t = words(v);
  // language round 3: the copy warning once, after the key exists; before
  // it, what the key can do and how it is kept, each said once
  assert.doesNotMatch(t, /Keep each key on one computer|What a copy does/);
  // what it can't do first (language round 5)
  // language round 6: one line each, B25's disclosure behind
  // "Who can use it"
  assert.match(t, /What this key can do It can't move NFTs or funds, and it isn't your wallet\. Who can use it Its password sits in a file beside it, so the validator starts by itself\./);
  assert.match(t, /It signs your identity's daily TDH result, once your wallet authorizes it\./);
  // Keep the warning and the way back together.
  // (language round 5: the card ended on a threat)
  // 14 Nov: in the same fold, one fold a card
  assert.match(t, /Its password sits in a file beside it, so the validator starts by itself\. Anyone who uses this computer could copy the key\. Keep access to it private\. ?A copy of your key could sign a different TDH result for the same day\. The network would then ignore your identity's signatures for 30 days, or a year or more if it has happened before in the past two years\. You'll need fresh keys\. Your NFTs and TDH stay the same\./);
  assert.equal((t.match(/can't move NFTs or funds/g) || []).length, 1, "said once on the page");
  assert.match(t, /Make my key Back It takes about a second, and you type nothing\./);
  // B76: rc.5 has no typed-password form
  assert.doesNotMatch(t, /Type it again|At least 10 characters|Lock this/);
  assert.doesNotMatch(t, WRONG);
  assert.doesNotMatch(t, /Why\?/);
});

test("the Authorize step says it plainly, and the purpose sentence has no quote mark", () => {
  store.clear();
  const st = status({ today: T, cycles: [rec(T, "OPEN")], pending: ["GRANT"] });
  const S = state(st, { setup: setup() });
  S.gf = { phase: "connect" };
  const t = words(U.authorize(S, actions()));
  // what the signature makes the holder (language round 5)
  // language round 6: 20 words at most
  assert.match(t, /Authorize with your wallet\. Your wallet signs one message\. It costs no gas and moves nothing\./);
  assert.match(t, /Your wallet will show this sentence/);
  assert.match(t, new RegExp(G.PURPOSE.replace(/[.]/g, "\\.")), "the purpose, unchanged");
  // language round 5: "these keys" for one key, said first
  // language round 6: the gloss behind its How?
  assert.match(t, /What it means “These keys” are the keys listed under it in your wallet, here only this computer's\. “TDH roots” are the daily results, each packed into one short code\. “This account” is your identity, or this wallet alone if it's in no identity\. Signing allows nothing beyond the sentence\./);
  // language round 5: each unconsolidated wallet is its own account
  assert.match(t, /Use any of the wallets in the identity that holds your TDH\. No identity\? Use the wallet with the most TDH\./);
  // language round 6: behind a How? beside the button
  assert.match(t, /Who sees it The authorization is public, like everything your wallet does on Ethereum\. It shows this wallet and its keys, never where you are, and it can't move anything\./);
  assert.doesNotMatch(t, /Each wallet supplies its own name/);
  assert.doesNotMatch(t, /look the wallet up/);
  assert.doesNotMatch(t, WRONG);
  // The last rule for the glyph wins: none.
  const rules = [...CSS.matchAll(/\.promise q::before \{([^}]*)\}/g)].map((m) => m[1]);
  assert.match(rules[rules.length - 1], /content: none/);
});

test("a wallet outside the account is told B28's sentence; a Safe and a delegate are named plainly", () => {
  store.clear();
  const S = state(status({ today: T }), { setup: setup() });
  S.gf = { phase: "wrongacct", wallet: { info: { name: "MetaMask" } }, account: ACCOUNT, acct: { address: ACCOUNT, wallets: [ACCOUNT], tdh: 0, delegate_only: false } };
  const t = words(U.authorize(S, actions()));
  // B28's sentence once on the page (language round 3)
  assert.match(t, /switch to another wallet in your identity, then connect again\./);
  assert.equal((t.match(/Use any of the wallets in the identity that holds your TDH|Any of the wallets in the identity that holds your TDH/g) || []).length, 1);
  // language round 4: a vault and a delegated hot wallet, in a collector's words
  // language round 6: one line each, the rest behind its How?
  assert.match(t, /A vault such as a Safe can't sign in this version\. How\? Use an ordinary wallet in the same identity as the vault\./);
  // language round 5: no "hot wallet"
  // language round 6: which wallet, for a holder who mints with a delegate
  assert.match(t, /A wallet you only delegated to can't sign\. How\? Permission to mint does not authorize a validator\. Use the wallet you delegated from if it belongs to this identity\./);
  assert.match(t, /Any of the wallets in the identity that holds your TDH\. A wallet in no identity counts on its own: use the one with the most TDH\./);
  assert.doesNotMatch(t, /hot wallet/);
  assert.doesNotMatch(t, WRONG);
});

test("a wallet the validator can't check yet: no TDH on a PC, the fixed sentence", () => {
  store.clear();
  const st = status({ today: T, cycles: [rec(T, "OPEN")], pending: ["GRANT"], history: "NONE" });
  const S = state(st, { setup: setup() });
  S.gf = { phase: "connect", wallet: { info: { name: "Rabby Wallet" } }, account: ACCOUNT, acct: { address: ACCOUNT, wallets: [ACCOUNT], tdh: null, tdh_state: "UNKNOWN", latest_grant: null }, verdict: "unknown" };
  const t = words(U.authorize(S, actions()));
  // the sentences of B31 and B28, then that every new validator is in
  // this state, and where the holder hears of a wrong wallet, all in view
  // (language round 5)
  // language round 6: "it can't check, so sign anyway" read backwards; the
  // two sentences of B31, then where and when the holder hears of it
  // lean: B31's two sentences in the open, the third behind its How?
  // the day only where it is true: a later day, when the history comes
  assert.match(t, /Can't check this wallet yet\. This validator looks up your identity's TDH once it has downloaded Ethereum's history\. How\? If the wallet you sign with holds no TDH, Today says so once this computer has the history, and you sign again with another\./);
  assert.match(t, /Use any of the wallets in the identity that holds your TDH\. No identity\? Use the wallet with the most TDH\./);
  assert.doesNotMatch(t, /so you can sign now/);
  assert.doesNotMatch(t, /Which wallet should I use|Today tells you/);
  assert.doesNotMatch(t, /nothing else happens/);
  assert.doesNotMatch(t, /PC has no TDH|simply|Nothing is at risk/);
});

test("Keys: another computer splits the weight, it doesn't stand in for this one", () => {
  store.clear();
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 1 }), { setup: setup(), grants: [grant({ state: "EFFECTIVE", from: T - 3 })] });
  const v = P.keys(S, actions(), "");
  const t = words(v);
  // language round 4: shares, never weight or a split
  // language round 5: why anyone would run more than one, and no backups;
  // lean (docs/ui-words.md): behind its How?, beside what the buttons do
  // language round 6: what more computers are for, said as shares, and no
  // "backups" (the rule); what Replace costs
  // one fold for the buttons (14 Nov: one fold a card)
  // one fold for the buttons (14 Nov: one fold a card), within a How?'s words
  assert.match(t, /What these buttons do .*Up to 16 computers can share your identity; one that's off leaves its share uncounted\./);
  assert.doesNotMatch(t, /backup/i);
  assert.match(t, /What these buttons do Replace makes a new key here and needs one wallet signature\. So does Stop\. Change shares sets each computer's part\./);
  // another account lives in How keys work (language round 5)
  assert.ok(!all(v.main, "a").some((a) => a.getAttribute("href") === "/keys/move"));
  assert.ok(all(P.keysHow(S).main, "a").some((a) => a.getAttribute("href") === "/keys/move" && /Use this computer for a different 6529 identity/.test(textOf(a))));
  assert.doesNotMatch(t, /weight is split|Change the split|Change the keys/);
  assert.ok(all(v.main, "a").some((a) => a.getAttribute("href") === "/help/keys" && /Keys and wallets/.test(textOf(a))));
  assert.doesNotMatch(t, WRONG);
  const add = words(P.keys(S, actions(), "add"));
  assert.doesNotMatch(add, WRONG);
  assert.match(add, /Each computer has its own key\. Add the other computer's key here and choose each computer's share of your identity\./);
  // language round 3: a join code holds the key's public part, never a "half"
  // language round 6: "scared to paste the wrong thing"
  assert.match(add, /The other computer shows its join code\. Paste it in the Join code box here\. This page says so if it isn't one\./);
  // rc.9: the Authorize step's fold by its own name
  assert.match(add, /under Other ways to sign, open “Another computer that runs the validator” and paste this wallet's address:/);
  // language round 4: both choices that step offers
  assert.match(add, /Another way Or sign on the other computer instead\. At its Authorize step, connect a wallet of this identity\. The page then asks whether to add that computer's key to your keys or replace them with it\./);
  assert.doesNotMatch(add, /public half|equally safe/);
});

test("Help and the exclusion say what an exclusion does, and votes on 6529.io are not in it", async () => {
  store.clear();
  const E = await import("../assets/explain.js");
  const S0 = state(status({ today: T }));
  const h = words(E.topic(S0, actions(), "keys"));
  const g = words(E.topic(S0, actions(), "glossary"));
  // the ladder as the other pages say it (language round 5)
  assert.match(h, /Your identity then stops counting in daily TDH: 30 days the first time, 1 year if it happens again within two years, and 4 years if it happened twice before within two years\. The keys in that authorization never count for it again\. Your TDH, NFTs and funds don't change\./);
  assert.match(g, /Share ?Each key's part of your identity's weight\./);
  // B77: a Signer once its authorization counts
  assert.match(g, /Signer ?A computer whose key's authorization counts\./);
  assert.match(g, /Watcher ?A computer whose key isn't in an authorization that counts yet\./);
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 2 });
  st.keys[0].excluded_until = T + 30;
  const t = words(V.today(state(st), actions()));
  // language rounds 4 and 6: what it means in 8 words, and what is safe
  assert.match(t, /Your identity isn't counted until /);
  // language rounds 5 and 6: what is safe, then what fixes it
  assert.match(t, /Your NFTs and funds are safe\./);
  assert.match(t, /A new key counts from /);
  assert.doesNotMatch(t, /votes and everything/);
});

test("after signing, where the authorization went and what it holds are two plain rows", () => {
  store.clear();
  const O = V.machine(state(status({ today: T }), { setup: setup() }));
  // language round 6: what makes it ordinary
  assert.equal(V.sentWords(2, O), "To the 2 validators this computer is connected to, which pass it on. It's public, like everything your wallet does on Ethereum.");
  assert.equal(V.sentWords(0, O), "Not yet. Your authorization goes out by itself once this computer connects.");
  const S = state(status({ today: T }), { setup: setup() });
  S.session.mode = "node";
  S.gf = { phase: "done", wallet: { info: { name: "MetaMask" } }, account: ACCOUNT, reply: { effective_from_day: T + 1 },
    draft: { typed: { message: { keys: [{ pubkey: PUB, share: "1" }], authVersion: "1" } }, text: "{}", digest: "0x" + "11".repeat(32), problems: [] } };
  S.lastGrant = { version: 1, effective_from_day: T + 1, keys: [{ pubkey: PUB, share: "1" }] };
  const t = words(G.grantPage(S, actions()));
  assert.match(t, /Sent To the 4 validators this computer is connected to, which pass it on\. It's public, like everything your wallet does on Ethereum\./);
  // "public part" and "internet address", as every other screen
  // (language round 5)
  // language round 6: the key by its code, as the setup screens show it
  assert.match(t, /Contains Your wallet address, the key's code and its share\. It doesn't contain your internet address or where you are\./);
  assert.match(t, /Valid from /);
  assert.doesNotMatch(t, /Never where you are/);
});

test("the key's password is said to sit beside the key, wherever the page names it", () => {
  const O = V.machine(state(status({ today: T }), { setup: setup() }));
  assert.equal(O.keychain, "a file next to the key");
  void KEY_ID; void DAY;
});

test("after Stop every key, the page names the account, what was signed and what is next", () => {
  store.clear();
  const S = state(status({ today: T, grantedFor: ACCOUNT, peers: 1 }), { setup: setup() });
  S.status.keys[0].authorized_by = ACCOUNT;
  S.session.mode = "node";
  S.grantPlan = { variant: "revoke", account: ACCOUNT, keys: [] };
  S.gf = { phase: "done", wallet: { info: { name: "MetaMask" } }, account: ACCOUNT, reply: { effective_from_day: T + 1 },
    draft: { typed: { message: { keys: [], authVersion: "2" } }, text: "{}", digest: "0x" + "11".repeat(32), problems: [] } };
  S.lastGrant = { version: 2, effective_from_day: T + 1, keys: [] };
  const t = words(G.grantPage(S, actions()));
  // language round 6: 8 words, and the lede in 20 (the account is the
  // eyebrow's, the day the headline's); sent and public in Today's words
  // (views.js sentWords)
  assert.match(t, /Authorization #2 · for 0x7a3f…c91e Your keys stop signing on .+\. The new authorization lists no keys\. It cost no gas\./);
  assert.match(t, /Sent To the validator this computer is connected to, which passes it on\. It's public, like everything your wallet does on Ethereum\./);
  assert.match(t, /Contains Your wallet address and an empty key list\./);
  // what this computer does then, with no role's name (language round 5),
  // and no closing line (language round 5)
  // language round 6: "follows" read as on Twitter
  // (rc.10: when it stops is the headline's, said once)
  assert.match(t, /Your keys stop signing on Sat 7 Nov\./);
  assert.match(t, /Contains Your wallet address and an empty key list\. To sign for another identity, make a new key in Keys\./);
  assert.doesNotMatch(t, /signs for no account/);
  assert.doesNotMatch(t, /Watcher|Thank you for validating/);
  assert.doesNotMatch(t, /Done\.|none: every key stops|No gas, no transaction|the 1 validator|Never where you are/);
});

// -------------------------------------------------------------- B24: the keys and the split
const PUB2 = "0x" + "c4".repeat(44) + "4c1b77e0";
const KEY2 = "0x" + "7b".repeat(32);
const PUB3 = "0x" + "d5".repeat(44) + "e5d35c73";
const KEY3 = "0x" + "8c".repeat(32);
const code = (pub, account = ACCOUNT) => JSON.stringify({ pubkey: pub, pop: "0x" + "ab".repeat(96), account });
const three = () => grant({ state: "EFFECTIVE", from: T - 10, keys: [[KEY_ID, 6000], [KEY2, 3000], [KEY3, 1000]] });

test("percentages become shares out of 10,000 that add up exactly", () => {
  assert.deepEqual(G.sharesOf(["60", "30", "10"]).shares, [6000, 3000, 1000]);
  assert.deepEqual(G.sharesOf(["33.33", "33.33", "33.34"]).shares, [3333, 3333, 3334]);
  assert.deepEqual(G.sharesOf(["100"]).shares, [10000]);
  assert.match(G.sharesOf(["50", "40"]).err, /add up to 90%\. Make them add up to 100%\./);
  assert.match(G.sharesOf(["100", "0"]).err, /above 0%/);
  assert.match(G.sharesOf(["sixty", "40"]).err, /percentage/);
  assert.match(G.sharesOf(["50.555", "49.445"]).err, /percentage/, "two decimals at most: a share is a hundredth of a percent");
  assert.match(G.sharesOf(Array(17).fill("5")).err, /at most 16 keys/);
  assert.deepEqual(G.sharesOf(Array(16).fill("6.25")).shares, Array(16).fill(625));
  // existing shares as percentages that add up to 100, by largest remainder
  assert.deepEqual(G.pctsOf([1, 1, 1]), ["33.34", "33.33", "33.33"]);
  assert.deepEqual(G.pctsOf([6000, 3000, 1000]), ["60", "30", "10"]);
  assert.deepEqual(G.equalPcts(16).reduce((a, b) => a + Math.round(Number(b) * 100), 0), 10000);
  assert.deepEqual(G.apportion([1, 2, 3], 100), [17, 33, 50]);
  assert.equal(G.apportion([2, 2, 2], 10000).reduce((a, b) => a + b, 0), 10000);
});

test("a pasted key code is checked: its shape, its account, not listed twice", () => {
  assert.equal(G.parseKeyCode(code(PUB2), ACCOUNT, [PUB]).pubkey, PUB2);
  assert.equal(G.parseKeyCode(`The key code:\n${code(PUB2)}\n`, ACCOUNT, []).pubkey, PUB2, "text around it is fine");
  assert.match(G.parseKeyCode("4c1b77e0", ACCOUNT, []).err, /8-character code/);
  assert.match(G.parseKeyCode("hello", ACCOUNT, []).err, /isn't a join code/);
  assert.match(G.parseKeyCode(code(PUB2, "0x" + "11".repeat(20)), ACCOUNT, []).err, /This join code is for 0x1111…1111\. On the other computer, make it for 0x7a3f…c91e\./);
  assert.match(G.parseKeyCode(code(PUB), ACCOUNT, [PUB]).err, /already listed/);
  assert.match(G.parseKeyCode(JSON.stringify({ pubkey: PUB2, pop: "0x12", account: ACCOUNT }), ACCOUNT, []).err, /proof/);
});

test("the editor adds a computer, removes one, and signs every key it keeps", () => {
  store.clear();
  const S = state(status({ today: T, grantedFor: ACCOUNT }), { setup: setup(), grants: [three()] });
  const g = S.keys.grants[0];
  g.pubkeys = [PUB, PUB2, PUB3];
  const E = G.splitInit(S, g, []);
  assert.deepEqual(E.rows.map((r) => r.pct), ["60", "30", "10"]);
  assert.deepEqual(E.rows.map((r) => r.mine), [true, false, false]);
  let done = null;
  const view = () => G.splitEditor(S, actions(), E, { onDone: (keys, pubkeys) => { done = { keys, pubkeys }; } });
  // add a fourth computer: every key gets an equal part
  E.add = code("0x" + "e6".repeat(44) + "a1b2c3d4");
  all(view(), "button").find((b) => textOf(b) === "Add this key").click();
  assert.equal(E.rows.length, 4);
  assert.deepEqual(E.rows.map((r) => r.pct), ["25", "25", "25", "25"]);
  // remove the closet Pi
  all(view(), "button").find((b) => b.getAttribute("aria-label") === "Remove key e5d35c73").click();
  assert.equal(E.rows.length, 3);
  E.rows[0].pct = "50"; E.rows[1].pct = "30"; E.rows[2].pct = "20";
  all(view(), "button").find((b) => textOf(b) === "Review and sign").click();
  // every key it keeps, by keyId for those the authorization lists, by key code for the new one
  assert.deepEqual(done.keys.map(([id, s]) => [id.startsWith("{") ? "code" : id, s]), [[KEY_ID, 5000], [KEY2, 3000], ["code", 2000]]);
  assert.equal(done.pubkeys[2].slice(-8), "a1b2c3d4");
  // the 16-key cap
  for (let i = 0; i < 13; i++) E.rows.push({ id: null, code: "{}", pubkey: "0x" + String(i).padStart(2, "0").repeat(48), pct: "1" });
  E.add = code("0x" + "f7".repeat(48));
  all(view(), "button").find((b) => textOf(b) === "Add this key").click();
  assert.match(E.addErr, /at most 16 keys/);
});

test("Your identity's keys: every key with its role, share and days, and a split that doesn't add up is refused", () => {
  store.clear();
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 1 }), { setup: setup(), grants: [three()] });
  S.keys.grants[0].pubkeys = [PUB, PUB2, PUB3];
  S.details = {};
  for (let d = T - 6; d <= T; d++) S.details[d] = { record: rec(d, "CERTIFIED"), votes_by_root: [], reports: d === T ? [] : [[KEY2, "SIGNED", "0x" + "11".repeat(32)], ...(d % 2 ? [[KEY3, "NOT_SIGNED", null]] : [[KEY3, "SIGNED", "0x" + "11".repeat(32)]])] };
  const v = P.keys(S, actions(), "");
  const t = words(v);
  assert.match(t, /Your identity's keys 3 keys/);
  assert.match(t, /Mac mini This computer Signer/);
  assert.match(t, /60% share of your identity/);
  assert.doesNotMatch(t, /share 6,000/, "percent only on Keys");
  // B70: name and role together, then the key; the row's actions after
  assert.match(t, /Another computer Signer 4c1b77e0 Rename Stop/);
  assert.match(t, /30% share of your identity/);
  // one caption for the markers, not a label on every row (B70)
  assert.equal((t.match(/last 7 days/gi) || []).length, 1);
  // rc.26: with no account keys from the node, the other computers' days
  // aren't known here: a key's own daily report is its own word, never the
  // day's final certificate, so it counts neither way.
  assert.equal((t.match(/No day known here yet/g) || []).length, 2);
  assert.doesNotMatch(t, /of the last 6 days signed/);
  // each row: the icon, then name, key, days and weight on one edge, actions in one place
  const items = all(v.main, ".keyitem");
  assert.equal(items.length, 3);
  for (const it of items) assert.deepEqual([...it.children].map((c) => c.className.split(" ").pop()), ["face", "kid", "kact", "kdays", "kwt"]);
  assert.deepEqual(all(items[0], ".btn").map(textOf), ["Rename", "Replace", "Stop"]);
  assert.deepEqual(all(items[1], ".btn").map(textOf), ["Rename", "Stop"]);
  // each circle says its day and what happened
  const titles = all(v.main, "span").map((x) => x.getAttribute("title")).filter(Boolean);
  assert.ok(titles.some((x) => /: not known here$/.test(x)));
  assert.ok(!titles.some((x) => /: not signed$/.test(x)), "a report says nothing of a day the node doesn't know");
  // the split: open, break it, and the button refuses
  all(v.main, "button").find((b) => textOf(b) === "Change shares").click();
  assert.ok(S.keyEdit);
  S.keyEdit.rows[0].pct = "70";
  const e = P.keys(S, actions(), "");
  assert.match(words(e), /The shares add up to 110%\. Make them add up to 100%\./);
  const sign = all(e.main, "button").find((b) => textOf(b) === "Review and sign");
  assert.ok(sign.disabled || sign.getAttribute("disabled") != null);
});

test("a key before its first counting day shows one line, not seven empty circles", () => {
  store.clear();
  // Without the history (data.history_held false, as the node says while it
  // takes it): no certificate is known here yet.
  const S = state(status({ today: T, history: "NONE" }), { setup: setup(), grants: [grant({ state: "SUBMITTED", from: T + 1 })] });
  const t = words(P.keys(S, actions(), ""));
  // B92: when and why that day, in one line, never "or later" as a guess
  assert.match(t, /This computer signs tomorrow, \w{3} \d+ \w{3}, at about .* Why that day /);
  assert.doesNotMatch(t, /No signing days yet|or later/);
  // round 6: without the history the chip says it is getting ready, as This computer does
  assert.match(t, /Getting ready 9f3a2c71/);
  assert.doesNotMatch(t, /Counts from/);
  assert.doesNotMatch(t, /Last 7 days/);
});

test("Replace for the same account keeps the other keys and gives the new key the old one's share", () => {
  const g = { ...three(), pubkeys: [PUB, PUB2, PUB3] };
  const me = { key: { key_id: KEY_ID, pubkey: PUB } };
  const fresh = { key_id: "0x" + "99".repeat(32), pubkey: "0x" + "99".repeat(44) + "d07e51a9" };
  const p = P.replacePlan(g, me, fresh, ACCOUNT);
  assert.deepEqual(p.keys, [[fresh.key_id, 6000], [KEY2, 3000], [KEY3, 1000]]);
  assert.deepEqual(p.pubkeys, [fresh.pubkey, PUB2, PUB3]);
  assert.equal(p.keep_current, undefined, "the old key isn't kept by keep_current any more");
});

test("adding this computer next to the account's keys: the split comes before the wallet", () => {
  store.clear();
  const st = status({ today: T, cycles: [rec(T, "OPEN")], pending: ["GRANT"] });
  const S = state(st, { setup: setup() });
  S.session.mode = "node";
  const other = { ...grant({ keys: [[KEY2, 1]], state: "EFFECTIVE" }), pubkeys: [PUB2] };
  S.gf = { phase: "split", wallet: { info: { name: "MetaMask" } }, account: ACCOUNT, others: 1, keep: true,
    acct: { address: ACCOUNT, wallets: [ACCOUNT], tdh: 100, tdh_state: "COUNTED", latest_grant: other, wallets_known: true } };
  S.gf.E = G.splitInit(S, other, [{ pubkey: PUB, id: KEY_ID, mine: true }]);
  const t = words(U.authorize(S, actions()));
  // that #2 replaces #1 said once, by the button (language round 3)
  assert.match(t, /This identity already authorizes 1 key on another computer, in authorization #1\. Choose each computer's share of your identity\./);
  assert.match(t, /The new authorization counts from the next day and replaces authorization #1\./);
  assert.doesNotMatch(t, /takes its place from the next day/);
  assert.match(t, /Continue to MetaMask/);
  // its own step, with a warning button (language round 4: a quiet link
  // could switch the other computer off by mistake)
  // language round 5: "keep only", never "list only"
  assert.match(t, /Or keep only this computer's key The other computer then stops signing for this identity from the day this authorization counts\. Past signatures stay in the record\. Remove the other computer's key/);
  // language round 5: more computers isn't more risk; each signs its own share
  // language round 6: one line, the rest behind its How?
  assert.match(t, /Choose each computer's share of your identity\. How\? The shares add up to 100%\. Each computer signs its own share, so one that's off leaves only that share unsigned that day\./);
  // shares, never weight, in the page's own words; the validator note
  // under it is How keys work's, word for word (chain.js VALIDATOR_COVER),
  // or before rule version 12 the auditor's (COVER_BEFORE_SEAT)
  assert.doesNotMatch(t.split(VALIDATOR_COVER).join(" ").split(COVER_BEFORE_SEAT).join(" "), /weight/);
  assert.deepEqual(S.gf.E.rows.map((r) => r.pct), ["50", "50"]);
});

test("another wallet of the account signed its authorization: its keys can't be kept, and the page says so", () => {
  store.clear();
  const S = state(status({ today: T, cycles: [rec(T, "OPEN")], pending: ["GRANT"] }), { setup: setup() });
  S.session.mode = "node";
  const W2 = "0x51a0000000000000000000000000000000009e2b";
  S.gf = { phase: "review", wallet: { info: { name: "MetaMask" } }, account: ACCOUNT, others: 0, verdict: "ok",
    acct: { address: ACCOUNT, wallets: [ACCOUNT, W2], tdh: 100, tdh_state: "COUNTED", latest_grant: null, wallets_known: true, account_grant: { ...grant({ keys: [[KEY2, 1]], state: "EFFECTIVE" }), account: W2 } },
    draft: { typed: { message: { keys: [{ pubkey: PUB, share: "1" }], authVersion: "1" } }, text: "{}", digest: "0x" + "11".repeat(32), problems: [] } };
  const t = words(U.authorize(S, actions()));
  assert.match(t, /Your identity's current authorization, #1, is from 0x51a0…9e2b and lists 1 key\./);
  assert.match(t, /To keep them, connect 0x51a0…9e2b instead\./);
  S.gf.acct = { ...S.gf.acct, account_grant: null, wallets_known: false };
  assert.match(words(U.authorize(S, actions())), /This validator can't see your identity's other wallets until it has downloaded Ethereum's history\. You can still sign now\./);
});

test("a key another account still lists is flagged before signing (no pools)", () => {
  store.clear();
  const st = status({ today: T, grantedFor: "0x" + "22".repeat(20), cycles: [rec(T, "OPEN")] });
  const S = state(st, { setup: setup() });
  S.session.mode = "node";
  S.gf = { phase: "review", wallet: { info: { name: "MetaMask" } }, account: ACCOUNT, others: 0, verdict: "ok",
    acct: { address: ACCOUNT, wallets: [ACCOUNT], tdh: 100, tdh_state: "COUNTED", latest_grant: null, wallets_known: true },
    draft: { typed: { message: { keys: [{ pubkey: PUB, share: "1" }], authVersion: "1" } }, text: "{}", digest: "0x" + "11".repeat(32), problems: [] } };
  const t = words(U.authorize(S, actions()));
  // language round 5: the usual cause, two accounts' wallets each
  // authorizing it, never "a copy of its folder" (read as theft)
  // language round 6: how two accounts come to list it, and which wallet
  // fixes it
  assert.match(t, /Key 9f3a2c71 is still in 0x2222…2222's authorization\. Another identity already lists this computer's key\. If this identity lists it too, the key counts for neither until one removes it in Keys\. Sign with a wallet of the identity this computer signs for, or make a new key first\./);
  assert.doesNotMatch(t, /copy of its folder|Only a computer holding/);
});

test("the preview shows each share as the wallet will, with its part in words", () => {
  store.clear();
  const S = state(status({ today: T }), { setup: setup() });
  const G2 = { account: ACCOUNT, draft: { typed: { message: { keys: [{ pubkey: PUB, share: "6000" }, { pubkey: PUB2, share: "4000" }], authVersion: "2", refBlockNumber: "1" } } } };
  const t = textOf(G.preview(S, G2, { variant: "edit", keys: [[KEY_ID, 6000], [KEY2, 4000]] }));
  // a share, and why the wallet's number differs (language rounds 4 and 5)
  // language round 6: "10,000 of what?": the wallet's number with its part
  assert.match(t, /Key 1, ending 9f3a2c71 .*Share · 6,000 \(60%\)/);
  assert.match(t, /Share · 4,000 \(40%\)/);
  assert.match(t, /Everything your wallet shows .*Your wallet counts shares out of 10,000\./);
  assert.doesNotMatch(t, /weight/);
  assert.match(t, /Adjust shares/);
  // language round 5: one key is signed as 10,000, as Keys signs shares
  const one = { account: ACCOUNT, draft: { typed: { message: { keys: [{ pubkey: PUB, share: "10000" }], authVersion: "1", refBlockNumber: "1" } } } };
  assert.match(textOf(G.preview(S, one, { variant: "setup", keys: [[KEY_ID, 10000]] })), /Share · 10,000 \(100%\)/);
  // an older authorization signed another way, in its own numbers
  const old = { account: ACCOUNT, draft: { typed: { message: { keys: [{ pubkey: PUB, share: "1" }], authVersion: "1", refBlockNumber: "1" } } } };
  assert.match(textOf(G.preview(S, old, { variant: "setup", keys: [[KEY_ID, 1]] })), /Share · 1 \(100%\).*Your wallet counts shares out of 1\./);
  // the setup plan signs one key as 10,000
  store.clear();
  const S1 = state(status({ today: T }), { setup: setup() });
  S1.gf = { phase: "connect" };
  // the picture of the request is the promise card's third fold (14 Nov)
  assert.match(textOf(G.grantBody(S1, actions(), { variant: "setup" }).main), /Share · 10,000 \(100%\)/);
});

test("a draft is checked for the shares asked, as well as the keys", () => {
  const typed = { primaryType: "ValidatorGrant", domain: { name: G.DOMAIN_NAME, version: G.DOMAIN_VERSION, salt: "0x" + "00".repeat(32) },
    types: { EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }], ValidatorGrant: [["purpose", "string"], ["account", "address"], ["authVersion", "uint64"], ["refBlockNumber", "uint64"], ["refBlockHash", "bytes32"], ["keys", "ValidatorKey[]"]].map(([name, type]) => ({ name, type })), ValidatorKey: [{ name: "pubkey", type: "bytes" }, { name: "share", type: "uint16" }] },
    message: { purpose: G.PURPOSE, account: ACCOUNT, keys: [{ pubkey: PUB, share: "1" }, { pubkey: PUB2, share: "4000" }] } };
  const p = G.checkTypedData(typed, { account: ACCOUNT, codes: ["9f3a2c71", "4c1b77e0"], exact: true, shares: [6000, 4000] });
  assert.ok(p.some((x) => /gives 9f3a2c71 a share of 1, not 6000/.test(x)), p.join("; "));
});

test("Stop on another computer's row opens the split without that key, the others in proportion", () => {
  store.clear();
  const S = state(status({ today: T, grantedFor: ACCOUNT }), { setup: setup(), grants: [three()] });
  S.keys.grants[0].pubkeys = [PUB, PUB2, PUB3];
  const v = P.keys(S, actions(), "");
  const row = all(v.main, ".keyitem")[2];
  all(row, ".btn").find((b) => textOf(b) === "Stop").click();
  assert.deepEqual(S.keyEdit.rows.map((r) => [r.id, r.pct]), [[KEY_ID, "66.67"], [KEY2, "33.33"]]);
  assert.match(words(P.keys(S, actions(), "")), /Without e5d35c73, the other keys keep their proportions\./);
});

test("Rename works on this computer's row too, kept in this browser", () => {
  store.clear();
  const S = state(status({ today: T, grantedFor: ACCOUNT }), { setup: setup(), grants: [three()] });
  S.keys.grants[0].pubkeys = [PUB, PUB2, PUB3];
  window.localStorage.setItem("validator.keyname.9f3a2c71", "Desk Mac");
  const t = words(P.keys(S, actions(), ""));
  assert.match(t, /Desk Mac This /);
});


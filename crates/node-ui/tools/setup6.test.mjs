// Language round 6 (setup.js, grant.js): Welcome, the key
// step, the wallet step and the page after authorizing, against the
// round's findings (B49).
//
//   node --test crates/node-ui/tools/

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, PUB, KEY_ID, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const U = await import("../assets/setup.js");
const G = await import("../assets/grant.js");

const D1 = V.MAINNET_FIRST_DAY;
const R0 = D1 - 1;
const T = D1 + 5;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
// The words a holder sees with every fold closed.
const open = (el) => {
  const out = [];
  const walk = (n) => {
    if (n.tagName === "DETAILS") {
      const s = all(n, "summary")[0];
      if (s) out.push(textOf(s));
      return;
    }
    if (!n.tagName) { out.push(n.data || ""); return; }
    for (const c of n.childNodes || []) walk(c);
  };
  walk(el);
  return out.join(" ").replace(/\s+/g, " ").trim();
};

// -------------------------------------------------------------- the QR code
// What node-qrcode 1.5.4 draws for BRIDGES_AT, byte mode, level M (its own
// choice of version 4 and mask 2), row by row as hex: read once from a
// local install and kept here, so the code is checked against another
// encoder.
const REF = ["1fcadf27f", "1049f8941", "1751bef5d", "17517155d", "17502425d", "1056b9541", "1fd55557f", "001460e00", "17cbad67c", "0e8057265", "0ec135d12", "03875396d", "12f526590", "0b98792c7", "12d30a0de", "1e065395d", "02c0ca490", "1b2d5f2c3", "18e568d8e", "09bebfb0c", "0e4133532", "111424ac9", "16f83dda2", "178ce4e2c", "1660685f8", "001a52b1f", "1fcef4b56", "1051a1f1f", "1756849f3", "175ab1ab7", "17514e248", "104dd7edc", "1fd3cb78a"];

test("the bridges address as a QR code, module for module what another encoder draws (lib.js, for Welcome and Today)", () => {
  const q = L.qrMatrix(L.BRIDGES_AT);
  assert.equal(q.version, 4);
  assert.equal(q.mask, 2);
  assert.equal(q.size, 33);
  assert.deepEqual(q.rows.map((r) => parseInt(r.join(""), 2).toString(16).padStart(9, "0")), REF);
  // drawn dark on white with the quiet zone, whatever the theme
  const svg = L.qrCode(L.BRIDGES_AT);
  assert.equal(svg.getAttribute("viewBox"), "0 0 41 41");
  assert.equal(all(svg, "rect")[0].getAttribute("fill"), "#fff");
  assert.equal(all(svg, "path")[0].getAttribute("fill"), "#000");
  assert.equal(L.qrMatrix("x".repeat(420)), null, "past version 15 it draws nothing");
});

// -------------------------------------------------------------- Welcome
test("Welcome's checks: how home was found and what it means, Tor named in its How?", () => {
  store.clear();
  const st = status({ today: R0, noKey: true, cycles: [rec(R0, "OPEN")], pending: ["KEY", "GRANT"] });
  st.tor.state = "STARTING"; st.tor.progress = "Bootstrapped 70%";
  // the fake's reason reads as detection; the node's always says it was
  // chosen at setup (api.rs detect_setup_in), so the state is "Set"
  const S = state(st, { setup: { detected_mode: "home", reason: "A private address behind a home router.", os: "macos", device: "Mac mini", headless: false, cores: 8, ram_gb: 16, disk_free_gb: 412, tier: "GOOD", configurable: [], settings: null } });
  const w = U.welcome(S, actions());
  const card = all(w.main, ".detect")[0];
  // 14 Nov: each row a title and its state, what each means in the
  // card's one fold
  const t = textOf(card) + " · " + textOf(all(w.main, ".checkmeans")[0]);
  // a false sentence (D158): validators it connects to see when it's on.
  // D161: no word of a send delay; what home mode is, with Help › Roles'
  // table of the two modes behind it
  assert.match(t, /At home Set/);
  assert.match(t, /At home\. This computer was set up as a home computer\. It connects out, and others reach it only through Tor\./);
  assert.doesNotMatch(t, /when it's on|Detected|random time|hides when/);
  assert.match(t, /Private connection Connecting, 70% You can set up while it connects\./);
  assert.match(t, /Private connection\. Tor is free, widely used privacy software\. It hides this computer's internet address\. Your signatures show your identity, like everything your wallet does on Ethereum, but never where you are\./);
  assert.doesNotMatch(open(card), /Tor/, "Tor is named in the How? only");
  // 120 MB, the download (Help › history), with its Help link
  assert.match(t, /The history it downloads is about 120 MB\./);
  assert.match(t, /In daily reports\. Daily reports show only your continent and “home”, never your country or address/);
  // the way to change them, in their own bullet, never a link alone on a line
  assert.match(t, /never your country or address, so anyone can see how spread out validators are\. Change it in Settings ?\./);
  assert.equal(all(card, "details.how").length, 0, "no How? on a row");
  const all1 = words(w);
  // 14 Nov: both halves of what it does since rc.16
  assert.match(all1, /Use this computer to help run the 6529 network\. Each day it computes everyone's TDH from Ethereum and signs it\. It also makes and votes on blocks of the 6529 chain, earning \$fake6529\./);
  assert.match(all1, /\$fake6529 is a test currency\. How\? When awards start in \$6529, all \$fake6529 is deleted\. None converts\./);
  assert.doesNotMatch(all1, /Change them in Settings|validators\.$|asks no one/);
  // the second choice is a button at every width (round 6), and the
  // first screen links the plain-words page (P53 §15.4, assets.rs)
  assert.ok(all(w.main, "a").find((a) => textOf(a) === "How it works").classList.contains("btn-ghost"));
  // Tor off at home: roughly where, never "where you live"
  const off = status({ today: R0, noKey: true, cycles: [rec(R0, "OPEN")] });
  off.tor.enabled = false; off.tor.state = "OFF";
  const wo = U.welcome(state(off), actions()).main;
  const o = textOf(all(wo, ".detect")[0]) + " · " + textOf(all(wo, ".checkmeans")[0]);
  assert.match(o, /Private connection Off Servers and validators see this computer's internet address\. Turn Tor on in Settings\./);
  assert.match(o, /Private connection\. That address shows roughly where this computer is\./);
  assert.doesNotMatch(o, /where you live|\(Tor\)/);
});

test("Welcome with Tor blocked: the needs-you card, the address and its QR code behind a How?", () => {
  store.clear();
  const st = status({ today: R0, noKey: true, cycles: [rec(R0, "OPEN")] });
  st.tor.state = "BLOCKED";
  const w = U.welcome(state(st), actions());
  const card = all(w.main, ".card.tight")[0];
  // the headline and one sentence in the open, what to do behind one fold
  // (docs/ui-words.md; B118, B119: setup goes on meanwhile). An older node
  // reports no bridges of its own, so the first thing is to add some.
  assert.equal(open(card), "Tor can't get through on this network yet. You can set up now. Bridges may help. What you can do");
  const t = textOf(card);
  assert.match(t, /What you can do 1?\.? ?Add bridges\. Add bridges Where to get bridges A bridge is a way into Tor that isn't on public lists, so networks that block Tor often miss it\. Open this address on another network, such as your phone's, and copy the bridges it shows\./);
  assert.match(t, /bridges\.torproject\.org Copy/);
  assert.doesNotMatch(t, /transport=|unlisted entrance|where you live/);
  assert.match(t, /Check this computer and network\. How\? Tor needs the right clock and time zone\./);
  assert.match(t, /Last, turn Tor off in Settings › Privacy\. How\? Servers and validators then see this computer's internet address\./);
  assert.equal(all(card, "svg.qr").length, 1, "the code for the phone");
  assert.ok(all(card, "button").some((b) => b.getAttribute("aria-label") === "Copy the address"));
});

test("Welcome without a country: the reports' state, and the way to add one", () => {
  store.clear();
  const S = state(status({ today: T, noKey: true, location: { continent: null, infrastructure: "home", country: null, country_source: null, country_published: false } }));
  const t = textOf(all(U.welcome(S, actions()).main, ".detect")[0]);
  assert.match(t, /In daily reports home Its country wasn't found\. ?Pick your country ?\./);
  assert.doesNotMatch(t, /No continent/);
});

test("the credit and the footer say where the country comes from, and the version alone", () => {
  assert.match(textOf(U.ipCredit("p", { who: "This computer", whoIn: "this computer" })), /^Its country comes from ?DB-IP\.com ?'s list, kept on this computer\. Nothing is sent to DB-IP\.$/);
  assert.match(textOf(U.ipCredit("p", { who: "This server", whoIn: "this server", country: false })), /^Whether this server is in a data center comes from ?DB-IP\.com ?'s list/);
  const S = state(status({ today: T }));
  assert.equal(U.testVersion("0.1.0-rc.5", S), "6529 Validator 0.1.0-rc.5");
});

// -------------------------------------------------------------- the key step
test("the key step: one line per card, B25's disclosure behind Who can use it, the answer marked", () => {
  store.clear();
  const fresh = state(status({ today: T, noKey: true, cycles: [rec(T, "OPEN")], pending: ["KEY", "GRANT"] }));
  const v = U.lockKey(fresh, actions());
  assert.ok(all(v.main, "[data-answer]").length >= 3, "the step, headline, lede and button carry data-answer");
  assert.equal(textOf(all(v.main, "p.lede")[0]), "The key stays on this computer. Your wallet then lets it sign for your identity.");
  const side = all(v.main, "aside")[0];
  // 14 Nov: one fold a card, the most a copy can do inside Who can
  // use it, and How keys work inside the card
  assert.match(open(side), /^What this key can do It can't move NFTs or funds, and it isn't your wallet\. Who can use it It signs your identity's daily TDH result, once your wallet authorizes it\. How keys work$/);
  assert.match(textOf(side), /Who can use it Its password sits in a file beside it, so the validator starts by itself\. Anyone who uses this computer could copy the key\. Only a copy of the key signing somewhere else can do harm\. ?The most a copy can do is sign two results for one day\./);
  const made = state(status({ today: T, history: "NONE", cycles: [rec(T, "OPEN")], pending: ["GRANT"] }));
  const m = U.lockKey(made, actions());
  const col = all(m.main, ".rise.d3")[0];
  assert.match(open(col), /check that your wallet shows 9f3a2c71\. What the bars mean Authorize it Its first signature is .+ or later\. Keep its folder on this computer\. Time Machine leaves it out\. On a new computer, install the validator fresh\. Its Authorize step asks about your old key\. Choose “Keep only this computer's key”\. What a copy does$/);
  assert.doesNotMatch(words(m), /Migration Assistant|only follows the network|clone|that authorization|misuse it by accident/);
  assert.ok(textOf(all(m.main, "p.lede")[0]).split(/\s+/).length <= 20);
});

// -------------------------------------------------------------- the wallet step
const review = (o = {}) => {
  store.clear();
  const st = status({ today: T, history: o.history || "NETWORK_AGREED", cycles: [rec(T, "OPEN")], pending: ["GRANT"] });
  const S = state(st);
  S.session.mode = "node";
  if (o.plan) S.grantPlan = o.plan;
  S.gf = { phase: o.phase || "review", wallet: { info: { name: "MetaMask", uuid: "mm" }, provider: { request: async () => [] } }, account: ACCOUNT, others: 0, verdict: o.verdict || "ok",
    acct: o.acct === undefined ? { address: ACCOUNT, wallets: [ACCOUNT], tdh: 100, tdh_state: "COUNTED", latest_grant: null, wallets_known: true } : o.acct,
    draft: { typed: { domain: { salt: G.MAINNET_SALT }, message: { keys: o.keys || [{ pubkey: PUB, share: "10000" }], authVersion: "1", refBlockNumber: "26314916" } }, text: "{}", digest: "0xd6aea2cd" + "11".repeat(24) + "78f6d5b7", problems: [] } };
  return S;
};

test("the wallet step's review: the checks right above the button, the rest folded, the answer marked", () => {
  const S = review();
  const v = U.authorize(S, actions());
  const main = all(v.main, "section")[0].children[0];
  // language round 6: 356 words on the first screen; the purpose sentence
  // is the preview's, the public line and the other ways are folds
  assert.match(open(main), /^Step 3 of 3 Authorize with your wallet\. Your wallet signs one message\. It costs no gas and moves nothing\. Your wallet will show this sentence These keys may sign daily TDH roots for this account and nothing else\. They cannot move NFTs or funds\. What it means Who sees it The whole request Two things to check in MetaMask 1\. The key ends in 9f3a2c71 2\. At the top, MetaMask shows who asked\. It should start with .+, this computer\. If not, press Reject\. Open MetaMask to sign Use another wallet Hardware wallet or terminal$/);
  assert.ok(all(v.main, ".btns[data-answer]").length === 1, "the sign button is the answer's action");
  const t = words(v);
  assert.match(t, /Most hardware wallets show these words\. If yours shows only a long code, check that it starts 0xd6aea2cd ?and ends 78f6d5b7 ?, then sign\./);
  // the preview: who asked, the purpose, the key and its share; the grey
  // names and the rest in the fold
  const prev = all(v.main, ".wwin")[0];
  assert.match(open(prev), /^M MetaMask · Signature request Preview Request from .+ this computer What it allows These keys may sign daily TDH roots for this account and nothing else\. They cannot move NFTs or funds\. Key ending 9f3a2c71 0x.+9f3a2c71 Share · 10,000 \(100%\) Everything MetaMask shows You press Sign in MetaMask itself\.$/);
  // the picture is a fold of its own (round 6)
  assert.ok(!all(v.main, "details.prevwrap")[0].hasAttribute("open"));
  assert.match(textOf(prev), /MetaMask counts shares out of 10,000\./);
  assert.equal(all(prev, "code.fld").length, all(all(prev, "details.wfold")[0], "code.fld").length, "every grey name is in the fold");
  // while the wallet is open, its status alone
  const sg = review({ phase: "signing" });
  const w = words(U.authorize(sg, actions()));
  assert.doesNotMatch(w, /Who sees it|Sign with a hardware wallet/);
});

test("the wallet step can't check yet: B31's two sentences, then where and when", () => {
  const S = review({ phase: "review", history: "NONE", verdict: "unknown", acct: { address: ACCOUNT, wallets: [ACCOUNT], tdh: null, tdh_state: "UNKNOWN", latest_grant: null, wallets_known: false } });
  const t = textOf(all(U.authorize(S, actions()).main, ".unchecked")[0]);
  assert.match(t, /^Can't check this wallet yet\. This validator looks up your identity's TDH once it has downloaded Ethereum's history\. How\? If the wallet you sign with holds no TDH, Today says so once this computer has the history, and you sign again with another\./);
  // on release night, the day the history can come at the earliest
  const night = review({ phase: "review", history: "NONE", verdict: "unknown", acct: { address: ACCOUNT, wallets: [ACCOUNT], tdh: null, tdh_state: "UNKNOWN", latest_grant: null, wallets_known: false } });
  night.status.today = R0; night.status.now_unix = R0 * DAY + 20 * 3600;
  assert.match(textOf(all(U.authorize(night, actions()).main, ".unchecked")[0]), new RegExp(`Today says so once this computer has the history, on ${L.dayDate(D1)} or later,`));
});

test("stopping your keys: the lede says what the wallet signs, the empty list says what it means", () => {
  const S = review({ plan: { variant: "revoke", account: ACCOUNT, keys: [] }, keys: [] });
  const v = G.grantPage(S, actions());
  assert.equal(textOf(all(v.main, "p.lede")[0]), "Your wallet signs a new authorization that lists no keys. It costs no gas.");
  assert.match(words(v), /Keys None MetaMask starts every authorization with “These keys may sign…”\. Here no key follows, so none may\./);
  assert.match(words(v), /Stopping doesn't touch your TDH, NFTs, funds or wallets, or anything on Ethereum\./);
  assert.ok(all(v.main, "[data-answer]").length >= 4);
});

test("the connect step: B28's sentence with the one under it, no wallet-name note, another computer as a closed question", () => {
  const S = review({ phase: "connect" });
  S.gf.account = null; S.gf.acct = null; S.gf.draft = null;
  const v = U.authorize(S, actions());
  const t = words(v);
  assert.match(t, /Use any of the wallets in the identity that holds your TDH\. No identity\? Use the wallet with the most TDH\./);
  // inside the wallets' card, never a line alone under it (14 Nov)
  assert.match(textOf(all(v.main, ".card")[0]), /^Your wallet .*No identity\?/);
  assert.doesNotMatch(t, /Each wallet supplies its own name/);
  // one of the other ways to sign, in their card (14 Nov)
  const fold = all(all(v.main, ".wayscard")[0], "details.ways").find((d) => /Another computer that runs the validator/.test(textOf(all(d, "summary")[0])));
  assert.ok(fold && !fold.hasAttribute("open"));
  assert.doesNotMatch(open(all(v.main, "section")[0].children[0]), /join code|Every validator keeps a copy/);
});

// -------------------------------------------------------------- after authorizing
const peakAt = (o) => {
  store.clear();
  const st = status({ today: o.today ?? D1, history: o.history || "NONE", peers: o.peers ?? 0, now: o.now ?? D1 * DAY + 20 * 3600, cycles: [rec(o.today ?? D1, "OPEN")] });
  if (o.tor) st.tor.state = o.tor;
  return state(st, { grants: [grant({ from: (o.today ?? D1) + 1, state: "EFFECTIVE" })], nextKeys: 5 });
};

test("the peak while it looks for validators: where to look first, never an address a home validator doesn't have", () => {
  const t = words(U.peak(peakAt({ peers: 0 }), actions()));
  assert.match(t, /This computer is looking for other validators\. If it finds none in an hour, check that Tor shows Connected in Settings › Privacy ?\./);
  // a false sentence (peers.js selfBlock): a home validator has no address
  // to send unless Help new validators find the network is on
  assert.doesNotMatch(t, /A holder you know|send you its address/);
  // Tor blocked needs the holder: no "Nothing to do"
  const b = words(U.peak(peakAt({ peers: 0, tor: "BLOCKED" }), actions()));
  assert.match(b, /Tor is blocked on this network\. Add bridges in Settings › Privacy ?\./);
  assert.doesNotMatch(b, /Nothing to do/);
});

test("the peak: no vote sentence, no history-check paragraph, the answer marked, Go to Today", () => {
  for (const S of [peakAt({ peers: 0 }), peakAt({ peers: 4 }), peakAt({ today: R0, now: R0 * DAY + 20 * 3600, peers: 4 })]) {
    const v = U.peak(S, actions());
    const t = words(v);
    assert.doesNotMatch(t, /daily signature is its account's vote|into each release and into its release list|When it's off|Continue|catches up/);
    assert.ok(all(v.main, "[data-answer]").length >= 4, "eyebrow, headline, lede and action");
    assert.ok(all(v.main, "a").some((a) => textOf(a) === "Go to Today"));
    assert.ok(textOf(all(v.main, "p.lede")[0]).split(/\s+/).length <= 20, textOf(all(v.main, "p.lede")[0]));
  }
});

test("a day the validators report: who reports it, and what few accounts mean behind a How?", () => {
  const O = { this: "this computer", This: "This computer" };
  assert.equal(U.reportedLine({ reported: 2, accounts: 1 }, O), "Two validators this computer reached report it. This computer checks it once it has the history.");
  assert.equal(U.reportedLine({ reported: 1, accounts: 1 }, O), "1 validator this computer reached reports it. This computer checks it once it has the history.");
  const how = U.fewHow({ reported: 2, accounts: 1 });
  assert.match(textOf(how), /^Who signed it Until six identities take part, one large identity can outweigh the rest\. From six on, no identity counts above 19\.99%, except 6529Research and the 6529 Network Museum\./);
  assert.equal(U.fewHow({ reported: 2, accounts: 6 }), null);
  assert.equal(U.fewHow({ mode: "accounts" }), null, "today's count so far is no count of who took part");
  void KEY_ID;
});

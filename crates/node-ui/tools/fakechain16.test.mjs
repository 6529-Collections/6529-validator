// rc.16: the page's own logic on the fake node's chain answers, every
// story (src/fake/chain.rs). tools/fakechain.json holds what the fake
// answers at one moment; tests/fake_chain.rs keeps it current. So the
// shapes the Rust types serialize are the ones the page reads, and the
// fake's drafts pass the page's checks: the same EIP-712 digest on both
// sides.
//
//   node --test crates/node-ui/tools/fakechain16.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf } from "./dom.mjs";

installDom();
const F = JSON.parse(readFileSync(new URL("./fakechain.json", import.meta.url), "utf8"));
// the page's clock is each story's moment
let NOW = 0;
Date.now = () => NOW;
const W = await import("../assets/awards.js");
// the Account tab: the earnings and the balance under them (ledger, transfers)
const AC = await import("../assets/account.js");
const X = await import("../assets/send.js");
const Q = await import("../assets/chainauth.js");
// the follow-up release's signing flow, against the fake's answers
Q.setChainSigning(true);
const C = await import("../assets/chain.js");

const story = (name) => { const s = F.stories[name]; NOW = s.now; return s; };
const LIVE = ["awards", "awardsblocks", "awardsalone", "awards6529"];
const session = { admin: true, mode: "node", network: "mainnet" };
const awardsText = (s) => textOf(AC.accountPage({ session, chain: s.chain, awards: s.awards ?? null, awardsDays: s.days, transfers: s.transfers, chainAuth: s.auth.holder }, null).main);
const actions = () => ({ rerender() {}, go() {}, flash() {} });

test("every story has its Awards screen", () => {
  const want = {
    awards: [/Earned so far [\d,]+\.\d\d \$fake6529/, /Balance [\d,]+\.\d\d/, /Test currency/, /Since Fri 20 Nov/],
    awardsblocks: [/Earned so far [\d,]+\.\d\d \$fake6529/],
    awardsalone: [/As of 14:32 UTC: no other validator is connected\./],
    awards6529: [/Earned so far [\d,]+\.\d\d \$6529/, /Since Fri 1 Jan/],
    awardsfirst: [/No \$fake6529 yet\./, /Your key joins the chain tomorrow, Sat 21 Nov\./],
    awardssoon: [/Authorize your key to earn awards\./, /The 6529 chain starts Fri 20 Nov\./],
    awardscatch: [/Catching up with the chain\./],
    awardsstopped: [/Update to follow the chain\./],
    awardsoff: [/The chain isn't running here\./],
    awardsofferror: [/The chain isn't running here\./, /It stopped after an error\./],
    awardsaway: [/It rejoins by itself once it's up to date\./, /should reach you around Tue 24 Nov\./, /not paid yet/],
    awardsback: [/5,455\.09 of it, for Thu 19 to Wed 25 Nov, reaches you tomorrow after 00:04 UTC\./],
    awardsgenesis: [/Authorize your key to earn awards\./, /The 6529 chain starts Fri 20 Nov\./],
    awardsannounced: [/Authorize your key to earn awards\./, /The 6529 chain hasn't started\./],
    awardsnosends: [/Earned so far [\d,]+\.\d\d \$fake6529/, /Fees earned 0\.00/, /Nothing sent or received yet\./],
    awardsnogenesis: [/The 6529 chain hasn't started\./, /Signing for it opens when a release announces the chain\./],
    awardspaid: [/Thu 19 to Wed 25 Nov ?19 to 25 Nov ?paid today ?13,418\.55 ?5,455\.09/, /Paid together/],
    // rule version 3: the node's next payout and its schedule, to the switch
    awardslinear: [/2,762\.84 of it is released tomorrow after 00:04 UTC\./, /Deleted Fri 1 Jan [\d,]+\.\d\d/, /Each day's award is released to you in equal parts over 90 days\./, /Each award is released in equal parts over 90 days, one part each day at 00:04 UTC\./],
  };
  assert.deepEqual(Object.keys(F.stories).sort(), Object.keys(want).sort(), "a check for every story");
  for (const [name, res] of Object.entries(want)) {
    const t = awardsText(story(name));
    for (const re of res) assert.match(t, re, name);
    // never a call to spend (14 Nov 2026)
    assert.doesNotMatch(t, /to spend/i, name);
  }
  // Every validator makes blocks in its turns, a home over Tor too: no
  // story says it earns for its votes alone (rc.16 and rc.17 did, wrongly).
  for (const name of Object.keys(want)) assert.ok(!/for its votes/.test(awardsText(story(name))), name);
  assert.ok(!/Test currency/.test(awardsText(story("awards6529"))));
  assert.ok(!/Next payout: —|1\/91|9 weeks/.test(awardsText(story("awardslinear"))), "none of rule version 1's figures or words");
});

test("the ledger's totals add up, and the lede, the figure and the newest row say one still vesting", () => {
  for (const name of [...LIVE, "awardslinear"]) {
    const s = story(name), a = s.awards;
    assert.ok(C.ledgerSums({ ...a.totals, vesting: a.vesting, spendable: a.spendable }).exact, `${name}: the node's totals add up`);
    const t = awardsText(s);
    // still vesting by the page's one rule (direction A): earned less released, each rounded down
    const v = W.figures(a).vesting.replace(/[.]/g, "\\.");
    assert.match(t, new RegExp(`Still vesting ${v}`), name);
    assert.ok(t.split("Fees earned Still vesting")[1].includes(W.figures(a).vesting), `${name}: the newest row`);
    // the timeline's own label, at every width
    const S = { session, chain: s.chain, awards: a, awardsDays: s.days, transfers: s.transfers, chainAuth: s.auth.holder };
    for (const svg of W.awardsPage(S, null).main.querySelectorAll("svg.tl")) assert.match(textOf(svg), new RegExp(`Still vesting ${v}`), `${name}: the figure`);
    // the headline: the node's earned, rounded down
    assert.match(t, new RegExp(`Earned so far ${C.amount(a.totals.earned).replace(/[.]/g, "\\.")}`), `${name}: the headline`);
    assert.equal(C.amount(s.days.days.find((d) => d.currency === s.chain.currency.symbol).vesting_after), C.amount(a.vesting), `${name}: the newest row`);
  }
  // after the switch only the $6529 days count, though the node keeps the others
  const after = story("awards6529");
  assert.equal(W.inCurrency(after.chain, after.days.days).length, after.days.days.filter((d) => d.currency === "$6529").length);
});

// Every row of the Each day table, by its day: all of them shown.
function dayRows(s) {
  const S = { session, chain: s.chain, awards: s.awards, awardsDays: s.days, transfers: s.transfers, chainAuth: s.auth.holder, awardsAllDays: true };
  const rows = [...W.awardsPage(S, null).main.querySelectorAll("tr")].map((r) => textOf(r)).filter((x) => /^[A-Z][a-z]{2} \d+ [A-Z][a-z]{2} [\d,]/.test(x));
  return new Map(rows.map((x) => [x.split(" ").slice(0, 3).join(" "), x]));
}

test("two days of one ledger: every day both screens show reads the same on both", () => {
  // Rejoined (Wed 25 Nov) and the morning after it (Thu 26 Nov), one ledger
  const before = dayRows(story("awardsback")), after = dayRows(story("awardspaid"));
  const shared = [...before.keys()].filter((k) => after.has(k));
  assert.ok(shared.length >= 12, `the days before the rejoin: ${shared.length}`);
  for (const k of shared) assert.equal(after.get(k), before.get(k), k);
  // on each screen the ledger card adds up as shown, the lede, the figure and
  // the newest row say one still vesting, and the lines that stay put while
  // nothing comes in read the same on both
  const cards = ["awardsback", "awardspaid"].map((name) => {
    const t = awardsText(story(name));
    const card = t.slice(t.lastIndexOf("Since "));
    const line = (k) => BigInt(new RegExp(`${k} ([\\d,]+\\.\\d\\d)`).exec(card)[1].replace(/[,.]/g, ""));
    const c = Object.fromEntries(["Earned", "Still vesting", "Released", "Fees earned", "Received", "Sent", "Fees paid", "Balance"].map((k) => [k, line(k)]));
    // direction A's rule: earned, released and the balance the node's own,
    // rounded down; still vesting their difference, within a cent of the
    // node's; both sums hold as shown
    const s = story(name), a = s.awards, cents = (x) => BigInt(x) / 10n ** 16n;
    assert.equal(c.Earned, cents(a.totals.earned), `${name}: earned`);
    assert.equal(c.Released, cents(a.totals.released), `${name}: released`);
    assert.equal(c.Balance, cents(a.spendable), `${name}: balance`);
    assert.ok(c["Still vesting"] - cents(a.vesting) >= 0n && c["Still vesting"] - cents(a.vesting) <= 1n, `${name}: still vesting, within a cent`);
    assert.equal(c.Earned - c["Still vesting"], c.Released, `${name}: earned − still vesting = released`);
    assert.equal(c.Released + c["Fees earned"] + c.Received - c.Sent - c["Fees paid"], c.Balance, `${name}: … = balance`);
    const v = /Still vesting ([\d,]+\.\d\d)/.exec(t)[1];
    assert.equal(c["Still vesting"], BigInt(v.replace(/[,.]/g, "")), `${name}: the card`);
    return c;
  });
  for (const k of ["Fees earned", "Received", "Sent", "Fees paid"]) assert.equal(cards[1][k], cards[0][k], k);
  // and the payout the first screen promised is the one the second shows paid
  const promised = /([\d,]+\.\d\d) of it, for Thu 19 to Wed 25 Nov, reaches you tomorrow/.exec(awardsText(story("awardsback")))[1];
  assert.match(awardsText(story("awardspaid")), new RegExp(`Thu 19 to Wed 25 Nov ?19 to 25 Nov ?paid today ?[\\d,]+\\.\\d\\d ?${promised.replace(/[.]/g, "\\.")}`));
});

test("each transfer's own screen, from GET /transfers/{id}", () => {
  const s = story("awards");
  const words = { waiting_for_block: /It's waiting for a block/, final: /[\d,]+\.00 \$fake6529 sent\./, in_block: /[\d,]+\.00 \$fake6529 sent\. .+ has it\. Final (at about|in a few minutes)/, failed: /The transfer failed\./, refused: /Nothing was sent\./, expired: /Nothing was sent\./ };
  // the latest send in each state, and each listed one
  for (const t of [...Object.values(s.examples), ...Object.values(s.transfer).filter((x) => x.dir === "out")]) {
    const S = { session, chain: s.chain, awards: s.awards, send: null, sendTx: { [t.id]: t } };
    assert.match(textOf(X.sendPage(S, actions(), t.id).main), words[t.state], `${t.state} ${t.id}`);
  }
  assert.deepEqual(Object.keys(s.examples).sort(), ["expired", "failed", "final", "in_block", "refused", "waiting_for_block"]);
});

// The fake answers on the live chain's NETWORK_ID, 6529-chain-1's, as a
// live node does (src/fake/chain.rs), so its drafts pass the page's checks
// on the main network as well as off it.
const transferOpts = (s) => ({ networkId: s.chain.network_id, assetId: s.chain.currency.asset_id, from: F.account, to: F.paid, amount: (1000n * 10n ** 18n).toString(), mostFee: s.chain.fees.transfer_most, now: s.now, ruleVersion: s.chain.rule_version, maxWork: s.chain.fees.transfer_max_work, txId: s.draft.tx_id });
const AUTHS = ["awards", "awardssoon", "awardsfirst", "awards6529"];
const authOpts = (s) => ({ salt: s.chain.registry_domain, networkId: s.chain.network_id, wallet: F.account, mine: s.auth_draft.keys.filter((k) => k.new || k.name === "Mac mini").map((k) => k.pubkey), named: s.auth.holder.keys, lastVersion: s.auth.holder.auth_version || 0, now: s.now });

test("the fake names the live chain's ID and the 6529-validator family's registryDomain", () => {
  for (const [name, s] of Object.entries(F.stories)) {
    if (s.chain.network_id !== null) assert.equal(s.chain.network_id, C.MAINNET_NETWORK_ID, name);
    assert.equal(s.chain.registry_domain, C.MAINNET_REGISTRY_DOMAIN, name);
    if (s.draft) assert.equal(s.draft.typed_data.domain.salt, C.MAINNET_NETWORK_ID, `${name}: the transfer's domain salt`);
  }
});

test("the fake's transfer draft passes the page's checks on and off the main network, with its tx_id the digest the page computes", () => {
  for (const name of LIVE) {
    const s = story(name), d = s.draft;
    assert.ok(d, `${name}: a draft`);
    assert.equal(C.eip712Digest(d.typed_data), d.tx_id, `${name}: one digest on both sides`);
    assert.deepEqual(C.checkTransferDraft(d.typed_data, transferOpts(s)), [], name);
    assert.deepEqual(C.checkTransferDraft(d.typed_data, { ...transferOpts(s), mainnet: true }), [], `${name}: on the main network`);
  }
  for (const name of ["awardssoon", "awardscatch", "awardsstopped", "awardsoff"]) assert.equal(story(name).draft, null, `${name}: no transfer while the chain isn't live here`);
});

test("the fake's authorization draft passes the page's checks on and off the main network", () => {
  for (const name of AUTHS) {
    const s = story(name);
    assert.deepEqual(C.checkAuthDraft(s.auth_draft.typed_data, authOpts(s)), [], name);
    assert.deepEqual(C.checkAuthDraft(s.auth_draft.typed_data, { ...authOpts(s), mainnet: true }), [], `${name}: on the main network`);
  }
});

test("the chain authorization screen from the fake's answers", () => {
  const s = story("awardssoon");
  const wallet = { provider: { request: async () => [F.account] }, info: { name: "MetaMask", uuid: "mm" } };
  const page = (info) => textOf(Q.chainAuthPage({ session, status: { keys: [{ key: { pubkey: s.auth_draft.keys[0].pubkey, label: "Mac mini" } }] }, setup: { os: "macos", device: "Mac mini" }, chain: s.chain,
    cauth: { wallet, account: F.account, phase: "idle", msg: null, req: 0, done: null, draftKeys: null, info } }, actions()).main);
  const ready = page(s.auth.holder);
  assert.match(ready, /Authorize your key for the chain\./);
  // identity weight: before the chain seats the wallet the node
  // gives no count (C2), so the page says when the chain counts it, and
  // never shows the wallet's own TDH as the account's
  assert.equal(s.auth.holder.tdh.counted, null);
  assert.match(ready, /The chain counts your identity's whole TDH when it takes the authorization\./);
  assert.ok(!ready.includes(Number(s.auth.holder.tdh.wallet_tdh).toLocaleString("en-US")), "the wallet's own TDH isn't the account's");
  assert.match(ready, /Your other wallets ?Your identity's other wallets don't need to sign\./);
  // seated: the account's whole TDH
  const live = story("awards").auth.holder;
  assert.equal(live.tdh.wallet_tdh, null);
  assert.match(page(live), new RegExp(`This wallet counts for ${Number(live.tdh.counted).toLocaleString("en-US")} TDH ?, your identity's whole TDH`));
  // a wallet with no TDH learns it from the node's 0x2C16 words when it signs, never from a count
  assert.equal(s.auth.no_tdh.tdh.counted, null);
  // an address the fake knows as a contract
  assert.equal(s.address.contract.signed, false);
  assert.equal(s.address.paid.signed, true);
});

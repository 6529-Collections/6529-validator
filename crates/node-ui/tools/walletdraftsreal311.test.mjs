// Release 0.31.1: the page's own check of a draft (wallet-api.js
// rebuildDraft, the check every Wallet tab change goes through before
// anything signs) takes the validator's real drafts. chain-api's
// the_wallet_tabs_own_requests_draft drafts each request of
// wallet_tab_requests.json (walletrequests311.test.mjs) with the real draft
// code, and keeps what it made in wallet_tab_drafts.json, with what the
// page reads of that chain: its network, rule version and fees. Each draft
// here must pass the page's check as it stands, with the page's own txId
// the validator's; and a draft changed after the validator made it must
// not. chain-api's test fails when the file isn't what the draft makes now
// (rewrite it on a Linux machine with WALLET_TAB_DRAFTS_WRITE=<file>).
//
//   node --test crates/node-ui/tools/walletdraftsreal311.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { installDom } from "./dom.mjs";

installDom();
globalThis.location.hostname = "localhost";
globalThis.location.port = "3101";

const DIR = process.env.WALLETDRAFT_ASSETS ? pathToFileURL(process.env.WALLETDRAFT_ASSETS.replace(/[\\/]*$/, "/")).href : new URL("../assets/", import.meta.url).href;
const API = await import(DIR + "wallet-api.js");
const read = (name) => JSON.parse(readFileSync(new URL(`../../chain-api/src/api_mode/tests/${name}`, import.meta.url), "utf8"));
const REQS = read("wallet_tab_requests.json");
const REAL = read("wallet_tab_drafts.json");
// what the page holds of the chain (GET /chain), and the node's time and
// this computer's clock, both the requests' time
const o = { chain: { network_id: REAL.networkId, rule_version: REAL.ruleVersion, fees: REAL.fees }, mainnet: false, now: REAL.nowMs, clock: REAL.nowMs };
const REWRITE = "rewrite wallet_tab_drafts.json on a Linux machine: WALLET_TAB_DRAFTS_WRITE=<file> cargo test -p chain-api --lib -- the_wallet_tabs_own_requests_draft";
const byName = new Map((REAL.drafts || []).map((x) => [x.name, x]));
// the cases chain-api drafts: all but those this line's rules don't run
const drafted = () => REQS.cases.filter((c) => byName.has(c.name) || !c.needs);

test("every Wallet tab request has the validator's own draft of it, made from that same request", () => {
  assert.ok(byName.size > 0 && byName.size === REAL.drafts.length, `no drafts, or two of one name: ${REWRITE}`);
  assert.equal(REAL.nowMs, REQS.nowMs);
  for (const c of drafted()) {
    const x = byName.get(c.name);
    assert.ok(x, `${c.name}: no draft of it; ${REWRITE}`);
    assert.deepEqual(x.request, c.request, `${c.name}: drafted from another request; ${REWRITE}`);
  }
  assert.equal(byName.size, drafted().length, "a draft of a request the page no longer makes");
});

test("the page's check takes each of the validator's drafts, and signs the validator's own txId", () => {
  for (const c of drafted()) {
    const d = byName.get(c.name).draft;
    const out = API.rebuildDraft(d, c.request, o);
    assert.deepEqual(out.problems, [], c.name);
    assert.equal(out.txId.toLowerCase(), d.txId.toLowerCase(), c.name);
    // The same real draft, read back as if it had been pasted into Sign a
    // request (wallet-api.js checkDescribed: the whole check with nothing
    // asked, and the typed header against these real bytes' own). No flow
    // sends these drafts there: the Wallet tab signs its own through
    // draft(), as above. A draft that starts now reads back with the same
    // ID. One that starts later than a minute from now (the Wallet tab's
    // own held payment, wallet.js sendPay) would be no request to co-sign,
    // and Sign a request refuses it; its own flow still signs it (the check
    // above).
    if (typeof API.checkDescribed === "function") {
      const read = { typedData: d.typedData, txId: d.txId, unsigned: d.unsigned };
      const ahead = BigInt(d.typedData.message.header.notBefore) > BigInt(REAL.nowMs) + 60_000n;
      if (ahead) assert.throws(() => API.checkDescribed(read, { ...o, walletRules: null }), (e) => e.detail === "its start time isn't now", `${c.name}, pasted into Sign a request (no flow does)`);
      else assert.equal(API.checkDescribed(read, { ...o, walletRules: null }).txId.toLowerCase(), d.txId.toLowerCase(), `${c.name}, read back as Sign a request reads a request`);
    }
  }
});

test("a validator's draft changed after it was made is refused by the same check", () => {
  const changes = [
    ["the fee limit", (t) => { t.message.header.maxFee = (BigInt(t.message.header.maxFee) * 1000n).toString(); }],
    ["a tip", (t) => { t.message.header.tipPerRU = "1"; }],
    ["the lane", (t) => { t.message.header.nonceLane = Number(t.message.header.nonceLane) === 0 ? 1 : 0; }],
    ["the network", (t) => { t.domain.salt = "0x" + "11".repeat(32); }],
  ];
  for (const c of drafted()) {
    const d = byName.get(c.name).draft;
    for (const [what, change] of changes) {
      const bad = JSON.parse(JSON.stringify(d));
      change(bad.typedData);
      assert.ok(API.rebuildDraft(bad, c.request, o).problems.length > 0, `${c.name}: ${what} changed and taken`);
    }
    // the body's first field
    const bad = JSON.parse(JSON.stringify(d));
    const [k] = Object.keys(bad.typedData.message.body);
    const v = bad.typedData.message.body[k];
    bad.typedData.message.body[k] = typeof v === "number" ? v + 1 : typeof v === "string" && /^\d+$/.test(v) ? (BigInt(v) + 1n).toString() : typeof v === "string" ? v.slice(0, -1) + (v.endsWith("1") ? "2" : "1") : v;
    assert.ok(API.rebuildDraft(bad, c.request, o).problems.length > 0, `${c.name}: its ${k} changed and taken`);
  }
});

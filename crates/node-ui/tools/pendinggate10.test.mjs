// One change at a time in a nonce's namespace, on every screen that drafts
// (assets/pending.js), rule version 10's line: the AI provider page, its
// signed key list, a shared wallet's changes through the signing rules
// (rules.js), the proposals' steps, and the identity extras' and proxy
// TDH's screens, which draft through the Identity page's start().

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { installDom, clearNonces } from "./dom.mjs";

installDom();
const G = await import("../assets/pending.js");
const C = await import("../assets/chain.js");
const PV = await import("../assets/providers.js");
const R = await import("../assets/rules.js");

const src = (f) => readFileSync(new URL(f, import.meta.url), "utf8");
const ME = "0x7a3f00000000000000000000000000000000c91e";
const W2 = "0x5eed00000000000000000000000000000000a1b2";
const P = "0x" + "a1c4".repeat(16);
const ACCT = "0x" + "5a".repeat(32);
const Z = "0x" + "0".repeat(64);
const NOW = 1797000000000;
const HOUR = 3600000;
const TX = "0x" + "7e".repeat(32);
const TX2 = "0x" + "4d".repeat(32);
const header = (principal, signer, lane = 0) => ({ principal: principal || Z, keyId: C.addressWord(signer), nonceLane: lane });
const fresh = () => { window.sessionStorage.clear(); clearNonces(); return { now: () => NOW / 1000, idf: { form: {}, ask: {} }, idv: { tx: {} } }; };
const grant = (account, authVersion) => ({ account, authVersion: String(authVersion), postBefore: String(NOW + HOUR) });

test("the provider page waits for any change of its wallet still on its way, from any screen, and the other screens wait for its", () => {
  const S = fresh();
  assert.equal(PV.providerChangeWait(S, ME), null, "nothing in flight");
  // a Send from the wallet (send.js, principal zero) is on its way
  S.idSent = { [TX]: { op: "SEND", at: NOW, until: NOW + HOUR, space: G.spaceOfHeader(header(null, ME)) } };
  assert.match(PV.providerChangeWait(S, ME), /^Your last change from this wallet is still waiting for a block\./);
  assert.equal(PV.providerChangeWait(S, W2), null, "another wallet");
  S.idv.tx[TX] = { status: "in_block", height: 12 };
  assert.equal(PV.providerChangeWait(S, ME), null, "in a block: free");
  // a provider change the page noted (noteSent) holds the Send and the Identity page back
  G.noteSent(S, TX2, { op: "GRANT", provider: ME, at: NOW, until: NOW + HOUR, space: G.spaceOfHeader(header(null, ME)) });
  assert.match(G.pendingRefusal(S, { principal: null, signer: ME, now: NOW }), /still waiting for a block/);
  assert.equal(G.pendingRefusal(S, { principal: P, signer: ME, now: NOW }), null, "the same wallet for an identity: its own namespace");
  // kept in sessionStorage too: another visit of the tab sees it
  const S2 = fresh();
  window.sessionStorage.setItem(G.GATE_KEY, JSON.stringify({ [TX2]: { op: "GRANT", provider: ME, at: NOW, until: NOW + HOUR, space: G.spaceOfHeader(header(null, ME)) } }));
  assert.match(PV.providerChangeWait(S2, ME), /still waiting for a block/);
  // out of time: it can't land any more, once an answer taken 30 s or more
  // after its time still shows no block
  assert.ok(G.pendingRefusal(S2, { principal: null, signer: ME, now: NOW + HOUR }), "no answer since its time");
  G.noteTx(S2, TX2, { txId: TX2, status: "pending" }, NOW + HOUR + G.OVER_MS);
  assert.equal(G.pendingRefusal(S2, { principal: null, signer: ME, now: NOW + HOUR + G.OVER_MS }), null);
});

test("a key list isn't signed while a change to that provider has no height yet", () => {
  const S = fresh();
  const F = { handover: null };
  assert.equal(PV.listSignWait(S, F, grant(ME, 3), NOW), null);
  G.noteSent(S, TX, { op: "GRANT", provider: ME, at: NOW, until: NOW + HOUR, space: G.spaceOfHeader(header(null, ME)) });
  assert.equal(PV.listSignWait(S, F, grant(ME, 3), NOW), "Your last change to this provider is still waiting for a block. Sign a key list once it's in.");
  assert.equal(PV.listSignWait(S, F, grant(W2, 3), NOW), null, "another provider");
  // a posted list moves the provider's number too, whoever posted it
  const S2 = fresh();
  G.noteSent(S2, TX2, { op: "POST", provider: ME, at: NOW, until: NOW + HOUR, space: G.spaceOfHeader(header(null, W2)) });
  assert.match(PV.listSignWait(S2, F, grant(ME, 3), NOW), /still waiting for a block/);
  // a change of the wallet that moves no list (a Send) doesn't hold the list back
  const S3 = fresh();
  S3.idSent = { [TX]: { op: "SEND", at: NOW, until: NOW + HOUR, space: G.spaceOfHeader(header(null, ME)) } };
  assert.equal(PV.listSignWait(S3, F, grant(ME, 3), NOW), null);
  // in a block, failed there, or out of time: free
  S.idv.tx[TX] = { status: "failed", height: 40 };
  assert.equal(PV.listSignWait(S, F, grant(ME, 3), NOW), null);
});

test("a key list isn't signed while one this tab handed on for the wallet can still be posted", () => {
  const S = fresh();
  const F = { handover: { account: ME, authVersion: "3", postBefore: NOW + HOUR, text: "{}" } };
  assert.match(PV.listSignWait(S, F, grant(ME, 3), NOW), /^You handed on key list number 3 for this wallet, which can be posted until .+\. Sign a new one after it's posted or after that time\.$/);
  assert.equal(PV.listSignWait(S, F, grant(W2, 3), NOW), null, "another wallet's list");
  assert.equal(PV.listSignWait(S, F, grant(ME, 4), NOW), null, "posted: the next number is 4");
  assert.equal(PV.listSignWait(S, F, grant(ME, 3), NOW + HOUR), null, "its time passed: it can't be posted");
});

test("a shared wallet's change waits in the shared namespace, whichever member signs", () => {
  const S = fresh();
  // member ME sent a change of the shared wallet through the signing rules (signFirst notes it shared)
  G.noteSent(S, TX, { op: "POLICY_SET", at: NOW, until: NOW + HOUR, space: G.spaceOfHeader(header(ACCT, ME), true) });
  // another member's change of the same wallet would take the same nonce
  assert.match(R.changeWait(S, { principal: ACCT, signer: W2 }, true), /still waiting for a block/);
  assert.match(R.changeWait(S, { principal: ACCT, signer: ME }, true), /still waiting for a block/);
  // read as a person's namespace, the member's key would split it and miss it
  assert.equal(R.changeWait(S, { principal: ACCT, signer: W2 }, false), null);
  // another shared wallet, or a lane of its own: free
  assert.equal(R.changeWait(S, { principal: P, signer: W2 }, true), null);
  assert.equal(G.pendingRefusal(S, { principal: ACCT, signer: W2, lane: 1, shared: true, now: NOW }), null);
  // the proposals' steps ask with the person's identity as principal
  G.noteSent(S, TX2, { op: "PROPOSAL_APPROVE", at: NOW, until: NOW + HOUR, space: G.spaceOfHeader(header(P, ME)) });
  assert.match(R.changeWait(S, { principal: P, signer: ME }, false), /still waiting for a block/);
});

test("every screen that drafts asks first: the screens on the whole draft check the number tracker, the others the gate, never both; the identity extras and proxy TDH draft only through the Identity page", () => {
  // the drafting entry points and the call that asks before their first draft
  const before = (file, fn, gate) => {
    const s = src(`../assets/${file}`);
    const at = s.indexOf(fn);
    assert.ok(at >= 0, `${file}: ${fn}`);
    const body = s.slice(at + fn.length, s.indexOf("\n}\n", at));
    // a draft, a signature, or the helper that drafts for it (Send's
    // signingFrom, Identity's starting: each called only from its entry)
    const g = body.indexOf(gate), d = body.search(/postJson\(|signFirst\(|eth_signTypedData_v4|signingFrom\(|starting\(/);
    assert.ok(g >= 0 && d > g, `${file} ${fn}: the gate before any draft or signature`);
  };
  // the screens not yet on the whole draft check: one change at a time
  before("providers.js", "async function start(S, A, form)", "providerChangeWait(");
  before("providers.js", "async function signList(S, A, form)", "listSignWait(");
  before("proposals.js", "async function approve(S, A, F, id, principal)", "changeWait(");
  before("proposals.js", "async function send(S, A, F, id, principal)", "changeWait(");
  // the screens on it: a change holding a number unsent stops the draft,
  // and the number is chosen after it, stacked after those on their way
  before("rules.js", "async function signing(S, A, F, spec, token)", "unsentWait(");
  before("identity.js", "async function start(S, A, id, form)", "unsentWait(");
  before("send.js", "async function signingFrom(S, A, m, token)", "unsentWait(");
  before("txcancel.js", "async function signing(S, A, p, req, token)", "unsentWait(");
  for (const [file, pick] of [["txcancel.js", "reserveNumbers("], ["rules.js", "reserveNumbers("], ["identity.js", "reserveNumbers("], ["send.js", "reserveNumbers("], ["send.js", "reserveAt("], ["identity.js", "reserveAt("], ["rules.js", "reserveAt("]]) assert.ok(src(`../assets/${file}`).includes(pick), `${file}: ${pick}`);
  for (const [file, helper] of [["send.js", "signingFrom("], ["identity.js", "starting("]]) assert.equal(src(`../assets/${file}`).split(helper).length - 1, 2, `${file}: ${helper} is defined once and called once, from its entry`);
  // never both: a screen that drafts through the whole draft check never
  // also waits one change at a time (the tracker does that job there)
  const calls = (s, re) => re.test(s.replace(/^\s*\/\/.*$/gm, ""));
  const ported = [], gated = [];
  for (const f of readdirSync(new URL("../assets/", import.meta.url)).filter((x) => x.endsWith(".js") && x !== "pending.js")) {
    const s = src(`../assets/${f}`);
    const checks = calls(s, /\b(checkedDraft|draftTx|draftRun)\(/), gates = calls(s, /\b(pendingRefusal|changeWait)\(/);
    assert.ok(!(checks && gates), `${f}: both the whole draft check and the one-at-a-time gate`);
    if (checks) ported.push(f);
    if (gates) gated.push(f);
  }
  assert.deepEqual(ported.sort(), ["identity.js", "rules.js", "send.js", "settle.js", "txcancel.js", "wallet-api.js"]);
  // Waves holds its own lane, a wallet at a time, from the press, before
  // its draft (settle.js laneHeld), not through the tracker: each request
  // takes its decision's own lane, at principal zero
  before("settle.js", "export async function settle(S, A, r)", "laneHeld(");
  // not yet ported: these still ask the gate; once ported, they drop it
  assert.deepEqual(gated.sort(), ["proposals.js", "providers.js"]);
  // proxy TDH in several sends: each send waits until the one before is in a
  // block, a hold of the Give proxy TDH page's own (ptdh.js `lendNow`), not the gate
  const pt = src("../assets/ptdh.js");
  if (/export function lendNow\(/.test(pt)) {
    assert.match(pt, /const hold = lendNow\(S, id\.principalId, nowMs\);/);
    assert.match(pt, /const waiting = cont && cont\.pending \? cont\.pending : null;/);
    assert.match(pt, /const ready = !!\([^;]*!waiting[^;]*\);/);
  }
  // the senders note what they sent, shared for a shared wallet
  assert.match(src("../assets/rules.js"), /spaceOfHeader\(d\.typedData\.message\.header, !!spec\.shared\)/);
  assert.match(src("../assets/rules.js"), /form\.shared \? \{ \.\.\.spec, shared: true \} : spec/);
  assert.match(src("../assets/providers.js"), /noteSent\(S, id, gate\)/);
  // the identity extras' and proxy TDH's screens: forms only, no draft or send of their own
  for (const f of ["idextras.js", "ptdh.js"]) {
    const s = src(`../assets/${f}`);
    assert.ok(!/postJson|getJson|\/draft|\/submit|eth_signTypedData/.test(s), `${f} drafts nothing itself`);
  }
});

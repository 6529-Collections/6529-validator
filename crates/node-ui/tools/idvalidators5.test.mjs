// The identity page's Validators (idvalidators.js): this validator's own
// identity in the words of Today's "Your validator" card, a line for each
// of its validators; the identity's share of the day's agreement; which
// validator counts for it on the 6529 chain, from rule version 12; and,
// viewed as another identity, only what anyone may see. Every address,
// key and figure is made up (idfix-validators.mjs).
//
//   node --test crates/node-ui/tools/idvalidators5.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";

installDom();
const F = await import("./idfix-validators.mjs");
const V = await import("../assets/views.js");
const M = await import("../assets/idvalidators.js");

const P = "0x6e0f" + "3a9c".repeat(15);
const mineId = (o = {}) => ({ principalId: P, handle: "northlight", wallets: [F.PRIMARY, F.VALIDATOR, F.THIRD], validatorSeat: null, seatDefault: null, hasPolicy: false, ...o });
const otherId = (o = {}) => ({ principalId: "0x2b7d" + "c4e1".repeat(15), handle: "quietharbor", wallets: [F.OTHER_W1, F.OTHER_W2], validatorSeat: null, seatDefault: null, hasPolicy: false, ...o });
const ctxOf = (identity, mine) => ({ principalId: identity.principalId, identity, mine, session: {}, app: false, now: F.NOW, go() {}, rerender() {} });
const RV12 = { ...F.CHAIN, rule_version: 12, pending: [] };

// The section's reads answered from the routes given; a route not there is
// a 404, as the page passes it.
function draw(ctx, routes = F.routes) {
  const list = M.reads(ctx);
  const data = {};
  for (const r of list) data[r.key] = routes[r.url] !== undefined ? routes[r.url] : { error: "Not on this validator.", status: 404 };
  const el = M.render(ctx, data);
  return { el, t: el ? textOf(el) : "", list, data };
}
const lines = (el) => all(el, "p.idv-line").map(textOf);
const inn = (n, ...sels) => sels.reduce((xs, sel) => xs.flatMap((x) => all(x, sel)), [n]);
const tags = (el) => all(el, "li.idv-row").map((li) => all(li, "span.idv-tag").map(textOf).join(""));
const stat = (el, label) => {
  const s = all(el, "div.idv-stat").find((x) => textOf(all(x, "span.idv-label")[0]) === label);
  return s ? { value: textOf(all(s, "span.idv-value")[0]), sub: textOf(all(s, "span.idv-sub")[0]) } : null;
};
// which validator counts: the section's one sentence
const seatOf = (el) => { const x = all(el, "p.idv-seat")[0]; return x ? textOf(x) : null; };
const comingRows = (el) => all(el, "div.idp-coming").map(textOf);

test("your identity in the card's words: its days, then one line for each of its validators, this computer first", () => {
  const { el } = draw(ctxOf(mineId(), true));
  // what "signed" means, the first time
  assert.equal(textOf(all(el, "p.idv-big")[0]), "Your identity signed the day's agreement on 40 of 41 days");
  assert.equal(textOf(all(el, "p.idv-cap")[0]), "Since Sun 1 Nov 2026");
  // no key hex: "Your other validator", never "(key c7d2e9a4)"
  assert.deepEqual(lines(el).filter((t) => !/^Its share/.test(t)), [
    "This computer signed 40 of the 41 days since it started.",
    // its start said once, by the "Named on" under it
    "Your other validator signed 29 of the 30 days since it started.",
  ]);
  assert.match(textOf(all(el, "li.idv-row")[1]), /Named on Thu 12 Nov 2026/);
  assert.match(textOf(all(el, "li.idv-row")[0]), /Named on Sun 1 Nov 2026/);
  assert.doesNotMatch(textOf(el), /key [0-9a-f]{6,}|\(key/);
  // the named day is the chain's (the validators read's namedDay), matched
  // by the key's code, never the node's own listed day
  const ctx = ctxOf(mineId(), true);
  const later = structuredClone(F.VALS);
  later.wallets[1].keys[1].namedDay = 20770;
  const moved = draw(ctx, { ...F.routes, [M.valsUrl(P)]: { read: { at: "head" }, data: later } }).el;
  assert.match(textOf(all(moved, "li.idv-row")[1]), /Named on Fri 13 Nov 2026/);
  assert.match(textOf(all(moved, "li.idv-row")[1]), /since it started on Thu 12 Nov/);
  // a node without the route: no named day on either row
  const old = draw(ctx, { ...F.routes, [M.valsUrl(P)]: { error: "Not on this validator.", status: 404, code: "not_found" } }).el;
  assert.doesNotMatch(textOf(old), /Named on/);
  assert.equal(all(old, "li.idv-row").length, 2);
  // the same words Today's card gives for the same records (views.js)
  const S = M.stateOf(ctxOf(mineId(), true), { status: F.STATUS, keys: F.KEYS, network: F.NETWORK, cycles: F.CYCLES });
  const A = V.accountWords(V.accountRecord(S));
  assert.deepEqual([M.signedMeans(A.head), ...A.lines.map(M.noKeyHex).map((t) => t.replace("since it started on Thu 12 Nov", "since it started"))], [textOf(all(el, "p.idv-big")[0]), ...lines(el).filter((t) => !/^Its share/.test(t))]);
});

test("the share of the day's agreement: the identity's TDH over the day's, with the day and what it did", () => {
  const { el } = draw(ctxOf(mineId(), true));
  // 91,204,330 of 632,900,000
  assert.deepEqual(stat(el, "Share of the day's agreement"), { value: "14.4%", sub: "of all TDH in Fri 11 Dec's agreement · your identity signed" });
  // each validator's part, half each in the authorization in effect
  // the account card's own lines only: no share line of each validator's,
  // which read as if they split one seat (the card's share is the identity's)
  assert.deepEqual(lines(el).filter((t) => /share|part/i.test(t)), []);
  assert.doesNotMatch(textOf(el), /Its part|Its share of the day's agreement/);
  assert.doesNotMatch(textOf(el), /Its part/);
  // another identity: the newest day whose signing is over (today's is open
  // at 13:00 UTC and it hasn't signed yet)
  const o = draw(ctxOf(otherId(), false)).el;
  assert.deepEqual(stat(o, "Share of the day's agreement"), { value: "0.2%", sub: "of all TDH in Thu 10 Dec's agreement · it signed" });
});

test("another identity: its validators and how they signed, and nothing only its holder sees", () => {
  const { el, t, list } = draw(ctxOf(otherId(), false));
  assert.equal(textOf(all(el, "p.idv-big")[0]), "Its validators signed the day's agreement on 5 of the last 6 days; it missed Tue 8 Dec");
  assert.equal(textOf(all(el, "p.idv-cap")[0]), "Both its validators signed Thu 10 Dec.");
  // its days are still to come, one by one
  assert.deepEqual(comingRows(el), []);
  assert.match(textOf(el), /This validator does not have per-key signing history/);
  // nothing of this validator's own: no keys read, no records, no computer,
  // no key code, no choice to make
  assert.ok(!list.some((r) => r.url === "/api/v1/keys" || /^\/api\/v1\/cycles\?/.test(r.url)), list.map((r) => r.url).join(" "));
  assert.doesNotMatch(t, /This computer|Your |your |key [0-9a-f]{8}|Its part|Choose which|Change which/);
  // also under rule version 12 with its choice still to make
  const n = draw(ctxOf(otherId({ hasPolicy: true }), false), { ...F.routes, "/api/v1/chain": RV12 });
  assert.equal(seatOf(n.el), "Until it chooses one, none of its validators counts on the 6529 chain.");
  assert.doesNotMatch(n.t, /Choose which|Change which/);
});

test("another identity's validators one by one, with code and share, where the chain names them; else the count only", () => {
  const ctx = ctxOf(otherId(), false);
  const { el } = draw(ctx);
  const rows = inn(el, "ul.idv-keys", "li.idv-row");
  assert.deepEqual(rows.map((li) => textOf(all(li, "p.idv-line")[0])), ["Validator 51c0e7a2 Share 60%", "Validator a4e9b310 Share 40%"]);
  // the wallet named once, above its validators
  assert.deepEqual(inn(el, "div.idv-onwallet", "p.idv-meta").filter((p) => !/^Named on/.test(textOf(p))).map(textOf), ["On its wallet 0x9d41…e0d3"]);
  assert.equal((all(el, "div.idv-onwallet").map(textOf).join(" ").match(/0x9d41…e0d3/g) || []).length, 1);
  assert.doesNotMatch(all(el, "ul.idv-keys").map(textOf).join(" "), /0x9d41/);
  // each with the day the chain named it, from the node's validators read
  assert.deepEqual(rows.map((li) => all(li, "p.idv-meta").map(textOf).join("")), ["Named on Mon 9 Nov 2026", "Named on Mon 9 Nov 2026"]);
  assert.ok(M.reads(ctx).some((r) => r.key === "vals" && r.url === `/api/v1/chain/id/identities/${ctx.principalId}/validators?at=head`));
  // a node without the route (404 not_found), or a read that failed: no
  // named day, and nothing else changes
  for (const v of [{ error: "Not on this validator.", status: 404, code: "not_found" }, { error: "x", status: 503 }]) {
    const old = draw(ctx, { ...F.routes, [M.valsUrl(ctx.principalId)]: v }).el;
    assert.doesNotMatch(textOf(old), /Named on/);
    assert.deepEqual(inn(old, "ul.idv-keys", "li.idv-row").map((li) => textOf(all(li, "p.idv-line")[0])), ["Validator 51c0e7a2 Share 60%", "Validator a4e9b310 Share 40%"]);
  }
  // a wallet whose read failed: the count only, no rows made up
  const part = draw(ctx, { ...F.routes, [`/api/v1/chain/authorization?wallet=${F.OTHER_W2}`]: { error: "x", status: 500 } });
  assert.equal(all(part.el, "ul.idv-keys").length, 0);
  assert.match(textOf(all(part.el, "p.idv-cap")[0]), /Both its validators signed/);
  // a key dropped from the authorization isn't listed
  const dropped = { ...F.OTHER_AUTH, keys: F.OTHER_AUTH.keys.map((k, i) => (i ? { ...k, status: "dropped" } : k)) };
  const one = draw(ctx, { ...F.routes, [`/api/v1/chain/authorization?wallet=${F.OTHER_W1}`]: dropped });
  assert.deepEqual(inn(one.el, "ul.idv-keys", "li.idv-row").map((li) => textOf(all(li, "p.idv-line")[0])), ["Validator 51c0e7a2 Share 60%"]);
});

test("another identity with only unknown signing days has no zero score", () => {
  const routes = { ...F.routes };
  for (const [day, row] of Object.entries(F.DAYS)) {
    routes[`/api/v1/cycles/${day}`] = {
      ...row,
      record: { ...row.record, certificate: { ...row.record.certificate, flags: [], level: "MAJORITY" } },
      accounts: row.accounts.map((a) => ({ ...a, signed: [] })),
    };
  }
  const { el } = draw(ctxOf(otherId(), false), routes);
  assert.equal(textOf(all(el, "p.idv-big")[0]), "Signing is unknown here for 6 days");
});

test("a day it didn't sign is a miss only on the day's record of who signed; else not known here", () => {
  // Thu 3 Dec's certificate held here only as a majority, not final
  const d = F.T - 3;
  const weak = { ...F.DAYS[d], record: { ...F.DAYS[d].record, certificate: { ...F.DAYS[d].record.certificate, flags: [], level: "MAJORITY" } } };
  const { el } = draw(ctxOf(otherId(), false), { ...F.routes, [`/api/v1/cycles/${d}`]: weak });
  assert.equal(textOf(all(el, "p.idv-big")[0]), "Its validators signed the day's agreement on 5 of the last 6 days, 1 not known here");
  // the newest day shown, its signers not known here: said in full
  const y = F.T - 1;
  const unsure = { ...F.DAYS[y], record: { ...F.DAYS[y].record, certificate: { ...F.DAYS[y].record.certificate, flags: [], level: "MAJORITY" } },
    accounts: F.DAYS[y].accounts.map((x) => (x.wallet === F.OTHER_W1 ? { ...x, signed: [] } : x)) };
  const u = draw(ctxOf(otherId(), false), { ...F.routes, [`/api/v1/cycles/${y}`]: unsure }).el;
  assert.deepEqual(stat(u, "Share of the day's agreement"), { value: "0.2%", sub: "of all TDH in Thu 10 Dec's agreement · whether it signed isn't known here yet" });
  assert.equal(textOf(all(u, "p.idv-cap")[0]), "Whether its validators signed Thu 10 Dec isn't known here yet.");
});

test("which validator counts on the 6529 chain: before rule version 12, chosen, none chosen, one wallet alone, no signing rules", () => {
  const seat = (id, chain, extra = {}) => seatOf(draw(ctxOf(id, true), { ...F.routes, "/api/v1/chain": chain, ...extra }).el);
  // before rule version 12: the chain picks, and from Sun 13 Dec an identity with
  // signing rules chooses
  // one plain sentence of what is true today
  // rule version 2's roster today: one wallet stands for the identity, and
  // every validator it runs counts; rule version 12's choice from its day
  // the card says what is true today; the dated change is under Why it's chosen
  // one plain line on the card
  // the node names no wallet that counts: the line without one
  // the wallet the day's roster seats for the identity (its account on the cycle read)
  const today = "The 6529 chain counts your validators for your identity through one of your wallets, 0xa1c4…9f02.";
  assert.equal(seat(mineId(), F.CHAIN), today);
  assert.equal(seat(mineId({ hasPolicy: true }), F.CHAIN), today);
  const why = textOf(draw(ctxOf(mineId(), true), { ...F.routes, "/api/v1/chain": F.CHAIN }).el);
  assert.match(why, /Why it's chosen .*From Sun 13 Dec, an identity with signing rules chooses that wallet\./);
  // the node names no validator that counts yet: coming
  // no row that reads as if only one validator counts
  assert.doesNotMatch(why, /Which of your validators counts/);
  // the two days of the share card, said
  assert.match(why, /Fri 11 Dec's agreement uses the TDH counted on Thu 10 Dec\./);
  assert.doesNotMatch(textOf(draw(ctxOf(mineId(), true), { ...F.routes, "/api/v1/chain": F.CHAIN }).el), /Picked by the chain|Counts on the 6529 chain/);
  // chosen: every validator the chosen wallet runs, named and tagged
  const chosen = mineId({ hasPolicy: true, validatorSeat: { account: F.VALIDATOR, setHeight: 61000 } });
  // the node names it: the line with its wallet
  assert.equal(seat(chosen, RV12), "The 6529 chain counts your validators for your identity through one of your wallets, 0xa1c4…9f02.");
  const c = draw(ctxOf(chosen, true), { ...F.routes, "/api/v1/chain": RV12 });
  assert.ok(c.list.some((r) => r.url === `/api/v1/chain/authorization?wallet=${F.VALIDATOR}`));
  assert.deepEqual(tags(c.el), ["Counts for your identity", "Counts for your identity"]);
  // the choice of that wallet is Wallets and money's coming row now
  assert.deepEqual(comingRows(c.el), []);
  // chosen, its validator off the chain: none counts that day
  const off = seat(chosen, RV12, { [`/api/v1/chain/authorization?wallet=${F.VALIDATOR}`]: { ...F.CHOSEN_AUTH, state: "left" } });
  assert.equal(off, "Chosen with wallet 0xa1c4…9f02. Its validator isn't on the chain now, so none of yours counts until it is.");
  // signing rules and none chosen: none counts, and the choice is yours
  const none = draw(ctxOf(mineId({ hasPolicy: true }), true), { ...F.routes, "/api/v1/chain": RV12 });
  assert.equal(seatOf(none.el), "Until you choose one, none of your validators counts for your identity on the 6529 chain.");
  assert.deepEqual(comingRows(none.el), []);
  assert.deepEqual(tags(none.el), ["", ""]);
  // one wallet alone: its validator counts by itself
  const one = mineId({ wallets: [F.VALIDATOR], hasPolicy: true, seatDefault: { account: F.VALIDATOR } });
  assert.match(seat(one, RV12), /^The 6529 chain counts your validators for your identity through one of your wallets, 0x[0-9a-f]{4}…[0-9a-f]{4}\.$/);
  // no signing rules: the chain picks
  assert.equal(seat(mineId(), RV12), today);
  // no cycle read naming its account, no wallet's authorization read, no
  // validators read: the line without a wallet
  const bare = seatOf(draw(ctxOf(mineId(), true), Object.fromEntries(Object.entries({ ...F.routes, "/api/v1/chain": RV12 }).filter(([u]) => !/\/cycles\/|\/authorization\?|\/validators\?/.test(u)))).el);
  assert.equal(bare, "The 6529 chain counts your validators for your identity through one of your wallets.");
  // only the validators read: the wallet it says stands for the identity
  const stands = seatOf(draw(ctxOf(mineId(), true), Object.fromEntries(Object.entries({ ...F.routes, "/api/v1/chain": RV12 }).filter(([u]) => !/\/cycles\/|\/authorization\?/.test(u)))).el);
  assert.equal(stands, "The 6529 chain counts your validators for your identity through one of your wallets, 0xa1c4…9f02.");
  // no cycle read, one wallet's authorization names keys: that wallet
  const byAuth = seatOf(draw(ctxOf(mineId(), true), Object.fromEntries(Object.entries({ ...F.routes, "/api/v1/chain": RV12 }).filter(([u]) => !/\/cycles\//.test(u)))).el);
  assert.equal(byAuth, "The 6529 chain counts your validators for your identity through one of your wallets, 0xa1c4…9f02.");
  // a node with no rule set that chooses: nothing said of it
  assert.equal(seat(mineId(), { ...F.CHAIN, rule_version: 11, pending: [], seat_default: false }), null);
});

test("no spec terms, internal numbers or long hex on screen", () => {
  const chosen = mineId({ hasPolicy: true, validatorSeat: { account: F.VALIDATOR, setHeight: 61000 } });
  for (const { el } of [draw(ctxOf(chosen, true), { ...F.routes, "/api/v1/chain": RV12 }), draw(ctxOf(mineId(), true)), draw(ctxOf(otherId({ hasPolicy: true }), false), { ...F.routes, "/api/v1/chain": RV12 })]) {
    const t = textOf(el);
    assert.doesNotMatch(t, /\bseat|principal|policy|policies|rule version|roster|cluster|authoriz|grant|nonce|cid\b/i, t);
    assert.doesNotMatch(t, /0x[0-9a-f]{5,}(?!…)/i, t);
    // no inline style anywhere in the section (the page's CSP)
    const walk = (e) => [e, ...(e.children || []).flatMap(walk)];
    assert.ok(walk(el).every((e) => !e.getAttribute("style")));
  }
  // text 12 px and up
  const css = readFileSync(new URL("../assets/idvalidators.css", import.meta.url), "utf8");
  const sizes = [...css.matchAll(/font-size:\s*(\d+)px/g)].map((m) => Number(m[1]));
  assert.ok(sizes.length && sizes.every((x) => x >= 12), sizes.join(","));
});

test("another identity's day in words: how many of its validators signed, missed, or aren't known here", () => {
  const d = F.T - 1;
  assert.equal(M.keysWords({ day: d, st: "signed", keys: 1 }, 2), "1 of its 2 validators signed Thu 10 Dec.");
  assert.equal(M.keysWords({ day: d, st: "signed", keys: 1 }, 1), "Its validator signed Thu 10 Dec.");
  assert.equal(M.keysWords({ day: d, st: "signed", keys: 18 }, 18), "All 18 of its validators signed Thu 10 Dec.");
  // a day it didn't sign, plainly, the day from data
  assert.equal(M.keysWords({ day: d, st: "missed", keys: 0 }, 2), "It didn't sign Thu 10 Dec.");
  assert.equal(M.keysWords({ day: d + 1, st: "missed", keys: 0 }, 1), "It didn't sign Fri 11 Dec.");
  assert.equal(M.keysWords({ day: d, st: "unknown", keys: 0 }, 2), "Whether its validators signed Thu 10 Dec isn't known here yet.");
  // its validators' wallet chose, and the wallet has no validator on the chain
  const chosen = otherId({ hasPolicy: true, validatorSeat: { account: F.OTHER_W2, setHeight: 61000 } });
  const { el, list } = draw(ctxOf(chosen, false), { ...F.routes, "/api/v1/chain": RV12 });
  assert.ok(list.some((r) => r.url === `/api/v1/chain/authorization?wallet=${F.OTHER_W2}`));
  assert.equal(seatOf(el), "Chosen with wallet 0x47c0…a3c8. Its validator isn't on the chain now, so none of its validators counts until it is.");
});

test("a read that failed: one plain line for your records; another identity with nothing to show draws nothing", () => {
  const ctx = ctxOf(mineId(), true);
  const { el } = draw(ctx, { ...F.routes, "/api/v1/status": undefined });
  assert.equal(textOf(all(el, "p.idp-failed")[0]), "This validator's signing records didn't load. They show here when it answers.");
  // a node that doesn't follow the chain: nothing known, nothing drawn
  const none = draw(ctxOf(otherId(), false), {});
  assert.equal(none.el, null);
  // a wallet's authorization not answered yet, or failed: not known
  assert.equal(M.runsOf(ctxOf(otherId(), false), { chain: F.CHAIN, [`auth:${F.OTHER_W1}`]: { error: "x", status: 404 } }), null);
  assert.equal(M.runsOf(ctxOf(otherId(), false), { chain: F.CHAIN, [`auth:${F.OTHER_W1}`]: { error: "x", status: 404 }, [`auth:${F.OTHER_W2}`]: { error: "x", status: 500 } }), null);
  // every wallet's answer says none, but the node doesn't follow the chain: not known
  assert.equal(M.runsOf(ctxOf(otherId(), false), { chain: { error: "x", status: 404 }, [`auth:${F.OTHER_W1}`]: { error: "x", status: 404 }, [`auth:${F.OTHER_W2}`]: { error: "x", status: 404 } }), null);
});

test("an identity none of whose wallets names a validator on the chain: No validators, and no mark", () => {
  const ctx = ctxOf(otherId(), false);
  const routes = { "/api/v1/chain": { ...F.CHAIN, pending: [], seat_default: false } };
  const { el } = draw(ctx, routes);
  assert.equal(textOf(all(el, "p.idv-big")[0]), M.NONE_YET);
  assert.equal(textOf(all(el, "p.idv-cap")[0]), M.NONE_YET_WHY);
  assert.equal(all(el, "li.idv-row").length, 0);
  const runs = M.runsOf(ctx, Object.fromEntries(M.reads(ctx).map((r) => [r.key, routes[r.url] !== undefined ? routes[r.url] : { error: "Not on this validator.", status: 404 }])));
  assert.deepEqual([runs.none, runs.count, runs.wallet], [true, 0, null]);
  // one wallet's keys named while another's read failed or hasn't
  // answered: no count, which could be too low
  assert.equal(M.runsOf(ctx, { chain: F.CHAIN, [`auth:${F.OTHER_W1}`]: F.OTHER_AUTH, [`auth:${F.OTHER_W2}`]: { error: "x", status: 500 } }), null);
  assert.equal(M.runsOf(ctx, { chain: F.CHAIN, [`auth:${F.OTHER_W1}`]: F.OTHER_AUTH }), null);
  // one wallet's key named, the other's not: that wallet runs it
  const one = M.runsOf(ctx, { chain: F.CHAIN, [`auth:${F.OTHER_W1}`]: F.OTHER_AUTH, [`auth:${F.OTHER_W2}`]: { error: "x", status: 404 } });
  assert.deepEqual([one.none, one.count, one.wallet], [false, 2, F.OTHER_W1]);
  // a wallet collected for the first list runs; one whose holder took it off
  // the chain, or whose authorization another replaced, doesn't
  const as = (state) => M.runsOf(ctx, { chain: F.CHAIN, [`auth:${F.OTHER_W1}`]: { ...F.OTHER_AUTH, state }, [`auth:${F.OTHER_W2}`]: { error: "x", status: 404 } });
  assert.deepEqual(["in_roster", "in_block", "collected", "left", "superseded", "sent"].map((st) => as(st).count), [2, 2, 2, 0, 0, 0]);
  // a key dropped from its authorization doesn't count
  const dropped = { ...F.OTHER_AUTH, keys: F.OTHER_AUTH.keys.map((k, i) => (i ? { ...k, status: "dropped" } : k)) };
  assert.equal(M.runsOf(ctx, { chain: F.CHAIN, [`auth:${F.OTHER_W1}`]: dropped, [`auth:${F.OTHER_W2}`]: { error: "x", status: 404 } }).count, 1);
  assert.equal(M.runsWords(one), "2 validators");
  assert.equal(M.runsWords({ count: 1 }), "1 validator");
  assert.equal(M.runsWords(runs), null);
});

test("the validator mark: a quiet badge named Runs a validator, opened by a tap", () => {
  const b = M.validatorMark("vmark-h");
  assert.equal(b.tagName, "BUTTON");
  assert.equal(b.getAttribute("class"), "vmark vmark-h");
  assert.equal(b.getAttribute("aria-label"), "Runs a validator");
  // one tip, its own: no title for the browser to show a second
  assert.equal(b.getAttribute("title"), null);
  assert.equal(textOf(all(b, "span.vmark-tip")[0]), "Runs a validator");
  assert.equal(all(b, "span.vmark-tip")[0].getAttribute("role"), "tooltip");
  assert.equal(b.getAttribute("aria-expanded"), "false");
  b.click();
  assert.ok(b.classList.contains("open"));
  assert.equal(b.getAttribute("aria-expanded"), "true");
  b.click();
  assert.ok(!b.classList.contains("open"));
  assert.equal(b.getAttribute("aria-expanded"), "false");
  // Esc closes it, even under the pointer or the focus, until they leave
  const fire = (type, e = {}) => { for (const f of b.listeners[type] || []) f({ currentTarget: b, preventDefault() {}, stopPropagation() {}, ...e }); };
  b.click();
  fire("keydown", { key: "Escape" });
  assert.ok(!b.classList.contains("open") && b.classList.contains("shut"));
  assert.equal(b.getAttribute("aria-expanded"), "false");
  fire("mouseleave");
  assert.ok(!b.classList.contains("shut"));
  fire("keydown", { key: "Enter" });
  assert.ok(!b.classList.contains("shut"));
  // the glyph: a disc and three linked nodes, colours from classes only
  const g = M.markGlyph(12, 12, 24);
  assert.deepEqual(g.map((x) => x.getAttribute("class")), ["vmark-disc", "vmark-link", "vmark-link", "vmark-link", "vmark-node", "vmark-node", "vmark-node"]);
  assert.ok(g.every((x) => x.getAttribute("style") == null && x.getAttribute("fill") == null));
});

test("another identity's validators line names its wallets, not yours", () => {
  const chosen = otherId({ hasPolicy: true, validatorSeat: { account: F.OTHER_W2, setHeight: 61000 } });
  const ctx = ctxOf(otherId(), false);
  assert.equal(M.seatHead(ctx), "The 6529 chain counts its validators for this identity through one of its wallets.");
  assert.equal(M.seatHead(ctxOf(chosen, false), F.OTHER_W2), `The 6529 chain counts its validators for this identity through one of its wallets, ${F.OTHER_W2.slice(0, 6)}…${F.OTHER_W2.slice(-4)}.`);
});

test("another identity's validators: the wallet that runs them, from the day's roster; else coming", () => {
  const { el } = draw(ctxOf(otherId(), false), { ...F.routes, "/api/v1/chain": RV12 });
  assert.equal(seatOf(el), `The 6529 chain counts its validators for this identity through one of its wallets, ${F.OTHER_W1.slice(0, 6)}…${F.OTHER_W1.slice(-4)}.`);
  assert.ok(!comingRows(el).includes("Which of its wallets runs its validators Coming"));
  // no cycle read names it, and its wallets' authorizations didn't load: coming
  const failedAuth = Object.fromEntries([F.OTHER_W1, F.OTHER_W2].map((w) => [`/api/v1/chain/authorization?wallet=${w}`, { error: "x", status: 500 }]));
  const none = draw(ctxOf(otherId(), false), { "/api/v1/chain": RV12, ...failedAuth }).el;
  assert.ok(comingRows(none).includes("Which of its wallets runs its validators Coming"), comingRows(none).join(" | "));
  // no cycle read names it, one wallet's authorization names its keys: that wallet
  const named = draw(ctxOf(otherId(), false), { "/api/v1/chain": RV12, [`/api/v1/chain/authorization?wallet=${F.OTHER_W1}`]: F.OTHER_AUTH }).el;
  assert.equal(seatOf(named), `The 6529 chain counts its validators for this identity through one of its wallets, ${F.OTHER_W1.slice(0, 6)}…${F.OTHER_W1.slice(-4)}.`);
  assert.ok(!comingRows(named).includes("Which of its wallets runs its validators Coming"));
});

test("a shared key code cannot assign either date to a key row", () => {
  const key = (id, namedDay) => ({ keyId: "0x" + id.repeat(32), code: "abcdef12", status: "named", namedDay });
  const vals = { wallets: [{ keys: [key("01", 20772)] }], identityAccount: { keys: [key("02", 20769)] } };
  assert.equal(M.namedDays(vals).has("abcdef12"), false);
  assert.equal(M.validatorSince(vals), 20769);
  vals.identityAccount.keys = [];
  assert.equal(M.namedDays(vals).get("abcdef12"), 20772);
});

test("another identity's count names the closed days it missed, from the cycle reads", () => {
  const { el } = draw(ctxOf(otherId(), false), { ...F.routes, "/api/v1/chain": RV12 });
  // the fixture's quietharbor missed T - 3 (Tue 8 Dec); today is still open
  const head = textOf(all(el, "p.idv-big")[0]);
  assert.match(head, /^Its validators signed the day's agreement on 5 of the last 6 days; it missed Tue 8 Dec$/);
  assert.equal(M.missedWords([]), "");
  assert.equal(M.missedWords([F.T - 3, F.T - 1]), "; it missed Tue 8 Dec and Thu 10 Dec");
  assert.equal(M.missedWords([F.T - 5, F.T - 3, F.T - 1]), "; it missed 3 days");
});

test("per-validator days show the same public record to owner and visitor, including gaps and dropped keys", () => {
  for (const mine of [true, false]) {
    const ctx = ctxOf(mine ? mineId() : otherId(), mine);
    const principalId = ctx.principalId;
    const url = `/api/v1/chain/id/identities/${principalId}/validators/days`;
    const key = { code: "dbac1234", keyId: "0x" + "10".repeat(32), wallet: F.OTHER_W1,
      status: "named", listed: 2, signed: [100], missed: [102] };
    const data = { principalId, from: 95, to: 102, held: { from: 100, to: 102 }, gaps: [101], keys: [
      key, { ...key, keyId: "0x" + "11".repeat(32), status: "dropped", listed: 0, signed: [], missed: [] }
    ] };
    const withDays = (row) => draw(ctx, { ...F.routes, [url]: { read: {}, data: row } });
    const { el, list } = withDays(data);
    assert.equal(list.filter((r) => r.url === url).length, 1);
    assert.deepEqual(comingRows(el), []);
    const details = all(el, "details.idv-days");
    assert.equal(details.length, 2, "two keys with the same display code remain separate");
    assert.match(textOf(details[0]), /Signed 1 of 2 days/);
    assert.match(textOf(details[0]), /Missed · Mon 13 Apr/);
    assert.match(textOf(details[0]), /Signed · Sat 11 Apr/);
    assert.match(textOf(details[1]), /No listed days · Removed/);
    assert.match(textOf(el), /Unknown days excluded · Sun 12 Apr/);
    assert.match(textOf(el), /signature on any result/);
    assert.match(withDays({ ...data, held: null, gaps: [] }).t, /no signing history/);
    assert.doesNotMatch(withDays({ ...data, principalId: "wrong" }).t, /Signing history by validator/);
    assert.doesNotMatch(withDays({ ...data, keys: [] }).t, /Signing history by validator/);
    assert.match(draw(ctx, { ...F.routes, [url]: { error: "not ready", status: 503 } }).t, /Signing history is unavailable/);
  }
});

test("unknown windows, missing marks and another result never imply a missed agreement", () => {
  const ctx = ctxOf(otherId(), false);
  const d = F.T - 3, row = F.DAYS[d];
  const day = (record, signed) => ({ ...row, record, accounts: row.accounts.map((a) => ({ ...a, signed })) });
  assert.equal(M.daysOf(ctx, { [`day${d}`]: day({ ...row.record, window: null }, []) })[0].st, "unknown");
  assert.equal(M.daysOf(ctx, { [`day${d}`]: day(row.record, null) })[0].st, "unknown");
  for (const mark of [null, {}, { root: row.record.cycle_root, keys: 0 }]) {
    assert.equal(M.daysOf(ctx, { [`day${d}`]: day(row.record, [mark]) })[0].st, "unknown");
  }
  assert.equal(M.daysOf(ctx, { day1: day(row.record, []) })[0].st, "unknown");
  const mixed = { ...F.routes };
  for (const [i, r] of Object.entries(F.DAYS)) {
    mixed[`/api/v1/cycles/${i}`] = { ...r, accounts: r.accounts.map((a) => ({ ...a, signed: i === String(d) ? [] : null })) };
  }
  const mixedScore = textOf(all(draw(ctx, mixed).el, "p.idv-big")[0]);
  assert.match(mixedScore, /unknown here for 5 days; it missed/);
  assert.doesNotMatch(mixedScore, /signed none/);
  const alt = day(row.record, [{ root: "0x" + "ef".repeat(32), keys: 1 }]);
  const { el } = draw(ctx, { ...F.routes, [`/api/v1/cycles/${d}`]: alt });
  const text = textOf(all(el, "p.idv-big")[0]);
  assert.match(text, /signed all/);
  assert.doesNotMatch(text, /agreement|missed/);
});

test("per-key history refuses missing, overlapping and contradictory day partitions", () => {
  const ctx = ctxOf(otherId(), false), url = `/api/v1/chain/id/identities/${ctx.principalId}/validators/days`;
  const base = F.historyOf(F.OTHER_VALS)[url].data;
  const key = base.keys[0];
  for (const row of [{ ...key, listed: 7 }, { ...key, missed: [F.T - 3] }, { ...key, missed: [key.signed[0]] }, { ...key, signed: [...key.signed].reverse() }, { ...key, missed: [F.T] }]) {
    const { t } = draw(ctx, { ...F.routes, [url]: { read: {}, data: { ...base, keys: [row] } } });
    assert.match(t, /Signing history is incomplete/);
    assert.doesNotMatch(t, /Missed \u00b7/);
  }
});

// The certificate ring says who each piece is when pointed at, tapped or
// reached with the keyboard; the pieces too thin to point at are one
// target, and "See all" lists every account. Everything from the day's
// detail the page already holds (CycleDetail.accounts); never a request to
// anyone, and never anything from 6529.io.
//
//   node --test crates/node-ui/tools/ring13.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, rec, status, state, actions, outcome } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const R = await import("../assets/ring.js");
const SH = await import("../assets/shield.js");

const T = 20770;
const ROOT = "0x" + "11".repeat(32), ROOT2 = "0x" + "22".repeat(32);
const W = (n) => "0x" + n.repeat(40).slice(0, 40);
const at = (h, m = 0) => T * DAY + h * 3600 + m * 60;

// Yours signed 60 of 100 with one of its two keys; four others signed the
// leading result (one cut by the limit, one never limited, one in a group
// the limit cut); one signed another result; one hasn't signed; five tiny
// ones, too thin to point at.
function accounts() {
  const s = (keys, weight, h, root = ROOT) => [{ root, keys, weight, first_unix: at(h, 17) }];
  return [
    { wallet: W("a"), tdh: 100, weight: 100, limit: "NONE", own: true, keys: 2, signed: s(1, 60, 0) },
    { wallet: W("b"), tdh: 520, weight: 199, limit: "CUT", own: false, keys: 1, signed: s(1, 199, 1) },
    { wallet: W("c"), tdh: 200, weight: 200, limit: "EXEMPT", own: false, keys: 3, signed: s(3, 200, 2) },
    { wallet: W("d"), tdh: 180, weight: 141, limit: "GROUP", own: false, keys: 2, signed: s(2, 141, 3) },
    { wallet: W("e"), tdh: 100, weight: 100, limit: "NONE", own: false, keys: 1, signed: s(1, 100, 4) },
    { wallet: W("f"), tdh: 150, weight: 150, limit: "NONE", own: false, keys: 1, signed: [] },
    { wallet: W("0"), tdh: 100, weight: 100, limit: "NONE", own: false, keys: 1, signed: s(1, 100, 5, ROOT2) },
    ...["1", "2", "3", "4", "5"].map((c) => ({ wallet: W(c), tdh: 2, weight: 2, limit: "NONE", own: false, keys: 1, signed: [] })),
  ];
}

function cert(root, signed, signers, unsigned, o = {}) {
  return {
    cycle_day: T, cycle_root: root, level: o.level || "STRONG", signed_weight: signed, w: 1000, weight_own_node: 0, weight_verified: signed,
    raw_signed_tdh: signed, raw_registered_tdh: 1000, network_tdh: 2000, signing_accounts: signers.length + (o.ys ? 1 : 0), roster_count: 13, roster_root: ROOT,
    weight_basis: ROOT, flags: [], excluded_accounts: 0, verified_here: true, ours: root === ROOT, key_count: 15, signed_keys: 9, roster_accounts: 12,
    signer_weights: signers, unsigned_weights: unsigned, own_weight: o.yw ?? null, own_signed: o.ys || 0, reported_by: 0, strong_unix: null,
  };
}

function day(o = {}) {
  const lead = cert(ROOT, 700, [200, 199, 141, 100], [150, 100, 2, 2, 2, 2, 2], { yw: 100, ys: 60 });
  if (o.final) lead.flags = ["FINAL"];
  const other = cert(ROOT2, 100, [100], [], { level: "WEAK" });
  const own = { ...outcome({ outcome: "SIGNED", inCert: true, published: at(0, 17) }), signed_unix: at(0, 17) };
  const r = rec(T, o.closed ? "CERTIFIED" : "SIGNED", { computed: true, keys: [own], cert: lead });
  r.cycle_root = ROOT;
  r.other_roots = [other];
  const st = status({ today: T, now: o.closed ? at(20) : at(15), cycles: [r] });
  const S = state(st);
  S.details[T] = { record: r, votes_by_root: [], reports: [], accounts: o.accounts || accounts() };
  return S;
}

const A = () => {
  const a = actions();
  a.redraws = 0;
  a.rerender = () => { a.redraws++; };
  return a;
};
const ID = `ring-cert-${T}`;
const recOf = (S) => S.status.cycles[0];
const model = (S) => R.ringModel(S, V.dayMeterModel(S, V.machine(S), T, { rec: recOf(S) }));
const page = (S, a = A()) => V.certificate(S, a, T).main;
const ringOf = (S, a) => page(S, a).querySelector(".ring");
const svgOf = (S, a) => ringOf(S, a).querySelector("svg");
const pop = (S) => textOf(page(S).querySelector(".ringpop")).replace(/ /g, " ");
// open the card on the t-th target, as a tap would
const open = (S, t, pin = true) => { const m = model(S); S.ring = { id: ID, key: R.keyOf(m, SH.ringTargets(m)[t]), pin }; };
const shown = (S) => { const m = model(S); return SH.ringTargets(m).findIndex((x) => R.keyOf(m, x) === S.ring.key); };

test("the ring's arcs are its accounts, in the meter's order, and the tiny ones are one target", () => {
  store.clear();
  const S = day();
  const m = model(S);
  assert.deepEqual(m.pieces.map((p) => [p.kind, p.w, p.acc.wallet.slice(2, 3)]), [
    ["you", 60, "a"], ["none", 40, "a"],
    ["lead", 200, "c"], ["lead", 199, "b"], ["lead", 141, "d"], ["lead", 100, "e"],
    ["none", 150, "f"], ["none", 2, "1"], ["none", 2, "2"], ["none", 2, "3"], ["none", 2, "4"], ["none", 2, "5"],
    ["other", 100, "0"],
  ]);
  // the weights are the ring's own: the meter draws the same arcs
  assert.deepEqual(m.pieces.map((p) => p.w), SH.meterArcs(m).map(([x]) => x));
  const tg = SH.ringTargets(m);
  assert.equal(tg.length, 9);
  assert.deepEqual(tg[7].run, [7, 11]);
  const svg = svgOf(S);
  assert.equal(svg.getAttribute("id"), ID);
  assert.equal(svg.getAttribute("tabindex"), "0");
  assert.equal(svg.getAttribute("role"), "application");
  assert.match(svg.getAttribute("aria-label"), /The arrow keys go through its identities\.$/);
  assert.ok(all(svg, "path").filter((p) => p.hasAttribute("data-p")).length >= 13);
  assert.equal(all(svg, "path").filter((p) => p.getAttribute("data-run") === "7-11").length, 1);
});

test("yours: its TDH and share, when it signed, and how many of its keys", () => {
  store.clear();
  const S = day();
  open(S, 0);
  assert.match(pop(S), /^Your identity Close 100 TDH, 10\.0% of the TDH\. Signed at 00:17 [^.]*\. 1 of its 2 keys signed\.$/);
});

test("another account: its short address with the full one to copy, the limit, and when its vote arrived", () => {
  store.clear();
  const S = day();
  open(S, 3, false);
  const p = page(S).querySelector(".ringpop");
  assert.match(textOf(p), /^0xbbbb…bbbb Copy 520 TDH, 19\.9% of the TDH\. The 19\.99% limit cut it to 199\. Signed\. Its vote arrived at 01:17 [^.]*\.$/);
  assert.equal(p.querySelector("button.copy").getAttribute("aria-label"), "Copy the full address of 0xbbbb…bbbb");
  // never limited, and in a group the limit cut
  open(S, 2, false);
  assert.match(pop(S), /200 TDH, 20\.0% of the TDH\. Never limited: the 6529 Network holds it\. Signed\. .* 3 of its 3 keys signed\./);
  open(S, 4, false);
  assert.match(pop(S), /It is in a group of identities the 19\.99% limit cut: only 141 of it counts\./);
});

test("not signed yet while the day is open, didn't sign once it closed, and another result", () => {
  store.clear();
  let S = day();
  open(S, 6, false);
  assert.match(pop(S), /150 TDH, 15\.0% of the TDH\. Not signed yet\.$/);
  // rc.26: "Didn't sign" only on the day's record of who signed, its final
  // certificate above 2/3; after the close, before it, not known here
  S = day({ closed: true });
  open(S, 6, false);
  assert.match(pop(S), /Not known here yet\.$/);
  assert.doesNotMatch(pop(S), /Didn't sign/);
  S = day({ closed: true, final: true });
  open(S, 6, false);
  assert.match(pop(S), /Didn't sign\.$/);
  open(S, 8, false);
  assert.match(pop(S), /Signed another result\. Its vote arrived at 05:17 [^.]*\.$/);
});

test("the tiny ones together; the list names every account, on Today too", () => {
  store.clear();
  const S = day();
  open(S, 7);
  // The caption is one sentence on what the ring draws, then the mark's
  // line (rc.18: cut the caption hard): the thinnest drawn together
  // and an account in two arcs are what the arc's card says, never the
  // caption.
  const cap = textOf(page(S).querySelector("figcaption.ringcap"));
  // 1 Dec: no "striped arcs" and no TDH figure on the mark's line
  assert.match(cap, /^Each arc is an identity your validator sees, sized by its TDH\. The mark is 2\/3 of their TDH\. What agreed means$/);
  assert.doesNotMatch(cap, /thinnest|has two|grouped|Striped|667/);
  // a finger's ring: too thin to tap, each arc drawn apart (10 Nov)
  window.innerWidth = 390;
  try {
    assert.match(textOf(page(S).querySelector(".ringpop")), /^\d+ identities, too thin to tap one by one Close /);
  } finally {
    window.innerWidth = 1440;
  }
  // their TDH together, then their share (9 Nov 2026: "this
  // graphic show TDH")
  assert.match(textOf(page(S).querySelector(".ringpop")), /^5 identities, too thin to point at one by one Close 10 TDH together, 1\.0% of the TDH\. None of them signed yet\.$/);
  const b = page(S).querySelector("p.ringlinks").querySelector("button.ringall");
  // 1 Dec: one count on the page, so the list's button names none
  assert.equal(textOf(b), "See the identities your validator sees");
  assert.equal(b.getAttribute("aria-expanded"), "false");
  const a = A();
  page(S, a).querySelector("p.ringlinks").querySelector("button.ringall").click();
  assert.equal(S.ringAll[ID], true);
  const list = page(S).querySelector("ol.ringlist");
  assert.equal(list.children.length, 12);
  assert.match(textOf(list.children[0]), /^Your identity 100 TDH/);
  assert.match(textOf(list.children[6]), /^0x1111…1111 Copy 2 TDH, 0\.2% of the TDH\. Not signed yet\./);
  const today = V.today(S, A()).main;
  assert.ok(today.querySelector(".ring") && today.querySelector("p.ringlinks") && today.querySelector("p.ringlinks").querySelector("button.ringall"), "Today's ring has its list too");
  // the row of links, then the list, come after the ring's caption, never
  // between the ring and it
  const fig = page(S).querySelector("figure");
  const kids = fig.children.map((c) => c.getAttribute("class") || c.tagName);
  const capAt = kids.findIndex((k) => /ringcap/.test(k));
  assert.ok(capAt > 0 && kids.indexOf("ringlinks") === capAt + 1, kids.join(","));
  assert.ok(kids.indexOf("ringlist") > kids.indexOf("ringlinks"), kids.join(","));
});

test("hover shows, leaving the ring and its card hides; a tap keeps it open, again on it closes", () => {
  store.clear();
  const S = day();
  const a = A();
  const svg = svgOf(S, a);
  const piece = all(svg, "path").find((p) => p.getAttribute("data-p") === "2");
  svg.listeners.pointerover[0]({ pointerType: "mouse", target: piece });
  assert.equal(shown(S), 2);
  assert.equal(S.ring.pin, false);
  ringOf(S, a).querySelector(".ringbox").listeners.pointerleave[0]({ pointerType: "mouse" });
  assert.equal(S.ring, null);
  // a touch never opens it by passing over; its tap does, and keeps it
  const svg3 = svgOf(S, a);
  svg3.listeners.pointerover[0]({ pointerType: "touch", target: piece });
  assert.equal(S.ring, null);
  svg3.listeners.click[0]({ target: all(svg3, "path").find((p) => p.getAttribute("data-p") === "2") });
  assert.equal(shown(S), 2);
  assert.equal(S.ring.pin, true);
  ringOf(S, a).querySelector(".ringbox").listeners.pointerleave[0]({ pointerType: "mouse" });
  assert.equal(S.ring.pin, true, "a tapped one stays");
  const svg4 = svgOf(S, a);
  svg4.listeners.click[0]({ target: all(svg4, "path").find((p) => p.getAttribute("data-p") === "2") });
  assert.equal(S.ring, null);
  // a tap on a thin run's band
  const svg5 = svgOf(S, a);
  svg5.listeners.click[0]({ target: all(svg5, "path").find((p) => p.getAttribute("data-run") === "7-11") });
  assert.equal(shown(S), 7);
});

test("the keyboard: one stop, the arrows go round it and its name is the account shown, Escape closes, Enter on the tiny ones lists them", () => {
  store.clear();
  const S = day();
  const key = (k) => { let prevented = false; svgOf(S).listeners.keydown[0]({ key: k, preventDefault() { prevented = true; } }); return prevented; };
  assert.ok(key("ArrowRight"));
  assert.equal(shown(S), 0);
  assert.match(svgOf(S).getAttribute("aria-label"), /^Your identity\. 100 TDH, 10\.0% of the TDH\. Signed at 00:17/);
  key("ArrowRight");
  assert.equal(shown(S), 1);
  key("ArrowLeft");
  key("ArrowLeft");
  assert.equal(shown(S), 8, "round from the first to the last");
  key("Home");
  assert.equal(shown(S), 0);
  key("End");
  key("ArrowLeft");
  assert.equal(shown(S), 7);
  assert.match(svgOf(S).getAttribute("aria-label"), /^5 identities, too thin to point at one by one\. .* Enter lists them\.$/);
  assert.ok(key("Enter"));
  assert.equal(S.ringAll[ID], true);
  assert.ok(key("Escape"));
  assert.equal(S.ring, null);
  assert.equal(key("Tab"), false, "Tab leaves the ring as it would anywhere");
  key("ArrowRight");
  assert.ok(all(svgOf(S), "path").some((p) => p.classList.contains("m-sel")));
  // Close gives the focus back to the ring
  all(page(S).querySelector(".ringpop"), "button").find((b) => textOf(b) === "Close").click();
  assert.equal(S.ring, null);
  assert.equal(S.ringFocus, ID);
  page(S);
  assert.equal(S.ringFocus, null);
});

test("the open card stays on its account when a new signature reorders the arcs", () => {
  store.clear();
  const S = day();
  open(S, 4);
  assert.match(pop(S), /^0xdddd…dddd/);
  // f signs: its 150 goes before d's 141 among the leading result's arcs
  S.details[T].accounts[5].signed = [{ root: ROOT, keys: 1, weight: 150, first_unix: at(14) }];
  const c = recOf(S).certificate;
  Object.assign(c, { signed_weight: 850, signer_weights: [200, 199, 150, 141, 100], unsigned_weights: [100, 2, 2, 2, 2, 2] });
  assert.equal(shown(S), 5);
  assert.match(pop(S), /^0xdddd…dddd/);
});

test("this node's keys on two accounts: one arc of yours, and the card names each", () => {
  store.clear();
  const accs = accounts();
  accs[4] = { ...accs[4], own: true, weight: 100, tdh: 100, signed: [{ root: ROOT, keys: 1, weight: 100, first_unix: at(4, 17) }] };
  const S = day({ accounts: accs });
  const c = recOf(S).certificate;
  Object.assign(c, { signer_weights: [200, 199, 141], own_weight: 200, own_signed: 160, unsigned_weights: [150, 100, 2, 2, 2, 2, 2] });
  const m = model(S);
  assert.deepEqual(m.pieces.slice(0, 2).map((p) => [p.kind, p.w, p.accs.length]), [["you", 160, 2], ["none", 40, 2]]);
  open(S, 0);
  assert.match(pop(S), /^Your identity 0xaaaa…aaaa Copy Close 100 TDH, 10\.0% of the TDH\. Signed at 00:17 [^.]*\. 1 of its 2 keys signed\. Your identity 0xeeee…eeee Copy 100 TDH, 10\.0% of the TDH\. Signed at 04:17 [^.]*\.$/);
  // and one that doesn't add up to own_signed: no card
  c.own_signed = 150;
  assert.equal(model(S), null);
});

test("a copy the browser refuses says so and shows the full address to select", async () => {
  store.clear();
  const S = day();
  open(S, 3);
  const nav = globalThis.navigator;
  Object.defineProperty(globalThis, "navigator", { value: {}, configurable: true });
  try {
    const a = A();
    const b = page(S, a).querySelector(".ringpop").querySelector("button.copy");
    await b.listeners.click[0]({ currentTarget: b });
    assert.equal(a.redraws, 1);
    // kept in the page's state: the next redraw still shows it
    const p = page(S).querySelector(".ringpop");
    assert.equal(textOf(p.querySelector("button.copy")), "Not copied");
    assert.equal(textOf(p.querySelector(".fulladdr")), W("b"));
  } finally {
    Object.defineProperty(globalThis, "navigator", { value: nav, configurable: true });
  }
});

test("keys with Alt, Ctrl or Cmd stay the browser's; Escape closes the card from inside it", () => {
  store.clear();
  const S = day();
  let prevented = false;
  svgOf(S).listeners.keydown[0]({ key: "ArrowLeft", altKey: true, preventDefault() { prevented = true; } });
  assert.equal(prevented, false);
  assert.equal(S.ring, undefined);
  open(S, 3);
  const ring = ringOf(S);
  ring.querySelector(".ringbox").listeners.keydown[0]({ key: "Escape", target: ring.querySelector("button.copy"), preventDefault() {} });
  assert.equal(S.ring, null);
  assert.equal(S.ringFocus, ID);
});

test("yours signed the other result: its arc last, its card says so", () => {
  store.clear();
  const accs = accounts();
  accs[0].signed = [{ root: ROOT2, keys: 1, weight: 60, first_unix: at(0, 17) }];
  const S = day({ accounts: accs });
  const [lead, other] = [recOf(S).certificate, recOf(S).other_roots[0]];
  Object.assign(lead, { signed_weight: 640, own_signed: 0, level: "MAJORITY" });
  Object.assign(other, { signed_weight: 160, own_signed: 60 });
  const m = model(S);
  assert.deepEqual(m.pieces.at(-1).kind, "you");
  assert.equal(m.pieces.at(-1).w, 100);
  open(S, SH.ringTargets(m).length - 1);
  assert.match(pop(S), /^Your identity Close 100 TDH, 10\.0% of the TDH\. Signed another result at 00:17/);
});

test("an account that signed with one key of two: one arc signed, one not, one card", () => {
  store.clear();
  const accs = accounts();
  accs[1] = { ...accs[1], keys: 2, signed: [{ root: ROOT, keys: 1, weight: 99, first_unix: at(1, 17) }] };
  const S = day({ accounts: accs });
  Object.assign(recOf(S).certificate, { signed_weight: 600, signer_weights: [200, 141, 100, 99], unsigned_weights: [150, 100, 100, 2, 2, 2, 2, 2] });
  const m = model(S);
  assert.deepEqual(m.pieces.filter((p) => p.acc.wallet === W("b")).map((p) => [p.kind, p.w]), [["lead", 99], ["none", 100]]);
  const tg = SH.ringTargets(m);
  const both = tg.filter((x) => x.p != null && m.pieces[x.p].acc.wallet === W("b"));
  assert.equal(both.length, 2);
  for (const x of both) {
    S.ring = { id: ID, key: R.keyOf(m, x), pin: true };
    assert.match(pop(S), /^0xbbbb…bbbb Copy Close .* Signed\. Its vote arrived at 01:17 [^.]*\. 1 of its 2 keys signed\.$/);
  }
});

test("before any certificate, a list with signatures is of another moment: the old ring", () => {
  store.clear();
  const accs = accounts();
  const st = status({ today: T, now: at(1), cycles: [rec(T, "OPEN", { computed: true })] });
  const S = state(st, { network: { cycle_day: T, accounts: 12, keys: 15, w: 1000, parties: 12, roster_weights: accs.filter((a) => !a.own).map((a) => a.weight).sort((x, y) => y - x), own_weight: 100, recent: [] } });
  S.details[T] = { record: st.cycles[0], votes_by_root: [], reports: [], accounts: accs };
  assert.equal(R.ringModel(S, V.dayMeterModel(S, V.machine(S), T, {})), null);
});

test("a finger needs more ring: on a phone or a touch screen more of the thin pieces are one target", () => {
  // twelve accounts of 12 in 1000: about 13 px each on a desktop ring,
  // under 10 px on a phone's
  const acc = (i) => ({ wallet: W(String(i)), weight: 12 });
  const m = { mode: "accounts", w: 1000, size: 500, phone: 330, pieces: [{ w: 856, kind: "none", acc: acc(0) }, ...Array.from({ length: 12 }, (_, i) => ({ w: 12, kind: "none", acc: acc(i + 1) }))] };
  assert.equal(SH.ringTargets(m).length, 13, "a mouse points at each");
  const w0 = window.innerWidth, mm0 = window.matchMedia;
  try {
    window.innerWidth = 390;
    assert.equal(SH.ringTargets(m).length, 2, "a phone: one run of twelve");
    window.innerWidth = 1024;
    window.matchMedia = (q) => ({ matches: q === "(pointer: coarse)", addEventListener() {} });
    assert.equal(SH.ringTargets(m).length, 2, "a tablet's touch screen too");
  } finally {
    window.innerWidth = w0;
    window.matchMedia = mm0;
  }
});

test("a share just under the limit reads 19.99%, never 20.0%", () => {
  const m = { w: 10000, ringArgs: { shareOf: "of the counted TDH", leadRoot: ROOT, closed: false } };
  assert.equal(R.accountLines(m, { wallet: W("b"), tdh: 5000, weight: 1999, limit: "CUT", keys: 1, signed: [] })[0], "5,000 TDH, 19.99% of the counted TDH.");
  assert.equal(R.accountLines(m, { wallet: W("c"), tdh: 2000, weight: 2000, limit: "EXEMPT", keys: 1, signed: [] })[0], "2,000 TDH, 20.0% of the counted TDH.");
});

test("the first-certificate page's ring has its card too", () => {
  store.clear();
  const S = day();
  const v = V.firstCertificate(S, A(), T);
  const ring = (v.main || v).querySelector(".ring");
  assert.ok(ring, "a ring with its card");
  assert.equal(ring.querySelector("svg").getAttribute("id"), `ring-first-${T}`);
});

test("the small ones that signed another result are a piece of their own, said as such", () => {
  store.clear();
  const accs = accounts();
  accs[7].signed = [{ root: ROOT2, keys: 1, weight: 2, first_unix: at(6) }];
  accs[8].signed = [{ root: ROOT2, keys: 1, weight: 2, first_unix: at(7) }];
  const S = day({ accounts: accs });
  Object.assign(recOf(S).other_roots[0], { signed_weight: 104, signer_weights: [100, 2, 2] });
  const m = model(S);
  const runs = SH.ringTargets(m).filter((x) => x.run);
  assert.deepEqual(runs.map((x) => m.pieces[x.run[0]].kind), ["none", "other"]);
  assert.deepEqual(R.runLines(m, runs[0]), ["6 TDH together, 0.6% of the TDH.", "None of them signed yet."]);
  assert.deepEqual(R.runLines(m, runs[1]), ["4 TDH together, 0.4% of the TDH.", "Both signed another result."]);
});

// On rc.13's certificate (9 Nov 2026): "why in grey part, a
// signed small account". Its tooltip read "3 small accounts · 0.2% of the
// counted TDH together · 1 of them signed": the run mixed accounts that
// signed with accounts that didn't, and drew all of them grey.
test("small accounts that signed are a piece of their own, in the signed arcs' colour, never grey", () => {
  store.clear();
  const accs = accounts();
  // f (150) and two of the small ones sign: the five small ones were one
  // run of grey, three not signed after two signed
  accs[5].signed = [{ root: ROOT, keys: 1, weight: 150, first_unix: at(6) }];
  for (const i of [7, 8]) accs[i].signed = [{ root: ROOT, keys: 1, weight: 2, first_unix: at(7) }];
  const S = day({ accounts: accs });
  Object.assign(recOf(S).certificate, { signed_weight: 854, signer_weights: [200, 199, 150, 141, 100, 2, 2], unsigned_weights: [100, 2, 2, 2] });
  const m = model(S);
  const tg = SH.ringTargets(m);
  const runs = tg.filter((x) => x.run);
  assert.deepEqual(runs.map((x) => [m.pieces[x.run[0]].kind, x.run[1] - x.run[0] + 1]), [["lead", 2], ["none", 3]]);
  // each with its own card
  assert.deepEqual(R.runLines(m, runs[0]), ["4 TDH together, 0.4% of the TDH.", "Both signed."]);
  assert.deepEqual(R.runLines(m, runs[1]), ["6 TDH together, 0.6% of the TDH.", "None of them signed yet."]);
  open(S, tg.indexOf(runs[0]));
  assert.match(pop(S), /^2 identities, too thin to point at one by one Close 4 TDH together, 0\.4% of the TDH\. Both signed\.$/);
  // each of its pieces in an agreed day's green; the run is wide enough
  // to see, so nothing is drawn over it
  const svg = svgOf(S);
  const [r0, r1] = runs[0].run;
  const signedSmall = all(svg, "path").filter((p) => p.hasAttribute("data-p") && Number(p.getAttribute("data-p")) >= r0 && Number(p.getAttribute("data-p")) <= r1 && !p.classList.contains("m-hit"));
  assert.deepEqual(signedSmall.map((p) => p.getAttribute("fill")), ["var(--holds)", "var(--holds)"]);
  assert.equal(all(svg, "path").filter((p) => p.classList.contains("m-small")).length, 0);
});

// The angle a sector path spans at its outer edge, in px along that edge.
const outerPx = (p, r) => {
  const n = (p.getAttribute("d").match(/-?\d+(\.\d+)?/g) || []).map(Number);
  const [x0, y0] = n.slice(0, 2), [x1, y1] = n.slice(7, 9);
  return 2 * r * Math.asin(Math.min(1, Math.hypot(x1 - x0, y1 - y0) / (2 * r)));
};

test("a single signed account too thin to see is drawn 3 px wide, in the signed arcs' colour", () => {
  const acc = (c, w) => ({ wallet: W(c), weight: w });
  // 1 of 100,000 TDH: a hundredth of a pixel on a 500 px ring
  const m = { day: T, mode: "accounts", w: 100_000, size: 500, labels: false, t: 1, level: "MAJORITY", signed: [60_000, 1], other: [], unsigned: [39_999],
    pieces: [{ w: 60_000, kind: "lead", acc: acc("b", 60_000) }, { w: 1, kind: "lead", acc: acc("c", 1) }, { w: 39_999, kind: "none", acc: acc("d", 39_999) }] };
  const svg = SH.meter(m);
  const small = all(svg, "path").filter((p) => p.classList.contains("m-small"));
  assert.equal(small.length, 1);
  // r1 is 0.39 of the ring, r0 the ring's band less; 3 px at the middle is more at the edge
  assert.ok(outerPx(small[0], 500 * 0.39) >= 3, String(outerPx(small[0], 500 * 0.39)));
  const big = all(svg, "path").find((p) => p.getAttribute("data-p") === "0");
  assert.equal(small[0].getAttribute("fill"), big.getAttribute("fill"), "the colour of the other signed arcs");
  assert.notEqual(small[0].getAttribute("fill"), "var(--line-2)", "never the unsigned grey");
});

test("on a phone, a long run of small signers keeps each piece and the gaps between them", () => {
  // nineteen accounts of 1.2% each: thin to a finger, wide to the eye
  const acc = (i, w) => ({ wallet: W(String.fromCharCode(97 + i)), weight: w });
  const pieces = [{ w: 6000, kind: "lead", acc: acc(0, 6000) }, ...Array.from({ length: 19 }, (_, i) => ({ w: 120, kind: "lead", acc: acc(i + 1, 120) })), { w: 1720, kind: "none", acc: acc(21, 1720) }];
  const m = { day: T, mode: "accounts", w: 10_000, size: 500, phone: 330, labels: false, t: 1, level: "STRONG", signed: pieces.filter((p) => p.kind === "lead").map((p) => p.w), other: [], unsigned: [1720], pieces };
  const w0 = window.innerWidth;
  try {
    window.innerWidth = 390;
    const tg = SH.ringTargets(m);
    assert.ok(tg.some((x) => x.run && x.run[1] - x.run[0] === 18), "one run of nineteen");
    const svg = SH.meter(m);
    assert.equal(all(svg, "path").filter((p) => p.classList.contains("m-small")).length, 0, "no block drawn over them");
    const each = all(svg, "path").filter((p) => p.classList.contains("m-lead") && Number(p.getAttribute("data-p")) >= 1 && Number(p.getAttribute("data-p")) <= 19);
    assert.equal(each.length, 19, "each one its own piece");
    // and a gap after each: its outer edge shorter than its share of the ring
    const share = (120 / 10_000) * 2 * Math.PI * 330 * 0.39;
    for (const p of each) assert.ok(outerPx(p, 330 * 0.39) < share - 1, `${outerPx(p, 330 * 0.39)} of ${share}`);
  } finally {
    window.innerWidth = w0;
  }
});

test("the certificate's ring says TDH: the centre, the 2/3 mark and yours", () => {
  store.clear();
  const S = day();
  const words = all(svgOf(S), "text").map((t) => textOf(t));
  // a day of two results, agreed: "Agreed" and its share of TDH, nothing
  // else in the centre (1 Dec); the second result is the page's line
  assert.ok(words.includes("Agreed"), words.join(" | "));
  assert.ok(words.includes("70.0% of TDH"), words.join(" | "));
  assert.ok(!words.some((w) => /two results|700 and 100/.test(w)), words.join(" | "));
  // more than two thirds of 1,000: 667
  // the mark says "2/3" and "needed"; the TDH it takes is the caption's
  // (rc.18: the label crowded the ring's edge)
  const at23 = words.indexOf("2/3");
  assert.deepEqual(words.slice(at23, at23 + 2), ["2/3", "needed"]);
  // 1 Dec: the TDH the mark takes is the record's, not the caption's
  assert.match(textOf(page(S).querySelector("figcaption.ringcap")), /The mark is 2\/3 of their TDH\./);
  // yours, over the ring: the identity's arc by that name, its TDH
  assert.ok(words.includes("Your identity") && words.includes("100 TDH · signed"), words.join(" | "));
  // one result, agreed: the same two lines
  recOf(S).other_roots = [];
  const one = all(page(S).querySelector("svg.meter"), "text").map((t) => textOf(t));
  assert.ok(one.includes("Agreed") && one.includes("70.0% of TDH"), one.join(" | "));
  assert.ok(!one.some((w) => /counted TDH/.test(w)), one.join(" | "));
  // before it is agreed: the TDH as the big figure, then the share
  const m = { day: T, mode: "total", w: 1000, lead: 399, second: 0, level: "WEAK", final: false, tdh: true };
  // (1 Dec: "of TDH", never "counted TDH")
  assert.deepEqual(SH.meterWords(m), { top: SH.meterWords(m).top, big: "399", tone: "num", sub: "of 1,000 TDH", subTdh: true, sub2: "39.9% signed so far" });
  // the TDH line a size up from the share's
  assert.ok(all(SH.meter({ ...m, mode: "total" }), "text").some((t) => t.getAttribute("class") === "mv-tdh" && textOf(t) === "of 1,000 TDH"));
  // big figures short, as the page's headers write TDH
  const big = { day: T, mode: "total", w: 457_798_592, lead: 156_450_320, second: 0, tdh: true };
  assert.deepEqual([SH.meterWords(big).big, SH.meterWords(big).sub], ["156.5M", "of 457.8M TDH"]);
  // the mark's line names no TDH figure (1 Dec: a number with no
  // meaning beside the centre's share; the certificate's record says it)
  assert.equal(SH.markWords(big), "Past the 2/3 mark, the day is agreed.");
  // near the mark, as many digits as it takes to tell the two apart
  assert.deepEqual(SH.tdhApart(236_480_000, 236_530_000), ["236.48M", "236.53M"]);
  assert.deepEqual(SH.tdhApart(236_529_000, 236_531_000), ["236.529M", "236.531M"]);
  assert.deepEqual(SH.tdhApart(156_450_320, 305_198_062), ["156.5M", "305.2M"]);
  assert.deepEqual(SH.tdhApart(236_530_000, 236_530_000), ["236.5M", "236.5M"]);
  const near = { day: T, mode: "total", w: 354_795_230, lead: 236_520_000, second: 0, tdh: true, level: "MAJORITY", final: true };
  const said = all(SH.meter(near), "text").map((t) => textOf(t));
  assert.ok(said.includes("236.52M of 354.8M TDH"), said.join(" | "));
  assert.equal(SH.markWords(near), "Past the 2/3 mark, the day is agreed.");
  assert.ok(all(SH.meter(big), "text").some((t) => t.getAttribute("class") === "mv-big num num" && textOf(t) === "156.5M"), "drawn as a number");
});

test("the other rings keep their shares: Today's centre is as before", () => {
  store.clear();
  const S = day();
  const m = V.dayMeterModel(S, V.machine(S), T, { rec: recOf(S) });
  assert.equal(m.tdh, false);
  // an agreed day, with a second result or without: "Agreed" and its share
  // of TDH, nothing else (1 Dec)
  assert.deepEqual([SH.meterWords(m).big, SH.meterWords(m).sub, SH.meterWords(m).sub2], ["Agreed", "70.0% of TDH", undefined]);
  recOf(S).other_roots = [];
  const one = V.dayMeterModel(S, V.machine(S), T, { rec: recOf(S) });
  assert.deepEqual([SH.meterWords(one).big, SH.meterWords(one).sub, SH.meterWords(one).sub2], ["Agreed", "70.0% of TDH", undefined]);
  // a share, never an amount of TDH of an amount
  assert.ok(!all(SH.meter(m), "text").some((t) => /\d[\d,.]*[KMB]?( and \d[\d,.]*[KMB]?)? of \d/.test(textOf(t))));
});

test("yours, where it is thin, still has a band wide enough to tap", () => {
  const acc = { wallet: W("a"), weight: 3 };
  const m = { day: T, mode: "accounts", w: 1000, size: 500, phone: 330, labels: false, t: 1, level: "WEAK", signed: [], other: [], unsigned: [997],
    you: { weight: 3, signed: 0, side: null }, pieces: [{ w: 997, kind: "none", acc: { wallet: W("b"), weight: 997 } }, { w: 3, kind: "you", acc }] };
  const hits = all(SH.meter(m), "path").filter((p) => p.classList.contains("m-hit"));
  assert.ok(hits.some((p) => p.getAttribute("data-p") === "1"), "a band for yours");
});

test("names, once the chain has them: the name, the short address beside it", () => {
  store.clear();
  const accs = accounts();
  accs[1].name = "punk";
  const S = day({ accounts: accs });
  open(S, 3, false);
  assert.match(pop(S), /^punk 0xbbbb…bbbb Copy 520 TDH/);
});

test("accounts that don't match the ring's own weights arc by arc: the ring as before, with no card", () => {
  store.clear();
  for (const bad of [
    (a) => { a[5].weight = 151; },
    (a) => { a[1].signed[0].weight = 198; },
    (a) => { a[1].own = true; },
    (a) => { a[0].weight = 90; },
    // the same sums, another split: 250 and 49 where the certificate says 199 and 100
    (a) => { a[1].weight = 250; a[1].signed[0].weight = 250; a[4].weight = 49; a[4].signed[0].weight = 49; },
  ]) {
    const accs = accounts();
    bad(accs);
    const S = day({ accounts: accs });
    assert.equal(model(S), null);
    assert.equal(page(S).querySelector(".ring"), null);
    assert.ok(!all(page(S), "path").some((p) => p.hasAttribute("data-p")));
  }
  // a second result on another roster: the old ring, whose centre names it
  const S = day();
  recOf(S).other_roots[0].roster_root = ROOT2;
  assert.equal(model(S), null);
  // and no accounts at all
  const S2 = day();
  delete S2.details[T].accounts;
  assert.equal(page(S2).querySelector(".ring"), null);
});

test("only the rings with a card draw accounts: never the shared card, which hides yours", () => {
  store.clear();
  const S = day();
  const card = V.card(S, A(), T);
  const root = card.main || card;
  assert.ok(!all(root, "path").some((p) => p.hasAttribute("data-p")), "the shared card");
  assert.equal(V.dayMeterModel(S, V.machine(S), T, { rec: recOf(S), noYou: true }).ringArgs, undefined);
  // a ring drawn without the card's wiring has no account arcs either
  assert.ok(!all(V.dayMeter(S, V.machine(S), T, { rec: recOf(S) }), "path").some((p) => p.hasAttribute("data-p")));
});

test("today's roster before any signature: every account on it, none signed", () => {
  store.clear();
  const accs = accounts().map((a) => ({ ...a, signed: [] }));
  const st = status({ today: T, now: at(1), cycles: [rec(T, "OPEN", { computed: true })] });
  const S = state(st, { network: { cycle_day: T, accounts: 12, keys: 15, w: 1000, parties: 12, roster_weights: accs.filter((a) => !a.own).map((a) => a.weight).sort((x, y) => y - x), own_weight: 100, recent: [] } });
  S.details[T] = { record: st.cycles[0], votes_by_root: [], reports: [], accounts: accs };
  const m = R.ringModel(S, V.dayMeterModel(S, V.machine(S), T, {}));
  assert.equal(m.mode, "accounts");
  assert.equal(m.pieces.length, 12);
  assert.ok(m.pieces.slice(0, 11).every((p) => p.kind === "none"));
  assert.equal(m.pieces[11].kind, "you");
});

// ---------------------------------------------------------------- no request, ever
test("the ring makes no request: drawing it, every card, every key and the list", () => {
  store.clear();
  const calls = [];
  const saved = { fetch: globalThis.fetch, XMLHttpRequest: globalThis.XMLHttpRequest, WebSocket: globalThis.WebSocket, EventSource: globalThis.EventSource, navigator: globalThis.navigator, Image: globalThis.Image };
  globalThis.fetch = (...a) => { calls.push(["fetch", a]); return Promise.reject(new Error("no")); };
  globalThis.XMLHttpRequest = class { open(...a) { calls.push(["xhr", a]); } send() {} };
  globalThis.WebSocket = class { constructor(u) { calls.push(["ws", u]); } };
  globalThis.EventSource = class { constructor(u) { calls.push(["sse", u]); } };
  globalThis.Image = class { set src(u) { calls.push(["img", u]); } };
  Object.defineProperty(globalThis, "navigator", { value: { sendBeacon: (u) => { calls.push(["beacon", u]); return true; }, clipboard: { writeText: async () => {} } }, configurable: true });
  try {
    const S = day();
    const a = A();
    for (let t = 0; t < 9; t++) {
      open(S, t);
      const p = page(S, a);
      for (const b of all(p, "button")) if (p.querySelector(".ring") && textOf(b).match(/Copy|See all|Close/)) b.click();
    }
    const svg = svgOf(S, a);
    for (const k of ["ArrowRight", "ArrowLeft", "Home", "End", "Enter", "Escape"]) svg.listeners.keydown[0]({ key: k, preventDefault() {} });
    for (const path of all(svg, "path").filter((x) => x.hasAttribute("data-p") || x.hasAttribute("data-run"))) {
      svg.listeners.pointerover[0]({ pointerType: "mouse", target: path });
      svg.listeners.click[0]({ target: path });
    }
    V.today(S, a);
  } finally {
    for (const [k, v] of Object.entries(saved)) {
      if (k === "navigator") Object.defineProperty(globalThis, "navigator", { value: v, configurable: true });
      else globalThis[k] = v;
    }
  }
  assert.deepEqual(calls, []);
});

test("the ring's code names no address and asks for nothing", () => {
  for (const f of ["ring.js", "shield.js"]) {
    const src = readFileSync(new URL(`../assets/${f}`, import.meta.url), "utf8")
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/^\s*\/\/.*$/gm, "");
    assert.doesNotMatch(src, /\bfetch\s*\(|XMLHttpRequest|WebSocket|EventSource|sendBeacon|new Image|import\s*\(|https?:\/\/(?!www\.w3\.org\/2000\/svg)|\/api\/|6529\.io/, f);
  }
});

// ---------------------------------------------------------------- a ring seen on 10 Nov 2026
// "7 small accounts · 0.6% · 1 of them signed" beside "124 small accounts
// · all signed": the one that signed belongs with the signed. Its keys
// didn't all sign, so the ring holds it twice (ring.js ringPieces): its
// signed part with the accounts that signed, the rest of its TDH with the
// accounts that didn't. A ring of thin accounts only, after a heavy one,
// so the thin runs touch: `signed` thin accounts that signed, `unsigned`
// that didn't, `other` that signed another result, and with `partial` one
// that signed with one of its two keys.
function thinRing({ signed = 124, unsigned = 7, other = 0, partial = true, closed = false } = {}) {
  let n = 0;
  const wallet = () => "0x" + String(++n).padStart(40, "0");
  const acc = (weight, signs = [], keys = 1) => ({ wallet: wallet(), tdh: weight, weight, limit: "NONE", own: false, keys, signed: signs });
  const sig = (weight, root = ROOT, keys = 1) => [{ root, keys, weight, first_unix: at(1) }];
  const pieces = [];
  const big = acc(600_000, sig(600_000));
  pieces.push({ w: 600_000, kind: "lead", acc: big });
  const P = partial ? acc(2_000, sig(1_000), 2) : null;
  for (let i = 0; i < signed - (partial ? 1 : 0); i++) { const a = acc(1_000, sig(1_000)); pieces.push({ w: 1_000, kind: "lead", acc: a }); }
  if (P) pieces.push({ w: 1_000, kind: "lead", acc: P });
  for (let i = 0; i < unsigned - (partial ? 1 : 0); i++) pieces.push({ w: 1_000, kind: "none", acc: acc(1_000) });
  if (P) pieces.push({ w: 1_000, kind: "none", acc: P });
  for (let i = 0; i < other; i++) { const a = acc(1_000, sig(1_000, ROOT2)); pieces.push({ w: 1_000, kind: "other", acc: a }); }
  const w = pieces.reduce((t, p) => t + p.w, 0);
  return { mode: "accounts", day: T, w, pieces, size: 500, labels: true, ringArgs: { closed, leadRoot: ROOT, shareOf: "of the counted TDH" } };
}
const runsOf = (m) => SH.ringTargets(m).filter((x) => x.run).map((x) => ({ kind: m.pieces[x.run[0]].kind, n: x.run[1] - x.run[0] + 1, words: R.runLines(m, x)[1] }));

test("a ring seen on 10 Nov: 124 thin accounts that signed and 7 that didn't are two groups, the one that signed in part told truly", () => {
  window.innerWidth = 1440;
  const m = thinRing();
  const runs = runsOf(m);
  // every thin piece that signed in one group, every one that didn't in
  // another; never one group of 131
  assert.deepEqual(runs.map(({ kind, n }) => [kind, n]), [["lead", 124], ["none", 7]]);
  // the account with one of its two keys signed is in both, and each card says so
  assert.equal(runs[0].words, "All 124 signed, 1 of them with only some of its keys.");
  assert.equal(runs[1].words, "6 of them didn't sign yet. 1 signed with only some of its keys, and the rest of its TDH is here.");
  assert.doesNotMatch(runs[1].words, /None of them signed/);
  // its own card, as one piece, says how many of its keys signed
  const P = m.pieces[m.pieces.length - 1].acc;
  assert.ok(R.accountLines(m, P).includes("1 of its 2 keys signed."));
});

test("thin accounts of each kind are their own group: signed, not signed, signed another result", () => {
  window.innerWidth = 1440;
  const m = thinRing({ signed: 5, unsigned: 4, other: 3, partial: false });
  assert.deepEqual(runsOf(m), [
    { kind: "lead", n: 5, words: "All 5 signed." },
    { kind: "none", n: 4, words: "None of them signed yet." },
    { kind: "other", n: 3, words: "All 3 signed another result." },
  ]);
  // once signing closes
  assert.equal(runsOf(thinRing({ signed: 5, unsigned: 4, partial: false, closed: true }))[1].words, "None of them signed.");
  // two of them
  assert.equal(runsOf(thinRing({ signed: 2, unsigned: 2, partial: false }))[0].words, "Both signed.");
});

test("a group of accounts that signed in part says what each did", () => {
  window.innerWidth = 1440;
  // the rest of one account beside one that didn't sign
  assert.equal(runsOf(thinRing({ signed: 3, unsigned: 2 }))[1].words, "1 of them didn't sign yet. 1 signed with only some of its keys, and the rest of its TDH is here.");
  // a group of only such rests
  const m = thinRing({ signed: 3, unsigned: 0, partial: false });
  const A1 = m.pieces[1].acc, A2 = m.pieces[2].acc;
  for (const a of [A1, A2]) { a.weight = 2_000; a.keys = 2; m.pieces.push({ w: 1_000, kind: "none", acc: a }); }
  m.w += 2_000;
  assert.deepEqual(runsOf(m).map((r) => r.words), ["All 3 signed, 2 of them with only some of their keys.", "Both signed with only some of their keys, and the rest of their TDH is here."]);
  // the rest of one that signed another result
  const o = thinRing({ signed: 2, unsigned: 2, other: 2, partial: false });
  const X = o.pieces[o.pieces.length - 1].acc;
  X.weight = 2_000; X.keys = 2;
  o.pieces.splice(5, 0, { w: 1_000, kind: "none", acc: X });
  o.w += 1_000;
  assert.equal(runsOf(o)[1].words, "2 of them didn't sign yet. 1 signed another result with only some of its keys, and the rest of its TDH is here.");
  // one of each
  const b = thinRing({ signed: 2, unsigned: 2, other: 2 });
  const Y = b.pieces[b.pieces.length - 1].acc;
  Y.weight = 2_000; Y.keys = 2;
  b.pieces.splice(5, 0, { w: 1_000, kind: "none", acc: Y });
  b.w += 1_000;
  assert.equal(runsOf(b)[1].words, "1 of them didn't sign yet. 1 signed with only some of its keys, and 1 signed another result with only some of its keys. The rest of their TDH is here.");
});

test("an account with two keys, one signed, through ringPieces: its signed part with those that signed, its rest with those that didn't", () => {
  window.innerWidth = 1440;
  let k = 0;
  const wallet = () => "0x" + String(++k).padStart(40, "0");
  const acc = (weight, signedWeight = 0, keys = 1) => ({ wallet: wallet(), tdh: weight, weight, limit: "NONE", own: false, keys, signed: signedWeight ? [{ root: ROOT, keys: 1, weight: signedWeight, first_unix: at(1) }] : [] });
  const big = acc(600_000, 600_000);
  const thinSigned = Array.from({ length: 10 }, () => acc(1_000, 1_000));
  const thinNot = Array.from({ length: 3 }, () => acc(1_000));
  // two keys, one of them signed: 1,000 of its 2,000 TDH
  const half = acc(2_000, 1_000, 2);
  const accounts = [big, ...thinSigned, half, ...thinNot];
  const w = 600_000 + 10_000 + 2_000 + 3_000;
  const lead = { cycle_root: ROOT, signer_weights: [600_000, ...thinSigned.map(() => 1_000), 1_000], own_signed: 0 };
  const pieces = R.ringPieces(accounts, { w, lead, others: [], unsigned: [1_000, 1_000, 1_000, 1_000], yw: 0, ys: 0, side: null });
  assert.ok(pieces, "the pieces hold the certificate's own weights");
  // the account in two pieces, sorted into the two groups
  const its = pieces.filter((p) => p.acc === half);
  assert.deepEqual(its.map((p) => [p.kind, p.w]), [["lead", 1_000], ["none", 1_000]]);
  const m = { mode: "accounts", day: T, w, pieces, size: 500, labels: true, ringArgs: { closed: false, leadRoot: ROOT, shareOf: "of the counted TDH" } };
  const runs = SH.ringTargets(m).filter((x) => x.run);
  assert.deepEqual(runs.map((x) => [pieces[x.run[0]].kind, x.run[1] - x.run[0] + 1]), [["lead", 11], ["none", 4]]);
  const inRun = (p, x) => pieces.indexOf(p) >= x.run[0] && pieces.indexOf(p) <= x.run[1];
  assert.ok(inRun(its[0], runs[0]) && inRun(its[1], runs[1]));
  // each group's card
  assert.equal(R.runLines(m, runs[0])[1], "All 11 signed, 1 of them with only some of its keys.");
  assert.equal(R.runLines(m, runs[1])[1], "3 of them didn't sign yet. 1 signed with only some of its keys, and the rest of its TDH is here.");
  // and its own card, as one account
  assert.ok(R.accountLines(m, half).includes("1 of its 2 keys signed."));
});

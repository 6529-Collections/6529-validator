// The identity page's header and ring with the validators an identity runs
// (assets/idwho.js, identity.js's ringFigure, idvalidators.js's mark): the
// ring's caption, the validator mark where the identity runs validators and
// nowhere else, the page's tabs in their order, no xTDH, the Coming rows,
// and the header's NIC, AI and website. The node's answers are
// tools/idfix-*.mjs's, every handle, wallet, key and figure made up.
//
//   node --test crates/node-ui/tools/idmark.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf as rawText, all } from "./dom.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.])/g, "$1");
installDom();
const X = await import("../assets/idpage.js");
const WHO = await import("../assets/idwho.js");
const IV = await import("../assets/idvalidators.js");
const I = await import("../assets/identity.js");
const F = await import("./idfix-shell.mjs");
const O = await import("./idfix-others.mjs");
const SH = await import("./idpageshots.mjs");
await X.loaded;
X.useSections({ wallets: await import("../assets/idwallets.js"), validators: IV, collection: await import("../assets/idcollection.js"), control: await import("../assets/idcontrol.js"), history: await import("../assets/idhistory.js") });

const CHAIN = { state: "live", rule_version: 12, network_id: "0x" + "4e".repeat(32), currency: { symbol: "$fake6529", asset_id: "0x" + "80".repeat(32), decimals: 18, test: true } };
const ID = "/api/v1/chain/id";
const dataOfRoute = (r) => (r && r.__status ? { error: r.__status === 404 ? "Not on this validator." : X.READ_FAILED, status: r.__status } : r);
// the page's state as app.js holds it once every read answered; `as` is
// this node's own identity (northlight's, else quietharbor's)
function state(o = {}) {
  const routes = { ...SH.ROUTES, ...(o.routes || {}) };
  const answers = {};
  for (const [url, v] of Object.entries(routes)) answers[url] = dataOfRoute(v);
  const docs = {};
  for (const [url, v] of Object.entries(routes)) { const m = /\/docs\/(0x[0-9a-f]{64,})$/.exec(url); if (m) docs[m[1]] = v.__status ? null : v.data; }
  const other = o.as === "other";
  const me = other ? F.OTHER_W1 : F.VALIDATOR;
  return {
    path: o.path || "/identity", session: { ...SH.SESSION, admin: true, mode: "node", reads: true }, chain: CHAIN,
    chainMe: { wallet: me }, awards: { account: me }, now: () => F.NOW / 1000,
    idv: { ops: routes[`${ID}/ops`].data, membership: routes[`${ID}/membership?at=head`].data, mine: other ? F.OTHER_ID : F.MINE, mineFor: me,
      totals: routes[`${ID}/ratings/totals/${other ? F.OTHER : F.P}?at=head`].data, stmts: routes[`${ID}/identities/${other ? F.OTHER : F.P}/statements?at=head`].data, docs, tx: {} },
    idp: { answers, ownAt: {}, seq: 0, visit: null, since: 0 },
  };
}
const actions = () => ({ went: null, rerender() {}, go() {}, flash() {} });
const page = (o) => X.idPage(state(o), actions()).main;
// this DOM matches one simple selector at a time: `inn` walks one inside another
const inn = (n, ...sels) => sels.reduce((xs, sel) => xs.flatMap((x) => all(x, sel)), [n]);
const who = (main) => all(main, "section#idp-who")[0];
const marks = (main) => ({
  pfp: inn(who(main), "div.idp-pfpbox", "button.vmark.vmark-pfp").length,
  ring: all(who(main), "g.vmark-g").length,
  sats: all(who(main), "circle.idr-sat").length,
  tree: inn(who(main), "li.runs", "button.vmark.vmark-row").length,
  treeDots: inn(who(main), "li.runs", "span.idt-sats", "i").length,
  heading: inn(main, "section#idp-validators", "button.vmark.vmark-h").length,
});
const soon = (main) => inn(main, "section#idp-soon", "li").map(textOf);
const OWN = { path: "/identity" };
const SEEN = { path: `/identity/${F.P}`, as: "other" };
const NONE = { path: `/identity/${O.EMBER}` };

// ---------------------------------------------------------------- the ring's caption
test("the ring's caption in plain words: Level 134 · 3 wallets · 2 validators", () => {
  assert.equal(WHO.levelCaption(134, 3, { count: 2 }), "Level 134 · 3 wallets · 2 validators");
  assert.equal(WHO.levelCaption(134, 1, { count: 1 }), "Level 134 · 1 wallet · 1 validator");
  assert.equal(WHO.levelCaption(56, 2, null), "Level 56 · 2 wallets");
  assert.equal(WHO.levelCaption(56, 2, { count: 0, none: true }), "Level 56 · 2 wallets");
  for (const o of [OWN, SEEN]) assert.equal(textOf(all(who(page(o)), "p.idp-ringcap")[0]), "Level 134 · 3 wallets · 2 validators", o.path);
  assert.equal(textOf(all(who(page(NONE)), "p.idp-ringcap")[0]), "Level 56 · 2 wallets");
  // the line of what the wallets hold stays under it
  assert.match(textOf(all(who(page(OWN)), "dl.idp-facts")[0]), /^Wallets 15,680.50 \$fake6529 across 3 wallets$/);
  // of the chain's most only where the node gives it (GET ops maxWalletsPerIdentity)
  const opsWith = (cap) => ({ [`${ID}/ops`]: { ...SH.ROUTES[`${ID}/ops`], data: { ...SH.ROUTES[`${ID}/ops`].data, maxWalletsPerIdentity: cap } } });
  for (const cap of [16, 4]) assert.match(textOf(all(who(page({ ...OWN, routes: opsWith(cap) })), "dl.idp-facts")[0]), new RegExp(`across 3 of up to ${cap} wallets$`));
});

test("the compact wallet map keeps roles local and makes every address available", () => {
  for (const o of [OWN, SEEN, NONE]) {
    const map = all(who(page(o)), "details.idp-walletmap")[0];
    assert.equal(map.hasAttribute("open"), false);
    const summary = all(map, "summary")[0];
    assert.equal(all(summary, "i.idp-bead").length, o === NONE ? 2 : 3);
    assert.equal(all(summary, "i.prim").length, 1);
    assert.equal(all(summary, "i.mine").length, o === OWN ? 1 : 0);
    assert.equal(inn(summary, "span.idp-orbit", "i").length, o === NONE ? 0 : 2);
    assert.equal(textOf(summary).includes("This validator"), o === OWN);
    assert.equal(all(map, "span.idt-addr").length, o === NONE ? 2 : 3);
    if (o === NONE) assert.doesNotMatch(textOf(summary), /validator/);
  }
});

test("a lower wallet limit preserves the real count and prevents adding another wallet", () => {
  const S = state();
  S.idv.ops = { ...S.idv.ops, maxWalletsPerIdentity: 4 };
  S.idv.mine = { ...F.MINE, wallets: [...F.MINE.wallets, F.OTHER_W1, F.OTHER_W2] };
  const main = X.idPage(S, actions()).main;
  assert.match(textOf(who(main)), /This identity has 5 wallets. The limit is now 4. No more wallets can join/);
  assert.match(textOf(all(main, "section#idp-wallets")[0]), /This identity has 5 wallets/);
  assert.doesNotMatch(textOf(main), /5 of up to 4|4 of 4|Add a wallet/);
});

// ---------------------------------------------------------------- the mark
test("the validator mark: on the ring, the wallet's row and the Validators heading, where the identity runs validators; never on the picture", () => {
  for (const o of [OWN, SEEN]) {
    const m = marks(page(o));
    // the picture carries none, as 6529.io's carries none (idwho.js PFP_MARK); the ring keeps its dots
    assert.deepEqual(m, { pfp: 0, ring: 1, sats: 2, tree: 1, treeDots: 2, heading: 1 }, o.path);
    assert.equal(WHO.PFP_MARK, false);
  }
  // the ring's mark is on the wallet whose authorization names the keys, and
  // the ring says so in its words
  const fig = all(who(page(OWN)), "svg.idring")[0];
  assert.match(fig.getAttribute("aria-label"), /0xa1c4…9f02 runs 2 validators/);
  assert.ok(textOf(inn(who(page(OWN)), "li.runs", "span.idt-addr")[0]).startsWith("0xa1c4…9f02"));
});

test("no validator mark on an identity none of whose wallets runs a validator; its Validators part says so", () => {
  const main = page(NONE);
  assert.deepEqual(marks(main), { pfp: 0, ring: 0, sats: 0, tree: 0, treeDots: 0, heading: 0 });
  assert.equal(all(who(main), "li.runs").length, 0);
  assert.match(textOf(all(main, "section#idp-validators")[0]), /No validators None of its wallets runs a validator on the 6529 chain\./);
  // and none while the node hasn't read its wallets yet: never a guess
  assert.equal(IV.runsOf({ identity: O.EMBER_ID, mine: false }, {}), null);
});

test("the ring draws the mark and its dots only where they are known: a count of 0 or no wallet draws a plain bead", () => {
  const id = { ...F.MINE, wallets: F.WALLETS };
  const plain = I.ringFigure(id, F.VALIDATOR, 134, { handle: null, W: WHO.RING_W });
  assert.equal(all(plain, "g.vmark-g").length, 0);
  const zero = I.ringFigure(id, F.VALIDATOR, 134, { handle: null, W: WHO.RING_W, runs: { count: 0, wallet: F.VALIDATOR, mark: IV.markGlyph, name: IV.MARK_NAME } });
  assert.equal(all(zero, "g.vmark-g").length, 0);
  const many = I.ringFigure(id, F.VALIDATOR, 134, { handle: null, W: WHO.RING_W, runs: { count: 11, wallet: F.VALIDATOR, mark: IV.markGlyph, name: IV.MARK_NAME } });
  assert.equal(all(many, "g.vmark-g").length, 1);
  // one dot each, up to 8, on an arc of at most 150 degrees round the
  // bead's halo, no two touching
  const dots = all(many, "circle.idr-sat").map((d) => ["cx", "cy", "r"].map((k) => Number(d.getAttribute(k))));
  assert.equal(dots.length, 8);
  const halo = all(many, "circle.idr-runhalo")[0];
  assert.ok(halo, "the bead's halo");
  const [hx, hy] = ["cx", "cy"].map((k) => Number(halo.getAttribute(k)));
  const ang = dots.map(([x, y]) => (Math.atan2(y - hy, x - hx) * 180) / Math.PI);
  const turn = (p, q) => ((((q - p) % 360) + 540) % 360) - 180;
  const span = ang.slice(1).reduce((acc, q, i) => acc + turn(ang[i], q), 0);
  assert.ok(Math.abs(span) <= 150.5, `span ${span}`);
  for (let i = 1; i < dots.length; i++) assert.ok(Math.hypot(dots[i][0] - dots[i - 1][0], dots[i][1] - dots[i - 1][1]) >= 2 * dots[i][2], `dots ${i - 1} and ${i} touch`);
  assert.equal(textOf(inn(many, "g.vmark-g", "title")[0]), "Runs a validator");
  assert.equal(textOf(inn(many, "g.idr-sats", "title")[0]), "11 validators");
});

test("the validator dots touch nothing else in the ring, for 1 to 16 wallets at every width: in an arc, else in a row by the address", () => {
  const ws = (n) => Array.from({ length: n }, (_, i) => "0x" + (0x1600 + i).toString(16) + "c0de".repeat(9));
  const num = (e, k) => Number(e.getAttribute(k));
  const toSeg = ([x1, y1, x2, y2], px, py) => {
    const vx = x2 - x1, vy = y2 - y1, L = vx * vx + vy * vy, t = L ? Math.max(0, Math.min(1, ((px - x1) * vx + (py - y1) * vy) / L)) : 0;
    return Math.hypot(px - x1 - t * vx, py - y1 - t * vy);
  };
  // what a dot touches, read from the drawing itself: a word's box (its
  // letters at the ring's widths: 15 px mono for an address, 6.6 a letter
  // for a role, the legend or a note), a bead, the hub or its arc, a spoke,
  // the drawing's edge
  const touches = (svg) => {
    const [, , VW, VH] = svg.getAttribute("viewBox").split(" ").map(Number);
    const words = all(svg, "text").filter((t) => /idr-addr|idr-tag|idr-note/.test(t.getAttribute("class"))).map((t) => {
      const addr = /idr-addr/.test(t.getAttribute("class")), x = num(t, "x"), y = num(t, "y"), a = t.getAttribute("text-anchor") || "start";
      const wd = textOf(t).length * (addr ? 9.1 : 6.6), x0 = a === "end" ? x - wd : a === "middle" ? x - wd / 2 : x;
      return [textOf(t), [x0, y - (addr ? 12 : 10), x0 + wd, y + (addr ? 4 : 3)]];
    });
    const rounds = [...all(svg, "circle.idr-node"), ...all(svg, "circle.idr-hub"), ...all(svg, "circle.idr-track")].map((c) => [num(c, "cx"), num(c, "cy"), num(c, "r")]);
    const spokes = all(svg, "line.idr-spoke").map((l) => ["x1", "y1", "x2", "y2"].map((k) => num(l, k)));
    const hit = [];
    for (const d of all(svg, "circle.idr-sat")) {
      const [x, y, r] = ["cx", "cy", "r"].map((k) => num(d, k));
      if (x - r < 0 || x + r > VW || y - r < 0 || y + r > VH) hit.push("the edge");
      for (const [w, [x0, y0, x1, y1]] of words) if (Math.hypot(Math.max(x0 - x, 0, x - x1), Math.max(y0 - y, 0, y - y1)) < r) hit.push(`"${w}"`);
      for (const [cx, cy, cr] of rounds) if (Math.hypot(cx - x, cy - y) < r + cr) hit.push("a bead or the hub");
      for (const g of spokes) if (toSeg(g, x, y) < r) hit.push("a spoke");
    }
    return [...new Set(hit)];
  };
  const PEND = "0x" + "9abc".repeat(10);
  // the identity page's ring (520), a form's (560), the widest (760); the
  // wallet that runs them at each place; this validator's own (with its
  // role line), another identity's, or with a handle, a note, the import's
  // arc or a wallet on its way
  const kinds = [[(w, at) => w[at], {}, [1, 2, 3, 8], [520, 560, 760]], [() => null, {}, [2, 8], [520, 760]], [(w, at) => w[at], { handle: "northlight" }, [2, 8], [520, 760]],
    [(w, at) => w[at], { note: "Your wallet signs next." }, [2, 8], [560]], [(w, at) => w[at], { progress: 0.4 }, [2, 8], [560]], [(w, at) => w[at], { pending: PEND }, [2, 8], [560]]];
  const bad = [];
  let arcs = 0, rows = 0;
  for (const [me, extra, counts, widths] of kinds) for (const W of widths) for (let n = 1; n <= 16; n++) for (const count of counts) for (let at = 0; at < n; at++) {
    const w = ws(n);
    const svg = I.ringFigure({ wallets: w, primary: w[0] }, me(w, at), 134, { handle: null, W, ...extra, runs: { count, wallet: w[at], mark: IV.markGlyph, name: IV.MARK_NAME } });
    const dots = all(svg, "circle.idr-sat"), links = all(svg, "line.idr-satlink"), k = Math.min(count, 8);
    assert.equal(dots.length, k);
    const hit = touches(svg);
    if (hit.length) bad.push(`${W} wide, ${n} wallets, wallet ${at + 1} runs ${count}${extra.handle ? ", a handle" : extra.note ? ", a note" : extra.progress != null ? ", an arc" : extra.pending ? ", one on its way" : ""}: ${hit.join(", ")}`);
    // an arc is linked to its bead, dot by dot; a row isn't, and sits level
    if (links.length) { assert.equal(links.length, k); arcs++; } else { rows++; assert.equal(new Set(dots.map((d) => d.getAttribute("cy"))).size, 1); }
  }
  assert.deepEqual(bad.slice(0, 8), [], `${bad.length} drawings where a dot touches something`);
  // the arc is the rule; the row is there for the few with no clear arc
  assert.ok(rows > 0 && rows * 10 < arcs, `${arcs} arcs, ${rows} rows`);
  // sixteen wallets on the identity page, this validator's two validators
  // run from the second: an arc, clear of the first wallet's address
  const w16 = ws(16), at16 = I.ringFigure({ wallets: w16, primary: w16[0] }, w16[1], 134, { handle: null, W: WHO.RING_W, runs: { count: 2, wallet: w16[1], mark: IV.markGlyph, name: IV.MARK_NAME } });
  assert.equal(all(at16, "line.idr-satlink").length, 2);
  assert.deepEqual(touches(at16), []);
});

// ---------------------------------------------------------------- the tabs
test("the page's tabs in their order: Identity, Wallets, Validators, Collected, Proxy, Control, History", () => {
  assert.deepEqual(X.TABS.map(([, t]) => t), ["Identity", "Wallets", "Validators", "Collected", "Proxy", "Control", "History"]);
  const tabs = (main) => inn(main, "nav.idp-tabs", "a").map(textOf);
  const own = tabs(page(OWN));
  assert.deepEqual(own, ["Identity", "Wallets", "Validators", "Collected", "Proxy", "Control", "History"]);
  // another identity's page keeps the order of the ones it has
  const seen = tabs(page(SEEN));
  assert.deepEqual(seen, X.TABS.map(([, t]) => t).filter((t) => seen.includes(t)));
  assert.ok(seen.includes("Validators"));
});

test("no xTDH anywhere on the page, and Proxy says granted", () => {
  for (const o of [OWN, SEEN, NONE]) {
    const t = textOf(page(o));
    assert.doesNotMatch(t, /xTDH/i, o.path);
    assert.doesNotMatch(t, /\b(gave|lent|lends|giver)\b/i, o.path);
    assert.doesNotMatch(t, /\bprofile\b/i, o.path);
  }
  const proxy = all(page(OWN), "#idp-proxy")[0];
  assert.ok(proxy, "the Proxy part is there to open at");
  assert.match(textOf(proxy), /granted/);
});

// ---------------------------------------------------------------- Proxy on anyone's page
test("Proxy on another identity's page: the proxy TDH it granted and holds, read only, in 6529.io's words", () => {
  const seen = page(SEEN);
  const proxy = all(seen, "#idp-proxy")[0];
  assert.ok(proxy, "another identity's page has its Proxy part");
  assert.match(textOf(proxy), /^Proxy TDH northlight granted 50,000 TDH to saltmarsh, until .+ Proxy TDH northlight holds None\./);
  assert.ok(inn(seen, "nav.idp-tabs", "a").map(textOf).includes("Proxy"));
  // nothing to act with: no Grant, no Take back
  assert.equal(all(proxy, "a").length + all(proxy, "button").length, 0);
  const none = textOf(all(page(NONE), "#idp-proxy")[0]);
  assert.match(none, /^Proxy TDH emberwick granted None\. Proxy TDH emberwick holds None\./);
  for (const t of [textOf(proxy), none]) assert.doesNotMatch(t, /\b(gave|given|lent|lends|giver|xTDH)\b/i);
});

// ---------------------------------------------------------------- the Coming rows
// About, website, classification and statements now come with the
// identity's document, which every node reads from IPFS: no Coming row for
// them. Must fail: the shared row left in.
test("Coming soon: upload your own picture and banner, on your own page; shared details are no longer coming", () => {
  const own = soon(page(OWN));
  assert.ok(own.includes(`${WHO.COMING_PICTURE} Identity`), own.join(" | "));
  assert.equal(WHO.COMING_PICTURE, "Upload your own picture and banner");
  assert.equal(WHO.COMING_SHARED, undefined);
  // the rows they replace are gone; nothing else is lost
  assert.ok(!own.some((r) => /^Choose your picture and banner|^Details and classification shared|^About, website, classification and statements shared/.test(r)), own.join(" | "));
  for (const r of ["Remove a website link Identity", "TDH a day Identity"]) assert.ok(own.includes(r), r);
  const seen = soon(page(SEEN));
  assert.ok(!seen.some((r) => /^About, website, classification and statements shared/.test(r)), seen.join(" | "));
  assert.ok(!seen.some((r) => r.startsWith("Your picture and banner")), "another identity's picture isn't yours to upload");
});

// ---------------------------------------------------------------- the runs mark's label
test("the validator wallet's address sits clear of the mark's halo, on your own page and another's", () => {
  for (const path of ["/identity", `/identity/${F.OTHER}`]) {
    const ring = all(who(page({ path })), "svg.idring")[0];
    const halo = all(ring, "circle.idr-runhalo")[0];
    assert.ok(halo, `${path}: the runs mark's halo`);
    const [hx, hy] = ["cx", "cy"].map((k) => Number(halo.getAttribute(k)));
    const r = Number(halo.getAttribute("r"));
    // its address: beside it past the halo's edge, or under it with no room
    // beside it
    const wallet = path === "/identity" ? F.VALIDATOR : F.OTHER_W1;
    const addr = all(ring, "text.idr-addr").find((t) => textOf(t) === I.short(wallet));
    assert.ok(addr, `${path}: the runs wallet's address`);
    const x = Number(addr.getAttribute("x")), y = Number(addr.getAttribute("y")), anchor = addr.getAttribute("text-anchor");
    if (anchor === "middle") assert.ok(y - 13 >= hy + r + 2, `${path}: the address under the halo, its top at ${y - 13}, the halo's foot at ${hy + r}`);
    else {
      const gap = anchor === "start" ? x - hx : hx - x;
      assert.ok(gap >= r + 8, `${path}: the address ${gap.toFixed(1)} from the bead, inside the halo's ${r} and a gap`);
    }
  }
});

// ---------------------------------------------------------------- the facts 6529.io's page shows too
test("northlight's facts as 6529.io shows them: on the chain since its creation block, each key's named day, the shared wallet's payment", () => {
  const main = page({});
  const head = textOf(who(main));
  assert.match(head, /Pseudonym • On the chain since 1 Nov 2026 • Validator on record since 1 Nov 2026/);
  assert.match(head, /TDH 91,204,330 \+61,420 on Thu 10 Dec/);
  assert.match(head, /NIC 2,818,500 from 141 raters REP 4,952,507 from 236 raters/);
  // each key with the day the chain named it, from the node's validators read
  const v = textOf(all(main, "section#idp-validators")[0]);
  assert.match(v, /Named on Sun 1 Nov 2026/);
  assert.match(v, /Named on Thu 12 Nov 2026/);
  // its start said once: the line leaves out the day the Named on gives
  assert.match(v, /days since it started\. Named on Thu 12 Nov 2026/);
  assert.doesNotMatch(v, /since it started on Thu 12 Nov/);
  // the named days by key code, the earliest of them its "Validator on record since";
  // a dropped key, or one with no day, counts for neither
  const vals = { read: {}, data: { principalId: F.P, wallets: [{ wallet: F.VALIDATOR, keys: [
    { code: "9f3a2c71", status: "named", namedDay: 20769 }, { code: "c7d2e9a4", status: "named", namedDay: 20775 },
    { code: "0badc0de", status: "dropped", namedDay: null }, { code: "11223344", status: "named", namedDay: null }] }], identityAccount: { account: F.P, keys: [{ code: "aabbccdd", status: "named", namedDay: 20771 }] } } };
  assert.deepEqual([...IV.namedDays(vals)], [["9f3a2c71", 20769], ["c7d2e9a4", 20775], ["aabbccdd", 20771]]);
  assert.equal(IV.validatorSince(vals), 20769);
  assert.equal(IV.validatorSince({ read: {}, data: { wallets: [{ keys: [] }], identityAccount: null } }), null);
  assert.equal(IV.validatorSince({ error: "Not on this validator.", status: 404, code: "not_found" }), null);
  assert.equal(IV.validatorSince(undefined), null);
  // the shared wallet's payment: which wallet, and its approvals so far of those it needs
  const needs = textOf(all(main, "section#idp-needs")[0]);
  assert.match(needs, /A payment of 250\.00 \$fake6529 from shared wallet 0x8a2f…61b9 to 0x51a7…0f13 waits for your approval\. 1 member has approved so far\. Open the payment/);
  // no "n of k": the chain's memberApprovals is the members who approved
  // so far, never the number the payment needs
  assert.doesNotMatch(needs, /\(\d+ of \d+\)/);
  assert.match(needs, /25\.00 \$fake6529|250\.00 \$fake6529/);
  assert.doesNotMatch(needs, /\b25 \$fake6529/);
});

// ---------------------------------------------------------------- another identity's wallet that runs them
test("another identity's Wallets and money marks the wallet that runs its validators", () => {
  const main = page({ path: `/identity/${F.OTHER}` });
  const tagged = all(main, "span.idw-runs");
  assert.equal(tagged.length, 1);
  assert.equal(textOf(tagged[0]), "Runs 2 validators");
  // on that wallet's row: the one whose address is 0x9d41…e0d3
  const rows = all(main, "li").filter((li) => all(li, "span.idw-runs").length);
  assert.match(textOf(rows[rows.length - 1]), /0x9d41…e0d3/);
  // your own page keeps "This validator's wallet" and no count
  assert.equal(all(page({}), "span.idw-runs").length, 0);
});

// ---------------------------------------------------------------- the money read failed
test("with the money read failed, no wallets line under the ring's caption that only repeats it", () => {
  const down = { __status: 503, body: { read: { at: "head" }, error: { code: "unavailable", message: "try again" } } };
  const w = who(page({ routes: { [`/api/v1/chain/account/${F.P}`]: down } }));
  assert.match(textOf(all(w, "p.idp-ringcap")[0]), /3 wallets/);
  assert.equal(inn(w, "dl.idp-facts", "dd.idp-count").length, 0);
  // with it read, the line gives the money across them
  assert.match(textOf(inn(who(page({})), "dl.idp-facts", "dd.idp-count")[0]), /across 3 wallets$/);
});

// ---------------------------------------------------------------- what needs you, on a phone
test("the header says how many things need you and goes to them; nothing when nothing does", () => {
  const main = page({});
  const items = inn(main, "section#idp-needs", "li").length;
  assert.ok(items >= 2);
  const jump = inn(who(main), "p.idp-needsjump", "a")[0];
  assert.equal(textOf(jump), `${items} things need you`);
  assert.equal(jump.getAttribute("href"), "#idp-needs");
  // another identity's page: nothing needs you there
  assert.equal(all(who(page({ path: `/identity/${F.OTHER}` })), "p.idp-needsjump").length, 0);
  // on a phone the card it goes to stops under the top bar, not behind it
  const css = readFileSync(new URL("../assets/idpage.css", import.meta.url), "utf8");
  const phone = css.split("@media (max-width: 760px) {").slice(1).map((b) => b.split("\n}")[0]).join("\n");
  assert.match(phone, /#idp-needs \{ scroll-margin-top: 72px; \}/);
});

// ---------------------------------------------------------------- the shared wallets a wallet is a member of
test("the shared wallet's payment from by-member's real answer: an object whose accounts list the shared wallet", async () => {
  const N = await import("../assets/idneeds.js");
  // the shape chain-api's own test reads (api_mode/tests/policy.rs, by-member)
  const answer = (accounts) => ({ read: { at: "head" }, data: { wallet: F.PRIMARY, proven: true, boundTo: F.P, accounts } });
  const row = { account: F.SHARED, kind: "shared", handle: null, member: true, inWaitingChange: false, classes: ["money", "policy"] };
  const words = (v) => textOf(all(page({ routes: { [`${ID}/policy/by-member/${F.PRIMARY}?at=head`]: v } }), "section#idp-needs")[0] || { children: [] });
  assert.match(words(answer([row])), /A payment of 250\.00 \$fake6529 from shared wallet 0x8a2f…61b9 to 0x51a7…0f13 waits for your approval/);
  // a member only in a waiting change, or no account: no payment
  assert.doesNotMatch(words(answer([{ ...row, member: false, inWaitingChange: true }])), /A payment/);
  assert.doesNotMatch(words(answer([])), /A payment/);
  assert.deepEqual(N.memberAccounts(answer([row])), [row]);
  // a bare list is no answer this route gives
  assert.deepEqual(N.memberAccounts({ read: { at: "head" }, data: [row] }), []);
});

// ---------------------------------------------------------------- the payment's approvals so far
test("the shared wallet's payment says how many members have approved so far: nothing at 0, then 1 member, then 2 members", async () => {
  const N = await import("../assets/idneeds.js");
  const url = `${ID}/shared/${F.SHARED}/proposals?at=head`;
  const words = (memberApprovals) => {
    const routes = { [url]: { ...SH.ROUTES[url], data: SH.ROUTES[url].data.map((r) => ({ ...r, memberApprovals, approvals: memberApprovals })) } };
    return textOf(all(page({ routes }), "section#idp-needs")[0]);
  };
  const base = String.raw`A payment of 250\.00 \$fake6529 from shared wallet 0x8a2f…61b9 to 0x51a7…0f13 waits for your approval\.`;
  assert.match(words(0), new RegExp(`${base} Open the payment`));
  assert.match(words(1), new RegExp(String.raw`${base} 1 member has approved so far\. Open the payment`));
  assert.match(words(2), new RegExp(String.raw`${base} 2 members have approved so far\. Open the payment`));
  for (const n of [0, 1, 2]) assert.doesNotMatch(words(n), / of \d+\)|\(\d+ of/);
  assert.equal(N.approvedSoFar({ memberApprovals: 0 }), "");
  assert.equal(N.approvedSoFar(null), "");
});

// ---------------------------------------------------------------- one About
test("one About: the header shows the chain's About detail where this computer holds its words, else the bio of the document the chain names", () => {
  const about = (value, state = "ok") => ({ t: { kind: "about" }, shown: { state, value } });
  const doc = { bio: "The document's words." };
  assert.equal(WHO.aboutOf([about("The chain's words.")], doc), "The chain's words.");
  assert.equal(WHO.aboutOf([{ t: { kind: "link" }, shown: { state: "ok", value: "x" } }], doc), "The document's words.");
  for (const st of ["missing", "mismatch"]) assert.equal(WHO.aboutOf([about("Not checked.", st)], doc), "The document's words.", st);
  // while the About detail's words are read, no About line yet: never the
  // document's words first and the chain's after
  assert.equal(WHO.aboutOf([{ t: { kind: "about" }, shown: { state: "reading" } }], doc), null);
  assert.equal(WHO.aboutOf([about("  ")], doc), "The document's words.");
  assert.equal(WHO.aboutOf(null, null), null);
  // northlight's page, its own and as another identity sees it: the same
  // About in the header and in the Identity tab
  for (const o of [OWN, SEEN]) {
    const main = page(o);
    const head = textOf(all(who(main), ".idp-bio")[0]);
    assert.equal(head, "Collecting since 2021. Mostly Memes, some generative art.", o.path);
    assert.match(textOf(all(main, "section#idp-identity")[0] || who(main)), /About Collecting since 2021\. Mostly Memes, some generative art\./, o.path);
  }
  // emberwick has no About detail: its document's words, folded to a line
  assert.match(textOf(all(who(page(NONE)), ".idp-bio")[0]), /^Reads each day's records on the chain/);
});

test("a long About folds by the width of its line: More only where the words don't fit", () => {
  const seen = [];
  const was = globalThis.ResizeObserver;
  globalThis.ResizeObserver = class { constructor(f) { this.f = f; } observe(t) { seen.push({ f: this.f, t }); } unobserve() {} };
  try {
    const fold = all(who(page(NONE)), "details.idp-biofold")[0];
    assert.ok(fold);
    const { f, t } = seen.find((x) => x.t.classList.contains("idp-biotext"));
    // room for all of it, as at 1440: no More
    Object.assign(t, { clientWidth: 640, scrollWidth: 520 });
    f();
    assert.ok(fold.classList.contains("fits"));
    // too long for the line, as on a phone: More
    Object.assign(t, { clientWidth: 320, scrollWidth: 520 });
    f();
    assert.ok(!fold.classList.contains("fits"));
  } finally {
    globalThis.ResizeObserver = was;
  }
  const css = readFileSync(new URL("../assets/idpage.css", import.meta.url), "utf8");
  assert.match(css, /details\.idp-biofold\.fits \.idp-biomore \{ display: none; \}/);
});

test("the About line keeps one observer, however often the page is drawn", () => {
  const was = globalThis.ResizeObserver;
  let made = 0;
  const watched = new Set();
  globalThis.ResizeObserver = class { constructor(f) { made++; this.f = f; } observe(t) { watched.add(t); } unobserve(t) { watched.delete(t); } disconnect() { watched.clear(); } };
  try {
    let last = null;
    for (let i = 0; i < 25; i++) last = all(who(page(NONE)), "span.idp-biotext")[0];
    assert.equal(made, 1, "one observer for every draw");
    assert.equal(watched.size, 1, "only the line on screen is watched");
    assert.ok(watched.has(last));
    // then a short About, with no fold: nothing is watched
    assert.equal(all(who(page(OWN)), "details.idp-biofold").length, 0);
    assert.equal(watched.size, 0, "no line watched once no fold is drawn");
    assert.equal(made, 1);
  } finally {
    globalThis.ResizeObserver = was;
  }
});

// ---------------------------------------------------------------- nothing off this machine
// The node-ui crate's asset test (src/assets.rs remote_in) fails a text
// asset that mentions an address off this machine, after its named links
// are taken out once each. The same check here, so the page's own tests
// catch it too: its list of assets and its named links read from
// assets.rs itself.
test("no asset names an address off this machine beyond assets.rs's named links", async () => {
  const { readFileSync } = await import("node:fs");
  const rs = readFileSync(new URL("../src/assets.rs", import.meta.url), "utf8");
  const names = [...rs.matchAll(/^\s*"([^"]+)" => "text\/[^"]+"/gm)].map((m) => m[1]);
  assert.ok(names.includes("idwho.js") && names.length > 50, "the asset list read");
  const named = (c) => { const m = new RegExp(`const ${c}: &str =\\s*r#"([\\s\\S]*?)"#;`).exec(rs); assert.ok(m, c); return m[1]; };
  const links = { "setup.js": named("DBIP_CREDIT"), "views.js": named("FEEDBACK"), "grant.js": named("SIGN_AT"), "passkey.js": named("ORIGIN_FORMS") };
  const remote = (name, text) => {
    let t = text.split("http://www.w3.org/").join("");
    if (links[name]) { assert.equal(t.split(links[name]).length, 2, `${name}: its named link once`); t = t.replace(links[name], ""); }
    return ["http://", "https://", "//cdn", "fonts.googleapis", "@import"].find((r) => t.includes(r)) || null;
  };
  for (const n of names) assert.equal(remote(n, readFileSync(new URL(`../assets/${n}`, import.meta.url), "utf8")), null, n);
  // the website's link: nothing built from the identity's words
  assert.equal(remote("idwho.js", "const x = `https://${t}`;"), "https://");
});

// ---------------------------------------------------------------- the header
test("the header: NIC's word beside the name, the robot for an AI identity, the website from a document the holder signed", () => {
  assert.deepEqual([-21, -20, 0, 999, 1000, 9999, 10000, 24999, 25000, 2818500].map((n) => WHO.nicBand(String(n)).words),
    ["Inaccurate", "Unknown", "Unknown", "Unknown", "Probably accurate", "Probably accurate", "Accurate", "Accurate", "Highly accurate", "Highly accurate"]);
  assert.equal(WHO.nicBand(null).key, "unknown");
  assert.equal(WHO.nicBand("not a number").key, "unknown");
  assert.equal(WHO.isAi({ classification: "AI" }), true);
  assert.equal(WHO.isAi({ classification: "PSEUDONYM" }), false);
  assert.equal(WHO.isAi(null), false);
  // a link only where the identity signed the whole address: a bare
  // domain shows as words, so no asset ever writes an address of its own
  assert.deepEqual(WHO.websiteOf({ website: "northlight.example" }), { text: "northlight.example", href: null });
  assert.deepEqual(WHO.websiteOf({ website: "https://a.example/x/" }), { text: "a.example/x", href: "https://a.example/x/" });
  assert.deepEqual(WHO.websiteOf({ website: "http://b.example" }), { text: "b.example", href: "http://b.example" });
  assert.deepEqual(WHO.websiteOf({ website: "HTTPS://c.example/" }), { text: "c.example", href: "HTTPS://c.example/" });
  assert.deepEqual(WHO.websiteOf({ website: "ftp://d.example" }), { text: "ftp://d.example", href: null });
  assert.deepEqual(WHO.websiteOf({ website: "javascript:alert(1)" }), { text: "javascript:alert(1)", href: null });
  assert.equal(WHO.websiteOf({ website: " " }), null);
  const own = who(page(OWN));
  assert.equal(all(own, "span.idp-nic")[0].getAttribute("aria-label"), "NIC: Highly accurate");
  assert.equal(all(own, "span.idp-robot").length, 0);
  // the marks beside the heading, not in it: its name is the handle and the level
  const h1 = all(own, "h1")[0];
  assert.equal(all(h1, "span.idp-marks").length, 0);
  assert.equal(textOf(h1).replace(/\s+/g, " ").trim(), "northlight Level 134");
  assert.equal(inn(own, "div.idp-nameline", "span.idp-marks").length, 1);
  const a = inn(own, "span.idp-site", "a")[0];
  assert.deepEqual([a.getAttribute("href"), a.getAttribute("rel"), a.getAttribute("target"), textOf(a)], ["https://northlight.example", "noopener noreferrer nofollow", "_blank", "northlight.example"]);
  const ai = who(page(NONE));
  // a website signed without its scheme: its words, no link
  assert.equal(inn(ai, "span.idp-site", "a").length, 0);
  assert.equal(textOf(inn(ai, "span.idp-site", "span").at(-1)), "emberwick.example");
  assert.equal(all(ai, "span.idp-robot")[0].getAttribute("aria-label"), "AI identity");
  assert.equal(all(ai, "span.idp-nic")[0].getAttribute("aria-label"), "NIC: Accurate");
  // your own page keeps its links; another identity's has only its page on Chain
  assert.match(textOf(all(own, ".idp-acts")[0]), /Change your handle.*Release your handle.*Its page on Chain/);
  assert.doesNotMatch(textOf(who(page(SEEN))), /Change your handle|Release your handle/);
  assert.match(textOf(who(page(SEEN))), /Its page on Chain/);
});

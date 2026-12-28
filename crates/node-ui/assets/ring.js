import { tr } from "./language.js";
// The certificate ring's popup: pointing at a piece of the ring, tapping
// it or reaching it with the arrow keys says whose it is, its TDH and
// share, whether it signed and when its vote arrived, and how many of its
// keys signed. Pieces too thin to point at are one target, and "See all"
// lists every account.
//
// Everything comes from what the node already has: the day's accounts in
// its per-day detail (CycleDetail.accounts, which the page loads for a day
// it shows). Nothing here asks any server, now or later: names will come
// from the chain's own state through the node, never from 6529.io.
// ring13.test.mjs checks that this file names no address and makes no
// request.

import { h, fmt, plural, short, here, copyText, icon, dayDate } from "./lib.js";
import { meter, ringTargets, share, fingers, SEEN } from "./shield.js";
import { rosterIdentities } from "./dayline.js";

const same = (a, b) => String(a || "").toLowerCase() === String(b || "").toLowerCase();
const sum = (v) => v.reduce((a, b) => a + b, 0);
// Heaviest first, ties by wallet (the node's order).
const heavier = (a, b) => b.w - a.w || (a.acc.wallet < b.acc.wallet ? -1 : a.acc.wallet > b.acc.wallet ? 1 : 0);
// Two lists of weights hold the same weights, in any order.
const sameWeights = (a, b) => {
  if (a.length !== b.length) return false;
  const x = [...a].sort((p, q) => p - q), y = [...b].sort((p, q) => p - q);
  return x.every((v, i) => v === y[i]);
};

// The ring's arcs as accounts, in the order meterArcs lays the weights:
// yours first when it signed the leading result, the leading result's
// other signers, the accounts that signed nothing, a second result's
// signers ending at 12 o'clock, yours last when it hasn't signed the
// leading result. Each arc is one account's part ({w, kind, acc}).
// null unless every arc is one of the meter's own weights, kind by kind:
// then the ring is drawn from its weights, as before, with no popup.
// o: {w, lead, others, unsigned, yw, ys, side} as the meter has them;
// lead is null before any certificate (the day's roster alone, its
// weights in unsigned). o.roster: the roster record.certificate is on,
// which the list is of; a result certified on another roster has no
// signers in it, so the ring keeps its old drawing.
export function ringPieces(accounts, o) {
  if (!Array.isArray(accounts) || !accounts.length || !(o.w > 0)) return null;
  const lead = o.lead || null, others = o.others || [];
  // before any certificate the ring draws no signature, so a list that
  // has some is of another moment: the old ring
  if (!lead && accounts.some((a) => (a.signed || []).length)) return null;
  if (o.roster && [lead, ...others].some((c) => c && !same(c.roster_root, o.roster))) return null;
  // Yours: every account this node's keys are on (own_weight and
  // own_signed are their sums), one arc as the meter has it.
  const mine = accounts.filter((a) => a.own);
  const yw = sum(mine.map((a) => a.weight));
  if ((o.yw || 0) !== yw) return null;
  const mineTo = (c) => sum(mine.flatMap((a) => (a.signed || []).filter((r) => c && same(r.root, c.cycle_root)).map((r) => r.weight || 0)));
  if (lead && mineTo(lead) !== (lead.own_signed || 0)) return null;
  if (others.some((c) => mineTo(c) !== (c.own_signed || 0))) return null;
  const own = mine[0] || null;
  const leadP = [], noneP = [], otherP = [];
  let all = 0;
  for (const a of accounts) {
    if (typeof a.wallet !== "string" || !Number.isInteger(a.weight) || a.weight < 0) return null;
    all += a.weight;
    if (a.own) continue;
    const to = (c) => sum((a.signed || []).filter((r) => c && same(r.root, c.cycle_root)).map((r) => r.weight || 0));
    const l = to(lead), x = sum(others.map(to)), rest = a.weight - l - x;
    if (rest < 0) return null;
    if (l) leadP.push({ w: l, kind: "lead", acc: a });
    if (x) otherP.push({ w: x, kind: "other", acc: a });
    if (rest) noneP.push({ w: rest, kind: "none", acc: a });
  }
  if (all !== o.w) return null;
  // arc by arc, the certificate's own weights
  if (!sameWeights(leadP.map((p) => p.w), lead ? lead.signer_weights || [] : [])) return null;
  if (!sameWeights(otherP.map((p) => p.w), others.flatMap((c) => c.signer_weights || []))) return null;
  if (!sameWeights(noneP.map((p) => p.w), o.unsigned || [])) return null;
  const out = [];
  const ys = o.ys || 0;
  if (yw > 0 && o.side === "lead") {
    out.push({ w: ys, kind: "you", acc: own, accs: mine });
    if (yw > ys) out.push({ w: yw - ys, kind: "none", acc: own, accs: mine });
  }
  out.push(...leadP.sort(heavier), ...noneP.sort(heavier), ...otherP.sort(heavier).reverse());
  if (yw > 0 && o.side !== "lead") out.push({ w: yw, kind: "you", acc: own, accs: mine });
  return out.filter((p) => p.w > 0);
}

// The meter's model with its arcs as accounts, from the day's detail the
// page holds, where the model allows it (mm.ringArgs: a ring that draws
// yours, of one roster) and the accounts match; else null.
export function ringModel(S, mm) {
  const det = S.details && S.details[mm.day];
  if (!mm.ringArgs || mm.mode !== "accounts" || !det || !det.accounts) return null;
  const pieces = ringPieces(det.accounts, mm.ringArgs);
  return pieces ? { ...mm, pieces } : null;
}

// The accounts in the ring's order, each once.
function accountsOf(m, from = 0, to = m.pieces.length - 1) {
  const seen = new Set(), out = [];
  for (const p of m.pieces.slice(from, to + 1)) for (const a of p.accs || [p.acc]) if (!seen.has(a.wallet)) { seen.add(a.wallet); out.push(a); }
  return out;
}

// The roots an account signed, the leading result's first.
function signedRoots(m, a) {
  const lead = m.ringArgs.leadRoot;
  const rs = a.signed || [];
  return { lead: rs.find((r) => lead && same(r.root, lead)) || null, other: rs.find((r) => !(lead && same(r.root, lead))) || null };
}

// Copy the full address; where the browser can't (a page reached over the
// home network without https has no clipboard), it says so and shows the
// address to select, kept in the page's state so a redraw keeps it.
function copyBtn(ctx, wallet) {
  const failed = ctx.S.ringCopyFailed === wallet;
  return [h("button.copy", {
    type: "button", "aria-label": failed ? tr("Not copied: the full address follows") : tr`Copy the full address of ${short(wallet)}`,
    onclick: async (e) => {
      const b = e.currentTarget;
      const ok = await copyText(wallet);
      if (ok) { b.lastChild.textContent = tr("Copied"); b.setAttribute("aria-label", "Copied"); return; }
      ctx.S.ringCopyFailed = wallet;
      ctx.A.rerender();
    },
  }, icon("copy", ""), h("span", failed ? tr("Not copied") : tr("Copy"))), failed ? h("span.mono.fulladdr", wallet) : null];
}

// Who an account is: yours, its name once the chain has names, else its
// short address, the full one to copy. many: this node's keys are on more
// than one account, so each of yours says which it is.
const whoText = (a, many) => (a.own ? (many ? tr`Your identity ${short(a.wallet)}` : tr("Your identity")) : a.name ? `${a.name} ${short(a.wallet)}` : short(a.wallet));
function whoOf(ctx, a, many) {
  if (a.own) return [h("b", tr("Your identity")), many ? h("span.dim", ` ${short(a.wallet)}`) : null, many ? copyBtn(ctx, a.wallet) : null];
  return [h("b", a.name || short(a.wallet)), a.name ? h("span.dim", ` ${short(a.wallet)}`) : null, copyBtn(ctx, a.wallet)];
}

// A share as the card says it: never rounded past the 19.99% limit, so an
// account the limit cut reads 19.99%, not 20.0%.
const shareOf = (x) => (x >= 0.1995 && x < 0.2 ? `${(Math.floor(x * 10000) / 100).toFixed(2)}%` : share(x));

// What an account is on the day, one plain line each.
export function accountLines(m, a) {
  const of = m.ringArgs.shareOf || "of the TDH";
  const lines = [tr`${fmt(a.tdh)} TDH, ${shareOf(a.weight / m.w)} ${of}.`];
  if (a.limit === "CUT") lines.push(`The 19.99% limit cut it to ${fmt(a.weight)}.`);
  else if (a.limit === "GROUP") lines.push(`It is in a group of identities the 19.99% limit cut: only ${fmt(a.weight)} of it counts.`);
  else if (a.limit === "EXEMPT") lines.push(tr("Never limited: the 6529 Network holds it."));
  const { lead, other } = signedRoots(m, a);
  const r = lead || other;
  const when = r && r.first_unix != null ? (a.own ? ` at ${here(r.first_unix)}` : `. Its vote arrived at ${here(r.first_unix)}`) : "";
  // yours, signed though this certificate doesn't hold it: as the
  // certificate's own line says it (views.js keyAgainst)
  const said = a.own && m.ringArgs.ownSaid ? `${m.ringArgs.ownSaid.charAt(0).toUpperCase()}${m.ringArgs.ownSaid.slice(1)}.` : null;
  // "Didn't sign" only on the day's record of who signed, a FINAL
  // certificate above 2/3 (rc.26); after the close, before it, not known.
  lines.push(lead ? tr`Signed${when}.` : other ? tr`Signed another result${when}.` : said || (!m.ringArgs.closed ? tr("Not signed yet.") : m.ringArgs.known === false ? tr("Not known here yet.") : tr("Didn't sign.")));
  // its keys, once any of them signed
  const k = sum((a.signed || []).map((x) => x.keys || 0));
  if (k && a.keys > 1) lines.push(tr`${fmt(k)} of its ${fmt(a.keys)} keys signed.`);
  return lines;
}

// A run of pieces too thin to point at, together: its TDH and share, and
// what they did. A run holds one kind of piece (shield.js ringTargets), so
// they all signed this result, all signed another, or none signed, except
// an account whose keys didn't all sign: ringPieces gives it a piece of
// each, its signed part among those that signed and the rest of its TDH
// among those that didn't, and both cards say so (10 Nov 2026:
// "7 small accounts · 1 of them signed" beside 124 that all signed). Its
// rest stays grey, with the TDH that didn't sign, so the ring's green is
// only the TDH that signed this result.
export function runLines(m, x) {
  const pieces = m.pieces.slice(x.run[0], x.run[1] + 1);
  const n = accountsOf(m, x.run[0], x.run[1]).length;
  const w = sum(pieces.map((p) => p.w));
  const kind = pieces[0].kind;
  // the accounts here in part, each once
  const part = [...new Map(pieces.filter((p) => p.w < p.acc.weight).map((p) => [p.acc.wallet, p.acc])).values()];
  const its = (k) => (k === 1 ? "its" : "their");
  const all = n === 2 ? "Both" : `All ${fmt(n)}`;
  // "didn't sign" without "yet" only on the day's record (rc.26)
  const yet = m.ringArgs.closed && m.ringArgs.known !== false ? "" : " yet";
  let said;
  if (kind !== "none") {
    // "only some", as the other card says it (rc.15)
    const some = part.length === 0 ? "" : part.length === n ? ` with only some of ${its(n)} keys` : `, ${fmt(part.length)} of them with only some of ${its(part.length)} keys`;
    said = `${all} signed${kind === "other" ? " another result" : ""}${some}.`;
  } else if (!part.length) {
    said = `None of them signed${yet}.`;
  } else {
    // those that didn't sign first, then the rest of accounts that signed
    // this result, or another, in part: "6 of them didn't sign yet. 1
    // signed with only some of its keys, and the rest of its TDH is here."
    // (10 Nov: "this is the rest" read as the whole group)
    const lead = part.filter((a) => signedRoots(m, a).lead).length, other = part.length - lead;
    const who = (k, what) => `${k === n ? (n === 2 ? "Both" : `All ${fmt(n)}`) : fmt(k)} ${what} with only some of ${its(k)} keys`;
    const did = [lead ? who(lead, "signed") : null, other ? who(other, "signed another result") : null].filter(Boolean);
    const here = `the rest of ${its(part.length)} TDH is here`;
    const rest = n - part.length;
    said = `${rest ? `${fmt(rest)} of them didn't sign${yet}. ` : ""}${did.length === 1 ? `${did[0]}, and ${here}.` : `${did.join(", and ")}. The${here.slice(3)}.`}`;
  }
  return [`${fmt(w)} TDH together, ${share(w / m.w)} ${m.ringArgs.shareOf || "of the TDH"}.`, said];
}

// Too thin is the ring's width, not the accounts' size: on a phone's
// ring the run can hold accounts larger than yours, each drawn apart but
// too thin for a finger (10 Nov: "too thin to show" beside 19
// arcs that showed).
const runTitle = (m, x) => `${plural(accountsOf(m, x.run[0], x.run[1]).length, "identity", "identities")}, too thin to ${fingers() ? "tap" : "point at"} one by one`;

// A target by what it shows, so the open card stays on the same account
// when a new signature reorders the arcs or the page changes width.
export function keyOf(m, x) {
  if (!x) return null;
  return x.run ? `run:${m.pieces[x.run[0]].acc.wallet}` : `${m.pieces[x.p].kind}:${m.pieces[x.p].acc.wallet}`;
}

// The list under a ring, a page at a time (0.31.1: the 6529 chain lists
// some 300 identities, too many to open at once): the first PAGE, then
// each Show more PAGE more, the focus on the first of them. A ring's
// pages shown are kept in the page's state (S.ringShown), so a redraw
// keeps them.
export const PAGE = 50;
export function pagedList(S, A, id, items, row, label) {
  const shown = Math.min(items.length, Math.max(PAGE, (S.ringShown && S.ringShown[id]) || 0));
  const more = () => {
    S.ringShown = { ...(S.ringShown || {}), [id]: shown + PAGE };
    S.ringFocus = `${id}-i${shown}`;
    A.rerender();
  };
  const at = S.ringFocus && S.ringFocus.startsWith(`${id}-i`) ? S.ringFocus : null;
  if (at) { S.ringFocus = null; window.setTimeout(() => { const v = document.getElementById(at); if (v) v.focus({ preventScroll: false }); }, 0); }
  const list = h("ol.ringlist", { id: `${id}-list`, tabindex: "-1", "aria-label": label },
    items.slice(0, shown).map((x, i) => {
      const li = row(x, i);
      li.setAttribute("id", `${id}-i${i}`);
      li.setAttribute("tabindex", "-1");
      return li;
    }));
  const left = items.length - shown;
  // the list and its next page, siblings under the ring's row of links
  // (views.js ringFoot)
  return [list, left > 0
    ? h("p.ringpage", h("span", tr`${fmt(shown)} of ${fmt(items.length)} shown.`), " ", h("button.linkbtn", { type: "button", "aria-controls": `${id}-list`, onclick: more }, tr`Show ${fmt(Math.min(PAGE, left))} more`))
    : null];
}

// The list's button: every identity of the 6529 chain's list, or the
// identities this computer's own view holds, said as its view (0.31.1).
// No count: the page gives one (1 Dec).
function listButton(open, n, seen, onclick, id) {
  const say = open ? "Hide the list" : n === 1 ? "See the identity" : seen ? `See the identities ${SEEN}` : "See every identity";
  return h("button.linkbtn.ringall", { type: "button", "aria-expanded": open ? "true" : "false", "aria-controls": `${id}-list`, onclick }, say, icon("caret", "gi"));
}

// The 6529 chain's ring (views.js dayMeterModel m.chain): its totals are
// the chain's, and the chain doesn't say who signed, so its arc is split
// only as far as this computer saw it (views.js chainSlices), with no
// card per arc. Its list is every identity on the chain's list for
// the day (GET /chain/roster, dayline.js rosterOf) with its TDH, a page at
// a time, never this computer's own list of the identities it heard from
// (a tester on 0.31.0: 100 of the chain's 298). Names from the chain's
// own state where the day's detail has them, never from 6529.io.
function chainFig(S, A, mm, o) {
  const svg = meter(mm);
  const r = mm.roster;
  if (mm.t != null && mm.t < 1) return svg;
  const id = `ring-${o.key || "day"}-${mm.day}`;
  const det = S.details && S.details[mm.day];
  // A day whose roster the page doesn't hold (the route serves today's):
  // this computer's own list of the day, said as its view.
  if (!r) return localList(S, A, svg, id, (det && det.accounts) || []);
  const ids = rosterIdentities(r);
  const named = new Map(((det && det.accounts) || []).map((a) => [String(a.wallet).toLowerCase(), a]));
  const mine = new Set((S.status.keys || []).map((k) => String(k.key && k.key.key_id).toLowerCase()));
  const open = !!(S.ringAll && S.ringAll[id]);
  const showAll = (v) => { S.ringAll = { ...(S.ringAll || {}), [id]: v }; A.rerender(); };
  const ctx = { S, A };
  const row = (x) => {
    const own = x.keys.some((k) => mine.has(k));
    const a = named.get(String(x.account).toLowerCase());
    const who = own ? [h("b", tr("Your identity"))] : [h("b", (a && a.name) || short(x.account)), a && a.name ? h("span.dim", ` ${short(x.account)}`) : null, copyBtn(ctx, x.account)];
    // what its TDH does for the day: none on its first day, and with no
    // signature on the chain in the past day only toward 3/4 of the list's
    const counts = x.first ? " Its first day on the list: it counts from the next day." : !x.active ? " It hasn't signed on the 6529 chain in the past day, so its signature doesn't count today." : "";
    return h("li", h("div.ringwho", who), h("p", tr`${fmt(x.weight)} TDH, ${plural(x.keys.length, "validator")}.${counts}`));
  };
  const ring = h("div.ring", { "data-key": id }, h("div.ringbox", svg));
  ring.ringMore = listButton(open, ids.length, false, () => showAll(!open), id);
  ring.ringList = open ? [h("p.ringhead", tr`The ${plural(ids.length, "identity", "identities")} on the 6529 chain's list for ${dayDate(mm.day)}, heaviest first.`),
    pagedList(S, A, id, ids, row, "Every identity on the 6529 chain's list")] : null;
  return ring;
}

// This computer's own list of a day under the chain's ring, where the
// page holds no roster of the chain for the day: each identity it heard
// from with its TDH, a page at a time, said as its view.
function localList(S, A, svg, id, accs) {
  const ring = h("div.ring", { "data-key": id }, h("div.ringbox", svg));
  if (!accs.length) return ring;
  const open = !!(S.ringAll && S.ringAll[id]);
  const ctx = { S, A };
  const list = [...accs].sort((a, b) => b.weight - a.weight || (a.wallet < b.wallet ? -1 : a.wallet > b.wallet ? 1 : 0));
  ring.ringMore = listButton(open, list.length, true, () => { S.ringAll = { ...(S.ringAll || {}), [id]: !open }; A.rerender(); }, id);
  ring.ringList = open ? [h("p.ringhead", tr`The ${plural(list.length, "identity", "identities")} ${SEEN}, heaviest first. The 6529 chain's list for the day isn't here.`),
    pagedList(S, A, id, list, (a) => h("li", h("div.ringwho", whoOf(ctx, a, false)), h("p", tr`${fmt(a.tdh)} TDH.`)), `The identities ${SEEN}`)] : null;
  return ring;
}

// The ring with its card and its list. o.key names the ring on its page:
// one id per ring, so the focus stays on it across the page's redraws.
export function ringFig(S, A, mm0, o = {}) {
  const mm = mm0.t != null && mm0.t < 1 ? null : ringModel(S, mm0);
  if (!mm) return mm0.chain ? chainFig(S, A, mm0, o) : meter(mm0);
  const id = `ring-${o.key || "day"}-${mm.day}`;
  const tg = ringTargets(mm);
  const mine = S.ring && S.ring.id === id ? S.ring : null;
  const at = mine ? tg.findIndex((x) => keyOf(mm, x) === mine.key) : -1;
  const st = at >= 0 ? { ...mine, t: at } : null;
  const open = !!(S.ringAll && S.ringAll[id]);
  const accs = accountsOf(mm);
  const many = mm.pieces.some((p) => (p.accs || []).length > 1);
  const svg = meter({ ...mm, sel: st ? st.t : null });
  svg.setAttribute("id", id);
  svg.setAttribute("tabindex", "0");
  // the keys are the ring's own, so a screen reader passes them on; its
  // name is the account it shows, read again as the arrows move
  svg.setAttribute("role", "application");
  const ctx = { S, A };
  const sayOf = (x) => (x.run ? `${runTitle(mm, x)}. ${runLines(mm, x).join(" ")} Enter lists them.` : (mm.pieces[x.p].accs || [mm.pieces[x.p].acc]).map((a) => `${whoText(a, many)}. ${accountLines(mm, a).join(" ")}`).join(" "));
  svg.setAttribute("aria-label", st ? sayOf(tg[st.t]) : `${svg.getAttribute("aria-label") || ""} The arrow keys go through its identities.`.trim());
  if (S.ringFocus === id) { S.ringFocus = null; window.setTimeout(() => { const v = document.getElementById(id); if (v) v.focus({ preventScroll: true }); }, 0); }
  // Enter on the small ones opens the list and moves there
  if (S.ringFocus === `${id}-list`) { S.ringFocus = null; window.setTimeout(() => { const v = document.getElementById(`${id}-list`); if (v) v.focus({ preventScroll: true }); }, 0); }
  const set = (t, pin) => { S.ring = t == null ? null : { id, key: keyOf(mm, tg[t]), pin: !!pin }; A.rerender(); };
  const showAll = (v) => { S.ringAll = { ...(S.ringAll || {}), [id]: v }; A.rerender(); };
  // The target an element of the ring stands for.
  const targetOf = (el) => {
    for (let x = el; x && x !== svg.parentNode; x = x.parentNode) {
      if (!x.getAttribute) continue;
      const run = x.getAttribute("data-run");
      if (run) { const a = Number(run.split("-")[0]); const i = tg.findIndex((t) => t.run && t.run[0] === a); return i >= 0 ? i : null; }
      const p = x.getAttribute("data-p");
      if (p != null) { const n = Number(p); const i = tg.findIndex((t) => (t.p != null ? t.p === n : n >= t.run[0] && n <= t.run[1])); return i >= 0 ? i : null; }
    }
    return null;
  };
  svg.addEventListener("pointerover", (e) => {
    if (e.pointerType === "touch" || (st && st.pin)) return;
    const t = targetOf(e.target);
    if (t != null && !(st && st.t === t)) set(t, false);
  });
  // A tap or a click keeps it open; again on the same piece closes it.
  svg.addEventListener("click", (e) => {
    const t = targetOf(e.target);
    if (t == null) { if (st) set(null); return; }
    // on a phone the card is under the ring: bring it into view
    if (window.innerWidth <= 760) S.ringScroll = id;
    set(st && st.pin && st.t === t ? null : t, true);
  });
  svg.addEventListener("keydown", (e) => {
    // Alt, Ctrl and Cmd with an arrow are the browser's (Back, Forward)
    if (e.altKey || e.ctrlKey || e.metaKey) return;
    const n = tg.length, cur = st ? st.t : null;
    let t;
    if (e.key === "ArrowRight" || e.key === "ArrowDown") t = cur == null ? 0 : (cur + 1) % n;
    else if (e.key === "ArrowLeft" || e.key === "ArrowUp") t = cur == null ? n - 1 : (cur - 1 + n) % n;
    else if (e.key === "Home") t = 0;
    else if (e.key === "End") t = n - 1;
    else if (e.key === "Escape") { if (st) { e.preventDefault(); set(null); } return; }
    else if ((e.key === "Enter" || e.key === " ") && cur != null && tg[cur].run) { e.preventDefault(); S.ringFocus = `${id}-list`; showAll(true); return; }
    // Space on a piece is the ring's, never the page's scroll
    else if (e.key === " ") { e.preventDefault(); return; }
    else return;
    e.preventDefault();
    set(t, true);
  });
  let pop = null;
  if (st) {
    const x = tg[st.t];
    const as = x.run ? null : mm.pieces[x.p].accs || [mm.pieces[x.p].acc];
    const close = st.pin ? h("button.linkbtn.ringclose", { type: "button", onclick: () => { S.ringFocus = id; set(null); } }, tr("Close")) : null;
    // in the page's flow under the ring (app.css)
    pop = h("div.ringpop", { id: `${id}-pop` },
      !as ? [h("div.ringwho.run", h("b", runTitle(mm, x)), close), runLines(mm, x).map((t) => h("p", t))]
        : as.map((a, i) => h("div.ringone", h("div.ringwho", whoOf(ctx, a, as.length > 1), i === 0 ? close : null), accountLines(mm, a).map((t) => h("p", t)))));
  }
  if (pop && S.ringScroll === id) {
    S.ringScroll = null;
    window.setTimeout(() => { const el = document.getElementById(`${id}-pop`); if (el && el.scrollIntoView) el.scrollIntoView({ block: "nearest" }); }, 0);
  }
  const box = h("div.ringbox", svg, pop);
  // Escape closes the card from inside it too (its Copy, its Close)
  box.addEventListener("keydown", (e) => { if (e.key === "Escape" && st && e.target !== svg) { e.preventDefault(); S.ringFocus = id; set(null); } });
  // leaving the ring and its card closes a card a pointer opened; the card
  // itself is part of where the pointer may go (to Copy)
  box.addEventListener("pointerleave", (e) => { if (e.pointerType !== "touch" && st && !st.pin) set(null); });
  // A page at a time (pagedList); this computer's own view says so
  // (mm.seen, 0.31.1: its 100 identities read as the day's).
  const list = open ? [mm.seen ? h("p.ringhead", tr`The ${plural(accs.length, "identity", "identities")} ${SEEN}. The network may have more.`) : null,
    pagedList(S, A, id, accs, (a) => h("li", h("div.ringwho", whoOf(ctx, a, many)), h("p", accountLines(mm, a).join(" "))), mm.seen ? `The identities ${SEEN}` : "Every identity on the ring")] : null;
  const ring = h("div.ring", { "data-key": id }, box);
  // The list's button and the list go after the ring's caption (the
  // caller places them, views.js ringFoot), so opening the list doesn't
  // push the caption down past every account. The button sits in the row
  // of links under the caption, the list under that row.
  ring.ringMore = listButton(open, accs.length, !!mm.seen, () => showAll(!open), id);
  ring.ringList = list;
  return ring;
}

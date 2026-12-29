import { tr } from "./language.js";
// The family pack (0.31.7): up to five accounts on one validator, each with
// its own key here. Where this computer's keys
// serve two or more accounts the node lists them (StatusSnapshot.accounts,
// the first the account it was set up for), each with its keys, its record
// and its day. The page shows one at a time, the one the account switch in
// the top bar picks, through one lens (viewOf): a page that shows an
// account reads the status as that account sees it, its keys, its grants,
// its day; a page about the whole computer reads it as it is. With one
// account there is no list, no switch and no lens: the page is as before.

import { h, s, icon, store, short, relDay, dayDate, btn, fmt } from "./lib.js";
import { derive, orderKeys, machine, keyDays, today } from "./views.js";
import { quilt } from "./shield.js";
import { keycode } from "./picture.js";

// The most accounts on one computer (node-api status MAX_ACCOUNTS).
export const MAX_ACCOUNTS = 5;
// This browser's pick: an account's address, or ALL. The node knows
// nothing of it (design note: the selected account belongs to the browser).
const PICK = "validator.account";
export const ALL = "all";

const same = (a, b) => String(a || "").toLowerCase() === String(b || "").toLowerCase();

// The accounts on this computer, where there are two or more; else none.
export function accountsHere(S) {
  const a = (S && S.status && S.status.accounts) || [];
  return a.length >= 2 ? a : [];
}

// The account `wallet` is a wallet of, among `list` (the node's accounts):
// any of its wallets, not only the address it goes by: a name kept by the
// wallet that signed, an account named by another of its wallets.
export function accountOf(list, wallet) {
  return (list || []).find((x) => [x.address, ...(x.wallets || [])].some((w) => same(w, wallet))) || null;
}

// The account the page shows: this browser's pick while it is one of them,
// else the first; ALL for All accounts. null with one account.
export function picked(S) {
  const list = accountsHere(S);
  if (!list.length) return null;
  const p = store(PICK);
  if (p === ALL) return ALL;
  return (accountOf(list, p) || list[0]).address;
}

// Picks an account (or ALL) for this browser.
export function pick(address) {
  store(PICK, address);
}

// The name the account goes by here: the one typed when it was added (node-ui
// memory.rs account_names), kept by any of its wallets, else its short
// address. named: whether a name was typed, so the address isn't said twice.
export function nameOf(S, address) {
  const kept = S && S.session && S.session.account_names;
  const a = accountOf(S && S.status && S.status.accounts, address);
  const ws = [address, ...((a && [a.address, ...(a.wallets || [])]) || [])].map((w) => String(w || "").toLowerCase());
  const n = kept && typeof kept === "object" ? ws.map((w) => kept[w]).find(Boolean) : null;
  return n ? { name: n, named: true } : { name: short(address), named: false };
}

// The status as the account `address` sees it, the node's own rule
// (node-api display scoped): its keys, in the page's order, and on the
// first account the keys no account is named for yet (a fresh key); each
// day's outcomes of those keys only; it as the account, with its record
// and its day.
export function scopedStatus(st, address) {
  const s = scope(st, address);
  return s ? s.st : null;
}
// scopedStatus's status, its keys' ids and its wallets, in lower case;
// with the days' details, the certificates' weights as it sees them too.
function scope(st, address, details) {
  const list = (st && st.accounts) || [];
  const a = accountOf(list, address);
  if (!a) return null;
  const mine = (a.keys || []).map((id) => st.keys.find((k) => same(k.key.key_id, id))).filter(Boolean);
  if (same(list[0].address, a.address)) mine.push(...st.keys.filter((k) => !k.account));
  const ids = new Set(mine.map((k) => String(k.key.key_id).toLowerCase()));
  const wallets = new Set([a.address, ...(a.wallets || [])].map((w) => String(w).toLowerCase()));
  const rec = (r) => (details === undefined ? scopedRec(r, ids) : splitRec(scopedRec(r, ids), details, wallets));
  const view = { ...a, keys: [] };
  delete view.record;
  delete view.day;
  return {
    ids,
    wallets,
    st: { ...st, keys: orderKeys(mine), cycles: (st.cycles || []).map(rec), account: view, record: a.record || null, day: a.day || null },
  };
}

// The keys view as the account sees it: its keys, its grants (each from a
// wallet of it) and its keys on other computers (AccountKeyView.account;
// one no account is named for is the first account's).
function scopedKeys(kv, sst, ids, first) {
  if (!kv) return kv;
  const ws = (sst.account.wallets || []).map((w) => String(w).toLowerCase());
  const mine = (w) => !w || ws.includes(String(w).toLowerCase());
  return {
    ...kv,
    keys: (kv.keys || []).filter((k) => ids.has(String(k.key.key_id).toLowerCase())),
    grants: (kv.grants || []).filter((g) => mine(g.account)),
    account_keys: (kv.account_keys || []).filter((k) => (k.account ? same(k.account, sst.account.address) : first)),
  };
}

// A day's record as the account sees it: its keys' outcomes only.
function scopedRec(r, ids) {
  return r && Array.isArray(r.keys) ? { ...r, keys: r.keys.filter((o) => ids.has(String(o.key_id).toLowerCase())) } : r;
}

// The weights as the account sees them. The node counts every account on
// this computer as its own (CertificateView own_weight and own_signed,
// RingAccount.own, NetworkView own_weight); the account's view counts its
// own only, and the other accounts here as any other account, from the
// day's detail (CycleDetail.accounts: each account's weight and what it
// signed). A day whose detail isn't here yet shows its totals, with no arc
// of its own, until it comes.
function othersOn(details, day, wallets) {
  const det = details && details[day];
  if (!det || !Array.isArray(det.accounts)) return null;
  return det.accounts.filter((a) => a.own && !wallets.has(String(a.wallet).toLowerCase()));
}
const heaviest = (x, y) => y - x;
function splitCert(c, others) {
  if (!c || c.own_weight == null) return c;
  if (!others) return { ...c, own_weight: 0, own_signed: 0, signer_weights: [], unsigned_weights: [] };
  if (!others.length) return c;
  const sig = [...(c.signer_weights || [])], uns = [...(c.unsigned_weights || [])];
  let ow = c.own_weight || 0, os = c.own_signed || 0;
  for (const a of others) {
    const on = (a.signed || []).filter((r) => same(r.root, c.cycle_root)).reduce((t, r) => t + (r.weight || 0), 0);
    ow -= a.weight;
    os -= on;
    if (on) sig.push(on);
    if (a.weight - on > 0) uns.push(a.weight - on);
  }
  return { ...c, own_weight: Math.max(0, ow), own_signed: Math.max(0, os), signer_weights: sig.sort(heaviest), unsigned_weights: uns.sort(heaviest) };
}
function splitRec(r, details, wallets) {
  if (!r) return r;
  const others = othersOn(details, r.day, wallets);
  return { ...r, certificate: splitCert(r.certificate, others), other_roots: (r.other_roots || []).map((c) => splitCert(c, others)) };
}
function splitNetwork(nw, details, wallets) {
  if (!nw) return nw;
  const cert = (c) => (c ? splitCert(c, othersOn(details, c.cycle_day, wallets)) : c);
  const out = { ...nw, recent: (nw.recent || []).map(cert), newest_agreed: cert(nw.newest_agreed) };
  // Today's roster before any signature: the other accounts here as any
  // other account's weight.
  const others = othersOn(details, nw.cycle_day, wallets);
  if (nw.own_weight != null) {
    if (!others) Object.assign(out, { own_weight: null, roster_weights: [] });
    else if (others.length) {
      const w = others.reduce((t, a) => t + a.weight, 0);
      Object.assign(out, { own_weight: Math.max(0, nw.own_weight - w), roster_weights: [...(nw.roster_weights || []), ...others.map((a) => a.weight)].sort(heaviest) });
    }
  }
  return out;
}

// S as the account `address` sees it: a lens over S, so whatever a page
// writes to it (a flow's state, an open fold) is S's; only the status, the
// keys view and the days held read as the account's. S itself with one
// account, or for an address that isn't one of them. A lens of a lens is a
// lens of S itself, so a page about one account can show another's day.
const RAW = Symbol("family.raw");
export function lens(S0, wallet, o = {}) {
  const S = (S0 && S0[RAW]) || S0;
  const st = S.status;
  const held = S.details || {};
  // The account by any of its wallets, then by the address it goes by.
  const acct = accountOf(st && st.accounts, wallet);
  if (!acct) return S;
  const address = acct.address;
  const sc = scope(st, address, held);
  if (!sc) return S;
  const { st: sst, ids, wallets } = sc;
  const first = same(st.accounts[0].address, address);
  const kv = scopedKeys(S.keys, sst, ids, first);
  const cycles = (S.cycles || []).map((r) => splitRec(scopedRec(r, ids), held, wallets));
  const detail = (v) => ({
    ...v,
    record: splitRec(scopedRec(v.record, ids), held, wallets),
    accounts: Array.isArray(v.accounts) ? v.accounts.map((a) => (a.own && !wallets.has(String(a.wallet).toLowerCase()) ? { ...a, own: false } : a)) : v.accounts,
  });
  const details = Object.fromEntries(Object.entries(held).map(([d, v]) => [d, v && v.record ? detail(v) : v]));
  const network = splitNetwork(S.network, held, wallets);
  const { name, named } = nameOf(S, address);
  // all: shown because All accounts is chosen, not this account (the page
  // says so, and offers no Remove).
  // accountKeys: every account's keys on other computers, unscoped, for a
  // page naming a key of another account (views.js otherKeyName).
  const family = { address, name, named, accounts: st.accounts, first, all: !!o.all, accountKeys: (S.keys && S.keys.account_keys) || [] };
  const seen = { status: sst, keys: kv, cycles, details, network, family };
  return new Proxy(S, {
    get(t, k, r) { return k === RAW ? t : Object.prototype.hasOwnProperty.call(seen, k) ? seen[k] : Reflect.get(t, k, r); },
    set(t, k, v) { if (Object.prototype.hasOwnProperty.call(seen, k)) delete seen[k]; return Reflect.set(t, k, v); },
  });
}

// What a page about one account reads: S as the picked account sees it,
// or S with one account. With All accounts chosen, the first account's,
// marked so (family.all): the page names it (allNote) and offers no Remove.
export function viewOf(S) {
  const p = picked(S);
  if (!p) return S;
  return p === ALL ? lens(S, S.status.accounts[0].address, { all: true }) : lens(S, p);
}

// What each account's Today says of its state (its view's `top`), for the
// top bar's one pill for the whole computer (app.js familyTop): null with
// one account, where the pill is Today's own as before.
export function familyTops(S, A) {
  const list = accountsHere(S);
  if (!list.length) return null;
  return list.map((a) => { try { return today(lens(S, a.address), A).top; } catch (_) { return null; } }).filter(Boolean);
}

// With All accounts chosen, a page about one account says which it shows
//: every page but Today, which shows them all. null
// otherwise.
export function allNote(V) {
  const f = V && V.family;
  if (!f || !f.all) return null;
  return h("div.flash", { role: "status" }, h("div.wrap", icon("info", "g"),
    h("span", h("b", tr`This page shows ${f.name}${f.named ? ` (${short(f.address)})` : ""}.`), tr(" All identities is chosen; pick an identity in the switch to see another."))));
}

// Account and Identity show this computer's account on the 6529 chain
// (`wallet`, the chain's first account here), whatever the switch picks:
// where that isn't the account picked, or All accounts is chosen, they say
// which one they show. null with one account, or with
// the account picked.
export function chainNote(S, wallet) {
  const list = accountsHere(S);
  if (!list.length || !wallet) return null;
  const p = picked(S);
  const shown = accountOf(list, wallet);
  if (p !== ALL && shown && same(shown.address, p)) return null;
  const n = nameOf(S, wallet);
  return h("div.flash", { role: "status" }, h("div.wrap", icon("info", "g"),
    h("span", h("b", tr`This page shows ${n.name}${n.named ? ` (${short(wallet)})` : ""} on the 6529 chain.`), tr(" The switch picks the identity for Today, Keys and History, and for the 6529 wallets on every page."))));
}

// An account's day in a word or two, for the switch: signed,
// from a later day, or what keeps it from signing; tone ok, wait or bad.
export function dayWord(S, address) {
  const V = lens(S, address);
  const st = V.status;
  let d;
  try { d = derive(V); } catch (_) { return { tone: "wait", word: tr("Not known yet") }; }
  if (st.day && st.day.signed) return { tone: "ok", word: tr("Signed") };
  const from = d.from;
  const now = S.now ? S.now() : st.now_unix;
  switch (d.state) {
    case "authorized": return { tone: "wait", word: from != null ? tr`From ${relDay(from, now) === "tomorrow" ? "tomorrow" : dayDate(from)}` : tr("Authorized") };
    case "empty": return { tone: "bad", word: tr("Not authorized") };
    case "nokey": return { tone: "bad", word: tr("No key yet") };
    case "ended": return { tone: "wait", word: tr("Stopped") };
    case "excluded": return { tone: "bad", word: tr("Excluded") };
    case "grantchanged": return { tone: "bad", word: tr("Authorization changed") };
    case "elsewhere": return { tone: "bad", word: tr("Stopped here") };
    case "notcounted": case "notgranted": return { tone: "bad", word: tr("Not counted") };
    case "missed": return { tone: "bad", word: tr("Didn't sign") };
    default: return { tone: "wait", word: tr("Not signed yet") };
  }
}

// The avatar: the name's first letter, or a wallet for an account with no
// name typed.
const avatar = (n, cls = "") => h("span", { class: `av${cls}`, "aria-hidden": "true" }, n.named ? Array.from(n.name)[0].toUpperCase() : icon("wallet", "gi"));
const dot = (tone) => (tone === "ok" ? icon("checkc", "g") : tone === "bad" ? icon("alert", "g") : h("span.waitring", { "aria-hidden": "true" }));

// All accounts, in a line: "2 signed, Sam from tomorrow".
export function allWords(S) {
  const list = accountsHere(S);
  const days = list.map((a) => ({ a, n: nameOf(S, a.address), w: dayWord(S, a.address) }));
  const signed = days.filter((x) => x.w.tone === "ok").length;
  const rest = days.filter((x) => x.w.tone !== "ok").map((x) => `${x.n.name} ${x.w.word.charAt(0).toLowerCase()}${x.w.word.slice(1)}`);
  if (!rest.length) return tr`All ${signed} signed`;
  return [signed ? `${signed} signed` : null, ...rest].filter(Boolean).join(", ");
}

// The account switch, after the mark in the top bar:
// the account shown, and its list: each account with its day, All
// accounts, and Add another account with how many of the five are used.
// o: { open, toggle(ev), choose(address) }. null with one account.
export function accountSwitch(S, o) {
  const list = accountsHere(S);
  if (!list.length) return null;
  const p = picked(S);
  const all = p === ALL;
  const cur = all ? null : nameOf(S, p);
  const label = all ? tr("All identities") : cur.name;
  const full = list.length >= MAX_ACCOUNTS;
  const row = (a) => {
    const n = nameOf(S, a.address);
    const w = dayWord(S, a.address);
    const on = !all && same(a.address, p);
    return h("button", { type: "button", class: `arow${on ? " on" : ""}`, role: "menuitemradio", "aria-checked": on ? "true" : "false", onclick: () => o.choose(a.address) },
      avatar(n), h("span.anm", h("b", n.name), n.named ? h("span.ad", short(a.address)) : null),
      h("span", { class: `ast ${w.tone}` }, dot(w.tone), w.word));
  };
  const menu = h("div", { class: `acctmenu${o.open ? " open" : ""}`, id: "acctmenu", role: "menu", "aria-label": tr("Identities on this computer") },
    h("div.amhead", h("span.label", tr("Identities on this computer"))),
    list.map(row),
    h("hr.menusep"),
    h("button", { type: "button", class: `arow all${all ? " on" : ""}`, role: "menuitemradio", "aria-checked": all ? "true" : "false", onclick: () => o.choose(ALL) },
      h("span.av.all", { "aria-hidden": "true" }, icon("accounts", "gi")), h("span.anm", h("b", tr("All identities")), h("span.sub", allWords(S)))),
    h("hr.menusep"),
    full
      ? [h("span.arow.add.off", { role: "menuitem", "aria-disabled": "true" }, h("span.av.add", { "aria-hidden": "true" }, icon("plus", "gi")), h("span.anm", h("b", tr("Add another identity"))), headCount(list.length)),
        h("p.capwhy", fullWords(list.length, " in Keys"))]
      : h("a.arow.add", { href: "/keys/add-account", "data-nav": "", role: "menuitem" }, h("span.av.add", { "aria-hidden": "true" }, icon("plus", "gi")), h("span.anm", h("b", tr("Add another identity"))), h("span.acount", countWords(list.length))));
  const btnEl = h("button", { type: "button", class: "acctsw", "aria-haspopup": "menu", "aria-controls": "acctmenu", "aria-expanded": o.open ? "true" : "false",
    title: all ? tr("All identities") : cur.named ? `${cur.name}, ${short(p)}` : short(p),
    "aria-label": tr`Identity: ${all ? "All identities" : cur.named ? `${cur.name}, ${short(p)}` : short(p)}. Switch identity`, onclick: o.toggle },
  all ? h("span.av.all", { "aria-hidden": "true" }, icon("accounts", "gi")) : avatar(cur), h("span.aname", label), icon("caret", "caret"));
  return h("div.acctwrap", btnEl, menu);
}

// The accounts this computer signs for, as views: the node's list, or with
// one account the status's own.
export function accountViews(S) {
  const list = accountsHere(S);
  if (list.length) return list;
  const a = S && S.status && S.status.account;
  return a && a.address ? [a] : [];
}

// Whether a wallet is one of an account already on this computer.
export function accountHere(S, wallet) {
  return accountViews(S).find((a) => [a.address, ...(a.wallets || [])].some((w) => same(w, wallet))) || null;
}

// ---------------------------------------------------------------- the five places
// One ring part per account this computer can run, MAX_ACCOUNTS of them
//: each account's part in its day's tone, green
// signed, blue dashed from a later day, red where it needs the holder; an
// empty place dotted. o.adding: the next empty place is the new account's
// (o.addName its name, o.addWord its day); o.removing: that account's
// part, struck. The centre: how many accounts are here (afterwards, for a
// removal).
export function fivePlaces(S, o = {}) {
  const list = accountViews(S);
  const W = 440, H = 330, cx = 220, cy = 175, r1 = 80, r2 = 106;
  // Past the most (a computer set up by hand before 0.31.7): a place for
  // each account, none empty.
  const places = Math.max(MAX_ACCOUNTS, list.length);
  const seg = 360 / places, gap = 4;
  const pt = (r, deg) => { const a = ((deg - 90) * Math.PI) / 180; return [+(cx + r * Math.cos(a)).toFixed(1), +(cy + r * Math.sin(a)).toFixed(1)]; };
  // The first place centred at the top, the others clockwise.
  const mid = (i) => i * seg;
  const arc = (i) => {
    const a0 = mid(i) - seg / 2 + gap / 2, a1 = mid(i) + seg / 2 - gap / 2;
    const [x0, y0] = pt(r2, a0), [x1, y1] = pt(r2, a1), [x2, y2] = pt(r1, a1), [x3, y3] = pt(r1, a0);
    return `M${x0} ${y0}A${r2} ${r2} 0 0 1 ${x1} ${y1}L${x2} ${y2}A${r1} ${r1} 0 0 0 ${x3} ${y3}Z`;
  };
  // A place's name and day outside the ring: above the top one, beside the
  // others, clear of the ring.
  const label = (i, name, sub, tone) => {
    const [x, y] = pt(r2 + 18, mid(i));
    const anchor = x > cx + 8 ? "start" : x < cx - 8 ? "end" : "middle";
    const y0 = anchor === "middle" ? y - 22 : y > cy ? y + 6 : y - 4;
    return s("text", { x, y: y0, "text-anchor": anchor, class: "fp-name" }, s("tspan", { x, dy: "0" }, name), sub ? s("tspan", { x, dy: "18", class: `fp-sub ${tone || ""}` }, sub) : null);
  };
  const parts = [], words = [];
  let n = 0;
  for (let i = 0; i < places; i++) {
    const a = list[i];
    if (a) {
      const nm = nameOf(S, a.address);
      const w = dayWord(S, a.address);
      const gone = o.removing && same(o.removing, a.address);
      const cls = gone ? "fp-remove" : w.tone === "ok" ? "fp-signed" : w.tone === "bad" ? "fp-bad" : "fp-from";
      const [ix, iy] = pt((r1 + r2) / 2, mid(i));
      parts.push(s("path", { d: arc(i), class: cls }), s("text", { x: ix, y: iy + 5, "text-anchor": "middle", class: `fp-ini${cls === "fp-signed" ? " signed" : gone ? " remove" : ""}` }, nm.named ? Array.from(nm.name)[0].toUpperCase() : String(i + 1)));
      words.push(label(i, nm.name, gone ? "Removed" : w.word, gone ? "bad" : w.tone === "ok" ? "ok" : w.tone === "bad" ? "bad" : "you"));
      if (!gone) n++;
    } else if (o.adding && i === list.length) {
      const [px, py] = pt((r1 + r2) / 2, mid(i));
      parts.push(s("path", { d: arc(i), class: "fp-new" }), s("path", { d: `M${px - 6} ${py}h12M${px} ${py - 6}v12`, class: "fp-plus" }));
      words.push(label(i, o.addName || "New identity", o.addWord || "Its own key", "you"));
      n++;
    } else {
      parts.push(s("path", { d: arc(i), class: "fp-free" }));
    }
  }
  const free = MAX_ACCOUNTS - list.length - (o.adding ? 1 : 0);
  if (free > 0) {
    const [x, y] = pt(r2 + 18, mid(MAX_ACCOUNTS - 1));
    words.push(s("text", { x, y, "text-anchor": "end", class: "fp-sub" }, `${free} empty`));
  }
  // o.centre: the day's words in the middle instead (All accounts):
  // {top, big, sub}. Past the most: "6 here", "1 over the most".
  const over = n > MAX_ACCOUNTS;
  const c = o.centre || { top: o.removing ? "Afterwards" : null, big: over ? tr`${n} here` : tr`${n} of ${MAX_ACCOUNTS}`, sub: over ? tr`${n - MAX_ACCOUNTS} over the most` : "identities here" };
  const centre = [c.top ? s("text", { x: cx, y: cy - 26, "text-anchor": "middle", class: "fp-sub" }, c.top) : null,
    s("text", { x: cx, y: cy + 10, "text-anchor": "middle", class: o.centre ? "fp-big fp-day" : "fp-big" }, c.big),
    c.sub ? s("text", { x: cx, y: cy + 34, "text-anchor": "middle", class: "fp-sub" }, c.sub) : null];
  const said = o.centre ? [c.big, c.sub].filter(Boolean).join(", ")
    : over ? tr`${n} identities on this computer, ${n - MAX_ACCOUNTS} over the most${o.removing ? ", after the removal" : ""}`
      : tr`${n} of ${MAX_ACCOUNTS} identities on this computer${o.adding ? ", with the new one" : ""}${o.removing ? " after the removal" : ""}`;
  return s("svg", { class: "fpring", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": said }, parts, words, centre);
}

// ---------------------------------------------------------------- All accounts
// Today for All accounts: their day in one headline, the five
// places, and a line per account with its TDH, key, day and last 7 days;
// pressing one shows it. The network's day is one line over the headline.
export function allToday(S, A) {
  const st = S.status;
  const O = machine(S);
  const n = st.today;
  const rows = accountsHere(S).map((a) => ({ a, nm: nameOf(S, a.address), w: dayWord(S, a.address), V: lens(S, a.address) }));
  const signed = rows.filter((r) => r.w.tone === "ok").length;
  const rest = rows.filter((r) => r.w.tone !== "ok");
  const lower = (t) => `${t.charAt(0).toLowerCase()}${t.slice(1)}`;
  const one = (r) => (r.w.word.startsWith("From ") ? `${r.nm.name} starts ${r.w.word.slice(5)}.` : `${r.nm.name}: ${lower(r.w.word)}.`);
  const lead = !rest.length ? `All ${rows.length} identities signed.` : signed ? `${signed === 1 ? "1 identity" : `${signed} identities`} signed.` : "No identity signed yet.";
  const h1 = [lead, ...(rest.length > 2 ? [`${rest.length} more haven't signed yet.`] : rest.map(one))].join(" ");
  const lede = !signed ? null : signed === 1 ? tr("Its signature counts toward the day's agreement.") : signed === 2 ? tr("Both signatures count toward the day's agreement.") : tr`All ${signed} signatures count toward the day's agreement.`;
  // The network's day, from the first account's view of it.
  let agreed = false;
  try { const d = derive(rows[0].V); const c = d.rec && (d.rec.certificate || null); agreed = !!(c && c.level === "STRONG"); } catch (_) { /* said as being signed */ }
  const bad = rest.find((r) => r.w.tone === "bad");
  const act = bad ? h("div.btns", btn(tr`See ${bad.nm.name}`, { cls: "btn-primary", arrow: true, on: () => { pick(bad.a.address); A.rerender(); } })) : h("p.nothing", icon("checkc", "g"), h("span", tr("Nothing to do.")));
  const later = rest.filter((r) => r.w.word.startsWith("From ")), tomorrow = later.length && later.every((r) => r.w.word === "From tomorrow");
  const fig = fivePlaces(S, { centre: { top: dayDate(n), big: tr`${signed} signed`, sub: later.length ? tr`${later.length} from ${tomorrow ? "tomorrow" : "a later day"}` : rest.length ? tr`${rest.length} not yet` : null } });
  const head = [tr("Identity"), "TDH", tr("Key"), tr("Today"), tr("Last 7 days")];
  const line = (r) => {
    const k = r.V.status.keys[0];
    const week = keyDaysOf(r.V, n);
    return h("button.arow3", { type: "button", onclick: () => { pick(r.a.address); A.rerender(); } },
      h("span.acell", avatar(r.nm), h("span.anm", h("b", r.nm.name), r.nm.named ? h("span.ad", short(r.a.address)) : null)),
      h("span.tnum", r.a.tdh != null ? fmt(r.a.tdh) : "–"),
      h("span", k ? keycode(k.key.pubkey) : tr("No key here")),
      h("span", { class: `ast ${r.w.tone}` }, dot(r.w.tone), r.w.word),
      h("span.week", week),
      h("span.go", icon("arrow", "")));
  };
  const card = h("div.card.acctcard",
    h("div.spread", h("span.label.m0", tr`Identities on ${O.this}`), h("span.cap", countWords(rows.length))),
    h("div.atable", h("div.ahead", head.map((x) => h("span", x)), h("span")), rows.map(line)),
    h("p.cap.mt12", tr`Everyone who uses ${O.this} sees these identities. Only each identity's own wallet can authorize its key.`));
  const main = h("main#main.anim", { tabindex: "-1" }, h("div.wrap",
    h("section.hero.act-first",
      h("div.htext",
        h("div.eyebrow.rise", { "data-answer": "" }, h("span.label", tr("Today"))),
        h("p.signedline.rise", { "data-answer": "" }, icon(agreed ? "checkc" : "ring", "g"), h("span", agreed ? tr`${dayDate(n)} is agreed.` : tr`${dayDate(n)} is being signed.`)),
        h("h1.display.rise.d1", { "data-answer": "" }, h1),
        lede ? h("p.lede.rise.d2", { "data-answer": "" }, lede) : null,
        h("div.rise.d3.hbody", h("div", { "data-answer": "" }, act), h("div.btns.mt16", btn(tr("See the certificate"), { href: "/certificate", arrow: true, cls: "btn-ghost" })))),
      h("figure.figure.hfig", fig, h("figcaption.cap", tr`Each part is one identity's key. ${O.This} runs up to ${MAX_ACCOUNTS}.`))),
    h("section.acctsec", card)));
  return { top: { on: "home" }, main, tab: "home", title: tr("Today") };
}
// An account's last 7 days, as its Today card draws them.
function keyDaysOf(V, n) {
  try { return quilt(keyDays(V, n - 6, n, true)); } catch (_) { return null; }
}

// ---------------------------------------------------------------- Keys
// Keys' card of the accounts here: each with its name, the one
// shown marked; the same-machine line (design note: kept on this computer,
// on by default); Add another account, or why not at five. Pressing one
// shows it. null with one account.
// How many accounts are here against the most for one computer: "3 of 5",
// or past it (set up by hand before 0.31.7) "6 here, 1 over the most".
export function countWords(n) {
  return n > MAX_ACCOUNTS ? tr`${n} here, ${n - MAX_ACCOUNTS} over the most` : tr`${n} of ${MAX_ACCOUNTS}`;
}
// The count beside a heading or the switch's Add row: "3 of 5"; past the
// most none, as the words under it start with "6 here, 1 over the most".
function headCount(n, tag = "span.acount") {
  return n > MAX_ACCOUNTS ? null : h(tag, countWords(n));
}
// Why no other account can be added, and how many to remove first: one at
// five, more past it, never one where two are needed. An
// account whose wallet hasn't signed yet holds its place too.
export function fullWords(n, where = "") {
  const remove = n - MAX_ACCOUNTS + 1;
  const first = n > MAX_ACCOUNTS ? `${countWords(n)} for one computer.` : `${MAX_ACCOUNTS} is the most for one computer.`;
  return tr`${first} To add one, remove ${remove === 1 ? "another" : `${remove} others`}${where}. An identity whose wallet hasn't signed yet holds its place too.`;
}

export function accountsCard(S, A) {
  const list = accountsHere(S);
  if (!list.length) return null;
  const O = machine(S);
  const p = picked(S);
  const others = list.length - 1;
  const full = list.length >= MAX_ACCOUNTS;
  const row = (a) => {
    const n = nameOf(S, a.address);
    const on = same(a.address, p);
    return h("li", { class: on ? "on" : null }, h("button.arow2", { type: "button", "aria-current": on ? "true" : null, onclick: () => { pick(a.address); A.rerender(); } },
      avatar(n), h("span.anm", h("b", n.name, on ? h("span.sel", " · shown") : null), n.named ? h("span.ad", short(a.address)) : null)));
  };
  return h("div.card.acctsmall.mt16",
    h("div.spread", h("span.label.m0", tr("Identities on this computer")), headCount(list.length, "span.cap")),
    h("ul.alist", list.map(row)),
    h("p.small.mt12", tr`${O.This} also signs for ${others} other ${others === 1 ? "identity" : "identities"}.`),
    full ? h("p.small", fullWords(list.length))
      : h("div.btns.mt12", btn(tr("Add another identity"), { href: "/keys/add-account", cls: "btn-sm btn-ghost", icon: "plus" })));
}

// Keys with one account: its one way in to adding another, and nothing
// else. null with two or more (the accounts card has
// it), or before this computer has a key.
export function addLink(S) {
  if (accountsHere(S).length || !(S && S.status && S.status.keys && S.status.keys.length)) return null;
  // Not before this computer's own account is authorized (no account yet).
  if (!S.status.account && !S.status.keys.some((k) => k.granted_for)) return null;
  if (!S.session || S.session.mode !== "node") return null;
  return h("p.small.mt16.addacct", h("a", { href: "/keys/add-account", "data-nav": "" }, tr("Add another identity "), icon("arrow", "g")));
}

const mainOf = (...kids) => h("main#main.anim", { tabindex: "-1" }, h("div.wrap", kids));
const head = (eyebrow, title, lede) => h("div.pagehead", h("div", { "data-answer": "" }, h("div.eyebrow1", eyebrow), h("h1.display.mt12", title), lede ? h("p.lede", lede) : null));

// Keys › Remove from this computer: this computer retires its
// keys for the account the page's address names (/keys/remove-account/0x…),
// never the one the switch or another tab picks meanwhile;
// nobody signs, the account and its other computers don't change. The keys
// it retires are the ones the page shows. null with one account, or for an
// address that isn't one of this computer's accounts.
export function removePage(S0, A, address) {
  const S = lens(S0, address);
  const f = S.family;
  if (!f) return null;
  const st = S.status;
  const O = machine(S);
  const a = st.accounts.find((x) => same(x.address, f.address));
  const ids = (a && a.keys) || [];
  const keys = st.keys.filter((k) => ids.some((id) => same(id, k.key.key_id)));
  const elsewhere = ((S.keys && S.keys.account_keys) || []).length;
  const signed = !!(st.day && st.day.signed);
  const when = signed ? tr`From ${dayDate(st.today + 1)}` : tr("From today");
  const busy = !!S.removing;
  const go = async () => {
    if (busy) return;
    S.removing = true;
    S.removeLeft = null;
    A.rerender();
    let done = 0;
    for (const k of keys) {
      const r = await A.control({ command: "retire_key", key_id: k.key.key_id }, null);
      if (!r) break;
      done++;
    }
    S.removing = false;
    // Some keys retired and not the others: said.
    if (done < keys.length) {
      const left = keys.length - done;
      S.removeLeft = done ? { address: f.address, text: `${done} of ${keys.length} keys retired. ${left === 1 ? "The other one is" : `The other ${left} are`} still on ${O.this}: press Remove from ${O.this} again.` } : null;
      return A.rerender();
    }
    pick(null);
    A.flash(tr`${O.This} no longer signs for ${f.name}.`);
    A.go("/keys");
  };
  const item = (ic, b, rest) => h("li", icon(ic, `g${ic === "checkc" ? " ok" : ""}`), h("span", h("b", b), ` ${rest}`));
  const main = h("div.card",
    h("span.label", keys.length === 1 ? tr("The key it retires") : tr("The keys it retires")),
    h("p.small", `${O.This}'s ${keys.length === 1 ? "key" : "keys"} for that identity, `, keys.map((k, i) => [i ? ", " : null, keycode(k.key.pubkey)]), `. ${O.This} never signs with ${keys.length === 1 ? "it" : "them"} again.`),
    h("hr.rule"),
    h("span.label", tr("What happens")),
    h("ul.list.tight",
      item("info", tr`${when} ${O.this} stops signing for ${short(f.address)}.`, elsewhere ? tr`Its ${elsewhere === 1 ? "other computer keeps" : `${elsewhere} other computers keep`} signing for it.` : tr("No other computer signs for it, so the identity stops counting toward each day's agreement.")),
      // Never read as revoking it: the authorization is the wallet's to
      // change (review, 0.31.7).
      item("info", tr("The identity's authorization on the chain doesn't change."), tr`It still lists ${keys.length === 1 ? "this key" : "these keys"} until the identity's wallet changes it, with Stop in Keys.`),
      item("checkc", tr("The identity, its TDH, NFTs and wallets don't change."), tr("Signatures already made stay in the record.")),
      item("checkc", tr("It can come back."), tr`Add it again later: ${O.this} makes a new key, and the identity's wallet authorizes it.`)),
    h("div.btns.mt16", btn(busy ? tr("Removing…") : tr("Remove from this computer"), { cls: "btn-danger", on: go, disabled: busy }), h("a.btn.btn-quiet", { href: "/keys", "data-nav": "" }, tr("Keep it"))),
    S.removeLeft && same(S.removeLeft.address, f.address) ? h("p.small.bad.mt8", { role: "alert" }, S.removeLeft.text) : null);
  // The five places: in the aside on a desk; on a phone first, above the
  // fold, as the add page does.
  const places = () => fivePlaces(S, { removing: f.address });
  const side = h("div.card.fpdesk", h("span.label", O.This), places());
  const out = mainOf(head(h("span.label", tr("Keys")), tr`Remove ${f.name} from ${O.this}.`, tr`${O.This} retires that identity's ${keys.length === 1 ? "key" : "keys"}. Nobody needs to sign.`),
    h("section.split.keyssplit", h("div", h("div.fpphone.mb16", { "aria-hidden": "true" }, places()), main), h("aside", side)));
  return { top: { on: "keys" }, main: out, tab: "keys", title: tr("Remove an identity") };
}

// ---------------------------------------------------------------- Add another account
// The add page's own parts, on the wallet's page: what sharing a
// computer means, and the name the
// account goes by here, kept once its wallet has signed (grant.js
// submitSigned keepName).
export function addHead(S, plan) {
  const O = machine(S);
  const item = (ic, b, rest) => h("li", icon(ic, "g"), h("span", h("b", b), ` ${rest}`));
  const inp = h("input.input", { type: "text", id: "acctname", maxlength: "40", autocomplete: "off", spellcheck: "false", placeholder: tr("For example Sam"), value: plan.name || "" });
  inp.addEventListener("input", () => { plan.name = inp.value; });
  return [h("div.card.sharecard2.mb16", h("span.label", tr`Sharing ${O.this}`),
    h("ul.list.tight",
      item("eye", tr("Anyone using this computer sees each identity's"), "address, TDH, signing record and history. All of it is public on the network anyway."),
      item("lock", tr("Validator keys can't move anything or authorize keys."), tr("Authorizing a key needs the identity's own wallet.")),
      item("wallet", tr("A 6529 wallet that signs with this computer's passkey can spend up to its daily limit from here, or all of it while its rules aren't set up."),
        tr("Each identity's wallets show only under that identity, but anyone using this computer can pick any identity.")),
      item("key", tr("Whoever can use this computer controls all its keys."), tr("They can stop signing or retire a key, and a key they copy to another computer gets its identity excluded.")))),
  h("div.namefield.mb16", h("label.field", { for: "acctname" }, h("span", tr("A name for it, shown only here"))), inp)];
}

// Keeps the name typed on the add page for the account its wallet signed
// for, and shows that account. Best effort: a name not kept is the address.
export async function keepName(S, plan, address, post) {
  const name = String((plan && plan.name) || "").trim().slice(0, 40);
  pick(address);
  if (!name || !post) return;
  try {
    const r = await post("/api/v1/ui", { account_name: { address, name } });
    if (S.session && r && r.account_names) S.session.account_names = r.account_names;
    else if (S.session) S.session.account_names = { ...(S.session.account_names || {}), [String(address).toLowerCase()]: name };
  } catch (_) { /* the address stands for it */ }
}

// The account the add page signed for, in one line: its
// address, its TDH and the new key, so a wrong wallet is easy to spot.
export function addedLine(acct, pubkey, address) {
  const tdh = acct && acct.tdh != null ? `${fmt(acct.tdh)} TDH` : null;
  return h("p.acctline", h("span.mono", short(address)), tdh ? h("span", tdh) : null, pubkey ? h("span", tr("Key "), keycode(pubkey)) : null);
}

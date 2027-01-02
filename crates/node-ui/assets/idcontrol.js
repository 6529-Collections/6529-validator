import { displayHandle } from "./chain.js";
import { tr } from "./language.js";
// The identity page's Control and safety (section 7): who can act for the
// identity and for what, merges, the devices that sign for each wallet
// and how a lost one is replaced, and groups.
//
// Who sees what: anyone sees whether the identity was merged, the groups
// it is in, and the proxy TDH it granted and holds, as 6529.io shows
// them; only you, on your own identity, see the rest: the delegations
// you gave and the ones that name your wallets, your managers, your
// signing rules, each wallet's devices, whether it has a recovery code
// or backup key, and how many recovery contacts it has, never who they
// are. Nothing of those is read for anyone else.
//
// On your own identity the old Identity page's parts come back as they
// were, from their own files: the signing rules with their actions and
// waiting changes (rules.js rulesSection), the managers (idextras.js
// extrasSection) and proxy TDH (ptdh.js `lentSection`). Their forms stay on
// their own screens. Without the page's state (ctx.S) this section draws
// its own short words for them.

import { h, icon, fmt, getJson, opsOpen, whenHere, dayDate } from "./lib.js";
import { ID_API, useCaseName, collectionName, expiryWords, hasNoExpiry, dayWords, short, delegationRows, MERGE_PATH, MERGE_STEP_PATH } from "./identity.js";
import { managersOf, isManagerRecord, appointmentCounts, isWalletHolder, holderAddress, extrasSection, rulesState, MANAGER_PATH, REFUSE_PATH, EXTRAS_OP } from "./idextras.js";
import { rulesSection, identityRules, asked, rulesNone, RULES_HOW, rulesFirst, rulesCoverWords, coverText, RULES_STOLEN, ID_RULES_UNREAD } from "./rules.js";
import { rolesOf, waitsAt, pastItsDate } from "./wallet-rules.js";
import { autoApproveRows } from "./wallet-words.js";
import { lentSection, LEND_PATH, PTDH_OP } from "./ptdh.js";
import { nodeNow } from "./send.js";
import { accountHref } from "./explorer.js";

export const SECTION = { id: "control", title: "Control and safety" };

export const DELEG_ADD_PATH = "/identity/delegations/add";
export const RULES_PATH = "/identity/rules";
export const DEVICES_PATH = "/wallet/devices";
// The merge's own words, as Identity said them beside its button.
export const MERGE_WORDS = "Bring another identity of yours into this one, or this one into it. Every wallet in both identities has to sign. A merge can't be undone.";
// What a manager may do, as Identity's note said it; "Cancel ends it at
// once." only where each manager has its Cancel.
export const MANAGER_WORDS = "A manager can set delegations such as minting and airdrops. It can never give all rights, choose your primary wallet or name another manager.";
// The note under proxy TDH (ptdh.js's, in its renamed words).
export const PROXY_NOTE = "All proxy TDH has an end date, at most a year ahead, and either side can end it at any time.";
export const IMPORTED_WORDS = "Imported from the old Ethereum delegation list";
export const AUTO_WORDS = "Payments always ask.";
const HEAD = "?at=head";

const lc = (x) => String(x == null ? "" : x).toLowerCase();
const isWallet = (a) => /^0x[0-9a-f]{40}$/.test(lc(a));
const isId = (a) => /^0x[0-9a-f]{64}$/.test(lc(a));
const idOf = (ctx) => { const i = ctx && ctx.identity; return i && typeof i === "object" && i.data && typeof i.data === "object" ? i.data : i || {}; };
const principalOf = (ctx) => lc((ctx && ctx.principalId) || idOf(ctx).principalId);
const walletsOf = (ctx) => [...new Set((idOf(ctx).wallets || []).map(lc).filter(isWallet))];
const nowMs = (ctx) => { const n = Number(ctx && ctx.now); return !(n > 0) ? Date.now() : n < 1e12 ? n * 1000 : n; };
// A read's answer: its data, "gone" for a 404 (none on the chain),
// "failed" for any other error, undefined while it is read.
function answerOf(v) {
  if (v === undefined) return undefined;
  if (v && typeof v === "object" && !Array.isArray(v) && v.error !== undefined) {
    const e = v.error, st = Number(v.status || (e && e.status));
    return st === 404 || /\b404\b|not.?found|no_rules/i.test(String((e && (e.code || e.message)) || e)) ? "gone" : "failed";
  }
  if (v === null) return "gone";
  return v && typeof v === "object" && "data" in v ? v.data : v;
}
const coming = (label) => h("div.idp-coming", h("span", label), h("span.idp-tag", tr("Coming")));
const link = (href, words) => h("a.idm-more", { href, "data-nav": "" }, words, icon("arrow", "g"));
const count = (n, one, many) => `${fmt(n)} ${n === 1 ? one : many}`;
const failedLine = (what) => h("p.cap", tr`This validator didn't answer for ${what}. Try again in a minute.`);

// ---------------------------------------------------------------- the reads
// Your own identity's, and for anyone's only its proxy TDH, granted and
// held. A second round names the people in them: the identity of each
// delegate wallet, and each identity that granted or holds proxy TDH, by
// handle where it has one.
const ptdhReads = (p, ws) => [
  { key: "lent", url: `${ID_API}/ptdh/grants/by-grantor/${p}${HEAD}&limit=500` },
  ...[p, ...ws].map((a) => ({ key: `held:${a}`, url: `${ID_API}/ptdh/grants/by-grantee/${a}${HEAD}&limit=500` })),
];
export function reads(ctx, data = {}) {
  const p = principalOf(ctx);
  if (!isId(p)) return [];
  const ws = walletsOf(ctx);
  if (!(ctx && ctx.mine)) {
    const ids = new Set();
    for (const g of ptdhList(answerOf(data.lent))) if (g.grantee && g.grantee.kind === "identity" && isId(g.grantee.principalId || g.grantee.id)) ids.add(lc(g.grantee.principalId || g.grantee.id));
    for (const a of [p, ...ws]) for (const g of ptdhList(answerOf(data[`held:${a}`]))) if (isId(g.grantor)) ids.add(lc(g.grantor));
    ids.delete(lc(p));
    return [...ptdhReads(p, ws), ...[...ids].map((x) => ({ key: `who:${x}`, url: `${ID_API}/identities/${x}${HEAD}` })), ...groupReads(p, data)];
  }
  const first = [
    { key: `given:${p}`, url: `${ID_API}/delegations/by-holder/${p}${HEAD}` },
    ...ws.map((w) => ({ key: `given:${w}`, url: `${ID_API}/delegations/by-holder/${w}${HEAD}` })),
    ...ws.map((w) => ({ key: `named:${w}`, url: `${ID_API}/delegations/by-delegate/${w}${HEAD}&limit=500` })),
    { key: "policy", url: `${ID_API}/policy/${p}${HEAD}` },
    ...ws.map((w) => ({ key: `rules:${w}`, url: `${ID_API}/wallets/${w}${HEAD}` })),
    { key: "keys", url: `${ID_API}/identities/${p}/keys${HEAD}` },
    ...ptdhReads(p, ws),
  ];
  const delegates = new Set(), ids = new Set();
  for (const k of [`given:${p}`, ...ws.map((w) => `given:${w}`)]) {
    const v = answerOf(data[k]);
    for (const r of Array.isArray(v) ? v : []) if (isWallet(r.delegate)) delegates.add(lc(r.delegate));
  }
  const lent = answerOf(data.lent);
  for (const g of Array.isArray(lent) ? lent : []) if (g && g.grantee && g.grantee.kind === "identity" && isId(g.grantee.principalId || g.grantee.id)) ids.add(lc(g.grantee.principalId || g.grantee.id));
  return [...first,
    ...[...delegates].map((a) => ({ key: `who:${a}`, url: `${ID_API}/identities/by-wallet/${a}${HEAD}` })),
    ...[...ids].map((x) => ({ key: `who:${x}`, url: `${ID_API}/identities/${x}${HEAD}` })),
    ...groupReads(p, data)];
}

// ---------------------------------------------------------------- groups
// The groups the identity is in, anyone's (GET identities/{p}/groups,
// chain-api api_mode/waves.rs identity_groups). No record is keyed by
// member, so the chain walks every group, GROUP_PAGE a page, and tests each
// for the identity: a page can hold none while more remain. The page reads
// up to GROUP_PAGES pages, one a round of its reads (idpage.js
// sectionData), each from the one before's `next`.
export const GROUP_PAGE = 500;
export const GROUP_PAGES = 4;
// a page's `next`: the last group it walked
const GROUP_CURSOR = /^0x[0-9a-f]{64}$/;
const groupUrl = (p, after) => `${ID_API}/identities/${p}/groups${HEAD}${after ? `&after=${after}` : ""}`;
const nextOf = (a) => (a && typeof a === "object" && !Array.isArray(a) && a.error === undefined && GROUP_CURSOR.test(lc(a.next)) ? lc(a.next) : null);
function groupReads(p, data = {}) {
  const out = [];
  let after = null;
  for (let i = 0; i < GROUP_PAGES; i++) {
    out.push({ key: `groups${i}`, url: groupUrl(p, after), every: 600_000 });
    after = nextOf(data[`groups${i}`]);
    if (!after) break;
  }
  return out;
}
// { rows, more } once every page read answered: the groups it is in, and
// `more` when groups remain past the pages read; "gone" from a node
// without the route (404); "failed"; undefined while read.
export function groupsOf(data = {}) {
  const rows = [];
  for (let i = 0; i < GROUP_PAGES; i++) {
    const a = data[`groups${i}`];
    const v = answerOf(a);
    if (v === undefined) return undefined;
    if (v === "gone" || v === "failed") return v;
    if (!v || typeof v !== "object" || !Array.isArray(v.groups)) return "failed";
    for (const g of v.groups) if (g && g.member !== false && isId(g.groupId)) rows.push(g);
    if (!nextOf(a)) return { rows, more: false };
  }
  return { rows, more: true };
}
// A group by the 6529.io group it was imported from, "Group 3fa85f64" (the
// chain holds no group name), else by its id on the chain.
export function groupName(g) {
  const u = lc(g && g.legacyId);
  return /^[0-9a-f]{8}-[0-9a-f]{4}-/.test(u) ? `Group ${u.slice(0, 8)}` : `Group ${short(lc(g && g.groupId))}`;
}
// How the identity is in it: it meets the group's rules, or the group's
// list names it (the chain's `how`, criteria or include).
export const GROUP_HOW = { criteria: "meets its rules", include: "on its list" };
// The groups shown before the rest fold away.
export const GROUPS_SHOWN = 8;
function groups(ctx, data) {
  const G = groupsOf(data);
  const you = !!(ctx && ctx.mine);
  const row = (g) => h("li", h("span.idm-gname", groupName(g)), GROUP_HOW[g.how] ? [" · ", h("span.idm-ghow", GROUP_HOW[g.how])] : null);
  // where groups remain past the pages read, the count says it is of the
  // first ones only, as the line for none does
  const among = G && G.more ? ` among the first ${fmt(GROUP_PAGE * GROUP_PAGES)} on the chain` : "";
  const body = G === undefined ? h("p.cap", tr("Reading…"))
    : G === "gone" ? coming(tr("The groups it is in"))
      : G === "failed" ? failedLine("its groups")
        : !G.rows.length ? h("p.small.m0", tr`${you ? tr("Your identity is") : tr("This identity is")} in no group${among}.`)
          : [h("p.idm-count", `${count(G.rows.length, "group", "groups")}${among}`),
            h("ul.idm-list.idm-groups", G.rows.slice(0, GROUPS_SHOWN).map(row)),
            G.rows.length > GROUPS_SHOWN ? h("details.idm-gmore", { "data-key": "idm-groups" }, h("summary", tr`The other ${G.rows.length - GROUPS_SHOWN}`), h("ul.idm-list.idm-groups", G.rows.slice(GROUPS_SHOWN).map(row))) : null];
  return h("div.idm-block.idm-groupsb", h("h3.idm-sub", tr("Groups")), body);
}
// A wallet's or an identity's handle, where the second round read one.
const handleIn = (data, a) => { const v = answerOf((data || {})[`who:${lc(a)}`]); return v && typeof v === "object" && typeof v.handle === "string" && v.handle ? displayHandle(v.handle) : null; };

// ---------------------------------------------------------------- the old parts, on your own identity
// The page's state, where the old parts can draw from it.
const own = (ctx) => (ctx && ctx.mine && ctx.S && ctx.A && ctx.S.idv && ctx.S.idv.mine ? ctx : null);
// A screen opened with its row chosen, as Identity's own buttons did.
const chooser = (ctx) => (path, target) => {
  const S = ctx.S;
  const F = S.idf || (S.idf = { wallet: null, account: null, phase: "idle", msg: null, req: 0, form: {}, target: null, hold: null, ask: {} });
  Object.assign(F, { target, msg: null, phase: "idle", draft: null, form: {} });
  ctx.A.go(path);
};
// A read as Identity's helpers take it: { status, body }.
const answerVia = (path) => getJson(path).then((body) => ({ status: 200, body }), (e) => ({ status: (e && e.status) || 0, body: null }));
// What extrasSection and `lentSection` ask of the page (identity.js
// extrasHelpers, ptdhHelpers): names, dates, small reads.
function helpers(ctx, data) {
  const { S, A } = ctx;
  // an identity the section already read (its second round), else asked
  const known = (k) => { const v = answerOf((data || {})[`who:${lc(k)}`]); return v && typeof v === "object" ? v : null; };
  const lookup = (t) => (t && t.kind === "id" && isId(t.key)
    ? known(t.key) || asked(S, A, `idm:id:${lc(t.key)}`, () => getJson(`${ID_API}/identities/${lc(t.key)}${HEAD}`).then((v) => (v && v.data) || null, () => null), 300000) : null);
  const ownRules = () => { const R = identityRules(S); return R === undefined ? "reading" : rulesState(R || null); };
  return {
    ID_API, short, collectionName, useCaseName, expiryWords, whenHere, nodeNow, lookup, answerOf: answerVia,
    asked: (key, load, ttl) => asked(S, A, key, load, ttl),
    // a manager can't act for a holder with signing rules: this identity's, as Identity reads them
    holderRules: (r) => (!isWalletHolder(r) && lc(r.holder) === lc(S.idv.mine.principalId) ? ownRules() : "none"),
  };
}

// ---------------------------------------------------------------- who can act for you
// Several lists of delegation records, each once: { rows, failed, reading }.
function records(data, keys) {
  const out = { rows: [], failed: 0, reading: 0 }, seen = new Set();
  for (const k of keys) {
    const v = answerOf((data || {})[k]);
    if (v === undefined) { out.reading++; continue; }
    if (v === "failed") { out.failed++; continue; }
    for (const r of Array.isArray(v) ? v : []) {
      const id = [r.scope, lc(r.holder), lc(r.collection), lc(r.delegate), r.useCase, r.allTokens, lc(r.tokenId)].join("|");
      if (!seen.has(id)) { seen.add(id); out.rows.push(r); }
    }
  }
  return out;
}
const bySet = (a, b) => (Number(b.setHeight) || 0) - (Number(a.setHeight) || 0);
// The delegations you gave that are in force, managers apart, newest first.
export const givenRows = (rows) => rows.filter((r) => !r.expired && !isManagerRecord(r)).sort(bySet);
// The ones that ended, newest first, under their own heading.
export const endedRows = (rows) => rows.filter((r) => r.expired && !isManagerRecord(r)).sort(bySet);
// A delegation's collection, with its token when it names one (identity.js
// collectionWords).
const tokenText = (t) => { try { return BigInt(String(t)).toString(); } catch (_) { return short(t); } };
export const collectionWords = (r) => `${collectionName(r.collection)}${r.allTokens === true || r.allTokens === 1 ? "" : `, token ${tokenText(r.tokenId)}`}`;
const importedTag = () => h("span.tag.idimp", { title: IMPORTED_WORDS }, tr("Imported"), h("span.vh", tr(" from the old Ethereum delegation list")));
const coversWords = (r) => (isWalletHolder(r) ? [tr("Only "), h("span.mono", short(holderAddress(r)))] : tr("Every wallet"));
const coversText = (r) => (isWalletHolder(r) ? tr`Only ${short(holderAddress(r))}` : tr("Every wallet"));
// The delegate: its identity's handle where the node has one, else its short address.
const delegateName = (data, r) => { const n = handleIn(data, r.delegate); return n ? h("span", { title: lc(r.delegate) }, n) : h("span.mono", short(r.delegate)); };
const untilWords = (r) => (r.expired || hasNoExpiry(r) ? expiryWords(r) : tr`Until ${expiryWords(r)}`);

// Identity's Delegations as they were: at full width one table (Use,
// Collection, Delegate, Until, Covers, the Imported tag, Revoke on each),
// the ended ones under their own heading; on a phone, stacked rows.
function delegationsTable(ctx, data, live, ended) {
  const can = typeof (ctx && ctx.revokeDelegation) === "function";
  const revoke = (r) => (can ? h("button.idwact.quiet.idrevoke", { type: "button", "aria-label": tr`Revoke ${useCaseName(r.useCase)} to ${short(r.delegate)}`, onclick: () => ctx.revokeDelegation(r) }, tr("Revoke")) : null);
  const use = (r) => [h("b", useCaseName(r.useCase)), r.source === "imported" ? [" ", importedTag()] : null];
  const row = (r, act) => h(act ? "tr" : "tr.ended", h("td", use(r)), h("td", collectionWords(r)), h("td", delegateName(data, r)),
    h("td.nowrap", expiryWords(r)), h("td", coversWords(r)), h("td.idact", act ? revoke(r) : null));
  const item = (r, act) => h(act ? "li.iddi" : "li.iddi.ended", h("div.iddtop", h("span", use(r)), act ? revoke(r) : null),
    h("div.iddto", delegateName(data, r)),
    h("div.iddmeta", [collectionWords(r), untilWords(r), coversText(r)].map((x, i) => [i ? " · " : "", h("span.nowrap", x)])));
  const table = h("table.table.idtable.iddeleg",
    h("thead", h("tr", h("th", tr("Use")), h("th", tr("Collection")), h("th", tr("Delegate")), h("th", tr("Until")), h("th", tr("Covers")), h("th.idact", h("span.vh", tr("Revoke"))))),
    live.length ? h("tbody", live.map((r) => row(r, true))) : h("tbody", h("tr", h("td", { colspan: "6" }, h("span.cap", tr("None in force."))))),
    ended.length ? h("tbody.idendedgroup", h("tr.idgroup", h("th", { colspan: "6", scope: "colgroup" }, tr("Ended"))), ended.map((r) => row(r, false))) : null);
  const list = h("div.iddlist", h("ul", live.map((r) => item(r, true))), ended.length ? [h("h3.idgrouph", tr("Ended")), h("ul", ended.map((r) => item(r, false)))] : null);
  return h("div.idm-deleg", h("div.idwideonly", table), h("div.idnarrowonly", list));
}

function actFor(ctx, data) {
  const p = principalOf(ctx), ws = walletsOf(ctx), now = nowMs(ctx);
  const given = records(data, [`given:${p}`, ...ws.map((w) => `given:${w}`)]);
  const live = givenRows(given.rows), ended = endedRows(given.rows);
  const old = own(ctx);
  const can = !old || ctx.can !== false;
  // the managers, the holders you manage and the delegations naming you:
  // Identity's own part where the chain runs them, else a short account
  // the managers and the holders you manage; the delegations that name
  // you have their own block, so Identity's part gets only the manager
  // records its wallets hold as delegate
  const managersOnly = (S) => ({ ...S, idv: { ...S.idv, xd: Object.fromEntries(Object.entries(S.idv.xd || {}).map(([w, rows]) => [w, Array.isArray(rows) ? rows.filter((r) => Number(r.useCase) === 998) : rows])) } });
  const extras = old && opsOpen(old.S, EXTRAS_OP)
    ? h("div.idm-old", extrasSection(managersOnly(old.S), old.S.idv.mine, can, helpers(old, data), delegationRows(old.S.idv), chooser(old)))
    : managersShort(ctx, data, given, now);
  const proxy = old && opsOpen(old.S, PTDH_OP)
    ? h("div.idm-old", lentSection(old.S, old.A, old.S.idv.mine, can, helpers(old, data), chooser(old)))
    : proxyShort(ctx, data);
  return h("div#idp-proxy.idm-block.idm-act-for.idm-wide",
    h("h3.idm-sub", tr("Who can act for you")),
    h("div.idm-group", h("span.idm-label", tr("Delegations")),
      given.failed && !given.rows.length ? failedLine("your delegations")
        : given.reading && !given.rows.length ? h("p.loading", tr("Reading your delegations…"))
          : live.length || ended.length ? delegationsTable(ctx, data, live, ended)
            : h("p.small.m0", tr("No delegations.")),
      can ? link(DELEG_ADD_PATH, tr("Add a delegation")) : null),
    namingYou(ctx, data, old), extras, proxy);
}
// The delegations that name your wallets, each with Refuse where the page
// can open that screen with the row chosen.
function namingYou(ctx, data, old) {
  const named = records(data, walletsOf(ctx).map((w) => `named:${w}`));
  const naming = named.rows.filter((r) => !r.expired && !isManagerRecord(r));
  const go = old && old.can !== false ? chooser(old) : null;
  const from = (r) => (isWalletHolder(r) ? short(holderAddress(r)) : "an identity");
  return h("div.idm-group.idm-naming", h("span.idm-label", tr("Delegations that name you")),
    named.failed && !naming.length ? failedLine("delegations that name you")
      : named.reading && !naming.length ? h("p.loading", tr("Reading delegations that name you…"))
        : naming.length ? h("ul.idm-list", naming.map((r) => h("li", tr`${useCaseName(r.useCase)} · ${collectionWords(r)} · from ${from(r)} · to your wallet ${short(r.delegate)}`,
          go ? [" ", h("button.idm-act.linkbtn", { type: "button", "aria-label": tr`Refuse ${useCaseName(r.useCase)} from ${from(r)}`, onclick: () => go(REFUSE_PATH, { refuse: r }) }, tr("Refuse"))] : null)))
          : h("p.small.m0", tr("None.")),
    naming.length && !go ? link(REFUSE_PATH, tr("Refuse one")) : null);
}
// Managers and the delegations that name you, in short, where the page's
// own part can't be drawn.
function managersShort(ctx, data, given, now) {
  const ws = walletsOf(ctx);
  const named = records(data, ws.map((w) => `named:${w}`));
  const managers = managersOf(given.rows, now).filter((m) => m.counts || m.source === "imported");
  const managing = named.rows.filter((r) => appointmentCounts(r, now));
  const can = typeof (ctx && ctx.revokeDelegation) === "function";
  const pol = answerOf((data || {}).policy);
  const ruled = !!(pol && typeof pol === "object" && (pol.policy || pol.pending));
  const off = (m) => (m.source === "imported" ? "Brought over from the old Ethereum delegation list. It can't act until you set it again." : ruled && !isWalletHolder(m) ? "Can't act while your signing rules are on." : null);
  const managerRow = (m) => h("li.idm-mrow", h("span", `${handleIn(data, m.delegate) || short(m.delegate)} · ${collectionName(m.collection)} · ${untilWords(m)} · ${coversText(m)}`),
    can ? [" ", h("button.idm-act.linkbtn", { type: "button", "aria-label": tr`Cancel the manager ${handleIn(data, m.delegate) || short(m.delegate)}`, onclick: () => ctx.revokeDelegation(m) }, tr("Cancel manager"))] : null,
    off(m) ? h("span.cap.idm-note", off(m)) : null);
  return [
    h("div.idm-group", h("span.idm-label", tr("Delegation managers")),
      managers.length ? h("ul.idm-list", managers.map(managerRow)) : h("p.small.m0", tr("No managers.")),
      managing.length ? h("p.small.m0", tr`You manage delegations for ${count(managing.length, "holder", "holders")}.`) : null,
      h("p.cap", can && managers.length ? tr`${MANAGER_WORDS} Cancel manager ends it at once.` : MANAGER_WORDS),
      link(MANAGER_PATH, tr("Appoint a manager"))),
  ];
}
// The proxy TDH given to the identity or to any of its wallets, each once:
// the rows, "gone" where none of the reads answered (the chain doesn't
// run proxy TDH), "failed" where none could be read, undefined while read.
function heldLoans(ctx, data) {
  const seen = new Set(), rows = [];
  let answered = 0, failed = 0, reading = 0;
  for (const a of [principalOf(ctx), ...walletsOf(ctx)]) {
    const v = answerOf((data || {})[`held:${a}`]);
    if (v === undefined) reading++;
    else if (v === "failed") failed++;
    else if (v !== "gone") { answered++; for (const g of Array.isArray(v) ? v : []) if (g && !seen.has(lc(g.grantId))) { seen.add(lc(g.grantId)); rows.push(g); } }
  }
  // known only once every read answered: none still read, none failed
  return reading ? undefined : failed ? "failed" : answered ? rows : "gone";
}
// Proxy TDH both ways, in short: shown while the chain runs it (its reads
// answer); left out where it doesn't.
function proxyShort(ctx, data) {
  const gave = answerOf((data || {}).lent), got = heldLoans(ctx, data);
  if ((gave === "gone" || gave === undefined) && (got === "gone" || got === undefined)) return null;
  const live = (v) => (Array.isArray(v) ? v.filter((g) => g && g.status !== "ended") : null);
  const a = live(gave), b = live(got);
  const who = (x) => (!x ? "" : x.kind === "identity" ? handleIn(data, x.principalId || x.id) || `identity ${short(x.principalId || x.id)}` : `wallet ${short(x.wallet || x.address || x.id)}`);
  const tdh = (g) => `${fmt(Number(g.amount) || 0)} TDH`;
  const until = (g) => (Number.isInteger(Number(g.endDay)) && g.endDay != null ? `, until ${dayDate(Number(g.endDay), true)}` : "");
  const line = (list, what, side) => (list === null ? null : h("li", list.length ? `${what}: ${list.map((g) => `${tdh(g)} ${side === "to" ? "to" : "from"} ${who(side === "to" ? g.grantee : g.grantor && typeof g.grantor === "object" ? g.grantor : { kind: "identity", id: g.grantor })}${until(g)}`).join("; ")}` : `${what}: none`));
  return h("div.idm-group", h("span.idm-label", tr("Proxy TDH")),
    gave === "failed" && got === "failed" ? failedLine("proxy TDH") : h("ul.idm-list", line(a, "Proxy TDH you granted", "to"), line(b, "Proxy TDH you hold", "from")),
    h("p.cap", PROXY_NOTE),
    link(LEND_PATH, tr("Grant proxy TDH")));
}

// Another identity's proxy TDH, read only, in 6529.io's words: what it
// granted and to whom, what it holds and from whom, each with its end day.
// Ended grants aren't listed. Nothing where the node serves no proxy TDH.
const ptdhList = (v) => (Array.isArray(v) ? v.filter((g) => g && typeof g === "object") : []);
export function proxyOther(ctx, data) {
  const gave = answerOf((data || {}).lent), got = heldLoans(ctx, data);
  if ((gave === "gone" || gave === undefined) && (got === "gone" || got === undefined)) return null;
  const I = idOf(ctx), p = principalOf(ctx);
  const name = I && typeof I.handle === "string" && I.handle ? displayHandle(I.handle) : "this identity";
  const live = (v) => (Array.isArray(v) ? v.filter((g) => g && g.status !== "ended") : null);
  const who = (x) => (!x ? "" : x.kind === "identity" || x.kind === undefined ? (lc(x.principalId || x.id) === lc(p) ? name : handleIn(data, x.principalId || x.id) || `identity ${short(x.principalId || x.id)}`) : `wallet ${short(x.wallet || x.address || x.id)}`);
  const tdh = (g) => `${fmt(Number(g.amount) || 0)} TDH`;
  const until = (g) => (g.endDay != null && Number.isInteger(Number(g.endDay)) ? `, until ${dayDate(Number(g.endDay), true)}` : "");
  // a side the chain has none of (a 404) reads as None, like an empty list
  const row = (list, head, side, state) => h("div.idm-group", h("span.idm-label", head),
    state === "failed" ? failedLine("proxy TDH")
      : state === undefined ? h("p.loading", tr("Reading proxy TDH…"))
        : list && list.length ? h("ul.idm-list", list.map((g) => h("li", `${tdh(g)} ${side === "to" ? "to" : "from"} ${who(side === "to" ? g.grantee : g.grantor && typeof g.grantor === "object" ? g.grantor : { kind: "identity", id: g.grantor })}${until(g)}`)))
          : h("p.small.m0", tr("None.")));
  return h("div#idp-proxy.idm-block.idm-proxy",
    row(live(gave), tr`Proxy TDH ${name} granted`, "to", gave),
    row(live(got), tr`Proxy TDH ${name} holds`, "from", got),
    h("p.cap", PROXY_NOTE));
}

// ---------------------------------------------------------------- merges
// Anyone's: whether it was merged into another identity, or another is
// being merged into it. What the node doesn't serve yet, as one row.
function merges(ctx) {
  const I = idOf(ctx), you = !!(ctx && ctx.mine);
  const into = isId(I.mergedInto) ? lc(I.mergedInto) : null;
  const running = I.merge && typeof I.merge === "object";
  return h("div.idm-block.idm-merges",
    h("h3.idm-sub", tr("Merged identities")),
    into ? h("p.small.m0", tr("This identity was merged into another one. "), h("a", { href: accountHref(into), "data-nav": "" }, tr("Its page on Chain")))
      : running ? [h("p.small.m0", tr("A merge into this identity has started. Some of its steps are still to run.")), you ? link(MERGE_STEP_PATH, tr("Finish the merge")) : null]
        : h("p.small.m0", tr("No merge under way.")),
    you && !into && !running ? [h("p.cap", MERGE_WORDS), link(MERGE_PATH, tr("Merge two identities"))] : null,
    coming(tr("Identities merged into this one")));
}

// ---------------------------------------------------------------- devices and recovery
// One wallet's protection from its rules (GET wallets/{a}): how many
// devices sign every day, whether a recovery code or backup key can
// replace a lost one, how many recovery contacts (never who), a recovery
// under way, a lock. The chain can't tell a recovery code from a backup
// security key, so both are named.
export function walletSafety(v, now) {
  if (v === undefined) return { state: "reading" };
  if (v === "failed") return { state: "failed" };
  if (v === "gone" || !v || !v.policy) return { state: "none" };
  let roles;
  try { roles = rolesOf(v.policy); } catch (_) { return { state: "unknown" }; }
  const p = v.pending;
  const lock = v.lock && v.lock.live !== false ? v.lock : null;
  return {
    state: "ruled",
    devices: roles.everyday.length,
    backup: roles.backup.length > 0,
    contacts: roles.helper.length,
    recovery: p && p.kind === "recovery" && waitsAt(p, now) ? Number(p.appliesAtMs) : null,
    // past its date, still waiting for the network's check of the wallets
    // that signed it: its words name no date
    recoveryDue: !!p && p.kind === "recovery" && pastItsDate(p, now),
    locked: !!lock,
  };
}
function walletRow(w, s) {
  const name = h("span.mono", short(w));
  if (s.state === "reading") return h("li.idm-wrow", name, h("span.loading", tr("Reading…")));
  if (s.state === "failed") return h("li.idm-wrow", name, h("span.cap", tr("Not read. Try again in a minute.")));
  if (s.state === "unknown") return h("li.idm-wrow", name, h("span.small", tr("This release of the validator can't read its rules.")));
  if (s.state === "none") return h("li.idm-wrow", name, h("span.small", tr("No recovery set. If its key is lost, it can't be replaced.")));
  return h("li.idm-wrow", name,
    h("span.idm-wfacts",
      h("span", tr`Signs with ${count(s.devices, "device", "devices")}`),
      h("span", s.backup ? tr("Recovery set") : tr("No recovery code")),
      h("span", s.contacts ? count(s.contacts, "recovery contact", "recovery contacts") : tr("No recovery contact")),
      s.locked ? h("span.idm-warn", tr("Locked")) : null,
      s.recovery ? h("span.idm-warn", s.recoveryDue ? RECOVERY_DUE : tr`A recovery is under way. It applies ${dayWords(s.recovery)}.`) : null));
}
export const RECOVERY_DUE = "A recovery is under way. It applies once the network has checked the wallets that signed it.";
// A waiting change of the identity's own rules, in a line: with its date,
// or, past it while the network checks the wallets that signed it, none.
export function pendingWords(w, now) {
  const recovery = w.kind === "recovery";
  if (pastItsDate(w, now)) {
    return recovery ? tr("A recovery of your identity waits. It applies once the network has checked the wallets that signed it, unless a member cancels it first.")
      : tr("Looser rules wait. They apply once the network has checked the wallets that signed them, unless a member cancels them first.");
  }
  return recovery ? tr`A recovery of your identity waits. It applies ${dayWords(Number(w.appliesAtMs))} unless a member cancels it.` : tr`Looser rules wait. They apply ${dayWords(Number(w.appliesAtMs))} unless a member cancels them.`;
}
// The identity's own signing rules in short (GET policy/{p}), where the
// page's own part (rules.js rulesSection) can't be drawn.
// With none, the words of the identity control rule where it runs
// (rules.js rulesNone, rulesFirst: the chain's rule version here).
function signingRules(v, S) {
  const head = h("span.idm-label", tr("Signing rules"));
  if (v === undefined) return h("div.idm-group", head, h("p.loading", tr("Reading your signing rules…")));
  if (v === "failed") return h("div.idm-group", head, h("p.cap", ID_RULES_UNREAD));
  const on = v && v !== "gone" && !!v.policy;
  const w = v && v !== "gone" ? v.pending : null;
  return h("div.idm-group", head,
    h("p.small.m0", on ? tr("On. They set how many of your wallets must sign each kind of change.") : rulesNone(S)),
    on ? null : [h("p.cap", RULES_STOLEN),
      h("details.how", { "data-key": "how:rules:none" }, h("summary", RULES_HOW),
        h("p.cap", rulesFirst(S)),
        h("p.cap", coverText(rulesCoverWords(S))))],
    w ? h("p.small.m0.idm-warn", pendingWords(w, nodeNow(S))) : null,
    link(RULES_PATH, on ? tr("Change signing rules") : tr("Set signing rules")));
}
function devices(ctx, data) {
  const now = nowMs(ctx), ws = walletsOf(ctx);
  const keys = answerOf((data || {}).keys);
  const auto = keys && typeof keys === "object" ? autoApproveRows(keys, now) : [];
  const old = own(ctx);
  // the signing rules as Identity drew them, with their actions and
  // waiting changes, where the page's state is at hand
  const rules = old ? rulesSection(old.S, old.A, old.S.idv.mine) : signingRules(answerOf((data || {}).policy), ctx.S || { chain: ctx.chain });
  return h("div.idm-block.idm-devices",
    h("h3.idm-sub", tr("Devices and recovery")),
    old && rules ? h("div.idm-old", rules) : rules,
    h("div.idm-group", h("span.idm-label", tr("Each wallet")),
      h("ul.idm-wallets", ws.map((w) => walletRow(w, walletSafety(answerOf((data || {})[`rules:${w}`]), now)))),
      link(DEVICES_PATH, tr("Devices on this computer"))),
    h("div.idm-group", h("span.idm-label", tr("Auto-approve")),
      keys === undefined ? h("p.loading", tr("Reading…")) : keys === "failed" ? failedLine("Auto-approve")
        : auto.length ? h("p.small.m0", tr`${count(auto.length, "browser or app", "browsers or apps")} can sign some changes without asking each time. ${AUTO_WORDS}`)
          : h("p.small.m0", tr("Off."))));
}

// ---------------------------------------------------------------- the section
export function render(ctx, data) {
  if (!isId(principalOf(ctx))) return null;
  const you = !!(ctx && ctx.mine);
  return h("div.card.idp-card.idm.idm-control",
    you ? actFor(ctx, data) : proxyOther(ctx, data),
    merges(ctx),
    groups(ctx, data),
    you ? devices(ctx, data) : null);
}

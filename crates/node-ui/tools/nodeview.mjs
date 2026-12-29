import { readFileSync } from "node:fs";
import { authorized, countsFrom, finalNow, isFinal, isTest, keysElsewhere, latestGrant, listsKey, loneOwn, netFacts, ownKey, ownRoot, recordOf, torUse as torUseOf } from "../assets/views.js";

// What the node writes into each status for every screen to read
// (node_api::display, crates/node-api/src/display): tor.use and
// data.history_held. The page's tests build statuses from raw fields
// (fixtures.mjs), so this gives them the same fields the node would: test
// code only, held to the node's rules by the shared vectors
// (vectors/display/*.json, display-vectors.test.mjs).
//
// The fields are accessors computed from the raw fields on every read, so
// a test that changes tor.state or data.history after building the status
// reads the field the node would send for the new values. A test that sets
// the field itself (st.data.history_held = false) keeps its value. A spread
// copy ({...st.tor}) drops the accessor, so the copy reads undefined until
// it is put back on a status: a stale value can't pass a test.

// node_api::display::tor_use, rule for rule.
export function torUse(t, mode) {
  if (!t || !t.enabled) return "OFF";
  if (t.without_tor_here === true) return "OFF_HERE";
  if (mode === "rack" && (t.state === "OFF" || !t.state)) return "OFF";
  if (t.relays_fallback === true) return "RELAYS";
  if (t.state === "READY") return "READY";
  if (t.proxy_answers === false) return "PROXY_DOWN";
  if (t.network_state === "OFFLINE") return "OFFLINE";
  if (t.network_state === "PORTAL") return "PORTAL";
  if (t.lost_since_unix != null) return "LOST";
  if (t.state === "BLOCKED") {
    const att = Array.isArray(t.attempts) ? t.attempts : [];
    return att.length > 0 && att.every((a) => a.state === "failed") ? "FAILED" : "BLOCKED";
  }
  return "CONNECTING";
}

// HistoryState::Held as the raw fields show it: a kind of history, no stage
// toward it, and nothing still being imported or checked.
export function historyHeld(d) {
  const p = d && d.history_progress_permille;
  return !!d && d.history !== "NONE" && !d.history_stage && !(p != null && p < 1000);
}

// The node's view of a history not held yet, as the page's tests
// give it: the stage, and the peers needed, connected and the day waited
// for, read from the note the node writes beside them (driver.rs
// peers_waiting_note, node.rs being_signed_note). Test code only: the page
// reads the fields.
export function historyStageOf(d) {
  const p = d.history_progress_permille;
  if (d.history !== "NONE") return p != null && p < 1000 ? (d.history === "FULL_CHECK" ? "FULL_CHECK" : "REBUILDING") : null;
  const t = String(d.history_note || "");
  if (/^waiting for (two peers|a peer)\b/i.test(t)) return "PEERS";
  if (/^waiting for the network's first certificate/i.test(t)) return "FIRST_CERTIFICATE";
  if (/^waiting for the certificate of cycle/i.test(t)) return "BEING_SIGNED";
  if (p != null && p >= 800) return "CHECKING";
  if (p != null && p >= 100) return "DOWNLOADING";
  return "ASKING";
}
// `kind`: the network's. The node's need is two without a history
// checkpoint (driver.rs, HISTORY_PEERS_MIN), at every stage until the
// history is held; the tests' devnets have none, mainnet has one.
export function historyPeersOf(d, kind) {
  const t = String(d.history_note || "");
  const stage = d.history_stage;
  const m = /\((\d+) connected\)/.exec(t);
  const day = /certificate of cycle (\d+)/i.exec(t);
  return {
    needed: d.history !== "FULL_CHECK" && !historyHeld(d) ? (/^waiting for two peers/i.test(t) || kind === "devnet" ? 2 : 1) : null,
    connected: stage === "PEERS" && m ? Number(m[1]) : null,
    waits: stage === "BEING_SIGNED" && day ? Number(day[1]) : null,
  };
}

// What needs the holder, as the node serves it on each alert
// (alerts[].needs_you): the node's table, written out by node-api's
// tests (vectors/display/needs_you.json), and its rule (alerts.rs
// needs_you). An alert of a code, level or day shape the node never raises
// is a mistake in the test: it throws, so a fixture can't pass on a row the
// node doesn't have.
const NEEDS_TABLE = JSON.parse(readFileSync(new URL("../../../vectors/display/needs_you.json", import.meta.url), "utf8")).rows;
const LEVELS = ["AL1", "AL2", "AL3", "AL4"];
export function needsOf(a, nowUnix) {
  if (!a || a.acknowledged) return false;
  const dated = a.cycle_day != null;
  const rows = NEEDS_TABLE.filter((r) => r.code === a.code);
  // A test's alert without a level takes the one row of its day shape.
  const fit = rows.filter((r) => r.dated === dated && (r.level === a.level || a.level == null));
  const row = fit.length === 1 ? fit[0] : null;
  if (!row) {
    // A code the release check or the comparison raises outside the table,
    // or none at all: the node's own rule gives false.
    if (!rows.length) return false;
    throw new Error(`no one alert ${a.code} at ${a.level || "any level"}${dated ? " with a day" : " without a day"} in the node's table (vectors/display/needs_you.json): ${rows.map((r) => `${r.level}${r.dated ? " dated" : ""}`).join(", ")}`);
  }
  const n = row.needs;
  if (n === "NEVER") return false;
  if (n === "ALWAYS") return true;
  if (n.AT_LEVEL) return !a.level || LEVELS.indexOf(a.level) <= LEVELS.indexOf(n.AT_LEVEL);
  if (n.AFTER_HELD != null) return nowUnix - (a.raised_unix || 0) >= n.AFTER_HELD;
  // From its day, or from the day it was raised when that was later
  // (evidence of an old day that arrives late).
  if (n.FOR_DAYS != null) return a.cycle_day != null && Math.floor(nowUnix / 86400) - Math.max(a.cycle_day, Math.floor((a.raised_unix || 0) / 86400)) <= n.FOR_DAYS;
  return false;
}
// Each alert of a list gets the node's needs_you, unless the test set it.
export function withNeeds(alerts, now) {
  for (const a of Array.isArray(alerts) ? alerts : []) derived(a, "needs_you", () => needsOf(a, now()));
  return alerts;
}

const OWN = Symbol("nodeview");

// One derived field on `obj`, from `of()`, unless a test sets it.
function derived(obj, key, of) {
  if (!obj || typeof obj !== "object") return obj;
  const own = Object.getOwnPropertyDescriptor(obj, key);
  if (own && !own.get) return obj; // set by the test, or by a node that sent it
  if (own && own.get && own.get[OWN]) return obj;
  const get = () => of();
  get[OWN] = true;
  Object.defineProperty(obj, key, {
    get, configurable: true, enumerable: false,
    set(v) { Object.defineProperty(obj, key, { value: v, writable: true, configurable: true, enumerable: true }); },
  });
  return obj;
}

// Puts the node's day (StatusSnapshot.day) on the page state's status, and
// on any status a test puts there later: it needs the network and keys
// views, which the page state holds beside the status.
export function withDay(S) {
  // History's own list (GET /api/v1/alerts) carries needs_you too.
  let list = S.alerts;
  Object.defineProperty(S, "alerts", {
    enumerable: true, configurable: true,
    get() { return withNeeds(list, () => (S.status ? S.status.now_unix : 0)); },
    set(v) { list = v; },
  });
  let inner = S.status;
  const attach = (st) => (st && typeof st === "object" ? derived(st, "day", () => dayOf(S)) : st);
  Object.defineProperty(S, "status", {
    enumerable: true, configurable: true,
    get() { return attach(inner); },
    set(v) { inner = withNodeView(v); },
  });
  return S;
}

// Puts the node's fields on a status built from raw fields, and on any tor
// or data object a test puts on it later.
export function withNodeView(st) {
  if (!st || typeof st !== "object" || st[OWN]) return st;
  let alerts = st.alerts;
  Object.defineProperty(st, "alerts", {
    enumerable: true, configurable: true,
    get() { return withNeeds(alerts, () => st.now_unix); },
    set(v) { alerts = v; },
  });
  for (const part of ["tor", "data"]) {
    let inner = st[part];
    Object.defineProperty(st, part, {
      enumerable: true, configurable: true,
      get() {
        if (part === "tor") derived(inner, "use", () => torUse(inner, st.mode));
        else {
          derived(inner, "history_stage", () => historyStageOf(inner));
          derived(inner, "history_held", () => historyHeld(inner));
          derived(inner, "history_peers_needed", () => historyPeersOf(inner, st.network && st.network.kind).needed);
          derived(inner, "history_peers_connected", () => historyPeersOf(inner, st.network && st.network.kind).connected);
          derived(inner, "history_waits_for_day", () => historyPeersOf(inner, st.network && st.network.kind).waits);
        }
        return inner;
      },
      set(v) { inner = v; },
    });
  }
  Object.defineProperty(st, OWN, { value: true });
  return st;
}

// ---------------------------------------------------------------- the day (node_api::display::day)
// Today's state as the node gives it (StatusSnapshot.day): the rule that
// was the page's derive, kept here so the page's tests can build statuses
// from raw fields; the shared vectors (vectors/display/day.json) hold this
// copy and the node's to the same answers. It reads no browser storage and
// no grant the page signed itself, as the node can't.
const FINAL_STATES = ["CERTIFIED", "FROZEN"];
const PAGE_TO_NODE = { nokey: "NO_KEY", grantchanged: "GRANT_CHANGED", ended: "ENDED", empty: "NOT_AUTHORIZED", elsewhere: "ELSEWHERE", datastore: "DATA_STORE", offline: "OFFLINE", portal: "PORTAL",
  torblocked: "TOR_BLOCKED", clock: "CLOCK", excluded: "EXCLUDED", paused: "PAUSED", notcounted: "NOT_COUNTED", launch: "LAUNCH", joining: "JOINING",
  netfirst: "SYNCING", syncing: "SYNCING", ready: "READY", authorized: "AUTHORIZED", waiting: "WAITING", ethwait: "ETH_WAIT", servers: "SERVERS", computingearlier: "COMPUTING_EARLIER",
  computing: "COMPUTING", differs: "DIFFERS", sending: "SENDING", sent: "SENT", window: "IN_CERTIFICATE", final: "FINAL", finalwithout: "FINAL_WITHOUT",
  error: "ERROR", notgranted: "NOT_GRANTED", signerstate: "SIGNER_STATE", missed: "MISSED" };
export function dayOf(S0) {
  const S = { ...S0, lastGrant: null, netfirstSession: undefined };
  const out = pageRule(S);
  const own = out.own;
  return { state: PAGE_TO_NODE[out.state], signed: !!own && own.outcome === "SIGNED", ...(out.stopping != null ? { stopping: out.stopping } : {}), ...(out.state === "netfirst" ? { day_one_agreed: true } : {}), ...(out.split ? { split: true } : {}) };
}
function pageRule(S) {
  const st = S.status;
  const today = st.today;
  const rec = recordOf(S, today);
  const own = ownKey(rec);
  const me = st.keys[0] || null;
  const net = netFacts(S);
  const recent = (S.network && S.network.recent) || [];
  const finals = recent.filter((c) => finalNow(S, c));
  if (!finals.length) for (const c of net.days) if (isFinal(c)) finals.push(c);
  const prevRec = [...st.cycles, ...(S.cycles || [])].filter((c) => c.day < today && c.certificate && isFinal(c.certificate)).sort((a, b) => b.day - a.day)[0] || null;
  const g = latestGrant(S);
  const from = countsFrom(S);
  const out = { rec, own, me, prevRec, test: isTest(S), today, finals, net, grant: g, from };
  const pending = st.setup_pending || [];
  const pick = (state) => Object.assign(out, { state });
  if (pending.includes("KEY")) return pick("nokey");
  // The account's authorization changed, and this computer didn't make the
  // change (the safety lane's GRANT_CHANGED, while it needs the holder):
  // first, over what a stolen wallet's grant brings about (stopped keys,
  // this key dropped), but never over an exclusion or a key that signed
  // elsewhere.
  const excludedNow = !!(me && me.excluded_until && me.excluded_until > today);
  const changed = !excludedNow && !keysElsewhere(S).length
    && (st.alerts || []).some((a) => a.code === "GRANT_CHANGED" && (a.needs_you != null ? a.needs_you : needsOf(a, st.now_unix)));
  // An authorization with no keys (Keys › Stop, Leave): from its day on the
  // holder has stopped validating, as Leave says (round 3: Today said
  // "This key is no longer in your authorization" with "Add this key back"
  // beside Leave's "Thank you for validating"). Before its day, today still
  // counts and Today says when the keys stop.
  if (g && g.keys.length === 0 && g.effective_from_day != null) {
    if (g.effective_from_day <= today && !(me && me.granted_for) && !changed) return pick("ended");
    if (g.effective_from_day > today) out.stopping = g.effective_from_day;
  }
  if (changed) return pick("grantchanged");
  // The node's own word for it (KeyView.standing ENDED, truth round 3), for
  // a revocation this page holds no grant view of.
  if (me && me.standing === "ENDED" && !me.granted_for && out.stopping == null) return pick("ended");
  if (pending.includes("GRANT") && !authorized(S)) return pick("empty");
  // This computer stopped signing because its key signed on another one
  // too (the stop, KeyView.elsewhere): first, since nothing
  // else matters until one computer keeps the key. An account already
  // excluded for it needs a new key instead (the excluded screen).
  if (keysElsewhere(S).length && !(me && me.excluded_until && me.excluded_until > today)) return pick("elsewhere");
  // No internet, or a network that wants a browser sign-in, before any
  // Tor screen: the ladder waits for it.
  const tu = torUseOf(st);
  // Once today is signed, the connection changes nothing about the day
  // (LB3).
  const signedToday = !!own && own.outcome === "SIGNED";
  // Its Ethereum data won't open (DATA_STORE): the status
  // reads no history then, so nothing below holds.
  const storeDown = (st.alerts || []).some((a) => a.code === "DATA_STORE");
  if (!signedToday && storeDown) return pick("datastore");
  if (!signedToday && tu === "OFFLINE") return pick("offline");
  if (!signedToday && tu === "PORTAL") return pick("portal");
  if (!signedToday && (tu === "BLOCKED" || tu === "FAILED" || tu === "LOST" || tu === "PROXY_DOWN")) return pick("torblocked");
  if (st.clock.health === "OFF") return pick("clock");
  if (me && me.excluded_until && me.excluded_until > today) return pick("excluded");
  // Paused after today's signature went out: today's state is the real one,
  // with a note that signing is paused (subjects: "No vote today" over a
  // certificate with the signature in it).
  if (st.signing_paused) {
    if (own && own.outcome === "SIGNED") out.paused = true;
    else return pick("paused");
  }
  // Authorized, but the day's list doesn't count the key: said, never
  // "authorized", "ready" or catching up (NO_TDH_WORDS). The node
  // says NOT_COUNTED only once it has resolved today's list, so it has the
  // history by then (standing.rs).
  if (me && me.standing === "NOT_COUNTED" && !me.granted_for && !(own && own.outcome === "SIGNED")) return pick("notcounted");
  const everSigned = st.keys.some((k) => k.last_signed_day != null) || (own && own.outcome === "SIGNED");
  // No certificate known here: release night, the network's first day, or
  // a network that has signed for days while this node has heard nothing
  // (round 2: "The network's first day is being signed · Mon 19 Oct"
  // shown on Thu 22 Oct by a node with one peer).
  const beforeAny = () => (net.day1 != null && today > net.day1 ? "joining" : "launch");
  if (st.data.history === "NONE" && !storeDown) {
    if (!finals.length) return pick(beforeAny());
    // "Day one is agreed." only when the first final is the network's day one.
    const dayOne = net.day1 == null || finals[0].cycle_day === net.day1;
    if (dayOne && finals.length === 1 && st.data.history_progress_permille == null) return pick("netfirst");
    return pick("syncing");
  }
  // The network's history is here but not rebuilt yet (D130: the agreed
  // day reproduced, the blocks after it checked; under 1000 per mille):
  // still checking it, never "All good" and never a missed day.
  const hp = st.data.history_progress_permille;
  if (st.data.history === "NETWORK_AGREED" && hp != null && hp < 1000) {
    // A joiner holds the agreed day's FINAL certificate from the moment of
    // agreement (progress 100 on), so "Day one is agreed." shows from then
    // until the download is checked (history round 3: netfirst needed no
    // progress at all, and never showed for a joiner).
    const dayOne = finals.length === 1 && (net.day1 == null || finals[0].cycle_day === net.day1);
    if (dayOne && hp >= 100 && hp <= 800) return pick("netfirst");
    return pick(net.any ? "syncing" : beforeAny());
  }
  // The history is held but not reproduced yet (D130's import): still
  // checking it, never "All good" (subjects: a day of "Ethereum is
  // finishing the day" while the node couldn't sign).
  if (!everSigned && rec && (rec.state === "CLOSED" || rec.state === "OPEN") && rec.waiting === "WAITING_HISTORY") return pick(net.any ? "syncing" : beforeAny());
  // No certificate anywhere yet: the network hasn't started.
  if (!net.any && !everSigned) return pick(beforeAny());
  // Mirror the node's first-day check. A certificate alone does not prove both programs ran here.
  const checked = (kind) => kind === "FULL_CHECK" || kind === "NETWORK_AGREED" || (isTest(S) && kind === "REPLAY");
  const bits = rec?.dual_run?.implementations;
  const bothRan = Number.isInteger(bits) && bits >= 0 && bits <= 255 && (bits & 3) === 3;
  const reason = own?.reason ?? rec?.not_signed;
  const expected = reason == null ? FINAL_STATES.includes(rec?.state)
    : ["BEFORE_START", "BEFORE_HISTORY", "BEFORE_GRANT"].includes(reason) || (reason === "NOT_GRANTED" && listsKey(g, me));
  const settled = (k) => k.outcome === "NOT_SIGNED" && ["BEFORE_START", "BEFORE_HISTORY", "BEFORE_GRANT", "NOT_GRANTED"].includes(k.reason);
  const priorSignature = () => st.keys.some((k) => k.first_signed_day != null)
    || [...st.cycles, ...(S.cycles || [])].some((c) => (c.keys || []).some((k) => k.outcome === "SIGNED"));
  if (!everSigned && authorized(S) && checked(st.data.history) && (hp == null || hp === 1000)
      && (st.data.history_held ?? !pending.includes("HISTORY")) && rec?.day === today
      && (rec.state === "NOT_SIGNED" || FINAL_STATES.includes(rec.state)) && expected && rec.waiting == null
      && typeof rec.cycle_root === "string" && rec.cycle_root.length > 0 && checked(rec.history_kind)
      && rec.dual_run?.outcome === "AGREED" && bothRan
      && (rec.keys || []).every(settled) && !priorSignature()) return pick("ready");
  // Authorized, counting from a later day (round 1: right after
  // "You're a validator." Today said "This key isn't in your
  // authorization today" with a primary "Replace this key").
  const later = from != null && from > today;
  if (me && !me.granted_for && !(own && own.outcome === "SIGNED") && (later || (own && own.reason === "NOT_GRANTED" && listsKey(g, me)))) return pick("authorized");
  if (!rec) return pick("waiting");
  const c = rec.certificate;
  // the network's SPLIT flag alone is not this computer's (0.29.1): its note, day.rs `split`
  const differs = !!c && !loneOwn(rec) && (!ownRoot(rec, c) && own && own.outcome === "SIGNED" || own && own.outcome === "SIGNED" && (rec.other_roots || []).some((o) => o.signed_weight >= c.signed_weight));
  // said beside a signed or final day only (day.rs)
  const split = !differs && !!c && (c.flags || []).includes("SPLIT");
  // The key's own reason first: the cycle's WINDOW_CLOSED is "off or
  // asleep", but its key may say BEHIND, BEFORE_GRANT or NOT_GRANTED.
  const notSigned = (own && own.outcome === "NOT_SIGNED" && own.reason) || rec.not_signed || null;
  if (rec.state === "NOT_SIGNED" || (FINAL_STATES.includes(rec.state) && notSigned)) {
    const r = notSigned || "";
    // A day that was never this key's: before it first ran, before it had
    // the history, before its authorization counts. Never "no vote".
    if (r === "BEFORE_START" || r === "BEFORE_HISTORY" || r === "BEFORE_GRANT") return pick(authorized(S) ? "authorized" : "waiting");
    if (r === "DUAL_RUN_MISMATCH") return pick("error");
    if (r === "NOT_GRANTED") return pick(listsKey(g, me) ? "authorized" : "notgranted");
    if (r === "SIGNER_STATE") return pick("signerstate");
    if (r === "EXCLUDED") return pick("excluded");
    if (r === "PAUSED" && st.signing_paused) return pick("paused");
    return pick("missed");
  }
  if (rec.state === "OPEN" || rec.state === "CLOSED") {
    const age = st.now_unix - rec.window.opens;
    if (rec.waiting === "WAITING_FINALITY" && age > 1800) return pick("ethwait");
    if (rec.waiting === "WAITING_SOURCE") return pick("servers");
    if (rec.waiting === "WAITING_WEIGHTS") return pick("computingearlier");
    if (rec.waiting === "CLOCK") return pick("clock");
    return pick("waiting");
  }
  if (rec.state === "COMPUTING") return pick("computing");
  if (differs) return pick("differs");
  if (rec.state === "SIGNED") {
    if (split) out.split = true;
    // A vote goes out as soon as it is signed (D161); "sending" is the
    // moment between, or a vote no other validator has taken yet.
    if (own && own.in_certificate) return pick("window");
    if (own && own.published_unix) return pick("sent");
    return pick("sending");
  }
  if (FINAL_STATES.includes(rec.state)) {
    if (split) out.split = true;
    return pick(own && own.in_certificate ? "final" : "finalwithout");
  }
  return pick("waiting");
}

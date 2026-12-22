// Made-up API answers for the page's unit tests, in node_api::status's
// shapes: a node's status, its cycles, keys, grants and network. Every
// address and key is visibly synthetic. A status carries the fields the
// node derives for every screen (tor.use, data.history_held), computed from
// its raw fields as the node does (nodeview.mjs).

import { withNodeView, withDay } from "./nodeview.mjs";

export const DAY = 86400;
export const ACCOUNT = "0x7a3f00000000000000000000000000000000c91e";
export const PUB = "0x" + "b8".repeat(44) + "9f3a2c71";
export const KEY_ID = "0x" + "6a".repeat(32);
export const PEER_ID = "12D3KooWExampLeNodeA7b3C9d2E5f8G1h4J6k9M2n5P8q1R4s7ExGPX9";

export const root = (day) => "0x" + String(day).padStart(8, "0").repeat(8);
export const win = (day) => { const t = day * DAY; return { opens: t, closes: t + 19 * 3600, final_at: t + 19 * 3600 + 1800, frozen_at: t + 7 * DAY, late: false }; };

export function cert(day, o = {}) {
  const sw = o.sw ?? 80;
  return {
    cycle_day: day, cycle_root: o.root || root(day), level: o.level || (sw * 3 > 200 ? "STRONG" : sw * 2 > 100 ? "MAJORITY" : "WEAK"),
    signed_weight: sw, w: 100, weight_own_node: 0, weight_verified: sw, raw_signed_tdh: 1, raw_registered_tdh: 5, network_tdh: 10,
    signing_accounts: o.acc ?? 4, roster_count: o.keys ?? 5, roster_root: root(day + 1), weight_basis: root(day - 1),
    flags: [...(o.final ? ["FINAL"] : []), ...(o.flags || [])], excluded_accounts: 0, verified_here: true, ours: o.ours ?? true,
    key_count: o.keys ?? 5, signed_keys: o.signed ?? 4,
  };
}

export function outcome(o = {}) {
  return { key_id: KEY_ID, outcome: o.outcome || "PENDING", reason: o.reason ?? null, signed_unix: null, published_unix: o.published ?? null, grant_hash: null, in_certificate: !!o.inCert };
}

export function rec(day, state, o = {}) {
  const computed = !!o.computed;
  return {
    format: 1, day, state, waiting: o.waiting ?? null, not_signed: o.not_signed ?? null, window: win(day), finalized_unix: null,
    history_kind: o.history_kind ?? null,
    header: computed ? { cycle_day: day, boundary: day * DAY, tdh_rule_id: root(1), cutoff_number: 26000000 + day, cutoff_hash: root(2), cutoff_timestamp: day * DAY - 11, wallet_root: root(3), wallet_count: 12, identity_count: 10, total_tdh: 185016, token_root: root(4), token_count: 1 } : null,
    cycle_root: computed ? root(day) : null, history_root: null, history_count: null, source: null,
    dual_run: computed ? { implementations: 3, outcome: "AGREED", differences: [], millis: [1, 1, 0] } : null,
    keys: o.keys || [], certificate: o.cert || null, other_roots: [], compare: o.compare || null, compute_millis: null, updated_unix: day * DAY,
  };
}

export function grant(o = {}) {
  return { account: ACCOUNT, auth_version: o.version || 1, grant_hash: "0x" + "ab".repeat(32), ref_block_number: 26315346, keys: o.keys || [[KEY_ID, 1]], state: o.state || "SUBMITTED", effective_from_day: o.from ?? null, seen_by: null, received_unix: o.received ?? null };
}

// A node's status: today, its records (newest first), its key and the rest.
export function status(o = {}) {
  const today = o.today ?? 20760;
  return withNodeView({
    format: 1, release: "0.1.0", rule_version: "tdh-v1.4",
    network: { kind: o.devnet ? "devnet" : "mainnet", chain_id: o.devnet ? "6529-validator-devnet-local" : "6529-validator-1", network_id: root(9), topic_tag: "x" },
    now_unix: o.now ?? today * DAY + 15 * 3600, clock: { health: "SYNCHRONIZED", offset_secs: 0, scale: 1 }, mode: o.mode || "home", name: "Mac mini",
    signing_paused: false, today, cycles: o.cycles || [rec(today, "OPEN")],
    keys: o.noKey ? [] : [{ key: { key_id: KEY_ID, pubkey: PUB, account: ACCOUNT, label: "Mac mini", created_unix: 0 }, granted_for: o.grantedFor ?? null, share: null, weight: null, excluded_until: null, last_signed_day: o.lastSigned ?? null, streak_days: 0 }],
    data: { anchor_number: 26315380, anchor_age_secs: 10, history: o.history || "NETWORK_AGREED", history_progress_permille: o.progress ?? null, history_note: o.note ?? null, class: "VERIFIED", servers: o.devnet ? [] : [{ name: "publicnode", role: "execution", healthy: true, via_tor: true, last_error: null }] },
    tor: { enabled: o.mode !== "rack", state: o.mode === "rack" ? "OFF" : "READY", progress: null, bridges: 0, ethereum: true, fetches: true },
    net: { mode: o.mode || "home", peers: o.peers ?? 4, mesh_peers: 4, announced: o.announced || ["/onion3/" + "a".repeat(56) + ":4001"], warnings: [], peer_id: o.peerId === undefined ? PEER_ID : o.peerId },
    alerts: o.alerts || [], setup_pending: o.pending || [], account: o.account ?? null,
    // What the reports carry (Labels::view): Greece configured, kept here.
    location: o.location !== undefined ? o.location : { continent: "EUROPE", infrastructure: o.mode === "rack" ? "rack" : "home", country: "GR", country_source: "CONFIGURED", country_published: false, state: null, metro: null },
  });
}

// The page's state object, as app.js keeps it.
export function state(st, o = {}) {
  return withDay({
    session: { authenticated: true, admin: true, reads: true, lan: false, mode: "node", bind: o.bind || "127.0.0.1:27183", demo: false, network: st.network.kind },
    status: withNodeView(st), network: o.network || { cycle_day: st.today, accounts: 4, keys: 5, w: 100, parties: 4, cap_inactive: true, recent: o.recent || [], continents: [], next_keys: o.nextKeys ?? 5, next_accounts: o.nextAccounts ?? 4 },
    keys: { keys: st.keys, grants: o.grants || [] }, alerts: o.alerts || null, setup: o.setup === undefined ? { detected_mode: "home", reason: "", os: "macos", device: "Mac mini", headless: false, cores: 8, ram_gb: 16, disk_free_gb: 412, tier: "GOOD", continent_guess: "EUROPE", own_node_found: false, key_password: false, forget_password: false, configurable: [], settings: null } : o.setup,
    cycles: o.cycles || [], details: {}, lastGrant: o.lastGrant || null, path: "/",
    now() { return st.now_unix; },
  });
}

// Actions the views call; they only record what they were asked.
export function actions() {
  const calls = [];
  return { calls, rerender() {}, update() {}, refresh: async () => {}, go: (p) => calls.push(["go", p]), control: async (c) => { calls.push(["control", c]); return {}; }, flash: (t) => calls.push(["flash", t]), granted: () => {} };
}

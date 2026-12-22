// Merge round 3: what the page was asked for, as tests of what
// the holder reads (tools/fixtures.mjs, tools/dom.mjs): the node's
// two new join notes and its joiner that holds day one's certificate, and
// the node's new fields (record, ENDED, settings_saved, unheld).
//
//   node --test crates/node-ui/tools/merge3.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf } from "./dom.mjs";
import { DAY, ACCOUNT, cert, outcome, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");

const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 5;
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
const signedIn = (day) => rec(day, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: day * DAY + 900 })], cert: cert(day, { final: true, acc: 5, signed: 5 }) });

// -------------------------------------------------------------- the node's join notes
test("the page never reads the node's join note: its fields say what the note says", () => {
  // The node writes the stage, the peers needed and connected, and the
  // day waited for beside its note (DataView); the page reads only those.
  // Until those fields land, one reader (views.js JOIN_NOTE) reads
  // the note for a node that sends none of them, and warns.
  for (const f of ["pages.js", "network.js", "peers.js", "setup.js", "grant.js", "explain.js", "app.js"]) {
    assert.doesNotMatch(readFileSync(new URL(`../assets/${f}`, import.meta.url), "utf8"), /history_note/, f);
  }
  const views = readFileSync(new URL("../assets/views.js", import.meta.url), "utf8");
  assert.equal((views.match(/history_note/g) || []).length, 1, "one reader");
  assert.equal((views.match(/JOIN_NOTE\(st\)/g) || []).length, 3, "the three fields' fallbacks");
  for (const f of ["history_peers_needed", "history_peers_connected", "history_waits_for_day"]) assert.ok(views.includes(`missingField("data.${f}", "the join's note")`), f);
});

test("a joiner holding day one's certificate while it checks the history sees 'Day one is agreed.'", () => {
  store.clear();
  const c1 = cert(D1, { final: true, acc: 5, signed: 5 });
  const st = status({ today: D1, now: D1 * DAY + 20 * 3600, history: "NETWORK_AGREED", progress: 300, cycles: [rec(D1, "CLOSED", { keys: [outcome({ outcome: "NOT_SIGNED", reason: "BEFORE_HISTORY" })] })] });
  const S = state(st, { recent: [c1], grants: [grant({ from: D1 + 1, state: "EFFECTIVE" })] });
  assert.equal(V.derive(S).state, "netfirst");
  assert.match(words(V.today(S, actions())), /Day one is agreed\./);
  // dismissed: the check goes on as "syncing"
  L.store("validator.netfirst", "1");
  S.netfirstSession = false;
  assert.equal(V.derive(S).state, "syncing");
  // past 800 per mille the history is rebuilt here: no moment any more
  store.clear();
  st.data.history_progress_permille = 900;
  assert.equal(V.derive(S).state, "syncing");
});

test("a joiner signs the same day when the history can check out before the window closes", () => {
  store.clear();
  const c = cert(T - 1, { final: true });
  const morning = status({ today: T, now: T * DAY + 3600, history: "NONE", cycles: [rec(T, "OPEN")] });
  assert.equal(V.firstSignDay(state(morning, { recent: [c], grants: [grant({ from: D1, state: "EFFECTIVE" })] })), T);
  const evening = status({ today: T, now: T * DAY + 20 * 3600, history: "NONE", cycles: [rec(T, "OPEN")] });
  assert.equal(V.firstSignDay(state(evening, { recent: [c], grants: [grant({ from: D1, state: "EFFECTIVE" })] })), T + 1);
});

// -------------------------------------------------------------- the node's fields
test("a key whose wallet's authorization lists none (ENDED) reads as stopped, never 'not in your authorization'", () => {
  store.clear();
  const st = status({ today: T, cycles: [rec(T, "OPEN"), signedIn(T - 1)] });
  st.keys[0].standing = "ENDED";
  const S = state(st, { grants: [] });
  assert.equal(V.derive(S).state, "ended");
  const t = words(V.today(S, actions()));
  assert.match(t, /You've stopped validating\. Thank you\./);
  assert.doesNotMatch(t, /no longer in your authorization|Add this key back/);
});

test("every count of the record is the node's one count, and day one comes from the record", () => {
  store.clear();
  const st = status({ today: T, grantedFor: ACCOUNT, lastSigned: T - 1, cycles: [rec(T, "OPEN"), signedIn(T - 1), signedIn(T - 2)] });
  st.keys[0].first_signed_day = T - 2;
  // 12 in the node's record, though only two days are loaded here
  st.record = { certificates: 12, first_day: D1, last_day: T - 1, network_first_day: true };
  const S = state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  assert.equal(V.record(S).certs, 12);
  assert.ok(V.signedDayOne(S));
  // round 5: one line under the headline
  // language round 6: no count of certificates in Settings' line; the
  // record's count is History's
  assert.match(words(P.settings(S, actions(), "")), /Signing for 0x7a3f…c91e since \w{3} \d+ \w{3} · signed day one/);
  assert.match(words(P.history(S, actions())), /Certificates with your signature 12/);
  // an older node without the field: the days loaded here
  delete st.record;
  assert.equal(V.record(S).certs, 2);
});

test("a saved setting shows on its switch after a reload, with when it applies", () => {
  store.clear();
  const st = status({ today: T, cycles: [rec(T, "OPEN")] });
  const setup = { detected_mode: "home", reason: "", os: "macos", device: "Mac mini", headless: false, cores: 8, ram_gb: 16, disk_free_gb: 412, tier: "GOOD", continent_guess: "EUROPE", own_node_found: false, key_password: false, forget_password: false, configurable: ["publish_country", "ui_lan"],
    settings: { publish_country: false, ui_lan: false, tor_enabled: true },
    settings_saved: { publish_country: true, ui_lan: true, tor_enabled: true } };
  const S = state(st, { setup });
  const t = words(P.settings(S, actions(), ""));
  assert.match(t, /Show my country.*On from the next start/);
  const a = words(P.settings(S, actions(), "access"));
  assert.match(a, /On from the next start/);
  // nothing saved apart: no note
  setup.settings_saved = null;
  assert.doesNotMatch(words(P.settings(S, actions(), "")), /(On|Off) after a restart/);
});

test("Network says why a day isn't held, and what two validators said of it, unchecked", () => {
  store.clear();
  const days = [signedIn(T - 1), signedIn(T - 3)];
  const st = status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN"), ...days] });
  const S = state(st, { recent: [cert(T - 1, { final: true, acc: 5 }), cert(T - 3, { final: true, acc: 5 })], grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  S.network.unheld = [{ cycle_day: T - 2, why: "NOT_HEARD", heard_accounts: 6, heard_final: true, heard_strong: true }];
  const t = words(P.network(S));
  assert.match(t, /doesn't have this day's certificate\. This validator ran that day and held the network's history, but no certificate of the day reached it\. Two validators say 6 identities with more than 2\/3 of the counted TDH signed it, and it is final\./);
});

test("a joiner on release night reads what peers say of day one, never 'Nothing heard from the network yet'", () => {
  store.clear();
  const st = status({ today: D1, now: D1 * DAY + 20 * 3600, history: "NONE", peers: 3, cycles: [rec(D1, "CLOSED")] });
  const S = state(st, { recent: [], grants: [grant({ from: D1 + 1, state: "EFFECTIVE" })] });
  S.network.latest_certified_day = D1;
  S.network.unheld = [{ cycle_day: D1, why: "BEFORE_HISTORY", heard_accounts: 5, heard_final: true, heard_strong: true }];
  const t = words(P.network(S));
  assert.match(t, /Day one is final\./);
  // language round 6: a lede of 20 words
  assert.match(t, /Validators this computer reached say 5 identities signed it\. This computer shows its certificate once it has the history\./);
  assert.doesNotMatch(t, /Nothing heard from the network yet/);
});

test("waiting for Ethereum while peers already sign says so, never 'none of the network's validators can sign yet'", () => {
  store.clear();
  const st = status({ today: T, now: T * DAY + 3 * 3600, grantedFor: ACCOUNT, lastSigned: T - 1, cycles: [rec(T, "CLOSED", { waiting: "WAITING_FINALITY" }), signedIn(T - 1)] });
  const S = state(st, { recent: [cert(T - 1, { final: true, acc: 5 })], grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  assert.equal(V.derive(S).state, "ethwait");
  assert.match(words(V.today(S, actions())), /The wait comes from Ethereum, so no validator can sign yet\./);
  S.network.unheld = [{ cycle_day: T, why: "WAITING", heard_accounts: 4, heard_final: false, heard_strong: false }];
  const t = words(V.today(S, actions()));
  // language round 6 (lean): the fact in the 20-word lede
  assert.match(t, /Other validators are already signing\. This computer signs once it has checked that Ethereum confirmed the day's last block\./);
  assert.doesNotMatch(t, /no validator can sign yet/);
});

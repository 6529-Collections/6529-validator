// One TDH, the burn addresses included, and no second figure anywhere
// (docs/WRITING.md rule 19). A total from before signed TDH started, or
// from a network with one chain, leaves the burn addresses out, so no
// page shows it, nor a share of it (views.js countsBurns).
//
//   node --test crates/node-ui/tools/onetdh13.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf } from "./dom.mjs";
import { DAY, ACCOUNT, rec, grant, status, state, actions, cert, outcome } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const N = await import("../assets/network.js");
const E = await import("../assets/explain.js");
const P = await import("../assets/pages.js");

const FROM = 20765;
// Totals no page may show on a day whose total leaves the burn addresses
// out, written as the page writes numbers: in full and short.
const TOTAL = 2_119_456_789, AGREED = 2_118_765_432;
const SHOWN = /2,119,456,789|2,118,765,432|2,113,960,865|2\.1B|2,060,802,863|1\.1M|hold \d+\.\d% of all TDH|% of it validate/;

// today, its record computed and certified, with every total the node
// sends; from: the day signed TDH starts, or none (a network with one chain)
function scene(today, from) {
  const c = { ...cert(today, { final: true, acc: 5, sw: 80 }), network_tdh: TOTAL, raw_registered_tdh: 400_000_000, roster_accounts: 5 };
  const own = { ...outcome({ outcome: "SIGNED", inCert: true, published: today * DAY + 960 }), signed_unix: today * DAY + 17 * 60 };
  const r = rec(today, "CERTIFIED", { computed: true, keys: [own], cert: c });
  r.header.total_tdh = TOTAL;
  r.header.identity_count = 10_290;
  const st = status({ today, grantedFor: ACCOUNT, lastSigned: today, now: today * DAY + 20 * 3600, cycles: [r] });
  if (from != null) st.network.signed_tdh_from = from;
  const S = state(st, { grants: [grant({ from: today - 5, state: "EFFECTIVE" })] });
  S.network.newest_agreed_header = { cycle_day: today, total_tdh: AGREED, identity_count: 10_290 };
  S.network.recent = [c];
  S.details[today] = { record: r, votes_by_root: [], reports: [] };
  return S;
}

function pages(S) {
  const a = actions();
  const t = S.status.today;
  return {
    today: textOf(V.today(S, a).main),
    certificate: textOf(V.certificate(S, a, t).main),
    checking: textOf(V.checkingCard(S, V.machine(S))),
    network: textOf(N.network(S, a).main),
    help: textOf(E.help(S, a).main),
    "help day": textOf(E.topic(S, a, "day").main),
    history: textOf(P.history(S, a).main),
    "first certificate": textOf(V.firstCertificate(S, a, t).main || V.firstCertificate(S, a, t)),
    card: textOf(V.card(S, a, t).main || V.card(S, a, t)),
  };
}

test("a day before the switch: no page shows its total, nor a share of it", () => {
  store.clear();
  for (const [name, t] of Object.entries(pages(scene(FROM - 2, FROM)))) assert.doesNotMatch(t, SHOWN, name);
  // and before any day is agreed: not the one this release carries either
  const S = scene(FROM - 2, FROM);
  S.network.newest_agreed_header = null;
  assert.doesNotMatch(textOf(V.checkingCard(S, V.machine(S))), SHOWN);
});

test("a network with one chain: its totals leave the burn addresses out, so no page shows one", () => {
  store.clear();
  for (const [name, t] of Object.entries(pages(scene(FROM + 3, null)))) assert.doesNotMatch(t, SHOWN, name);
});

test("a day from the switch on: its total, which counts them, shows where it always did", () => {
  store.clear();
  const p = pages(scene(FROM + 3, FROM));
  assert.match(p.network, /All TDH 2\.1B/);
  assert.match(p.certificate, /hold \d+\.\d% of all TDH/);
  // Help shows no day's total
  assert.doesNotMatch(p.help + p["help day"], /2,119,456,789|2,060,802,863/);
});

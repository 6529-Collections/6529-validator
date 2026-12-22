// 0.31.7, the family pack's devnet case (tools/devnet/scenarios.py S27):
// the pages over what a devnet node with three identities served. The
// scenario saves the node's views (status.json, keys.json, network.json and
// the last day's detail, detail.json) in a folder; this draws Today, Keys,
// the identity switch and All identities from them, as the page does, and
// checks each identity's pages show its own keys and weight only.
//
//   node crates/node-ui/tools/family-devnet.mjs DIR
//
// One line per check, PASS or FAIL; exit 1 on any FAIL.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { installDom, textOf, all } from "./dom.mjs";

installDom();
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const F = await import("../assets/family.js");
const L = await import("../assets/lib.js");

const dir = process.argv[2];
const read = (f) => JSON.parse(readFileSync(join(dir, f), "utf8"));
const status = read("status.json");
const detail = read("detail.json");
status.keys = V.orderKeys(status.keys);
const S = {
  session: { authenticated: true, admin: true, reads: true, lan: false, mode: "node", network: status.network.kind, account_names: {} },
  status, network: read("network.json"), keys: read("keys.json"), alerts: null, setup: null,
  cycles: [], details: { [detail.record.day]: detail }, path: "/", lastGrant: null,
  now() { return status.now_unix; },
};
const A = { calls: [], rerender() {}, update() {}, refresh: async () => {}, go() {}, control: async () => ({}), flash() {}, granted() {} };

let bad = 0;
const check = (ok, what) => {
  console.log(`${ok ? "PASS" : "FAIL"} ${what}`);
  if (!ok) bad++;
};
const low = (x) => String(x || "").toLowerCase();
const accts = status.accounts || [];
check(accts.length >= 2, `the node lists ${accts.length} identities`);
const code = (id) => {
  const k = status.keys.find((x) => low(x.key.key_id) === low(id));
  return k ? L.keyCode(k.key.pubkey) : null;
};
const codes = accts.map((a) => (a.keys || []).map(code));
for (const [i, a] of accts.entries()) {
  const who = L.short(a.address);
  const view = F.lens(S, a.address);
  const own = codes[i], others = codes.filter((_, j) => j !== i).flat();
  const ids = view.status.keys.map((k) => low(k.key.key_id));
  check((a.keys || []).every((id) => ids.includes(low(id))) && view.status.keys.every((k) => !k.account || low(k.account) === low(a.address)),
    `${who}: the lens holds its keys only (${ids.length})`);
  let today = "", keys = "";
  try { today = textOf(V.today(view, A).main); } catch (e) { check(false, `${who}: Today draws (${e.message})`); }
  try { keys = textOf(P.keys(view, A, "").main); } catch (e) { check(false, `${who}: Keys draws (${e.message})`); }
  check(!!today && own.some((c) => today.includes(c)) && !others.some((c) => today.includes(c)), `${who}: Today shows its key and no other identity's`);
  check(!!keys && own.every((c) => keys.includes(c)) && !others.some((c) => keys.includes(c)), `${who}: Keys shows its key ${own.join(", ")} and no other identity's`);
  check(keys.includes(`Identities on this computer ${accts.length} of 5`) && keys.includes(`also signs for ${accts.length - 1} other identit`), `${who}: Keys lists the identities here and the same-machine line`);
  // The ring: its own weight on the last day, the others' as any account's.
  const mine = (detail.accounts || []).filter((x) => x.own && [a.address, ...(a.wallets || [])].some((w) => low(w) === low(x.wallet)));
  const want = mine.reduce((t, x) => t + x.weight, 0);
  const rec = view.status.cycles.find((r) => r.day === detail.record.day) || view.details[detail.record.day].record;
  const cert = rec && rec.certificate;
  // The day's certificate with its own weights, always: no check skipped
  // for want of them.
  const sum = (v) => (v || []).reduce((t, x) => t + x, 0);
  const whole = !!cert && cert.own_weight != null;
  check(whole && cert.own_weight === want && sum(cert.signer_weights) + (cert.own_signed || 0) === cert.signed_weight && sum(cert.signer_weights) + sum(cert.unsigned_weights) + cert.own_weight === cert.w,
    `${who}: day ${detail.record.day}'s ring counts its own weight (${whole ? cert.own_weight : "none"} of ${want}) and the sums hold`);
}
const sw = F.accountSwitch(S, { open: true, toggle() {}, choose() {} });
check(all(sw, "button.arow").length === accts.length + 1 && textOf(sw).includes(`Add another identity ${accts.length} of 5`), "the switch lists each identity, All identities, and Add another identity");
const allPage = F.allToday(S, A);
check(all(allPage.main, "button.arow3").length === accts.length, "All identities has a line per identity");
process.exit(bad ? 1 : 0);

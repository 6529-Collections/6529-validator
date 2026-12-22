// rc.16 cut gate, check 17: while the node can't read a wallet's chain
// authorization yet (GET /api/v1/chain/authorization answers 503, the
// engine's "no read yet"), the page reads the chain, asks again every 5 s,
// shows no line on Keys, and never offers a wallet or a signature. Only a
// 404 means "no authorization".
//
// The path is app.js's own: it reads the authorization only through
// chainauth.js readAuth (the first read) and authRead, authFailed and
// authEvery (each read after), which this test drives through lib.js
// getJson against a node that answers 503. The same steps with the
// handler before C2 (any failure read as "no authorization") must fail.
//
//   node --test --test-name-pattern="^cut_gate_auth_unknown_never_signs$" crates/node-ui/tools/cutgate16.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";

installDom();
const Q = await import("../assets/chainauth.js");
const { getJson } = await import("../assets/lib.js");
const APP = readFileSync(new URL("../assets/app.js", import.meta.url), "utf8");

const ME = "0x7a3f00000000000000000000000000000000c91e";
const NET = "0x" + "4e".repeat(32);
const PUB = "0x" + "9f".repeat(44) + "9f3a2c71";
const D0 = 20777;
const settle = async () => { for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); };
// the node's answer once it has read the wallet (API-SAMPLES section 8)
const READ = { wallet: ME, state: "none", auth_version: null, tdh: { day: 20779, date: "2026-11-22", wallet_tdh: "1843211" }, other_wallets: [], keys: [], joins_day: D0 + 1, full_weight_day: D0 + 2, first_spendable_day: D0 + 3, cut_time: null };

// The steps of check 17, with `read` as app.js reads the authorization.
// Returns what went wrong, in words; none for the page as it must be.
async function check17(read) {
  const problems = [];
  const asked = []; // every request the page made of the node
  const signed = []; // every request the page made of a wallet
  let answer = [503, { error: { code: "unavailable" } }];
  globalThis.fetch = async (path, o = {}) => {
    asked.push(`${o.method || "GET"} ${path}`);
    const [status, body] = path === Q.authUrl(ME) ? answer : [404, {}];
    return { ok: status < 400, status, json: async () => body };
  };
  // a wallet in this browser, which the page must never ask
  window.ethereum = { request: async ({ method }) => { signed.push(method); return method === "eth_requestAccounts" ? [ME] : "0x" + "cd".repeat(65); } };
  const A = { rerender() {}, go() {}, flash() {} };
  for (const signing of [false, true]) {
    Q.setChainSigning(signing);
    const on = signing ? "with signing on (the release after rc.16)" : "in rc.16";
    const S = {
      session: { admin: true, mode: "node", network: "devnet", reads: true },
      status: { keys: [{ key: { pubkey: PUB, label: "Mac mini" } }] },
      setup: { os: "macos", device: "Mac mini" },
      chain: { state: "live", start_day: D0, network_id: NET, currency: { symbol: "$fake6529" } },
      awards: { account: ME, roster: null },
      chainMe: { wallet: ME },
    };
    asked.length = 0;
    answer = [503, { error: { code: "unavailable" } }];
    // the first read, and a retry: the node still can't read it
    for (const n of [1, 2]) {
      await read(S, ME);
      await settle();
      if (S.chainAuth !== undefined) problems.push(`${on}: a 503 (read ${n}) became an answer (${JSON.stringify(S.chainAuth)})`);
      if (Q.authEvery(S) !== 5000) problems.push(`${on}: after a 503 the next read is in ${Q.authEvery(S) / 1000} s, not 5 s`);
      const page = Q.chainAuthPage(S, A).main;
      const t = textOf(page);
      if (!/Reading the 6529 chain\./.test(t)) problems.push(`${on}: the page doesn't say "Reading the 6529 chain." (read ${n})`);
      if (/Wallets in this browser|No wallet in this browser|Sign in your browser|Authorize your key|joins the chain with the next update|joins with the next update/.test(t)) problems.push(`${on}: the page offers a wallet or a signature, or says what happens next (read ${n})`);
      if (Q.chainKeysCard(S) !== null) problems.push(`${on}: Keys shows a chain line before the authorization is read (read ${n})`);
      // press whatever the page offers: nothing reaches a wallet or a draft
      for (const b of all(page, "button")) b.click();
      await settle();
    }
    if (signed.length) problems.push(`${on}: the wallet was asked for ${signed.join(", ")}`);
    if (asked.some((r) => r.startsWith("POST") || r.includes("/draft"))) problems.push(`${on}: the page asked for a draft or sent a signature`);
    if (!asked.every((r) => r === `GET ${Q.authUrl(ME)}`)) problems.push(`${on}: the page asked ${asked.join(", ")}`);
    // the node reads it: the page shows it, and reads every 30 s again
    answer = [200, READ];
    await read(S, ME);
    if (S.chainAuth !== READ || Q.authEvery(S) !== 30000) problems.push(`${on}: the answer after the 503s wasn't taken`);
    if (/Reading the 6529 chain\./.test(textOf(Q.chainAuthPage(S, A).main))) problems.push(`${on}: still reading after the node answered`);
    // a 404 is "no authorization", read, and not asked every 5 s
    const S4 = { ...S, chainAuth: undefined, chainAuthUnknown: undefined, cauth: undefined };
    answer = [404, {}];
    await read(S4, ME);
    if (S4.chainAuth !== null || Q.authEvery(S4) !== 30000) problems.push(`${on}: a 404 wasn't read as "no authorization"`);
    signed.length = 0;
  }
  Q.setChainSigning(false);
  delete window.ethereum;
  return problems;
}

// app.js's handler before C2: any failure read as "no authorization"
const before = (S, w) => getJson(Q.authUrl(w)).then((v) => { S.chainAuth = v; }, () => { S.chainAuth = null; });

test("cut_gate_auth_unknown_never_signs", async () => {
  // app.js reads the authorization through these and nothing else
  assert.match(APP, /return readAuth\(S, w\);/, "the first read");
  assert.match(APP, /get\("chainAuth", authUrl\(wallet\), authEvery\(S\), \(v\) => authRead\(S, v\), \(e\) => authFailed\(S, e\)\);/, "each read after");
  assert.equal((APP.match(/chain\/authorization/g) || []).length, 0, "no other read of the authorization in app.js");
  assert.equal((APP.match(/S\.chainAuth(Unknown)? =(?!=)/g) || []).length, 0, "app.js sets the authorization nowhere else");
  // the page as it is
  assert.deepEqual(await check17(Q.readAuth), []);
  // must fail: the handler before C2 offers a first signature on a 503
  const old = await check17(before);
  assert.ok(old.some((p) => /doesn't say "Reading the 6529 chain\."/.test(p)), old.join("\n"));
  assert.ok(old.some((p) => /with signing on.*wallet was asked|with signing on.*offers a wallet/.test(p)), old.join("\n"));
  assert.ok(old.some((p) => /Keys shows a chain line/.test(p)), old.join("\n"));
  assert.ok(old.some((p) => /not 5 s/.test(p)), old.join("\n"));
});

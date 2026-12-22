// Release 0.31.1: the validator authorization's draft names this
// computer's keys by their whole public keys (grant.js checkTypedData's
// `pubkeys`), not by their codes, the last 8 hex digits, which anyone can
// give a key of their own. Two keys with one code are refused, since the
// holder tells keys apart by their codes.
//
//   node --test crates/node-ui/tools/grantkeys311.test.mjs
//
// WALLETDRAFT_ASSETS=<a folder of assets> runs it against another
// release's page: against 0.31.0's, the tests marked "must fail" fail.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { installDom, textOf, all } from "./dom.mjs";
import { ACCOUNT, PUB, rec, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const DIR = process.env.WALLETDRAFT_ASSETS ? pathToFileURL(process.env.WALLETDRAFT_ASSETS.replace(/[\\/]*$/, "/")).href : new URL("../assets/", import.meta.url).href;
const V = await import(DIR + "views.js");
const U = await import(DIR + "setup.js");
const G = await import(DIR + "grant.js");

const T = V.MAINNET_FIRST_DAY + 5;
// A key of someone else's, made to end in this computer's code.
const IMPOSTOR = "0x" + "c4".repeat(44) + PUB.slice(-8);
const PUB2 = "0x" + "d9".repeat(44) + "4c1b77e0";
function typed(keys) {
  return {
    primaryType: "ValidatorGrant",
    domain: { name: G.DOMAIN_NAME, version: G.DOMAIN_VERSION, salt: G.MAINNET_SALT },
    types: {
      EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }],
      ValidatorGrant: [["purpose", "string"], ["account", "address"], ["authVersion", "uint64"], ["refBlockNumber", "uint64"], ["refBlockHash", "bytes32"], ["keys", "ValidatorKey[]"]].map(([name, type]) => ({ name, type })),
      ValidatorKey: [{ name: "pubkey", type: "bytes" }, { name: "share", type: "uint16" }],
    },
    message: { purpose: G.PURPOSE, account: ACCOUNT, authVersion: "1", refBlockNumber: "26315346", refBlockHash: "0x" + "ab".repeat(32), keys },
  };
}
const opts = (o = {}) => ({ account: ACCOUNT, codes: [PUB.slice(-8)], pubkeys: [PUB], exact: true, shares: [10000], network: "mainnet", ...o });

test("control, 0.31.0 passed it too: the honest draft passes", () => {
  assert.deepEqual(G.checkTypedData(typed([{ pubkey: PUB, share: "10000" }]), opts()), []);
  assert.deepEqual(G.checkTypedData(typed([{ pubkey: PUB.toUpperCase().replace("0X", "0x"), share: "10000" }]), opts()), [], "hex in either case");
});

test("must fail on 0.31.0: another key ending in this computer's code is refused", () => {
  const p = G.checkTypedData(typed([{ pubkey: IMPOSTOR, share: "10000" }]), opts());
  assert.deepEqual(p, [`it doesn't list ${PUB.slice(-8)}`]);
});

test("must fail on 0.31.0: two keys with one code are refused, and each share is the whole key's", () => {
  const two = G.checkTypedData(typed([{ pubkey: IMPOSTOR, share: "1" }, { pubkey: PUB, share: "9999" }]), opts({ exact: false, shares: null }));
  assert.ok(two.includes("two of its keys end in the same characters"), two.join("; "));
  const both = opts({ codes: [PUB.slice(-8), PUB2.slice(-8)], pubkeys: [PUB, PUB2], shares: [6000, 4000] });
  assert.deepEqual(G.checkTypedData(typed([{ pubkey: PUB2, share: "4000" }, { pubkey: PUB, share: "6000" }]), both), [], "in any order");
  assert.deepEqual(G.checkTypedData(typed([{ pubkey: PUB2, share: "6000" }, { pubkey: PUB, share: "4000" }]), both), [`it gives ${PUB.slice(-8)} a share of 4000, not 6000`, `it gives ${PUB2.slice(-8)} a share of 6000, not 4000`]);
});

test("must fail on 0.31.0: both of the page's checks of the plan's keys pass their whole public keys", () => {
  const src = readFileSync(new URL("grant.js", DIR), "utf8");
  const calls = (src.match(/checkTypedData\(typed, \{[^}]*\}\)/g) || []).filter((c) => /codes/.test(c));
  assert.equal(calls.length, 2, "the wallet's way and the signing tool's");
  for (const c of calls) assert.match(c, /pubkeys/, c);
});

test("must fail on 0.31.0: the signing tool never saves a message naming another key with this computer's code", async () => {
  const quiet = console.warn;
  console.warn = () => {};
  const real = { create: URL.createObjectURL, revoke: URL.revokeObjectURL };
  URL.createObjectURL = () => "blob:http://127.0.0.1:27183/grant-1";
  URL.revokeObjectURL = () => {};
  const save = async (keys) => {
    globalThis.fetch = async (path, o = {}) => {
      const body = o.body ? JSON.parse(o.body) : null;
      if (body && body.command === "draft_grant") return { ok: true, status: 200, json: async () => ({ typed_data: JSON.stringify(typed(keys)), digest: "0x" + "44".repeat(32) }) };
      return { ok: true, status: 200, json: async () => ({}) };
    };
    store.clear();
    const S = state(status({ today: T, cycles: [rec(T, "OPEN")], pending: ["GRANT"] }), { setup: undefined });
    S.session.mode = "node";
    S.path = "/setup/authorize";
    S.gf = { phase: "connect", x: { account: ACCOUNT, sig: "", err: null, typed: null } };
    const A = actions();
    all(U.authorize(S, A).main, "button").find((b) => /Save the message/.test(textOf(b))).click();
    for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r));
    return S.gf.x;
  };
  try {
    const good = await save([{ pubkey: PUB, share: "10000" }]);
    assert.ok(good.typed, "the honest message is saved");
    const bad = await save([{ pubkey: IMPOSTOR, share: "10000" }]);
    assert.equal(bad.typed, null, "the impostor's is not");
    assert.equal(bad.err, "This request doesn't look like a 6529 Validator authorization, so it wasn't saved.");
  } finally {
    console.warn = quiet;
    Object.assign(URL, { createObjectURL: real.create, revokeObjectURL: real.revoke });
    globalThis.fetch = async () => ({ ok: true, status: 200, json: async () => ({}) });
  }
});

// rc.10, item c: "Sign on your phone" (testers, many times: "i need a damned
// qr code for authorizing"). The wallet's address is pasted on the
// Authorize step, the page runs the usual checks and draws the draft as a
// code for 6529.io's signing page, and the signature comes back by paste,
// through the node's submit_grant. No server in between.
//
//   node --test crates/node-ui/tools/phone10.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, PUB, rec, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const settle = () => new Promise((r) => setImmediate(r));

const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const U = await import("../assets/setup.js");
const G = await import("../assets/grant.js");

// ---------------------------------------------------------------- the code
// Module for module what node-qrcode 1.5.4 draws in byte mode at level M,
// mask and version included: each row as 0s and 1s, the rows joined by
// "\n", hashed (node-qrcode's own matrices, 2026-11-06). The texts are the
// signing page's address followed by n letters A, the lengths of one to
// four keys' links and between.
const SIGN = "https://6529.io/validator/authorize#";
const REF = [
  [60, 6, 4, "4bed4e255baf2d77cd7811bc766f6826cbd862d539a5781fcf08c8794527a2f4"],
  [90, 8, 1, "4aa93e5c3720de90feb59872fa30cfbd50e54c83d5a26d29c6380ded8c49a1d1"],
  [120, 9, 0, "b4068bf7792f3a4e75163d467375d7351c000900194c9c98013e3c2ed48e7d8e"],
  [140, 9, 1, "a34f539656a59e5403b8acacdea14687ad601927c1b326bec64653c25f1c6148"],
  [150, 10, 3, "9f7006a63d30c5f4a12f0ebc1721953fefa87de5fb5c3c43014e2b241bd6df99"],
  [180, 11, 3, "e97686f68723a6520969133ef91b2073fe3c23254e0aa7deb571591629f3b8e3"],
  [216, 12, 0, "60cbfd3b2c15d9421708d48ca477313b07ef3a56a29d0444c482bad970c3b954"],
  [250, 12, 3, "361a95cb351d22c07326f0f203c515383f6338e0f70b3fe1f89f1aafb43e4ae9"],
  [283, 13, 3, "332bebdd7159fe4601d814c34c7c712e702dd0085a0ae2da8ae34586a3aae774"],
  [300, 14, 0, "a5e634c6f56a6d9abc74e625a0f55c012e08d5cfd0d12a9efa90c7e07b232be2"],
  [350, 15, 1, "9aacd2f53534a395da4b476cad8eb00ff672263eaa506c5770d6035f554ad8fa"],
  [375, 15, 1, "6e9ae76159f99835b157e30f77bcb595fe881234e13632039f3eaa62e11f83cc"],
];
const sha = (q) => createHash("sha256").update(q.rows.map((r) => r.join("")).join("\n")).digest("hex");

test("the code reaches version 15, module for module what another encoder draws", () => {
  for (const [n, version, mask, hash] of REF) {
    const q = L.qrMatrix(SIGN + "A".repeat(n));
    assert.equal(q.version, version, `${n} letters`);
    assert.equal(q.mask, mask, `${n} letters`);
    assert.equal(q.size, 17 + 4 * version);
    assert.equal(sha(q), hash, `${n} letters: version ${version}`);
  }
  assert.equal(L.qrMatrix(SIGN + "A".repeat(377)), null, "past version 15 (412 bytes) it draws nothing");
});

// ---------------------------------------------------------------- the link
// A draft made by the validator's own Rust code (keys eip712.rs
// typed_data_json), and its link
// as an independent encoder wrote it (format 1). 6529.io's page decodes
// the same link back to the same typed data in its own tests.
const FIX = {
  typed: {
    domain: { name: "6529 Validator", salt: G.MAINNET_SALT, version: "1" },
    message: {
      account: "0xd5805c0e5646730fa65d9d840acbb243b20b2c77",
      authVersion: "3",
      keys: [
        { pubkey: "0x95a2afbcc9d6e3f0fd0a1724313e4b5865727f8c99a6b3c0cddae7f4010e1b2835424f5c697683909daab7c44c1b77e0", share: "5000" },
        { pubkey: "0x81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7ae9f3a2c71", share: "5000" },
      ],
      purpose: G.PURPOSE,
      refBlockHash: "0x20b53acf0daefc8c6ad68c861fb3b543ca541abd101abc1edfcbf6606b838ef4",
      refBlockNumber: "21500123",
    },
    primaryType: "ValidatorGrant",
    types: {
      EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }],
      ValidatorGrant: [{ name: "purpose", type: "string" }, { name: "account", type: "address" }, { name: "authVersion", type: "uint64" },
        { name: "refBlockNumber", type: "uint64" }, { name: "refBlockHash", type: "bytes32" }, { name: "keys", type: "ValidatorKey[]" }],
      ValidatorKey: [{ name: "pubkey", type: "bytes" }, { name: "share", type: "uint16" }],
    },
  },
  mine: "0x81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7ae9f3a2c71",
};

// The link's bytes read back, field by field, as 6529.io's page reads them.
function decode(link) {
  const frag = link.slice(link.indexOf("#") + 1).replace(/-/g, "+").replace(/_/g, "/");
  const b = Uint8Array.from(atob(frag + "=".repeat((4 - (frag.length % 4)) % 4)), (c) => c.charCodeAt(0));
  let i = 0;
  const take = (n) => { const x = b.slice(i, i + n); i += n; assert.equal(x.length, n, "the link ends early"); return x; };
  const hx = (x) => "0x" + [...x].map((y) => y.toString(16).padStart(2, "0")).join("");
  const leb = () => { let v = 0n, s = 0n; for (;;) { const y = take(1)[0]; v |= BigInt(y & 0x7f) << s; s += 7n; if (!(y & 0x80)) return v; } };
  assert.equal(take(1)[0], 1, "format 1");
  const net = take(1)[0];
  const salt = net === 0 ? G.MAINNET_SALT : hx(take(32));
  const account = hx(take(20));
  const authVersion = String(leb());
  const refBlockNumber = String(leb());
  const refBlockHash = hx(take(32));
  const n = take(1)[0];
  const mask = (take(1)[0] << 8) | take(1)[0];
  const keys = [];
  for (let k = 0; k < n; k++) { const pubkey = hx(take(48)); const s = take(2); keys.push({ pubkey, share: String((s[0] << 8) | s[1]) }); }
  assert.equal(i, b.length, "every byte read");
  return { net, salt, account, authVersion, refBlockNumber, refBlockHash, keys, mask };
}

test("the draft's link is the one format 1 gives, byte for byte, and reads back to the same draft", () => {
  const link = G.draftLink(FIX.typed, [FIX.mine]);
  assert.equal(link, "https://6529.io/validator/authorize#AQDVgFwOVkZzD6ZdnYQKy7JDsgssdwPboaAKILU6zw2u_Ixq1oyGH7O1Q8pUGr0QGrwe38v2YGuDjvQCAAKVoq-8ydbj8P0KFyQxPktYZXJ_jJmms8DN2uf0AQ4bKDVCT1xpdoOQnaq3xEwbd-ATiIGIj5adpKuyucDHztXc4-rx-P8GDRQbIikwNz5FTFNaYWhvdn2Ei5KZoKeunzoscROI");
  const d = decode(link);
  const m = FIX.typed.message;
  assert.deepEqual([d.net, d.account, d.authVersion, d.refBlockNumber, d.refBlockHash], [0, m.account, m.authVersion, m.refBlockNumber, m.refBlockHash]);
  assert.deepEqual(d.keys, m.keys);
  assert.equal(d.mask, 0b10, "the second key is this computer's");
  assert.equal(link.length, 252, "two keys: a version 12 code");
  assert.equal(L.qrMatrix(link).version, 12);
});

test("a test network's salt, a stop with no keys and a large version travel too; a request that isn't a grant makes no link", () => {
  const t = structuredClone(FIX.typed);
  t.domain.salt = "0x" + "5a".repeat(32);
  t.message.keys = [];
  t.message.authVersion = "18446744073709551615";
  const d = decode(G.draftLink(t, [FIX.mine]));
  assert.deepEqual([d.net, d.salt, d.keys.length, d.mask, d.authVersion], [1, "0x" + "5a".repeat(32), 0, 0, "18446744073709551615"]);
  const one = structuredClone(FIX.typed);
  one.message.keys = [one.message.keys[1]];
  one.message.keys[0].share = "10000";
  const l1 = G.draftLink(one, [FIX.mine]);
  assert.equal(l1.length, 186, "one key: 186 characters");
  assert.equal(L.qrMatrix(l1).version, 10);
  for (const bad of [(x) => { x.primaryType = "Permit"; }, (x) => { x.message.purpose += " "; }, (x) => { x.domain.chainId = 1; }]) {
    const x = structuredClone(FIX.typed);
    bad(x);
    assert.equal(G.draftLink(x, [FIX.mine]), null);
  }
});

test("a pasted signature and address, as they come from a phone", () => {
  const sig = "ab".repeat(64);
  assert.equal(G.pastedSignature(`0x${sig}1b`), `0x${sig}1b`);
  assert.equal(G.pastedSignature(` 0X${sig.toUpperCase()}1C\n`), `0x${sig}1c`, "case, spaces and a line break");
  assert.equal(G.pastedSignature(`${sig.slice(0, 64)}\n${sig.slice(64)}1b`), `0x${sig}1b`, "broken over two lines, without 0x");
  assert.equal(G.pastedSignature(`0x${sig}00`), `0x${sig}1b`, "v 0 is 27");
  assert.equal(G.pastedSignature(`0x${sig}01`), `0x${sig}1c`, "v 1 is 28");
  for (const bad of ["", "0x", `0x${sig}`, `0x${sig}1b1b`, `0x${sig}1g`]) assert.equal(G.pastedSignature(bad), null, bad);
  assert.equal(G.pastedAddress("0x7A3F00000000000000000000000000000000C91E"), ACCOUNT);
  assert.equal(G.pastedAddress(`ethereum:${ACCOUNT}@1`), ACCOUNT);
  assert.equal(G.pastedAddress(`${ACCOUNT}0`), null, "41 characters");
  assert.equal(G.pastedAddress("example-name.eth"), null);
});

// ---------------------------------------------------------------- the step
const words = (view) => textOf([view.banner, view.main].filter(Boolean));
function typedFor(pubkeys) {
  const t = structuredClone(FIX.typed);
  t.message.account = ACCOUNT;
  t.message.authVersion = "1";
  t.message.keys = pubkeys.map((p) => ({ pubkey: p, share: String(Math.floor(10000 / pubkeys.length)) }));
  return JSON.stringify(t);
}
let node;
const asked = [];
globalThis.fetch = async (path, o = {}) => {
  const body = o.body ? JSON.parse(o.body) : null;
  asked.push([path, body]);
  const reply = (code, json) => ({ ok: code < 400, status: code, json: async () => json });
  if (path.startsWith("/api/v1/account/")) return reply(200, node.account);
  if (path === "/api/v1/control" && body.command === "draft_grant") return reply(200, { reply: "draft", typed_data: typedFor(node.keys), digest: "0x" + "22".repeat(32) });
  if (path === "/api/v1/control" && body.command === "submit_grant") return node.submit(body);
  return reply(404, { error: "not here" });
};
const control = (c) => asked.filter(([p, b]) => p === "/api/v1/control" && b.command === c).map(([, b]) => b);

function setup(o = {}) {
  store.clear();
  asked.length = 0;
  const st = status({ today: 20765, now: 20765 * DAY + 20 * 3600, cycles: [rec(20765, "OPEN")], pending: ["GRANT"] });
  const S = state(st, { setup: undefined });
  S.session.app = !!o.app;
  S.gf = { phase: "connect" };
  S.path = "/setup/authorize";
  node = {
    keys: [PUB],
    account: { address: ACCOUNT, wallets: [ACCOUNT], tdh: 5000, tdh_source: "node", tdh_day: 20764, weight_ppm: 10, is_contract: false, delegate_only: false, latest_grant: null, tdh_state: "COUNTED", account_grant: null, wallets_known: true },
    submit: (b) => ({ ok: true, status: 200, json: async () => ({ reply: "grant", grant_hash: "0x" + "6a".repeat(32), effective_from_day: 20766, received_unix: null }) }),
  };
  return S;
}
// The phone's card on the wallet step: the address typed, then Continue.
async function phone(S, A, address = ACCOUNT) {
  let v = U.authorize(S, A);
  const open = all(v.main, "button").find((b) => /^(Your phone|Sign with your phone's wallet)$/.test(textOf(b).trim()));
  assert.ok(open, "the phone is a choice on the wallet step");
  open.click();
  v = U.authorize(S, A);
  const form = all(v.main, ".phoneform")[0];
  assert.ok(form, "the box for the address");
  const inp = all(form, "input")[0];
  inp.value = address;
  for (const f of inp.listeners.input) f({});
  all(form, "button").find((b) => /Continue/.test(textOf(b))).click();
  await settle(); await settle();
}
async function paste(S, A, text) {
  const v = U.authorize(S, A);
  const t = all(v.main, "textarea")[0];
  t.value = text;
  for (const f of t.listeners.input) f({});
  all(all(v.main, ".phonesign")[0], "button").find((b) => /Send the signature/.test(textOf(b))).click();
  await settle(); await settle();
}

for (const app of [false, true]) {
  test(`${app ? "the app's window" : "a browser"}: the address, the usual checks, then the code, the link and the box together`, async () => {
    const S = setup({ app });
    const A = actions();
    let v = U.authorize(S, A);
    assert.match(words(v), app ? /Sign in your browser Sign with your phone's wallet/ : /No wallet in this browser Open this step where your wallet is, with a one-time link\. Link for this computer Link for another device Each link is private and works once, within 5 minutes\. Sign with your phone's wallet/);
    all(v.main, "button").find((b) => /^Sign with your phone's wallet$/.test(textOf(b).trim())).click();
    assert.match(words(U.authorize(S, A)), /Your wallet's address, from your phone Continue/);
    S.gf.phoneForm = false;
    await phone(S, A);
    assert.equal(S.gf.phase, "review");
    assert.deepEqual(control("draft_grant").map((b) => b.account), [ACCOUNT], "the node drafts for the address pasted");
    v = U.authorize(S, A);
    const t = words(v);
    assert.match(t, /Scan with your phone, sign there, then paste the signature here\./);
    assert.match(t, /Sign only if your phone shows this computer's key 9f3a2c71 ?\./);
    assert.doesNotMatch(t, /Two things to check|Open .* to sign|Hardware wallet or terminal/, "no wallet of this browser's");
    const svg = all(v.main, "svg.qr")[0];
    assert.ok(svg, "the code");
    assert.equal(svg.getAttribute("aria-label"), "QR code of the link to sign on your phone");
    // the code is the link to this draft, which Copy copies
    const link = G.draftLink(JSON.parse(typedFor([PUB])), [PUB]);
    assert.equal(decode(link).mask, 1);
    let copied = null;
    Object.defineProperty(globalThis, "navigator", { value: { clipboard: { writeText: async (x) => { copied = x; } } }, configurable: true });
    all(all(v.main, ".phonesign")[0], "button").find((b) => /Copy the link/.test(textOf(b))).click();
    await settle();
    assert.equal(copied, link);
    assert.match(A.calls.find((c) => c[0] === "flash")[1], /^Copied\. Send it to your phone, for example in a message to yourself, and open it there\./);
    // a request from 6529.io, said in the preview
    assert.match(t, /Request from 6529\.io the page your phone opens/);
  });
}

test("a signature pasted goes to the node as the node takes it, and the step ends as after any wallet", async () => {
  const S = setup();
  const A = actions();
  let granted = null;
  A.granted = (g) => { granted = g; };
  await phone(S, A);
  await paste(S, A, `${"cd".repeat(64)}00`);
  assert.deepEqual(control("submit_grant"), [{ command: "submit_grant", account: ACCOUNT, auth_version: 1, signature: `0x${"cd".repeat(64)}1b` }]);
  assert.equal(S.gf.phase, "done");
  assert.equal(granted.effective_from_day, 20766);
});

test("a paste that isn't a signature, or one the node refuses, stays on the step with the code", async () => {
  const S = setup();
  const A = actions();
  await phone(S, A);
  await paste(S, A, "0x1234");
  assert.equal(control("submit_grant").length, 0, "nothing sent");
  let t = words(U.authorize(S, A));
  assert.match(t, /A signature is 0x and 130 characters\. Copy it again\./);
  node.submit = () => ({ ok: false, status: 400, json: async () => ({ error: "wallet signature: signature does not recover to account" }) });
  await paste(S, A, `0x${"cd".repeat(64)}1b`);
  assert.equal(S.gf.phase, "review", "still on the step");
  assert.equal(S.gf.signed, false, "a refused paste leaves nothing signed in the flow (LB12's words)");
  let v = U.authorize(S, A);
  t = words(v);
  assert.match(t, /That signature is from another wallet\. Sign with 0x7a3f…c91e on your phone, then paste the new one\./);
  assert.ok(all(v.main, "svg.qr")[0], "the code is still there");
  const send = () => all(all(U.authorize(S, A).main, ".phonesign")[0], "button").find((b) => /Send the signature/.test(textOf(b)));
  assert.equal(send().getAttribute("disabled"), null, "Send works again after a refusal");
  // another refusal, in the node's words; a node that doesn't answer
  node.submit = () => ({ ok: false, status: 409, json: async () => ({ error: "no authorization was drafted here for that account" }) });
  await paste(S, A, `0x${"cd".repeat(64)}1b`);
  assert.match(words(U.authorize(S, A)), /This validator didn't take that signature: No authorization was drafted here for that account\. Sign again on your phone and paste the new one\./);
  node.submit = () => ({ ok: false, status: 502, json: async () => ({ error: "the node didn't answer" }) });
  await paste(S, A, `0x${"cd".repeat(64)}1b`);
  v = U.authorize(S, A);
  assert.match(words(v), /The node didn't answer/);
  assert.doesNotMatch(words(v), /Sign again on your phone/, "signing again wouldn't help");
  assert.equal(send().getAttribute("disabled"), null);
});

test("a move to another account: nothing in the box, and the account it leaves is refused", async () => {
  const S = setup();
  const A = actions();
  S.status.account = { address: ACCOUNT };
  S.grantPlan = { variant: "move", account: null, keys: [["0x" + "6a".repeat(32), 10000]], pubkeys: [PUB], from: ACCOUNT };
  S.gf.phoneForm = true;
  let v = U.authorize(S, A);
  const box = all(v.main, "#phoneaddr")[0];
  assert.equal(box.value ?? box.getAttribute("value") ?? "", "", "not the account it leaves");
  S.gf.phoneForm = false;
  await phone(S, A, ACCOUNT);
  assert.equal(S.gf.phase, "connect");
  assert.equal(control("draft_grant").length, 0);
  assert.match(words(U.authorize(S, A)), /already signs for 0x7a3f…c91e\. Paste a wallet address of the identity it moves to\./);
});

test("while the address is looked up, a second Continue or Enter does nothing, and the setup step doesn't move on mid-send", async () => {
  const S = setup();
  const A = actions();
  S.gf.phoneForm = true;
  S.gf.phase = "checking";
  const v = U.authorize(S, A);
  const form = all(v.main, ".phoneform")[0];
  const inp = all(form, "input")[0];
  assert.equal(inp.getAttribute("disabled"), "");
  for (const f of inp.listeners.keydown) f({ key: "Enter", preventDefault() {} });
  await settle();
  assert.equal(asked.length, 0);
  // signedElsewhere leaves the step alone while the pasted signature is on its way
  S.gf = { phase: "review", sending: true };
  S.authAtOpen = "x";
  assert.equal(U.signedElsewhere(S), false);
});

test("a wallet with no TDH is said as for any wallet, and another address can be pasted", async () => {
  const S = setup();
  const A = actions();
  node.account = { ...node.account, tdh: 0, tdh_state: "ZERO" };
  await phone(S, A);
  assert.equal(S.gf.phase, "wrongacct");
  assert.equal(control("draft_grant").length, 0, "no draft for a wallet that wouldn't count");
  const v = U.authorize(S, A);
  assert.match(words(v), /Paste the address of another wallet in your identity\./);
  all(v.main, "button").find((b) => /Paste another address/.test(textOf(b))).click();
  assert.equal(S.gf.phase, "connect");
  assert.equal(S.gf.phoneForm, true, "back to the box for the address, open");
});

test("an address that isn't one is said under the box, and nothing is asked of the node", async () => {
  const S = setup();
  const A = actions();
  await phone(S, A, "example-name.eth");
  assert.equal(S.gf.phase, "connect");
  assert.equal(asked.length, 0);
  assert.match(words(U.authorize(S, A)), /A wallet address is 0x and 40 more characters\. Copy it from your phone's wallet and paste it here\./);
});

test("more keys than a code can carry: the link alone", async () => {
  const S = setup();
  const A = actions();
  node.keys = [PUB, ...[1, 2, 3, 4].map((i) => "0x" + String(i).repeat(88) + "0000000" + i)];
  await phone(S, A);
  const v = U.authorize(S, A);
  assert.equal(all(v.main, "svg.qr").length, 0);
  assert.match(words(v), /Open the link on your phone, sign there, then paste the signature here\./);
  assert.match(words(v), /Sign only if your phone lists 9f3a2c71\s*\(this computer\)\s*,\s*00000001\s*,\s*00000002\s*,\s*00000003\s*and\s*00000004\s*, in that order\./);
  const field = all(v.main, "input.linkin")[0];
  assert.ok(field, "the link as text to select");
  assert.equal(field.value ?? field.getAttribute("value"), G.draftLink(JSON.parse(typedFor(node.keys)), [PUB]));
  assert.ok(all(all(v.main, ".phonesign")[0], "button").find((b) => /Copy the link/.test(textOf(b))));
});

test("on Keys, the account this computer signs for is already in the box", () => {
  const S = setup();
  S.status.account = { address: ACCOUNT };
  S.gf.phoneForm = true;
  const v = U.authorize(S, actions());
  const box = all(v.main, "#phoneaddr")[0];
  assert.equal(box.value ?? box.getAttribute("value"), ACCOUNT);
  assert.ok(V);
});

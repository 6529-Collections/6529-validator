// The grant page's own check of the node's draft (security review, Low:
// "the grant page passes the node's typed data to the wallet without
// checking the domain, primaryType or purpose itself"), run against a good
// draft and every way a bad one could differ. The page refuses to hand a
// bad draft to any wallet.
//
//   node --test crates/node-ui/tools/grant-check.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { useLanguage, language } from "../assets/language.js";
import { checkTypedData, PURPOSE, MAINNET_SALT } from "../assets/grant.js";

const ACCOUNT = "0x7a3f00000000000000000000000000000000c91e";
const PUB = "0x" + "b8".repeat(44) + "9f3a2c71";
const good = () => ({
  types: {
    EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }],
    ValidatorGrant: [
      { name: "purpose", type: "string" }, { name: "account", type: "address" }, { name: "authVersion", type: "uint64" },
      { name: "refBlockNumber", type: "uint64" }, { name: "refBlockHash", type: "bytes32" }, { name: "keys", type: "ValidatorKey[]" },
    ],
    ValidatorKey: [{ name: "pubkey", type: "bytes" }, { name: "share", type: "uint16" }],
  },
  primaryType: "ValidatorGrant",
  domain: { name: "6529 Validator", version: "1", salt: MAINNET_SALT },
  message: { purpose: PURPOSE, account: ACCOUNT, authVersion: "1", refBlockNumber: "26315346", refBlockHash: "0x" + "11".repeat(32), keys: [{ pubkey: PUB, share: "1" }] },
});
const opts = { account: ACCOUNT, codes: ["9f3a2c71"], exact: true, network: "mainnet" };

test("a grant drafted as the protocol drafts it passes", () => {
  assert.deepEqual(checkTypedData(good(), opts), []);
  assert.deepEqual(checkTypedData(good(), { ...opts, account: ACCOUNT.toUpperCase().replace("0X", "0x") }), [], "addresses compare without case");
});

for (const [what, change] of [
  ["another primaryType", (t) => { t.primaryType = "Permit"; }],
  ["a chainId in the domain", (t) => { t.domain.chainId = 1; t.types.EIP712Domain.push({ name: "chainId", type: "uint256" }); }],
  ["a verifyingContract in the domain", (t) => { t.domain.verifyingContract = "0x" + "00".repeat(20); }],
  ["another domain name", (t) => { t.domain.name = "6529 Validator "; }],
  ["another version", (t) => { t.domain.version = "2"; }],
  ["another network's salt", (t) => { t.domain.salt = "0x" + "22".repeat(32); }],
  ["another purpose", (t) => { t.message.purpose = PURPOSE.replace("nothing else", "anything"); }],
  ["another account", (t) => { t.message.account = "0x2b900000000000000000000000000000000041d7"; }],
  ["a key not asked for", (t) => { t.message.keys = [{ pubkey: "0x" + "c4".repeat(44) + "4c1b77e0", share: "1" }]; }],
  ["an extra key", (t) => { t.message.keys.push({ pubkey: "0x" + "c4".repeat(44) + "4c1b77e0", share: "1" }); }],
  ["a key that isn't 48 bytes", (t) => { t.message.keys[0].pubkey = "0x9f3a2c71"; }],
  ["an extra type", (t) => { t.types.Transfer = [{ name: "to", type: "address" }]; }],
  ["a changed grant type", (t) => { t.types.ValidatorGrant[2].type = "uint256"; }],
]) {
  test(`refused: ${what}`, () => {
    const t = good();
    change(t);
    assert.ok(checkTypedData(t, opts).length > 0, what);
  });
}

test("not typed data at all", () => {
  assert.ok(checkTypedData(null, opts).length > 0);
  assert.ok(checkTypedData("{}", opts).length > 0);
});

test("display language never changes the grant or the checks on what it authorizes", async () => {
  const read = (path) => JSON.parse(readFileSync(new URL(".." + path, import.meta.url), "utf8"));
  const t = good();
  const draft = JSON.stringify(t);
  try {
    for (const tag of ["ar", "de-DE", "eu-ES", "he-IL"]) {
      await useLanguage(tag, [], read);
      assert.equal(language().locale, tag);
      assert.deepEqual(checkTypedData(t, opts), []);
      assert.equal(JSON.stringify(t), draft);
      assert.ok(checkTypedData({ ...t, domain: { ...t.domain, name: "Other" } }, opts).length);
      assert.ok(checkTypedData({ ...t, message: { ...t.message, purpose: "Other" } }, opts).length);
      assert.ok(checkTypedData(t, { ...opts, codes: ["00000000"] }).length);
    }
  } finally {
    await useLanguage("en-US", [], read);
  }
});
